<template>
  <div class="ssh">
    <div class="bar">
      <code>{{ target.username }}@{{ target.host }}:{{ target.port }}</code>
      <span role="status" :class="{ ready }">{{ status }}</span>
      <button v-if="active" class="btn btn-red" @click="disconnect()">断开</button>
    </div>
    <small>{{ target.fingerprint }}</small>
    <form v-if="!active" autocomplete="off" @submit.prevent="connect">
      <small v-if="target.saved">使用已保存的{{ target.method === 'publickey' ? '私钥' : '密码' }}连接，无需再次输入。</small>
      <template v-else>
      <label
        >身份验证
        <select v-model="method">
          <option value="password">密码</option>
          <option value="publickey">未加密私钥</option>
        </select>
      </label>
      <label v-if="method === 'password'"
        >SSH 密码
        <input type="password" ref="secret" required maxlength="4096" autocomplete="off" />
      </label>
      <label v-else
        >SSH 私钥
        <textarea ref="secret" rows="5" required maxlength="49152" spellcheck="false" autocomplete="off" />
      </label>
      <small>凭据仅用于本次连接，不会保存。15 分钟无输入将自动断开。</small>
      </template>
      <button class="btn btn-green">连接终端</button>
    </form>
    <div v-show="active" class="screen"><div ref="screen" class="viewport" /></div>
  </div>
</template>

<script setup>
import { nextTick, onBeforeUnmount, ref } from 'vue'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'

const props = defineProps({
  target: { type: Object, required: true },
  request: { type: Function, required: true },
})
const emit = defineEmits(['active'])
const screen = ref(),
  secret = ref(),
  method = ref('password')
const active = ref(false),
  ready = ref(false),
  status = ref('未连接')
const encoder = new TextEncoder()
const backlog = '终端数据积压，连接已关闭。'
const reasons = {
  input_limit: backlog,
  output_limit: backlog,
  input_backlog_closed: backlog,
  output_backlog_closed: backlog,
  connect_timeout: '连接超时，请检查目标地址和端口。',
  idle_timeout: '长时间无输入，已断开。',
  revoked: '授权或主机配置已变化，请重新打开。',
  host_key_changed: '主机指纹不匹配，已阻止认证。请通过可信渠道核对。',
  host_key_invalid: '无法验证主机身份，已阻止认证。',
}
let current

function disconnect(message = '已断开') {
  const attempt = current
  if (!attempt) return
  current = null
  attempt.credential = ''
  clearTimeout(attempt.timeout)
  attempt.observer?.disconnect()
  attempt.socket?.close()
  attempt.term?.dispose()
  ready.value = active.value = false
  status.value = message
  emit('active', false)
}
onBeforeUnmount(() => disconnect())

async function connect() {
  if (current) return
  const attempt = { credential: props.target.saved ? undefined : secret.value.value }
  current = attempt
  if (secret.value) secret.value.value = ''
  active.value = true
  emit('active', true)
  status.value = '正在连接…'
  try {
    const { ticket, version } = await props.request('ticket', { server: props.target.server })
    await nextTick()
    if (current !== attempt) return
    if (version !== props.target.version) return disconnect(reasons.revoked)
    const term = (attempt.term = new Terminal({
      cursorBlink: true,
      fontSize: 14,
      fontFamily: 'Consolas, monospace',
      scrollback: 2000,
      theme: { background: '#0a101a', foreground: '#e4ecf8', cursor: '#53dbab' },
    }))
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(screen.value)
    fit.fit()
    const ws = (attempt.socket = new WebSocket(`wss://${location.host}/ops/ws`, ['cfsm.v1', ticket]))
    ws.binaryType = 'arraybuffer'
    const open = () => current === attempt && ws.readyState === WebSocket.OPEN
    const resize = () => {
      if (open() && ready.value) ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
    }
    term.onResize(resize)
    attempt.observer = new ResizeObserver(() => {
      if (current === attempt) fit.fit()
    })
    attempt.observer.observe(screen.value)
    const input = (bytes) => {
      if (!open() || !ready.value) return
      if (ws.bufferedAmount + bytes.byteLength > 1024 * 1024) return disconnect(backlog)
      for (let i = 0; i < bytes.length; i += 65536) ws.send(bytes.subarray(i, i + 65536))
    }
    term.onData((text) => input(encoder.encode(text)))
    term.onBinary((data) => input(Uint8Array.from(data, (c) => c.charCodeAt(0))))
    attempt.timeout = setTimeout(() => {
      if (current === attempt) disconnect(reasons.connect_timeout)
    }, 15000)
    ws.onopen = () => {
      if (!open()) return
      if (ws.protocol !== 'cfsm.v1') return disconnect('终端协议不匹配。')
      ws.send(
        JSON.stringify({
          type: 'auth',
          method: props.target.saved ? 'saved' : method.value,
          credential: attempt.credential,
          cols: term.cols,
          rows: term.rows,
        })
      )
      attempt.credential = ''
    }
    // CloudSSH expects cumulative byte counts, acknowledged only after xterm parses the output.
    let flow,
      written = 0
    ws.onmessage = ({ data }) => {
      if (!open()) return
      if (data instanceof ArrayBuffer) {
        const length = data.byteLength
        term.write(new Uint8Array(data), () => {
          written += length
          if (open() && flow && length)
            ws.send(JSON.stringify({ type: 'terminal_output_ack', id: flow, bytes: written }))
        })
        return
      }
      const { type, event, id } = JSON.parse(data)
      if (type === 'terminal_output_flow') flow = id
      if (type === 'error') return disconnect(reasons[event] || 'SSH 连接失败，请核对配置和凭据。')
      if (type === 'status' && event === 'shell_ready') {
        clearTimeout(attempt.timeout)
        ready.value = true
        status.value = '已连接'
        resize()
        term.focus()
      }
    }
    ws.onclose = ({ reason }) => {
      if (current === attempt) disconnect(reasons[reason] || '连接已关闭。请手动重连。')
    }
  } catch {
    if (current === attempt) disconnect('无法建立连接。请检查授权、主机配置和连接数。')
  }
}
</script>

<style scoped>
.ssh {
  overflow-wrap: anywhere;
}
.bar {
  display: flex;
  gap: 12px;
  align-items: center;
  flex-wrap: wrap;
}
.bar code {
  margin-right: auto;
}
small {
  display: block;
  color: var(--text-secondary);
  margin: 6px 0;
}
.ready {
  color: var(--accent-green);
}
form {
  display: grid;
  gap: 12px;
  margin-top: 16px;
}
input,
select,
textarea {
  display: block;
  width: 100%;
  padding: 10px;
  margin-top: 4px;
  box-sizing: border-box;
  border-radius: 6px;
  color: inherit;
  font: 14px monospace;
  border: 1px solid var(--border-color);
  background: var(--bg-primary);
}
.screen {
  height: clamp(220px, 49dvh, 660px);
  padding: 10px;
  background: #0a101a;
  border-radius: 6px;
  overflow: hidden;
}
.viewport,
.viewport :deep(.xterm) {
  height: 100%;
}
.ssh .btn-green {
  justify-content: center;
  color: var(--accent-green);
  border-color: currentColor;
}
</style>
