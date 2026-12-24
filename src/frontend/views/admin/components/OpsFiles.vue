<template>
  <div class="files">
    <div class="row">
      <code class="grow">{{ target.username }}@{{ target.host }}:{{ target.port }}</code>
      <span v-if="ready" class="online">SFTP 已登录</span>
      <button v-if="active" class="btn btn-red" @click="disconnect()">断开</button>
    </div>
    <small>{{ target.fingerprint }}</small>
    <form v-if="!active" autocomplete="off" @submit.prevent="connect">
      <small v-if="target.saved">使用已保存的{{ target.method === 'publickey' ? '私钥' : '密码' }}连接，无需再次输入。</small>
      <template v-else>
      <label>身份验证
        <select v-model="method">
          <option value="password">密码</option>
          <option value="publickey">未加密私钥</option>
        </select>
      </label>
      <label v-if="method === 'password'">SSH 密码
        <input ref="secret" type="password" required maxlength="4096" autocomplete="off" />
      </label>
      <label v-else>SSH 私钥
        <textarea ref="secret" rows="5" required maxlength="49152" spellcheck="false" autocomplete="off" />
      </label>
      <small>凭据仅用于本次文件连接，不会保存。无需启动终端。</small>
      </template>
      <button class="btn btn-green">连接 SFTP</button>
    </form>
    <p v-if="status" role="status" :class="{ warning }">{{ status }}</p>
    <template v-if="ready">
      <div class="row toolbar">
        <button class="btn" :disabled="busy || !path" @click="list(parent)">上一级</button>
        <code class="grow">登录目录 / <bdi>{{ path }}</bdi></code>
        <button class="btn" :disabled="busy" @click="list(path)">刷新</button>
      </div>
      <div class="list" :aria-busy="busy">
        <div v-for="item in entries" :key="item.name" class="row entry">
          <button v-if="item.kind === 'dir'" class="folder grow" :disabled="busy" @click="list(join(item.name))">
            <bdi>{{ item.name }}</bdi> /
          </button>
          <bdi v-else class="grow">{{ item.name }}</bdi>
          <small v-if="item.kind === 'dir'">目录</small>
          <small v-else-if="item.kind !== 'file'">链接或特殊文件 · 不可访问</small>
          <template v-else>
            <small>{{ formatSize(item.size) }}</small>
            <button class="btn" :disabled="busy || item.size > LIMIT" @click="download(item.name)">
              {{ item.size > LIMIT ? '超过限制' : '下载' }}
            </button>
          </template>
        </div>
        <small v-if="listed && !entries.length && !truncated">目录为空</small>
        <small v-if="truncated">列表不完整：已达到条目或字节上限，或有文件名无法安全显示。</small>
      </div>
      <div v-if="transferring" class="row meter">
        <progress class="grow" :value="bytes" :max="total || 1" aria-label="传输进度" />
        <span>{{ formatSize(bytes) }} / {{ formatSize(total) }}</span>
      </div>
      <div class="upload">
        <label>新建上传 · 单文件上传和下载均限 8 MiB
          <input type="file" :disabled="busy || !listed" @change="choose" />
        </label>
        <div v-if="picked" class="row confirm">
          <span class="grow">目标：<bdi>./{{ join(picked.name) }}</bdi> · {{ formatSize(picked.size) }}</span>
          <button class="btn" :disabled="busy" @click="picked = null">取消</button>
          <button class="btn btn-green" :disabled="busy" @click="upload">确认新建上传</button>
        </div>
        <small>同名文件不会被覆盖。上传中断可能留下部分文件，需手动核查。</small>
      </div>
    </template>
  </div>
</template>

<script setup>
import { computed, onBeforeUnmount, ref, shallowRef } from 'vue'
import { LIMIT } from '../../../../shared/fileLimits.js'
import { createTransfer } from './fileTransfer.js'

const props = defineProps({
  target: { type: Object, required: true },
  request: { type: Function, required: true },
})
const emit = defineEmits(['active'])
const secret = ref(), method = ref('password'), active = ref(false), ready = ref(false)
const status = ref(''), warning = ref(false), action = ref('')
const path = ref(''), entries = shallowRef([]), listed = ref(false), truncated = ref(false)
const picked = shallowRef(null), bytes = ref(0), total = ref(0)
const parent = computed(() => path.value.split('/').slice(0, -1).join('/'))
const busy = computed(() => Boolean(action.value))
const transferring = computed(() => ['download', 'upload'].includes(action.value))
const join = (name) => (path.value ? path.value + '/' : '') + name
const formatSize = (n) => Number.isSafeInteger(n) ? n.toLocaleString() + ' B' : '大小未知'
const partial = ' 上传结果未确认，远端可能留有部分文件，请先核查。'
const errors = {
  exists: '同名文件已存在，未覆盖。',
  size_limit: '文件大小未知或超过 8 MiB。',
  invalid_path: '文件名或路径不受支持。',
  blocked: '不允许访问链接或特殊文件。',
  changed: '读取期间文件大小发生变化，已取消下载。',
  denied: '无法核验目标文件，请检查账号权限。',
  open_failed: '无法打开文件，请检查账号权限或是否已有同名文件。',
  transfer_interrupted: 'SFTP 通道异常，连接已关闭。请检查服务与目录权限。',
  audit_failed: '无法确认审计结果，连接已关闭。',
  authorization_failed: '无法验证授权或记录审计，连接已关闭。',
  revoked: '授权或主机配置已变化，请重新打开。',
  host_key_changed: '主机指纹不匹配，已阻止认证。',
  host_key_invalid: '无法验证主机身份，已阻止认证。',
  ssh_failed: 'SSH 登录失败，请检查凭据和配置。',
  connect_timeout: '连接超时。',
  idle_timeout: '文件会话已空闲 15 分钟，连接已关闭。',
  transfer_timeout: '文件操作超时，连接已关闭。',
}
let current

function notify(text, failed = false) {
  status.value = text
  warning.value = failed
}
function disconnect(message = '已断开') {
  const c = current
  if (!c) return
  current = null
  clearTimeout(c.timer)
  c.credential = ''
  c.transfer?.cancel()
  c.ws?.close()
  notify(message + (action.value === 'upload' ? partial : ''), message !== '已断开' || transferring.value)
  active.value = ready.value = listed.value = truncated.value = false
  action.value = path.value = ''
  entries.value = []
  picked.value = null
  emit('active', false)
}
onBeforeUnmount(() => disconnect())

async function connect() {
  if (current) return
  const c = { credential: props.target.saved ? undefined : secret.value.value, method: props.target.saved ? 'saved' : method.value }
  current = c
  if (secret.value) secret.value.value = ''
  active.value = true
  emit('active', true)
  notify('正在连接…')
  try {
    const { ticket, version } = await props.request('files-ticket', { server: props.target.server })
    if (current !== c) return
    if (version !== props.target.version) return disconnect(errors.revoked)
    const protocol = 'cfsm.sftp.v1'
    const ws = (c.ws = new WebSocket(`wss://${location.host}/ops/ws`, [protocol, ticket]))
    ws.binaryType = 'arraybuffer'
    c.send = (msg) => {
      if (current !== c || ws.readyState !== WebSocket.OPEN) throw new Error('closed')
      ws.send(msg instanceof ArrayBuffer ? msg : JSON.stringify(msg))
    }
    c.transfer = createTransfer(c.send, (n, size) => {
      bytes.value = n
      total.value = size
    })
    c.timer = setTimeout(() => {
      if (current === c) disconnect(errors.connect_timeout)
    }, 15000)
    ws.onopen = () => {
      if (current !== c) return
      if (ws.protocol !== protocol) return disconnect('文件协议不匹配。')
      try {
        c.send({ type: 'auth', method: c.method, credential: c.credential })
        c.credential = ''
      } catch { disconnect('无法发送认证请求。') }
    }
    ws.onmessage = async ({ data }) => {
      if (current !== c) return
      try {
        await receive(c, typeof data === 'string' ? JSON.parse(data) : data)
      } catch {
        if (current === c) disconnect('文件传输异常，连接已关闭。')
      }
    }
    ws.onclose = ({ reason }) => {
      if (current === c) disconnect(errors[reason] || '连接已关闭，请手动重连。')
    }
  } catch {
    if (current === c) disconnect('无法建立连接，请检查授权、主机配置和连接数。')
  }
}

function list(directory, message = '') {
  if (busy.value || !ready.value) return
  action.value = 'list'
  picked.value = null
  current.directory = directory
  current.message = message
  notify(message || '正在读取目录…')
  try { current.send({ type: 'list', path: directory }) }
  catch { disconnect('无法读取目录。') }
}
function choose(event) {
  const file = event.target.files[0]
  event.target.value = ''
  picked.value = null
  if (!file || busy.value) return
  if (file.size > LIMIT) return notify(errors.size_limit, true)
  if (entries.value.some((e) => e.name === file.name)) return notify(errors.exists, true)
  picked.value = file
  notify('')
}
function upload() {
  if (!picked.value || busy.value || !listed.value) return
  action.value = 'upload'
  notify('正在新建上传…')
  try { current.transfer.upload(join(picked.value.name), picked.value) }
  catch { disconnect('上传未完成。') }
  picked.value = null
}
function download(name) {
  if (busy.value || !listed.value) return
  action.value = 'download'
  total.value = bytes.value = 0
  current.name = name
  notify('正在下载…')
  try { current.transfer.download(join(name)) }
  catch { disconnect('下载未完成。') }
}
function save(blob, name) {
  const link = document.createElement('a')
  const url = URL.createObjectURL(blob)
  link.href = url
  link.download = name
  try { link.click() }
  finally { setTimeout(() => URL.revokeObjectURL(url), 30000) }
}
async function receive(c, msg) {
  if (msg.type === 'ready' && !ready.value) {
    clearTimeout(c.timer)
    ready.value = true
    return list('')
  }
  if (msg.type === 'error') {
    const uncertain = action.value === 'upload' && msg.code === 'write_failed'
    c.transfer.cancel()
    action.value = ''
    return notify((errors[msg.code] || '操作失败，请检查 SFTP 服务和文件权限。') + (uncertain ? partial : ''), true)
  }
  if (action.value === 'list' && msg.type === 'list' && c.directory === msg.path) {
    path.value = msg.path
    entries.value = msg.entries
    truncated.value = msg.truncated
    listed.value = true
    action.value = ''
    return notify(c.message)
  }
  const result = await c.transfer.receive(msg)
  if (current !== c || !result) return
  action.value = ''
  if (result.type === 'uploaded') return list(path.value, '上传完成。')
  save(result.blob, c.name)
  notify('文件已接收，已请求浏览器保存。')
}
</script>

<style scoped>
.files { overflow-wrap: anywhere; }
.row { display: flex; align-items: center; flex-wrap: wrap; gap: 10px; }
.grow { flex: 1; min-width: 0; }
small { display: block; color: var(--text-secondary); margin: 6px 0; }
.online, .folder, .files .btn-green { color: var(--accent-green); }
.files .btn-green { justify-content: center; border-color: currentColor; }
.warning { color: var(--accent-red, #e76d60); }
form, .upload { display: grid; gap: 12px; margin-top: 14px; }
input, select, textarea {
  display: block; width: 100%; padding: 10px; margin-top: 5px; box-sizing: border-box;
  border-radius: 6px; color: inherit; border: 1px solid var(--border-color); background: var(--bg-primary);
}
.toolbar, .meter { margin: 16px 0 10px; }
.list { max-height: 34dvh; overflow: auto; padding: 0 12px; border: 1px solid var(--border-color); border-radius: 8px; }
.entry { padding: 9px 0; min-height: 34px; }
.entry + .entry { border-top: 1px solid var(--border-color); }
.folder { padding: 6px 0; font: inherit; background: none; border: 0; cursor: pointer; text-align: left; overflow-wrap: anywhere; }
.folder:hover { text-decoration: underline; }
bdi { white-space: pre-wrap; }
.files :disabled { cursor: not-allowed; opacity: 0.6; }
.confirm { background: var(--bg-primary); padding: 10px; border-radius: 8px; }
progress { accent-color: var(--accent-green); }
</style>
