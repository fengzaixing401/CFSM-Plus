<template>
  <Teleport to="body">
    <dialog ref="dialog" class="ops" aria-labelledby="ops-title" @cancel.prevent="dismiss" @close="resetView">
      <header>
        <strong id="ops-title"><span>CFSM</span> / 运维管理</strong>
        <button v-if="csrf" class="btn" @click="lock" :disabled="busy">锁定</button>
        <button class="btn" :disabled="busy" aria-label="关闭运维管理" @click="dismiss">关闭</button>
      </header>
      <form v-if="!csrf" @submit.prevent="unlock" class="unlock">
        <h3>验证运维身份</h3>
        <p>使用独立运维口令。解锁后会话最长有效 30 分钟。</p>
        <label
          >运维口令<input v-model="password" type="password" autocomplete="off" required autofocus
        /></label>
        <button class="btn btn-green" :disabled="busy">{{ busy ? '验证中…' : '解锁' }}</button>
      </form>
      <template v-else>
        <nav>
          <button
            v-for="(label, key) in tabs"
            :key="key"
            class="btn"
            :aria-pressed="tab === key"
            :disabled="busy"
            @click="select(key)"
          >
            {{ label }}
          </button>
        </nav>
        <div v-if="['host', 'terminal', 'files'].includes(tab)" class="target">
          <select v-model="serverId" aria-label="服务器" :disabled="busy || active" @change="loadHost">
            <option value="" disabled>选择服务器</option>
            <option v-for="s in servers" :key="s.id" :value="s.id">{{ s.name }} · {{ s.id }}</option>
          </select>
          <small v-if="selected"
            >探针：{{ !selected.last_updated ? '暂无数据' : selected.is_online ? '在线' : '离线' }} · 最近上报
            {{ date(selected.last_updated) }}</small
          >
          <p v-else>请先在 CFSM 添加服务器。</p>
        </div>
        <form v-if="tab === 'host' && selected" @submit.prevent="save">
          <p>
            仅支持可直连的公网 IPv4。请从服务器控制台等可信来源核对 SSH
            主机指纹。保存将断开这台主机的终端和文件连接。
          </p>
          <div class="grid">
            <label>SSH 地址<input required v-model.trim="form.host" placeholder="公网 IPv4" /></label>
            <label>端口<input required type="number" min="1" max="65535" v-model.number="form.port" /></label>
            <label
              >登录用户<input required maxlength="64" v-model.trim="form.username" autocomplete="off"
            /></label>
          </div>
          <label>主机密钥指纹<input required v-model.trim="form.fingerprint" placeholder="SHA256:…" /></label>
          <div class="row">
            <button class="btn btn-green" :disabled="busy">保存配置</button>
            <button v-if="configured" type="button" class="btn btn-red" :disabled="busy" @click="remove">
              解除绑定
            </button>
          </div>
        </form>
        <section v-if="['terminal', 'files'].includes(tab) && selected">
          <component
            v-if="configured"
            :is="tab === 'files' ? OpsFiles : OpsTerminal"
            :key="configured.version"
            :target="configured"
            :request="request"
            @active="active = $event"
          />
          <p v-else>此服务器尚未配置 SSH。 <button class="btn" @click="select('host')">前往配置</button></p>
        </section>
        <section v-if="tab === 'clients'">
          <p>只读监控 · 不授予 SSH 权限</p>
          <code>{{ endpoint }}</code>
          <form v-if="!issued" @submit.prevent="issue">
            <div class="grid">
              <label
                >客户端名称<input required maxlength="64" v-model.trim="name" placeholder="例如：日常巡检"
              /></label>
              <label>有效天数<input type="number" required min="1" max="90" v-model.number="days" /></label>
            </div>
            <fieldset>
              <legend>授权主机（{{ grants.length }} / 32）</legend>
              <p v-if="!servers.length">请先在 CFSM 添加服务器。</p>
              <label v-for="s in servers" :key="s.id" class="choice">
                <input
                  v-model="grants"
                  type="checkbox"
                  :value="s.id"
                  :disabled="grants.length >= 32 && !grants.includes(s.id)"
                />
                {{ s.name }} <small>{{ s.id }}</small>
              </label>
            </fieldset>
            <button class="btn btn-green" :disabled="busy || !grants.length">签发只读令牌</button>
          </form>
          <div v-else class="issued">
            <p>仅显示一次。请将配置保存到客户端私有配置中。</p>
            <textarea readonly rows="7" :value="clientConfig" aria-label="MCP 客户端配置" />
            <div class="row">
              <button class="btn" @click="copyConfig">{{ copied ? '已复制' : '复制配置' }}</button>
              <button class="btn" @click="forgetToken">已保存，隐藏令牌</button>
            </div>
          </div>
          <h3>已签发客户端</h3>
          <p v-if="!state.tokens.length">暂无令牌</p>
          <div class="entry" v-for="item in state.tokens" :key="item.id">
            <div>
              <strong>{{ item.name }}</strong> ·
              {{
                item.revoked ? '已撤销' : item.expires <= Date.now() ? '已过期' : `到期 ${date(item.expires)}`
              }}
              <small>{{ item.scope || '无授权主机' }}</small>
            </div>
            <button v-if="!item.revoked" class="btn btn-red" :disabled="busy" @click="revoke(item)">
              撤销
            </button>
          </div>
        </section>
        <section v-if="tab === 'audit'">
          <div class="row">
            最近 50 条事件 <button class="btn" @click="run(refresh)" :disabled="busy">刷新</button>
          </div>
          <div v-for="e in state.events" :key="e.id" class="entry">
            <div>
              {{ date(e.ts) }} · {{ e.event }} <small>{{ e.actor }} {{ e.server }}</small>
            </div>
            <strong>{{ e.outcome }}</strong>
          </div>
        </section>
      </template>
      <p v-if="message" role="status" class="feedback">{{ message }}</p>
    </dialog>
  </Teleport>
</template>

<script setup>
import { computed, defineAsyncComponent, onUnmounted, ref } from 'vue'
import { copyTextToClipboard } from '../../../utils/clipboard.js'

const OpsTerminal = defineAsyncComponent(() => import('./OpsTerminal.vue'))
const OpsFiles = defineAsyncComponent(() => import('./OpsFiles.vue'))
const props = defineProps({ servers: { type: Array, required: true } })
const tabs = { host: '运维配置', terminal: '终端', files: '文件', clients: 'MCP 授权', audit: '审计' }
const dialog = ref(),
  tab = ref(''),
  serverId = ref(''),
  password = ref(''),
  csrf = ref('')
const active = ref(false),
  busy = ref(false),
  message = ref(''),
  form = ref({})
const name = ref(''),
  days = ref(30),
  grants = ref([]),
  issued = ref(''),
  copied = ref(false)
const empty = () => ({ hosts: [], tokens: [], events: [] })
const state = ref(empty())
const selected = computed(() => props.servers.find((s) => s.id === serverId.value))
const configured = computed(() => state.value.hosts.find((h) => h.server === serverId.value))
const endpoint = location.origin + '/mcp'
const clientConfig = computed(() =>
  JSON.stringify(
    {
      mcpServers: {
        cfsm: { type: 'http', url: endpoint, headers: { Authorization: `Bearer ${issued.value}` } },
      },
    },
    null,
    2
  )
)
const date = (timestamp) => (timestamp ? new Date(Number(timestamp)).toLocaleString() : '暂无数据')
let timer,
  generation = 0
function forgetToken() {
  issued.value = ''
  copied.value = false
}
function resetView() {
  tab.value = ''
  active.value = false
  password.value = ''
  message.value = ''
  forgetToken()
}
function clear() {
  generation++
  clearTimeout(timer)
  csrf.value = ''
  state.value = empty()
  grants.value = []
  form.value = {}
  resetView()
}
onUnmounted(clear)
function leaveConnection() {
  return !active.value || confirm(tab.value === 'files'
    ? '断开文件连接？未完成的上传可能留有部分文件，请核查后再操作。'
    : '断开当前 SSH 连接？')
}
function dismiss() {
  if (busy.value || !leaveConnection()) return
  dialog.value.close()
}
function loadHost() {
  const { host = '', port = 22, username = '', fingerprint = '' } = configured.value || {}
  form.value = { host, port, username, fingerprint }
}
async function request(action, body = {}) {
  const epoch = generation
  const res = await fetch('/ops/' + action, {
    method: 'POST',
    redirect: 'error',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Ops-CSRF': csrf.value },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(15000),
  })
  const data = await res.json()
  if (epoch !== generation) throw new Error('运维会话已失效。')
  if (res.status === 401) clear()
  if (!res.ok)
    throw new Error(
      {
        401: '请重新登录或解锁运维。',
        403: '口令不正确或授权已失效。',
        429: '操作过于频繁或连接数已达上限。',
        400: '请核对主机、端口、指纹和授权范围。',
      }[res.status] || '运维服务不可用，请检查配置。'
    )
  return data
}
async function run(fn) {
  if (busy.value) return
  busy.value = true
  message.value = ''
  try {
    await fn()
  } catch (e) {
    message.value = e.message
  } finally {
    busy.value = false
  }
}
async function refresh() {
  state.value = await request('state')
  loadHost()
}
function select(key) {
  if (key === tab.value) return
  if (!leaveConnection()) return
  active.value = false
  forgetToken()
  tab.value = key
  message.value = ''
  loadHost()
  if (key === 'audit') run(refresh)
}
function open(key, server) {
  serverId.value = server?.id || props.servers[0]?.id || ''
  tab.value = key
  loadHost()
  dialog.value.showModal()
  if (csrf.value) run(refresh)
}
defineExpose({ open })
const unlock = () =>
  run(async () => {
    const promise = request('unlock', { password: password.value })
    password.value = ''
    const data = await promise
    csrf.value = data.csrf
    timer = setTimeout(
      () => {
        clear()
        dialog.value?.close()
      },
      Math.max(0, data.expires - Date.now())
    )
    if (!tab.value) tab.value = 'clients'
    await refresh()
  })
const lock = () =>
  run(async () => {
    await request('lock')
    clear()
    dialog.value.close()
  })
const save = () =>
  run(async () => {
    await request('configure', { server: serverId.value, ...form.value })
    await refresh()
    message.value = '配置已保存。'
  })
const remove = () =>
  run(async () => {
    if (confirm('解除绑定并断开这台主机的终端和文件连接？')) {
      await request('remove', { server: serverId.value })
      await refresh()
    }
  })
const issue = () =>
  run(async () => {
    issued.value = (
      await request('issue', { name: name.value, days: days.value, servers: grants.value })
    ).token
    grants.value = []
    name.value = ''
    await refresh()
  })
const revoke = (item) =>
  run(async () => {
    if (confirm(`撤销 ${item.name} 的读取权限？`)) {
      await request('revoke', { id: item.id })
      forgetToken()
      await refresh()
    }
  })
const copyConfig = async () => {
  copied.value = await copyTextToClipboard(clientConfig.value)
}
</script>

<style scoped>
.ops {
  margin: auto;
  box-sizing: border-box;
  color: var(--text-primary);
  background: var(--bg-card-solid);
  border: 1px solid var(--border-color);
  border-radius: 12px;
  padding: 22px;
  width: min(94vw, 900px);
  max-height: 92dvh;
  overflow: auto;
  font:
    14px/1.55 system-ui,
    sans-serif;
}
.ops::backdrop {
  background: #020812b8;
}
.ops header,
.row,
.entry,
nav,
.choice,
.target {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.ops header strong {
  margin-right: auto;
  font-size: 18px;
}
.ops header span,
.feedback {
  color: var(--accent-green);
}
.ops header,
nav,
.target {
  margin-bottom: 18px;
}
.ops nav {
  border-bottom: 1px solid var(--border-color);
  padding-bottom: 12px;
}
.ops [aria-pressed='true'] {
  color: var(--accent-green);
  border-color: currentColor;
}
.ops .btn-green {
  justify-content: center;
  color: var(--accent-green);
  border-color: currentColor;
}
.ops .btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}
form,
.issued {
  display: grid;
  gap: 16px;
  margin: 18px 0;
}
.unlock {
  max-width: 430px;
  margin: 36px auto;
}
.ops p,
.ops small {
  color: var(--text-secondary);
  overflow-wrap: anywhere;
}
.ops small {
  display: block;
}
.ops h3 {
  font-size: 16px;
}
.grid {
  display: grid;
  gap: 12px;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
}
.ops input:not([type='checkbox']),
.ops select,
.ops textarea {
  background: var(--bg-primary);
  color: inherit;
  border: 1px solid var(--border-color);
  border-radius: 6px;
  width: 100%;
  padding: 10px;
  margin-top: 4px;
  box-sizing: border-box;
  font: 14px monospace;
}
.ops fieldset {
  border: 1px solid var(--border-color);
  padding: 12px;
  max-height: 200px;
  overflow: auto;
  min-width: 0;
}
.choice {
  padding: 6px;
  cursor: pointer;
}
.choice:hover {
  background: var(--bg-hover-solid);
}
.entry {
  justify-content: space-between;
  border-bottom: 1px solid var(--border-color);
  padding: 12px 0;
  overflow-wrap: anywhere;
}
.entry > div {
  min-width: 0;
}
.ops .feedback {
  padding: 10px;
  border-left: 3px solid var(--accent-green);
  background: var(--bg-primary);
}
.ops code {
  overflow-wrap: anywhere;
}
@media (max-width: 550px) {
  .ops {
    padding: 14px;
  }
  .ops header strong {
    font-size: 14px;
  }
  .ops nav {
    gap: 4px;
  }
  .ops .btn {
    padding: 7px;
  }
}
</style>
