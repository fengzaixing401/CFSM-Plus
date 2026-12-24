<template>
  <Teleport to="body">
    <dialog ref="dialog" class="ops" aria-labelledby="ops-title" @cancel.prevent="dismiss" @close="clear">
      <header>
        <strong id="ops-title"><span>CFSM</span> / 运维管理</strong>
        <button class="btn" :disabled="busy" aria-label="关闭运维管理" @click="dismiss">关闭</button>
      </header>
      <p v-if="!ready && busy" role="status">正在加载运维管理…</p>
      <template v-if="ready">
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
          <p>仅支持直连公网 IPv4。保存会断开当前主机连接并收回该主机已授予的 MCP 文件和命令权限。</p>
          <p v-if="!state.vaultReady" class="feedback">尚未设置 Worker Secret OPS_CREDENTIAL_KEY（随机 32 字节，64 位十六进制）。当前仅支持手动指纹，连接时临时输入凭据。</p>
          <div class="grid">
            <label>SSH 地址<input :disabled="busy || !!configured" required v-model.trim="form.host" placeholder="公网 IPv4" /></label>
            <label>端口<input :disabled="busy || !!configured" required type="number" min="1" max="65535" v-model.number="form.port" /></label>
            <label
              >登录用户<input required maxlength="64" v-model.trim="form.username" autocomplete="off"
            /></label>
          </div>
          <p v-if="configured">已固定指纹 <code>{{ configured.fingerprint }}</code><br />更换地址、端口或主机密钥前，请先核实身份并解除绑定。</p>
          <template v-if="state.vaultReady">
            <label>认证方式
              <select v-model="form.method" :disabled="busy">
                <option value="password">密码</option>
                <option value="publickey">未加密私钥</option>
              </select>
            </label>
            <label v-if="form.method === 'password'">SSH 密码
              <input type="password" ref="secret" :disabled="busy" required maxlength="4096" autocomplete="new-password" />
            </label>
            <label v-else>SSH 私钥
              <textarea ref="secret" :disabled="busy" required maxlength="49152" rows="5" spellcheck="false" autocomplete="off" />
            </label>
            <small>认证成功后由 Worker 加密保存，终端、文件和单独授权的 MCP 工具可复用。不会回显旧凭据。</small>
            <label v-if="!configured" class="choice">
              <input type="checkbox" v-model="form.trustFirstUse" required :disabled="busy" />
              首次连接自动信任并记录指纹。我已核对目标地址，了解首次连接无法识别冒充的服务器。
            </label>
          </template>
          <label v-else-if="!configured">主机密钥指纹<input required v-model.trim="form.fingerprint" placeholder="SHA256:…" /></label>
          <div class="row">
            <button v-if="state.vaultReady || !configured" class="btn btn-green" :disabled="busy">{{ state.vaultReady ? '验证连接并保存' : '保存配置' }}</button>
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
          <p>默认仅允许读取监控。已托管凭据的主机可以单独授权 SSH 操作。</p>
          <small>文件写入可改变远端配置。命令执行拥有该 SSH 账号的权限，包括文件读写，不受文件选项限制。请使用最小权限账号。</small>
          <code>{{ endpoint }}</code>
          <form v-if="!issued" @submit.prevent="issue">
            <div class="grid">
              <label
                >客户端名称<input required maxlength="64" v-model.trim="name" placeholder="例如：日常巡检"
              /></label>
              <label>有效天数<input type="number" :required="!permanent" :disabled="busy || permanent" min="1" max="90" v-model.number="days" /></label>
              <label class="choice"><input type="checkbox" v-model="permanent" :disabled="busy" />永久有效</label>
            </div>
            <small v-if="permanent">永久令牌不会自动过期，请仅用于可信 Agent，并在不再使用时手动撤销。</small>
            <fieldset>
              <legend>授权主机（{{ grants.length }} / 32）</legend>
              <p v-if="!servers.length">请先在 CFSM 添加服务器。</p>
              <div v-for="s in servers" :key="s.id" class="grant">
                <label class="choice">
                  <input v-model="grants" type="checkbox" :value="s.id" @change="delete rights[s.id]"
                    :disabled="busy || (grants.length >= 32 && !grants.includes(s.id))" />
                  {{ s.name }} <small>{{ s.id }}</small>
                </label>
                <div class="row" v-if="grants.includes(s.id) && savedHost(s.id)">
                  <small>监控读取</small>
                  <label class="choice" v-for="(title, scope) in scopeLabels" :key="scope">
                    <input type="checkbox" :checked="hasRight(s.id, scope)" :disabled="busy"
                      @change="toggle(s.id, scope, $event.target.checked)" />{{ title }}
                  </label>
                </div>
                <small v-else-if="grants.includes(s.id)">仅监控 · 请先在运维配置中验证并保存 SSH 凭据。</small>
              </div>
            </fieldset>
            <button class="btn btn-green" :disabled="busy || !grants.length">{{ permissions.length ? '签发运维令牌' : '签发只读令牌' }}</button>
          </form>
          <div v-else class="issued">
            <p>仅显示一次。选择 Agent 配置格式后可复制或下载；配置含完整令牌，请保存到私有配置中，不要分享。</p>
            <label>Agent 配置格式
              <select v-model="clientFormat">
                <option value="json">通用 JSON（mcpServers）</option>
                <option value="toml">Codex TOML（mcp_servers）</option>
              </select>
            </label>
            <textarea readonly rows="7" :value="clientConfig" aria-label="MCP 客户端配置" />
            <div class="row">
              <button class="btn" @click="copyConfig">{{ copied ? '已复制' : '复制配置' }}</button>
              <button class="btn" @click="downloadConfig">下载配置</button>
              <button class="btn" @click="forgetToken">已保存，隐藏令牌</button>
            </div>
          </div>
          <h3>已签发客户端</h3>
          <p v-if="!state.tokens.length">暂无令牌</p>
          <div class="entry" v-for="item in state.tokens" :key="item.id">
            <div>
              <strong>{{ item.name }}</strong> ·
              {{
                item.revoked ? '已撤销' : item.permanent ? '永久有效（需手动撤销）' : item.expires <= Date.now() ? '已过期' : `到期 ${date(item.expires)}`
              }}
              <small>监控：{{ item.scope || '无授权主机' }}</small>
              <small v-for="p in item.permissions" :key="p.server">{{ p.server }}：{{ p.scopes.map(s => scopeLabels[s]).join('、') }}</small>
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
import { buildMcpConfig, mcpConfigFilename } from '../../../utils/mcpConfig.js'

const OpsTerminal = defineAsyncComponent(() => import('./OpsTerminal.vue'))
const OpsFiles = defineAsyncComponent(() => import('./OpsFiles.vue'))
const props = defineProps({ servers: { type: Array, required: true } })
const tabs = { host: '运维配置', terminal: '终端', files: '文件', clients: 'MCP 授权', audit: '审计' }
const dialog = ref(),
  tab = ref(''),
  serverId = ref(''),
  ready = ref(false),
  csrf = ref('')
const active = ref(false),
  busy = ref(false),
  message = ref(''),
  form = ref({})
const name = ref(''),
  days = ref(30),
  permanent = ref(false),
  grants = ref([]),
  issued = ref(''),
  copied = ref(false),
  clientFormat = ref('json')
const empty = () => ({ hosts: [], tokens: [], events: [] })
const state = ref(empty())
const selected = computed(() => props.servers.find((s) => s.id === serverId.value))
const configured = computed(() => state.value.hosts.find((h) => h.server === serverId.value))
const secret = ref()
const scopeLabels = { file_read: '文件读取', file_write: '文件写入', exec: '命令执行' }
const rights = ref(Object.create(null))
const savedHost = (id) => state.value.vaultReady && state.value.hosts.find(h => h.server === id && h.saved)
const hasRight = (id, key) => !!rights.value[id]?.includes(key)
function toggle(id, key, enabled) {
  const list = new Set(rights.value[id] || [])
  if (enabled) list.add(key)
  else list.delete(key)
  if (key === 'file_write' && enabled) list.add('file_read')
  if (key === 'file_read' && !enabled) list.delete('file_write')
  rights.value[id] = Array.from(list)
}
const permissions = computed(() => grants.value.filter(id => savedHost(id) && rights.value[id]?.length)
  .map(server => ({ server, version: savedHost(server).version, scopes: rights.value[server] })))
const endpoint = location.origin + '/mcp'
const clientConfig = computed(() => buildMcpConfig(clientFormat.value, endpoint, issued.value))
const date = (timestamp) => (timestamp ? new Date(Number(timestamp)).toLocaleString() : '暂无数据')
let timer,
  generation = 0
function forgetToken() {
  issued.value = ''
  copied.value = false
  clientFormat.value = 'json'
}
function clear() {
  generation++
  clearTimeout(timer)
  ready.value = false
  tab.value = ''
  active.value = false
  message.value = ''
  forgetToken()
  csrf.value = ''
  state.value = empty()
  grants.value = []
  permanent.value = false
  rights.value = Object.create(null)
  if (secret.value) secret.value.value = ''
  form.value = {}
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
  if (secret.value) secret.value.value = ''
  form.value = { host, port, username, fingerprint, method: configured.value?.method || 'password', trustFirstUse: false }
}
async function request(action, body = {}) {
  const epoch = generation
  const res = await fetch('/ops/' + action, {
    method: 'POST',
    redirect: 'error',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Ops-CSRF': csrf.value },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(action === 'configure' ? 22000 : 15000),
  })
  const data = await res.json()
  if (epoch !== generation) throw new Error('运维会话已失效。')
  if (res.status === 401 || data.error === 'admin_password_required') {
    // Clearing the session unmounts the terminal/file tab that requested the ticket.
    // Keep the recovery message in the parent even when the child catches the error.
    clear()
    if (data.error === 'admin_password_required')
      message.value = '请在后台设置独立的管理员密码，不要复用探针密钥或 App 口令。保存后请重新登录。'
    else if (data.error === 'session_required') message.value = '运维会话已过期，请关闭后重新打开面板。'
    else message.value = '请在当前域名重新登录 CFSM 管理后台。'
    throw new Error(message.value)
  }
  const errors = {
    vault_unavailable: '请检查 Worker 的 OPS_CREDENTIAL_KEY。',
    config_changed: '主机配置已更改，请重新打开面板。',
    unbind_required: '请核实主机身份后先解除旧绑定。',
    ssh_failed: 'SSH 连接或认证失败，未保存。请检查地址、用户和凭据。',
    host_key_changed: '主机指纹已改变，已阻止认证。请通过可信渠道核对。',
    host_key_invalid: '主机密钥校验失败，未保存。',
    invalid_permissions: '主机凭据或授权范围已变化，请重新打开面板。',
  }
  if (!res.ok && Object.hasOwn(errors, data.error)) throw new Error(errors[data.error])
  if (!res.ok)
    throw new Error(
      {
        403: '无权执行此操作，请检查授权或重新打开面板。',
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
  rights.value = Object.create(null)
  grants.value = []
  tab.value = key
  message.value = ''
  loadHost()
  if (key === 'audit') run(refresh)
}
function open(key, server) {
  if (busy.value) return
  clear()
  serverId.value = server?.id || props.servers[0]?.id || ''
  tab.value = key || 'clients'
  dialog.value.showModal()
  return run(async () => {
    const data = await request('session')
    csrf.value = data.csrf
    timer = setTimeout(
      () => {
        clear()
        dialog.value?.close()
      },
      Math.max(0, data.expires - Date.now())
    )
    await refresh()
    ready.value = true
  })
}
defineExpose({ open })
const save = () =>
  run(async () => {
    const { host, port, username, fingerprint, method, trustFirstUse } = form.value
    const body = { server: serverId.value, host, port, username }
    if (state.value.vaultReady) {
      Object.assign(body, { method, trustFirstUse, version: configured.value?.version || '', credential: secret.value.value })
      secret.value.value = ''
    } else body.fingerprint = fingerprint
    try { await request('configure', body) }
    finally { delete body.credential }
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
    if (permanent.value && !confirm('此令牌不会自动过期，必须手动撤销。确认签发永久令牌？')) return
    const elevated = permissions.value
    if (elevated.length && !confirm('确认授权以下主机？命令执行具有远端账号的完整权限。\n' +
      elevated.map(p => p.server + '：' + p.scopes.map(s => scopeLabels[s]).join('、')).join('\n'))) return
    issued.value = (
      await request('issue', { name: name.value, days: days.value, permanent: permanent.value, servers: grants.value, permissions: elevated })
    ).token
    rights.value = Object.create(null)
    grants.value = []
    name.value = ''
    permanent.value = false
    days.value = 30
    await refresh()
  })
const revoke = (item) =>
  run(async () => {
    if (confirm(`撤销 ${item.name} 的所有权限？`)) {
      await request('revoke', { id: item.id })
      forgetToken()
      await refresh()
    }
  })
const copyConfig = async () => {
  copied.value = await copyTextToClipboard(clientConfig.value)
}
const downloadConfig = () => {
  const blob = new Blob([clientConfig.value], {
    type: clientFormat.value === 'json' ? 'application/json;charset=utf-8' : 'text/plain;charset=utf-8',
  })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = mcpConfigFilename(clientFormat.value)
  anchor.click()
  setTimeout(() => URL.revokeObjectURL(url), 0)
}
</script>

<style scoped>
.grant + .grant { border-top: 1px solid var(--border-color); margin-top: 8px; padding-top: 8px; }
.grant .row { padding-left: 24px; flex-wrap: wrap; }
.ops code { overflow-wrap: anywhere; }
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
