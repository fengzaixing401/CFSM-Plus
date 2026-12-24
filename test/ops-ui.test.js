import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { createRequire } from 'node:module';
import { buildSync } from 'esbuild';
import { compileScript, parse } from 'vue/compiler-sfc';
import { createRenderer, h, nextTick } from 'vue';
import { serveFrontend } from '../src/handlers/frontend.js';
import { buildMcpConfig, mcpConfigFilename } from '../src/frontend/utils/mcpConfig.js';

const file = (path) => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
test('ops panel exposes portable JSON and Codex TOML MCP configs for agent import', () => {
  const panel = file('src/frontend/views/admin/components/OpsPanel.vue');
  assert.match(panel, /通用 JSON/);
  assert.match(panel, /Codex TOML/);
  assert.match(panel, /下载配置/);
  assert.match(panel, /buildMcpConfig/);
  assert.match(panel, /v-model="permanent"/);
  assert.match(panel, /永久有效（需手动撤销）/);
});

test('agent import config contains the MCP endpoint and bearer header in JSON and Codex TOML', () => {
  const endpoint = 'https://cfsm.example.org/mcp';
  const token = 'cfsm_example_secret';
  assert.deepEqual(JSON.parse(buildMcpConfig('json', endpoint, token)), {
    mcpServers: {
      cfsm: { type: 'http', url: endpoint, headers: { Authorization: `Bearer ${token}` } },
    },
  });
  assert.equal(
    buildMcpConfig('toml', endpoint, token),
    `[mcp_servers.cfsm]\nurl = "${endpoint}"\nhttp_headers = { Authorization = "Bearer ${token}" }\n`
  );
  assert.equal(mcpConfigFilename('json'), 'cfsm-mcp.json');
  assert.equal(mcpConfigFilename('toml'), 'cfsm-mcp.toml');
});

test('SFTP is lazy-loaded in the trusted panel with no HTML preview or local storage', () => {
  const base = 'src/frontend/views/admin/components/';
  const panel = file(base + 'OpsPanel.vue');
  assert.ok(panel.includes(`import('./OpsFiles.vue')`));
  const files = file(base + 'OpsFiles.vue');
  assert.doesNotMatch(files, /v-html|localStorage|sessionStorage|innerHTML/);
  assert.match(files, /URL\.revokeObjectURL/);
});

test('mounted SFTP panel: version check, file selection, cancellation, confirmation and disconnect', async (t) => {
  const filename = 'src/frontend/views/admin/components/OpsFiles.vue';
  const { descriptor } = parse(file(filename), { filename });
  const { content } = compileScript(descriptor, { id: 'ops-files', inlineTemplate: true });
  const bundle = buildSync({
    stdin: { contents: content, resolveDir: dirname(resolve(filename)) },
    bundle: true, external: ['vue'], format: 'cjs', write: false,
  });
  let socket;
  const sent = [];
  class LocalSocket {
    static OPEN = 1;
    readyState = 1;
    constructor(url, protocols) {
      assert.equal(url, 'wss://test.invalid/ops/ws');
      assert.deepEqual(protocols, ['cfsm.sftp.v1', 'once']);
      this.protocol = protocols[0];
      socket = this;
    }
    send(frame) { sent.push(JSON.parse(frame)); }
    close() { this.readyState = 3; }
  }
  const module = {};
  new Function('module', 'require', 'WebSocket', 'location', bundle.outputFiles[0].text)(
    module, createRequire(import.meta.url), LocalSocket, { host: 'test.invalid' }
  );
  const { renderer, find } = testRenderer();
  let version = 'old';
  const target = { server: 'a', version: 'v1', username: 'test', host: '1.2.3.4', port: 22 };
  const app = renderer.createApp(module.exports.default, {
    target,
    request: async (action, data) => {
      assert.equal(action, 'files-ticket');
      assert.deepEqual(data, { server: 'a' });
      return { ticket: 'once', version };
    },
  });
  app.mount({});
  t.after(() => app.unmount());
  const submit = async () => {
    const password = find('type', 'password');
    password.value = 'temporary';
    await find('tag', 'form').onSubmit({ preventDefault() {} });
    assert.equal(password.value, '');
    await nextTick();
  };
  await submit();
  assert.equal(socket, undefined);
  version = target.version;
  await submit();
  socket.onopen();
  assert.deepEqual(sent.shift(), { type: 'auth', method: 'password', credential: 'temporary' });
  const reply = (msg) => socket.onmessage({ data: JSON.stringify(msg) });
  await reply({ type: 'ready' });
  assert.deepEqual(sent.shift(), { type: 'list', path: '' });
  await reply({ type: 'list', path: '', entries: [], truncated: false });
  const choose = () => find('type', 'file').onChange({ target: { files: [new File(['abc'], 'sample')] } });
  choose();
  await nextTick();
  find('text', '取消').onClick();
  await nextTick();
  assert.equal(sent.length, 0);
  choose();
  await nextTick();
  assert.equal(sent.length, 0);
  find('text', '确认新建上传').onClick();
  assert.deepEqual(sent, [{ type: 'upload', path: 'sample', confirmed: true, size: 3 }]);
  find('text', '断开').onClick();
  await nextTick();
  assert.equal(socket.readyState, 3);
  assert.match(find('role', 'status').text, /核查/);
});

// Render the real SFC without a browser dependency, retaining refs and events.
function testRenderer() {
  const nodes = new Set();
  const body = {};
  const renderer = createRenderer({
    querySelector: () => body,
    createElement(tag) {
      const el = { tag, options: [], addEventListener() {}, showModal() {}, close() { this.onClose?.(); } };
      nodes.add(el);
      return el;
    },
    createText: (text) => ({ text }), createComment: () => ({}),
    setElementText(el, text) { el.text = text; }, setText(el, text) { el.text = text; },
    patchProp(el, key, _, value) { el[key] = value; },
    insert(el, parent, anchor) {
      el.parent = parent;
      const siblings = (parent.children ||= []);
      siblings.splice(anchor ? siblings.indexOf(anchor) : siblings.length, 0, el);
    },
    remove(el) {
      const siblings = el.parent.children;
      siblings.splice(siblings.indexOf(el), 1);
      for (const node of nodes) {
        for (let ancestor = node; ancestor; ancestor = ancestor.parent) {
          if (ancestor === el) nodes.delete(node);
        }
      }
    },
    parentNode: (el) => el.parent,
    nextSibling(el) {
      const siblings = el.parent.children;
      return siblings[siblings.indexOf(el) + 1];
    },
  });
  const find = (key, value) => [...nodes].find((n) => n[key] === value);
  return { renderer, find };
}

test('mounted ops panel opens the requested tab without a password, rechecks login and reports missing setup', async (t) => {
  const filename = 'src/frontend/views/admin/components/OpsPanel.vue';
  const { descriptor } = parse(file(filename), { filename });
  const { content } = compileScript(descriptor, { id: 'ops-panel', inlineTemplate: true });
  const bundle = buildSync({
    stdin: { contents: content, resolveDir: dirname(resolve(filename)) },
    bundle: true, external: ['vue', '*.vue'], format: 'cjs', write: false,
  });
  const calls = [];
  let denied = false;
  const fetch = async (url, options) => {
    calls.push([url, options.credentials, options.headers['X-Ops-CSRF'], options.body]);
    if (url === '/ops/ticket') return Response.json({ error: 'admin_required' }, { status: 401 });
    if (denied) return Response.json({ error: 'admin_password_required' }, { status: 403 });
    if (url === '/ops/session') return Response.json({ csrf: 'test-csrf', expires: Date.now() + 60000 });
    return Response.json({ hosts: [{ server: 'a', version: 'v1' }], tokens: [], events: [] });
  };
  // The terminal normally catches ticket errors itself, but it is unmounted
  // when authorization expires. The parent must retain the recovery message.
  const require = createRequire(import.meta.url);
  const child = {
    props: ['request'],
    render() {
      return h('button', { onClick: () => this.request('ticket', { server: 'a' }).catch(() => {}) }, '申请票据');
    },
  };
  const load = (id) => id === 'vue' ? { ...require(id), defineAsyncComponent: () => child } : require(id);
  const module = {};
  new Function('module', 'require', 'fetch', 'location', bundle.outputFiles[0].text)(
    module, load, fetch, { origin: 'https://ops.example.org' }
  );
  const { renderer, find } = testRenderer();
  const app = renderer.createApp(module.exports.default, { servers: [{ id: 'a', name: 'demo' }] });
  const panel = app.mount({});
  t.after(() => app.unmount());
  assert.equal(calls.length, 0);
  await panel.open('audit');
  await nextTick();
  assert.deepEqual(calls, [
    ['/ops/session', 'same-origin', '', '{}'],
    ['/ops/state', 'same-origin', 'test-csrf', '{}'],
  ]);
  assert.ok(find('text', '刷新'));
  assert.equal(find('type', 'password'), undefined);
  assert.equal(find('text', '锁定'), undefined);
  find('tag', 'dialog').close();
  await nextTick();
  denied = true;
  await panel.open('clients');
  await nextTick();
  assert.equal(calls.length, 3);
  assert.equal(calls[2][0], '/ops/session');
  assert.equal(find('tag', 'nav'), undefined);
  assert.match(find('role', 'status').text, /管理员.*密码/);
  find('tag', 'dialog').close();
  await nextTick();
  denied = false;
  await panel.open('terminal');
  await nextTick();
  await find('text', '申请票据').onClick();
  await nextTick();
  assert.equal(find('tag', 'nav'), undefined);
  assert.match(find('role', 'status')?.text || '', /重新登录/);
});

test('trusted origin forces built-in assets and excludes themes, snippets and cross-site API config', async () => {
  const env = {
    OPS_ORIGIN: 'https://ops.example.org',
    API_BASE: 'https://other.example.org',
    ASSETS: { fetch: async () => new Response(file('index.html')) },
  };
  const settings = {
    custom_head: '<script>untrusted()</script>',
    custom_script: 'untrusted()',
    custom_bg: 'https://other.example.org/bg',
    csp_static: 'https://other.example.org',
  };
  const page = (path, options = settings) => serveFrontend(new Request(path), env, options);
  const res = await page(env.OPS_ORIGIN + '/admin', {
    ...settings,
    theme_url: 'https://github.com/user/repo/tree/main',
  });
  const html = await res.text();
  assert.match(html, /name="cfsm-ops"/);
  const root = await page(env.OPS_ORIGIN + '/', {
    ...settings,
    theme_url: 'https://github.com/user/repo/tree/main',
  });
  assert.equal(await root.text(), html);
  assert.doesNotMatch(html, /untrusted|other\.example/);
  assert.doesNotMatch(res.headers.get('Content-Security-Policy'), /script-src[^;]+unsafe-inline/);
  assert.equal((await page(env.OPS_ORIGIN + '/?theme_url=preview')).status, 403);
  assert.equal((await page(env.OPS_ORIGIN + '/assets/theme.js')).status, 404);
  const publicHtml = await (await page('https://public.example.org/admin')).text();
  assert.match(publicHtml, /untrusted/);
  assert.doesNotMatch(publicHtml, /cfsm-ops/);
  env.OPS_ENABLED = 'false';
  assert.doesNotMatch(await (await page(env.OPS_ORIGIN + '/admin')).text(), /cfsm-ops|untrusted/);
});

test('public origin still serves theme HTML and assets without injecting ops access', async (t) => {
  const env = {
    OPS_ORIGIN: 'https://ops.example.org',
  };
  const settings = { theme_url: 'https://github.com/user/repo/tree/main' };
  const fetchTheme = t.mock.method(
    globalThis,
    'fetch',
    async (url) =>
      new Response(
        String(url).endsWith('/index.html')
          ? '<html><head></head><body>PUBLIC_THEME<script src="./assets/theme.js"></script></body></html>'
          : '/* THEME_ASSET */'
      )
  );
  const page = (path) => serveFrontend(new Request('https://public.example.org' + path), env, settings);
  const html = await (await page('/')).text();
  assert.match(html, /PUBLIC_THEME/);
  assert.doesNotMatch(html, /cfsm-ops/);
  assert.match(await (await page('/assets/theme.js')).text(), /THEME_ASSET/);
  assert.equal(fetchTheme.mock.callCount(), 2);
});

test('unset OPS_ORIGIN preserves the normal frontend on each HTTPS Worker origin and exposes ops access', async () => {
  const env = {
    API_BASE: 'https://api.example.org',
    ASSETS: { fetch: async () => new Response(file('index.html')) }
  };
  const res = await serveFrontend(new Request('https://new-worker.example.org/admin'), env, {
    custom_head: '<meta name="custom" content="kept">'
  });
  const html = await res.text();
  assert.match(html, /name="cfsm-ops"/);
  assert.match(html, /name="custom"/);
  assert.match(html, /api\.example\.org/);
  assert.doesNotMatch(res.headers.get('Content-Security-Policy'), /trustedOps/);
});

test('CloudSSH dependency is pinned and redistributed with its attribution and license', () => {
  const pkg = JSON.parse(file('package.json'));
  assert.match(pkg.dependencies.cloudssh, /\/tar\.gz\/[a-f0-9]{40}$/);
  for (const name of ['LICENSE', 'NOTICE']) {
    assert.equal(
      file(`public/licenses/cloudssh/${name}.txt`).trim().replaceAll('\r', ''),
      file(`node_modules/cloudssh/${name}`).trim().replaceAll('\r', '')
    );
  }
});
