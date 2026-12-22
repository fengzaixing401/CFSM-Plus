import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { createRequire } from 'node:module';
import { buildSync } from 'esbuild';
import { compileScript, parse } from 'vue/compiler-sfc';
import { createRenderer, nextTick } from 'vue';
import { serveFrontend } from '../src/handlers/frontend.js';
import { hashPassword, verifyPasswordHash } from '../src/utils/common.js';

const file = (path) => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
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
  // Render the real SFC without a browser dependency. Retain the actual element
  // refs and event handlers instead of inspecting script setup internals.
  const nodes = new Set();
  const renderer = createRenderer({
    createElement(tag) {
      const el = { tag, options: [], addEventListener() {} };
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
  const find = (key, value) => [...nodes].find((n) => n[key] === value);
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

test('password helper emits only a compatible salted verifier and rejects short or multiline input', async () => {
  const run = (input) =>
    spawnSync(process.execPath, ['scripts/hash-ops-password.js'], { input, encoding: 'utf8' });
  const password = crypto.randomUUID();
  const res = run(password + '\r\n');
  assert.equal(res.status, 0);
  assert.equal(res.stderr, '');
  assert.equal(res.stdout.includes(password), false);
  assert.ok((await verifyPasswordHash(password, res.stdout.trim())).valid);
  for (const invalid of ['short', password + '\n' + password]) {
    const rejected = run(invalid);
    assert.equal(rejected.status, 1);
    assert.equal(rejected.stdout, '');
  }
});

test('trusted origin forces built-in assets and excludes themes, snippets and cross-site API config', async () => {
  const env = {
    OPS_ORIGIN: 'https://ops.example.org',
    OPS_PASSWORD_HASH: await hashPassword('temporary test passphrase'),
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
});

test('public origin still serves theme HTML and assets without injecting ops access', async (t) => {
  const env = {
    OPS_ORIGIN: 'https://ops.example.org',
    OPS_PASSWORD_HASH: await hashPassword('temporary test passphrase'),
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

test('local and CI Worker entries expose matching monitor and ops migrations', () => {
  for (const path of ['wrangler.toml', '.github/workflows/deploy.yml']) {
    const text = file(path);
    assert.match(text, /main = "src\/worker.js"/);
    assert.match(text, /keep_vars = true/);
    assert.doesNotMatch(text, /OPS_PASSWORD_HASH\s*=/);
    assert.match(text, /tag = "v1"\s+new_sqlite_classes = \["MetricsBroadcaster"\]/);
    assert.match(text, /name = "OPS_TERMINAL"\s+class_name = "OpsTerminal"/);
    assert.match(text, /tag = "v2"\s+new_sqlite_classes = \["OpsTerminal"\]/);
  }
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
