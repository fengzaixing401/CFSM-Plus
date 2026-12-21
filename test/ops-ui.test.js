import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { serveFrontend } from '../src/handlers/frontend.js';
import { hashPassword, verifyPasswordHash } from '../src/utils/common.js';

const file = (path) => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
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
