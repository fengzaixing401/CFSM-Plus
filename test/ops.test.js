import test from 'node:test';
import assert from 'node:assert/strict';
import { Miniflare } from 'miniflare';
import worker from '../src/index.js';
import { generateToken } from '../src/middleware/auth.js';
import { hashPassword } from '../src/utils/common.js';
import { loadSiteSettings } from '../src/utils/settings.js';
import { buildHistoryId } from '../src/database/indexOptimization.js';
import { createHistoryTableSql } from '../src/utils/historyFields.js';
import { cleanupOps } from '../src/ops/store.js';

const origin = 'https://ops.example.org';
const a = crypto.randomUUID(),
  b = crypto.randomUUID();
const password = crypto.randomUUID();
const sys = { jwt_secret: crypto.randomUUID(), password: await hashPassword(password) };

async function fixture(t) {
  const mf = new Miniflare({ modules: true, script: 'export default {}', d1Databases: ['DB'] });
  t.after(() => mf.dispose());
  const db = await mf.getD1Database('DB');
  const env = {
    DB: db,
    API_SECRET: crypto.randomUUID(),
    OPS_ORIGIN: origin,
  };
  await db.batch([
    db.prepare('CREATE TABLE settings(key TEXT PRIMARY KEY,value TEXT)'),
    db.prepare('INSERT INTO settings VALUES (?,?)').bind('site_options', JSON.stringify(sys)),
    db.prepare(
      'CREATE TABLE servers(id TEXT PRIMARY KEY,name TEXT,history_partition_id INTEGER,timestamp INTEGER)'
    ),
    db.prepare(`INSERT INTO servers VALUES (?,'demo',1,0),(?,'demo',2,0)`).bind(a, b),
    db.prepare(createHistoryTableSql()),
  ]);
  const admin = `cfsm_auth=${encodeURIComponent(await generateToken(env, sys, origin))}`;
  let cookie = admin,
    csrf = '';
  const pending = [];
  const postAt = (base, path, data = {}, headers = {}) =>
    worker.fetch(
      new Request(base + path, {
        method: 'POST',
        headers: {
          Origin: base,
          Cookie: cookie,
          'X-Ops-CSRF': csrf,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          ...headers,
        },
        body: JSON.stringify(data),
      }),
      env,
      { waitUntil: (p) => pending.push(p) }
    );
  const post = (path, data = {}, headers = {}) => postAt(origin, path, data, headers);
  async function openSession() {
    const res = await post('/ops/session');
    assert.equal(res.status, 200);
    assert.match(res.headers.get('set-cookie'), /HttpOnly.*Secure.*SameSite=Strict/i);
    cookie = admin + '; ' + res.headers.get('set-cookie').split(';')[0];
    const data = await res.json();
    csrf = data.csrf;
    assert.ok(csrf);
    assert.ok(data.expires > Date.now() && data.expires <= Date.now() + 1800000);
    return data;
  }
  const issue = async () => {
    const res = await post('/ops/issue', { name: 'readonly', servers: [a], days: 1 });
    assert.equal(res.status, 200);
    return res.json();
  };
  return { env, db, post, postAt, openSession, issue, pending };
}

test('ops requires a trusted origin, admin session and CSRF but no second password', async (t) => {
  const { post, env, openSession } = await fixture(t);
  assert.equal((await post('/mcp')).status, 401);
  assert.equal((await post('/mcp', {}, { Authorization: 'Bearer cfsm_' + '0'.repeat(64) })).status, 401);
  assert.equal((await post('/ops/state')).status, 401);
  assert.equal(
    (await post('/admin/api', { action: 'start_theme_preview', theme_url: 'https://github.com/owner/repo' }))
      .status,
    403
  );
  assert.equal((await post('/ops/session', {}, { Cookie: '' })).status, 401);
  assert.equal((await post('/ops/session', {}, { Origin: 'https://public.example.org' })).status, 403);
  assert.equal((await post('/ops/session', {}, { Origin: '' })).status, 403);
  assert.equal((await post('/ops/session', { password: env.API_SECRET })).status, 400);
  const first = await openSession();
  assert.deepEqual(await (await post('/ops/session')).json(), first, 'reopening does not replace active sessions');
  assert.equal((await post('/ops/unlock', { password })).status, 404);
  assert.equal((await post('/ops/lock')).status, 404);
  assert.equal((await post('/ops/state', {}, { 'X-Ops-CSRF': '' })).status, 403);
  assert.equal((await post('/ops/issue', {}, { 'X-Ops-CSRF': '' })).status, 403);
  assert.equal((await post('/ops/state')).status, 200);
  assert.equal((await post('/ops/state', {}, { Cookie: '' })).status, 401);
  env.OPS_ENABLED = 'false';
  for (const path of ['/ops/session', '/ops/state', '/mcp']) assert.equal((await post(path)).status, 404);
  delete env.OPS_ENABLED;
  assert.equal((await post('/admin/api', { action: 'logout' })).status, 200);
  assert.equal((await post('/ops/state')).status, 401);
  delete env.OPS_ORIGIN;
  assert.equal((await post('/ops/session')).status, 200);
  assert.equal((await post('/mcp')).status, 401);
});

test('ops sessions and MCP remain usable through a changed HTTPS Worker origin when OPS_ORIGIN is unset', async (t) => {
  const { env, postAt, openSession, issue } = await fixture(t);
  await openSession();
  const { token } = await issue();
  const nextOrigin = 'https://new-worker.example.org';
  delete env.OPS_ORIGIN;
  const admin = 'cfsm_auth=' + encodeURIComponent(await generateToken(env, sys, nextOrigin));
  const session = await postAt(nextOrigin, '/ops/session', {}, { Cookie: admin });
  assert.equal(session.status, 200);
  assert.equal(
    (await postAt(nextOrigin, '/ops/session', {}, { Cookie: '' })).status,
    401,
    'a new origin still requires the administrator login'
  );
  const mcp = await postAt(nextOrigin, '/mcp', {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/list',
    params: {}
  }, { Authorization: 'Bearer ' + token });
  assert.equal(mcp.status, 200);
});

test('trusted login reads the current admin password even with a warm settings cache', async (t) => {
  const { db, post, openSession } = await fixture(t);
  await openSession();
  const replacement = crypto.randomUUID();
  await db.prepare('UPDATE settings SET value=? WHERE key=?')
    .bind(JSON.stringify({ ...sys, password: await hashPassword(replacement) }), 'site_options').run();
  const login = (password) => post('/admin/api', { action: 'login', username: 'admin', password }, { Cookie: '' });
  assert.equal((await login(password)).status, 401);
  const fresh = await login(replacement);
  assert.equal(fresh.status, 200);
  const Cookie = fresh.headers.get('Set-Cookie').split(';')[0];
  assert.equal((await post('/ops/session', {}, { Cookie })).status, 200);
});

test('ops cannot use cached login settings when D1 is unavailable', async (t) => {
  const { post, openSession, env, db } = await fixture(t);
  await openSession();
  const offline = {
    prepare(sql) {
      if (sql.includes('FROM settings')) throw new Error('settings unavailable');
      return db.prepare(sql);
    },
  };
  env.DB = offline;
  assert.equal((await post('/ops/session')).status, 503);
  assert.equal((await post('/ops/state')).status, 503);
  await assert.rejects(loadSiteSettings(offline, { requireFresh: true }), /settings unavailable/);
});

test('probe logins never inherit ops; independent admin login and current password are required', async (t) => {
  const { post, db, env, openSession } = await fixture(t);
  const configure = (settings) => db.prepare("UPDATE settings SET value=? WHERE key='site_options'")
    .bind(JSON.stringify(settings)).run();
  const fallback = { ...sys, password: '' };
  const probe = { Cookie: 'cfsm_auth=' + encodeURIComponent(await generateToken(env, fallback, origin)) };
  await configure(fallback);
  const denied = await post('/ops/session', {}, probe);
  assert.equal(denied.status, 403);
  assert.equal((await denied.json()).error, 'admin_password_required');
  await configure(sys);
  assert.equal((await post('/ops/session', {}, probe)).status, 401);
  for (const loginOrigin of [undefined, 'https://public.example.org']) {
    const Cookie = 'cfsm_auth=' + encodeURIComponent(await generateToken(env, sys, loginOrigin));
    assert.equal((await post('/ops/session', {}, { Cookie })).status, 401);
  }
  assert.equal((await post('/ops/session', {}, { Cookie: '', 'X-App-Password': 'app' })).status, 401);
  await openSession();
  await configure({ ...sys, password: await hashPassword(crypto.randomUUID()) });
  assert.equal((await post('/ops/state')).status, 401);
  assert.equal((await post('/ops/session')).status, 401);
  for (const reused of [env.API_SECRET, 'shared-app-password']) {
    const weak = { ...sys, password: await hashPassword(reused), app_password: 'shared-app-password' };
    await configure(weak);
    const Cookie = 'cfsm_auth=' + encodeURIComponent(await generateToken(env, weak, origin));
    assert.equal((await post('/ops/session', {}, { Cookie })).status, 403);
  }
});

test('expired ops sessions can be reopened and audit retention excludes credentials and stale rows', async (t) => {
  const { post, db, openSession } = await fixture(t);
  const { csrf } = await openSession();
  await db.prepare('UPDATE ops_sessions SET expires=0').run();
  assert.equal((await post('/ops/state')).status, 401);
  assert.notEqual((await openSession()).csrf, csrf);
  assert.equal((await post('/ops/state', {}, { 'X-Ops-CSRF': csrf })).status, 403);
  const { results } = await db.prepare('SELECT * FROM ops_audit').all();
  assert.equal(results.length, 2);
  for (const secret of [password, sys.password, csrf]) assert.ok(!JSON.stringify(results).includes(secret));
  await db
    .prepare('UPDATE ops_audit SET ts=? WHERE id=?')
    .bind(Date.now() - 31 * 86400000, results[0].id)
    .run();
  await cleanupOps(db);
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM ops_audit').first()).n, 1);
});

test('configuration and ticket requests never accept a replacement target or disclose credentials', async (t) => {
  const { env, db, post, openSession } = await fixture(t);
  await openSession();
  const seen = [];
  env.OPS_TERMINAL = {
    idFromName: (id) => id,
    get: () => ({
      fetch: async (req) => {
        seen.push(req);
        return Response.json({ ok: true });
      },
    }),
  };
  const data = {
    server: a,
    host: '1.2.3.4',
    port: 22,
    username: 'user',
    fingerprint: 'SHA256:' + 'B'.repeat(43),
  };
  assert.equal((await post('/ops/configure', { ...data, host: 'localhost' })).status, 400);
  assert.equal((await post('/ops/configure', { ...data, password: 'secret' })).status, 400);
  assert.equal((await post('/ops/configure', data)).status, 200);
  assert.equal((await post('/ops/ticket', { server: a, host: '1.1.1.1' })).status, 400);
  assert.equal((await post('/ops/ticket', { server: a })).status, 200);
  assert.equal((await post('/ops/files-ticket', { server: a, host: '1.1.1.1' })).status, 400);
  assert.equal((await post('/ops/files-ticket', { server: a })).status, 200);
  assert.equal(new URL(seen.at(-1).url).pathname, '/files-ticket');
  assert.equal(seen.at(-1).headers.get('X-Server'), a);
  assert.equal(seen.at(-1).headers.get('Cookie'), null);
  assert.equal((await post('/ops/remove', { server: a })).status, 200);
  assert.equal(await db.prepare('SELECT * FROM ops_hosts').first(), null);
  assert.equal(new URL(seen.at(-1).url).pathname, '/close');
});

test('batch deletion coalesces terminal notifications and removes grants without touching audit', async (t) => {
  const { env, db, post, openSession, issue, pending } = await fixture(t);
  await openSession();
  await issue();
  const seen = [];
  env.OPS_TERMINAL = {
    idFromName: (id) => id,
    get: () => ({
      fetch: async (req) => {
        seen.push(req);
        return Response.json({ ok: true });
      },
    }),
  };
  assert.equal((await post('/admin/api', { action: 'batch_delete', ids: [a, b] })).status, 200);
  await Promise.all(pending);
  assert.equal(seen.length, 1);
  assert.deepEqual(await seen[0].json(), [a, b]);
  assert.equal(await db.prepare('SELECT * FROM ops_grants').first(), null);
  assert.ok(await db.prepare('SELECT * FROM ops_audit').first());
});

test('one invalid imported history range cannot suppress other hosts or count as missing data', async (t) => {
  const { post, db, openSession } = await fixture(t);
  await openSession();
  await db
    .prepare('UPDATE servers SET timestamp=? WHERE id=?')
    .bind(Date.UTC(1998, 1, 1), b)
    .run();
  const { token } = await (await post('/ops/issue', { name: 'test', servers: [a, b], days: 1 })).json();
  const call = async (name, args = {}) =>
    (
      await (
        await post(
          '/mcp',
          {
            jsonrpc: '2.0',
            id: 1,
            method: 'tools/call',
            params: { name, arguments: args },
          },
          { Authorization: `Bearer ${token}` }
        )
      ).json()
    ).result;
  const list = await call('hosts_list');
  assert.equal(list.structuredContent?.hosts.length, 2);
  assert.equal(list.structuredContent.hosts.find((s) => s.name === b).error, 'invalid_history_range');
  assert.equal((await call('host_status', { host: b })).isError, true);
  assert.deepEqual((await call('monitor_overview')).structuredContent, {
    total: 2,
    online: 0,
    offline: 0,
    no_data: 1,
    unavailable: 1,
  });
});

test('MCP scopes tools, metrics, counts and lifecycle to grants, never to names', async (t) => {
  const { post, db, openSession, issue } = await fixture(t);
  await openSession();
  const { token, id } = await issue();
  assert.ok(token && id);
  const rpc = (method, params = {}, headers = {}) =>
    post('/mcp', { jsonrpc: '2.0', id: 1, method, params }, { Authorization: `Bearer ${token}`, ...headers });
  const call = async (name, args = {}) =>
    (await (await rpc('tools/call', { name, arguments: args })).json()).result;
  assert.equal((await rpc('tools/list', {}, { Origin: 'null' })).status, 403);
  assert.equal((await rpc('tools/list', {}, { Authorization: '' })).status, 401);
  const init = await (
    await rpc('initialize', {
      protocolVersion: '2025-06-18',
      capabilities: {},
      clientInfo: { name: 'test', version: '1' },
    })
  ).json();
  assert.ok(init.result.capabilities.tools);
  assert.deepEqual((await (await rpc('tools/list')).json()).result.tools.map((x) => x.name).sort(), [
    'host_status',
    'hosts_list',
    'monitor_overview',
  ]);
  const list = (await call('hosts_list')).structuredContent;
  assert.deepEqual(
    list.hosts.map((h) => h.name),
    [a]
  );
  assert.equal(list.hosts[0].display_name, 'demo');
  assert.equal((await call('monitor_overview')).structuredContent.no_data, 1);
  assert.ok((await call('host_status', { host: a, fresh: true })).isError);
  const denied = await call('host_status', { host: b });
  assert.ok(denied.isError);
  assert.deepEqual(denied, await call('host_status', { host: crypto.randomUUID() }));
  const now = Date.now();
  await db
    .prepare(
      `INSERT INTO metrics_history(id,server_id,timestamp,cpu,ram_used,load_avg,ip_v4) VALUES (?,?,?,?,?,?,?)`
    )
    .bind(buildHistoryId(1, now), a, now, 23, 100, '1 2 3', 'private-value')
    .run();
  await db.prepare(`UPDATE servers SET name='changed' WHERE id=?`).bind(a).run();
  const data = (await call('host_status', { host: a })).structuredContent;
  assert.equal(data.cpu, 23);
  assert.deepEqual(data.load_avg, [1, 2, 3]);
  assert.equal(data.display_name, 'changed');
  assert.ok(!JSON.stringify(data).includes('private-value'));
  assert.equal((await call('monitor_overview')).structuredContent.online, 1);
  const state = await (await post('/ops/state')).text();
  assert.ok(!state.includes(token) && !state.includes(password));
  await db.prepare('DELETE FROM servers WHERE id=?').bind(a).run();
  await db.prepare(`INSERT INTO servers VALUES (?,'demo',1,0)`).bind(a).run();
  assert.equal((await call('hosts_list')).structuredContent.hosts.length, 0);
  assert.equal((await post('/ops/revoke', { id })).status, 200);
  assert.equal((await rpc('tools/list')).status, 401);
  const next = await issue();
  await db.prepare('UPDATE ops_tokens SET expires=0').run();
  assert.equal((await rpc('tools/list', {}, { Authorization: `Bearer ${next.token}` })).status, 401);
});
