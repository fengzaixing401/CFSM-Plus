import test from 'node:test';
import assert from 'node:assert/strict';
import { Miniflare } from 'miniflare';
import worker from '../src/index.js';
import { generateToken } from '../src/middleware/auth.js';
import { hashPassword } from '../src/utils/common.js';
import { buildHistoryId } from '../src/database/indexOptimization.js';
import { createHistoryTableSql } from '../src/utils/historyFields.js';
import { cleanupOps } from '../src/ops/store.js';

const origin = 'https://ops.example.org';
const a = crypto.randomUUID(),
  b = crypto.randomUUID();
const password = crypto.randomUUID();
const sys = { jwt_secret: crypto.randomUUID() };

async function fixture(t) {
  const mf = new Miniflare({ modules: true, script: 'export default {}', d1Databases: ['DB'] });
  t.after(() => mf.dispose());
  const db = await mf.getD1Database('DB');
  const env = {
    DB: db,
    API_SECRET: crypto.randomUUID(),
    OPS_ORIGIN: origin,
    OPS_PASSWORD_HASH: await hashPassword(password),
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
  const admin = `cfsm_auth=${encodeURIComponent(await generateToken(env, sys))}`;
  let cookie = admin,
    csrf = '';
  const pending = [];
  const post = (path, data = {}, headers = {}) =>
    worker.fetch(
      new Request(origin + path, {
        method: 'POST',
        headers: {
          Origin: origin,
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
  async function unlock() {
    const res = await post('/ops/unlock', { password });
    assert.equal(res.status, 200);
    assert.match(res.headers.get('set-cookie'), /HttpOnly.*Secure.*SameSite=Strict/i);
    cookie = admin + '; ' + res.headers.get('set-cookie').split(';')[0];
    csrf = (await res.json()).csrf;
    assert.ok(csrf);
  }
  const issue = async () => {
    const res = await post('/ops/issue', { name: 'readonly', servers: [a], days: 1 });
    assert.equal(res.status, 200);
    return res.json();
  };
  return { env, db, post, unlock, issue, pending };
}

test('ops defaults off, requires independent authentication, same origin and CSRF', async (t) => {
  const { post, env, unlock } = await fixture(t);
  assert.equal((await post('/mcp')).status, 401);
  assert.equal((await post('/mcp', {}, { Authorization: 'Bearer cfsm_' + '0'.repeat(64) })).status, 401);
  assert.equal((await post('/ops/state')).status, 401);
  assert.equal(
    (await post('/admin/api', { action: 'start_theme_preview', theme_url: 'https://github.com/owner/repo' }))
      .status,
    403
  );
  assert.equal((await post('/ops/unlock', { password }, { Cookie: '' })).status, 401);
  assert.equal((await post('/ops/unlock', { password: env.API_SECRET })).status, 403);
  assert.equal(
    (await post('/ops/unlock', { password }, { Origin: 'https://public.example.org' })).status,
    403
  );
  await unlock();
  assert.equal((await post('/ops/state', {}, { 'X-Ops-CSRF': '' })).status, 403);
  assert.equal((await post('/ops/state')).status, 200);
  const oldHash = env.OPS_PASSWORD_HASH;
  env.OPS_PASSWORD_HASH = await hashPassword(crypto.randomUUID());
  assert.equal((await post('/ops/state')).status, 401);
  env.OPS_PASSWORD_HASH = oldHash;
  assert.equal((await post('/ops/state', {}, { Cookie: '' })).status, 401);
  assert.equal((await post('/ops/lock')).status, 200);
  assert.equal((await post('/ops/state')).status, 401);
  delete env.OPS_ORIGIN;
  assert.equal((await post('/ops/unlock', { password })).status, 404);
  assert.equal((await post('/mcp')).status, 404);
});

test('unlock rate limit and audit retention exclude passwords and stale rows', async (t) => {
  const { post, db } = await fixture(t);
  const bad = crypto.randomUUID();
  for (let i = 0; i < 5; i++) assert.equal((await post('/ops/unlock', { password: bad })).status, 403);
  assert.equal((await post('/ops/unlock', { password })).status, 429);
  const { results } = await db.prepare('SELECT * FROM ops_audit').all();
  assert.equal(results.length, 5);
  assert.ok(!JSON.stringify(results).includes(bad));
  await db
    .prepare('UPDATE ops_audit SET ts=? WHERE id=?')
    .bind(Date.now() - 31 * 86400000, results[0].id)
    .run();
  await cleanupOps(db);
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM ops_audit').first()).n, 4);
});

test('configuration and ticket requests never accept a replacement target or disclose credentials', async (t) => {
  const { env, db, post, unlock } = await fixture(t);
  await unlock();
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
  const { env, db, post, unlock, issue, pending } = await fixture(t);
  await unlock();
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
  const { post, db, unlock } = await fixture(t);
  await unlock();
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
  const { post, db, unlock, issue } = await fixture(t);
  await unlock();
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
