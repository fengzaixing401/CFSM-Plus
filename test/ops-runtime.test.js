import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildSync } from 'esbuild';
import { Miniflare } from 'miniflare';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { initDatabase, weeklyCleanup } from '../src/database/schema.js';
import { initOps } from '../src/ops/store.js';

function createWorker(t, bindings) {
  const script = process.env.CFSM_WORKER_BUNDLE
    ? readFileSync(process.env.CFSM_WORKER_BUNDLE, 'utf8')
    : buildSync({
        entryPoints: ['src/worker.js'],
        format: 'esm',
        bundle: true,
        platform: 'browser',
        external: ['cloudflare:sockets', 'node:*'],
        write: false,
      }).outputFiles[0].text;
  const mf = new Miniflare({
    modules: true,
    script,
    bindings,
    compatibilityDate: '2024-12-01',
    compatibilityFlags: ['nodejs_compat'],
    d1Databases: ['DB'],
    durableObjects: {
      OPS_TERMINAL: { className: 'OpsTerminal', useSQLite: true },
      METRICS_BROADCASTER: { className: 'MetricsBroadcaster', useSQLite: true },
    },
  });
  t.after(() => mf.dispose());
  return mf;
}

test('workerd: only the top-of-hour minute tick cleans up expired ops data', { timeout: 30000 }, async t => {
  const origin = 'https://ops.example.org';
  const mf = createWorker(t, { API_SECRET: crypto.randomUUID(), OPS_ORIGIN: origin });
  // Run schema initialization in this Worker isolate, not the shared Node module.
  assert.equal((await mf.dispatchFetch(origin + '/api/config')).status, 200);
  const db = await mf.getD1Database('DB');
  await initOps(db);
  await db.prepare("INSERT INTO ops_audit(id, ts) VALUES ('expired', 0)").run();
  const worker = await mf.getWorker();
  const tick = async (hour, minute) => {
    const result = await worker.scheduled({
      cron: '*/1 * * * *',
      scheduledTime: new Date(Date.UTC(2026, 11, 21, hour, minute)),
    });
    assert.equal(result.outcome, 'ok');
    return db.prepare("SELECT id FROM ops_audit WHERE id='expired'").first();
  };
  assert.ok(await tick(11, 59));
  assert.equal(await tick(12, 0), null);
});

// Exercise the Worker/DO boundary in workerd. Never send an SSH auth frame:
// TCP and PTY behavior is covered separately against a loopback-only SSH fixture.
test(
  'workerd: single admin login, scoped SDK client, one-use WebSockets, logout and password change',
  { timeout: 30000 },
  async (t) => {
    const origin = 'https://ops.example.org';
    const password = crypto.randomUUID();
    const sys = { jwt_secret: crypto.randomUUID(), auto_discovery: 'true', servers_optimized: 'true' };
    const bindings = {
      API_SECRET: crypto.randomUUID(),
      OPS_ORIGIN: origin,
    };
    const mf = createWorker(t, bindings);
    const db = await mf.getD1Database('DB');
    await initDatabase(db);
    await db.prepare("UPDATE settings SET value=? WHERE key='site_options'").bind(JSON.stringify(sys)).run();
    const sampleTime = Date.now() - 3000;
    const report = await mf.dispatchFetch(origin + '/update', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: '',
        secret: bindings.API_SECRET,
        name: 'discovered',
        metrics: { timestamp: sampleTime, cpu: '12.5', load_avg: '0,50 0,40 0,30' },
      }),
    });
    assert.equal(report.status, 200);
    const server = report.headers.get('X-CFSM-Server-Id');
    assert.ok(server);
    assert.equal(
      (await db.prepare('SELECT timestamp FROM metrics_history WHERE server_id=?').bind(server).first())
        .timestamp,
      sampleTime
    );
    const headers = { Origin: origin, 'Content-Type': 'application/json' };
    const admin = (data) => mf.dispatchFetch(origin + '/admin/api', {
      method: 'POST', headers, body: JSON.stringify(data),
    });
    const login = async (password) => {
      const res = await admin({ action: 'login', username: 'admin', password });
      assert.equal(res.status, 200);
      headers.Cookie = res.headers.get('Set-Cookie').split(';')[0];
    };
    const save = (settings) => admin({ action: 'save_settings', settings });
    const post = (action, data = {}) =>
      mf.dispatchFetch(origin + '/ops/' + action, {
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify(data),
      });
    const openSession = async () => {
      await login(password);
      const session = await post('session');
      assert.equal(session.status, 200);
      headers.Cookie += '; ' + session.headers.get('Set-Cookie').split(';')[0];
      headers['X-Ops-CSRF'] = (await session.json()).csrf;
    };
    await login(bindings.API_SECRET);
    assert.equal((await post('session')).status, 403);
    assert.equal((await save({ password })).status, 200);
    assert.equal((await post('session')).status, 401, 'setting a password requires a fresh login');
    assert.equal(await db.prepare(`SELECT 1 FROM sqlite_master WHERE name='ops_sessions'`).first(), null);
    await openSession();
    const { token } = await (await post('issue', { name: 'SDK', servers: [server], days: 1 })).json();
    const client = new Client({ name: 'cfsm-test', version: '1' });
    await client.connect(
      new StreamableHTTPClientTransport(new URL(origin + '/mcp'), {
        requestInit: { headers: { Authorization: `Bearer ${token}` } },
        fetch: (url, init) => mf.dispatchFetch(String(url), init),
      })
    );
    try {
      assert.equal((await client.listTools()).tools.length, 3);
      const call = async (name, args = {}) =>
        (await client.callTool({ name, arguments: args })).structuredContent;
      const checkSample = async () => {
        const list = await call('hosts_list');
        assert.equal(list.hosts[0].name, server);
        assert.equal(list.hosts[0].timestamp, sampleTime);
        assert.equal((await call('monitor_overview')).online, 1);
        const status = await call('host_status', { host: server });
        assert.equal(status.cpu, 12.5);
        assert.deepEqual(status.load_avg, [0.5, 0.4, 0.3]);
      };
      await checkSample();
      assert.equal((await weeklyCleanup(db)).success, true);
      await checkSample();
      const second = await mf.dispatchFetch(origin + '/update', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: server,
          secret: bindings.API_SECRET,
          metrics: { timestamp: Date.now(), cpu: '17.5' },
        }),
      });
      assert.equal(second.status, 200);
      assert.equal((await call('host_status', { host: server })).cpu, 17.5);
    } finally {
      await client.close();
    }

    assert.equal(
      (
        await post('configure', {
          server,
          host: '1.2.3.4',
          port: 22,
          username: 'test',
          fingerprint: 'SHA256:' + 'A'.repeat(43),
        })
      ).status,
      200
    );
    const { ticket } = await (await post('ticket', { server })).json();
    assert.match(ticket, /^[a-f0-9]{64}$/);
    const upgrade = (originHeader = origin, key = ticket, protocol = 'cfsm.v1') =>
      mf.dispatchFetch(origin + '/ops/ws', {
        headers: {
          Cookie: headers.Cookie,
          Origin: originHeader,
          Upgrade: 'websocket',
          'Sec-WebSocket-Protocol': `${protocol}, ${key}`,
        },
      });
    assert.equal((await upgrade('https://other.example.org')).status, 403);
    const res = await upgrade();
    assert.equal(res.status, 101);
    assert.equal(res.headers.get('Sec-WebSocket-Protocol'), 'cfsm.v1');
    const ws = res.webSocket;
    const closed = new Promise((resolve) => ws.addEventListener('close', resolve, { once: true }));
    ws.accept();
    assert.equal((await upgrade()).status, 403);
    const fileTicket = async () => (await (await post('files-ticket', { server })).json()).ticket;
    const wrong = await fileTicket();
    assert.equal((await upgrade(origin, wrong)).status, 403);
    assert.equal((await upgrade(origin, wrong, 'cfsm.sftp.v1')).status, 403);
    const early = await upgrade(origin, await fileTicket(), 'cfsm.sftp.v1');
    const denied = new Promise((resolve) => early.webSocket.addEventListener('close', resolve));
    early.webSocket.accept();
    early.webSocket.send(JSON.stringify({ type: 'list', path: '' }));
    assert.equal((await denied).reason, 'bad_frame');
    const files = await upgrade(origin, await fileTicket(), 'cfsm.sftp.v1');
    assert.equal(files.status, 101);
    assert.equal(files.headers.get('Sec-WebSocket-Protocol'), 'cfsm.sftp.v1');
    const fileClosed = new Promise((resolve) => files.webSocket.addEventListener('close', resolve));
    files.webSocket.accept();
    const next = await (await post('ticket', { server })).json();
    const connection = await upgrade(origin, next.ticket);
    assert.equal(connection.status, 101);
    connection.webSocket.accept();
    assert.equal((await post('ticket', { server })).status, 429);
    assert.equal((await post('files-ticket', { server })).status, 429);
    assert.equal((await admin({ action: 'logout' })).status, 200);
    assert.equal((await closed).reason, 'revoked');
    assert.equal((await fileClosed).reason, 'revoked');
    assert.equal((await post('files-ticket', { server })).status, 401);

    await openSession();
    assert.equal((await save({ show_price: 'true', app_password: '' })).status, 200);
    assert.equal((await post('state')).status, 200);
    const live = await upgrade(origin, await fileTicket(), 'cfsm.sftp.v1');
    assert.equal(live.status, 101);
    const disconnected = new Promise((resolve) => live.webSocket.addEventListener('close', resolve));
    live.webSocket.accept();
    assert.equal((await save({ password: crypto.randomUUID() })).status, 200);
    assert.equal(await db.prepare('SELECT 1 FROM ops_sessions').first(), null);
    assert.equal((await post('session')).status, 401);
    assert.equal((await disconnected).reason, 'revoked');
    assert.ok(await db.prepare('SELECT 1 FROM ops_tokens WHERE revoked IS NULL').first());
  }
);
