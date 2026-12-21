import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHash } from 'node:crypto';
import { connect } from 'node:net';
import { Duplex } from 'node:stream';
import { buildSync } from 'esbuild';
import ssh2 from 'ssh2';
import { validTarget, terminalBridge } from '../src/ops/terminal.js';
import { OpsTerminal } from '../src/durable/OpsTerminal.js';
import { createPasskeyTestDb } from './passkey-d1.js';
import { initOps, sessionConfig } from '../src/ops/store.js';

const host = {
  server: crypto.randomUUID(),
  host: '1.2.3.4',
  port: 22,
  username: 'test',
  fingerprint: 'SHA256:' + 'A'.repeat(43),
  version: 'v1',
};
test('only canonical public IPv4, explicit pin and a bounded port are accepted', () => {
  assert.ok(validTarget(host));
  for (const address of [
    '127.0.0.1',
    '127.1',
    '10.1.2.3',
    '0.0.0.0',
    '::1',
    '192.168.0.1',
    '169.254.169.254',
    '0x7f000001',
    'bad.test',
    '123.45.6.078',
    '100.64.0.1',
  ]) {
    assert.equal(validTarget({ ...host, host: address }), false, address);
  }
  assert.equal(validTarget({ ...host, port: 25 }), false);
  assert.equal(validTarget({ ...host, fingerprint: '' }), false);
});

test('ticket is one-time, bound to active login and exact target version', async () => {
  const db = await createPasskeyTestDb();
  await db.prepare('CREATE TABLE servers(id TEXT PRIMARY KEY)').run();
  await db.prepare('INSERT INTO servers VALUES (?)').bind(host.server).run();
  await initOps(db);
  await db
    .prepare('INSERT INTO ops_hosts VALUES (?,?,?,?,?,?)')
    .bind(...Object.values(host))
    .run();
  const sid = 's';
  const env = { DB: db, OPS_ORIGIN: 'https://ops.example.org', OPS_PASSWORD_HASH: 'test' };
  await db
    .prepare(`INSERT INTO ops_sessions VALUES (?, 'a','b',?,?)`)
    .bind(sid, Date.now() + 60000, await sessionConfig(env))
    .run();
  const obj = new OpsTerminal({}, env);
  const issue = () => obj.issue(sid, host.server);
  const files = async () => (await obj.issue(sid, host.server, 'files')).json();
  const wrong = await files();
  assert.equal((await obj.consume(sid, wrong.ticket)).status, 403);
  assert.equal((await obj.consume(sid, wrong.ticket, 'files')).status, 403, 'mismatch consumes the ticket');
  assert.equal((await obj.consume(sid, (await (await issue()).json()).ticket, 'files')).status, 403);
  const fileTicket = await files();
  assert.equal((await obj.consume(sid, fileTicket.ticket, 'files')).server, host.server);
  assert.equal((await obj.consume(sid, fileTicket.ticket, 'files')).status, 403);
  const { ticket, version } = await (await issue()).json();
  assert.equal(
    version,
    host.version,
    'browser must confirm the displayed target version before sending credentials'
  );
  assert.ok(ticket);
  const [first, second] = await Promise.all([obj.consume(sid, ticket), obj.consume(sid, ticket)]);
  assert.equal(first.host, host.host);
  assert.equal(second.status, 403);
  const changed = await (await issue()).json();
  await db.prepare(`UPDATE ops_hosts SET version='v2'`).run();
  assert.equal((await obj.consume(sid, changed.ticket)).status, 403);
  const expired = await (await issue()).json();
  obj.tickets.get(expired.ticket).expires = 0;
  assert.equal((await obj.consume(sid, expired.ticket)).status, 403);
  const disabled = await (await issue()).json();
  delete env.OPS_PASSWORD_HASH;
  assert.equal((await obj.consume(sid, disabled.ticket)).status, 403);
  env.OPS_PASSWORD_HASH = 'test';
  const revoked = await (await issue()).json();
  await db.prepare('DELETE FROM ops_sessions').run();
  assert.equal((await obj.consume(sid, revoked.ticket)).status, 403);
  db.close();
});

test('terminal bounds pending output and input; a rendered-byte ACK releases budget', async (t) => {
  const limit = 1024 * 1024;
  const start = async () => {
    let output, session, reason;
    class StubSession {
      constructor(client) {
        session = this;
        output = client;
        this.channelDataQueueBytes = 0;
      }
      startHandshake() {
        output.send(JSON.stringify({ type: 'status', event: 'shell_ready' }));
        output.send(JSON.stringify({ type: 'terminal_output_flow', id: 'flow' }));
      }
      handleWebSocketMessage() {}
      close() {}
    }
    const bridge = terminalBridge(
      { send() {}, close() {} },
      host,
      () => ({}),
      StubSession,
      (r) => {
        reason = r;
      }
    );
    t.after(() => bridge.close());
    await bridge.receive(
      JSON.stringify({ type: 'auth', method: 'password', credential: 'temporary', rows: 24, cols: 80 })
    );
    return {
      bridge,
      output,
      session,
      get reason() {
        return reason;
      },
    };
  };
  const a = await start();
  a.output.send(new Uint8Array(limit));
  await a.bridge.receive(JSON.stringify({ type: 'terminal_output_ack', id: 'flow', bytes: limit }));
  a.output.send(new Uint8Array(limit));
  assert.equal(a.reason, undefined);
  a.output.send(new Uint8Array(1));
  assert.equal(a.reason, 'output_limit');
  const b = await start();
  b.session.channelDataQueueBytes = limit;
  await b.bridge.receive(new ArrayBuffer(1));
  assert.equal(b.reason, 'input_limit');
});

// Bundle the exact CloudSSH TypeScript used by Wrangler, not a fake SSH parser.
async function loadSSH() {
  const bundle = buildSync({
    entryPoints: ['node_modules/cloudssh/src/worker/ssh-session.ts'],
    bundle: true,
    format: 'esm',
    platform: 'browser',
    write: false,
  });
  return (
    await import(
      'data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].contents).toString('base64')
    )
  ).SSHSession;
}

test(
  'real local SSH PTY: pin before password, bidirectional bytes, resize, reject privileged frames',
  { timeout: 12000 },
  async (t) => {
    const SSHSession = await loadSSH();
    const key = ssh2.utils.generateKeyPairSync('ed25519');
    const user = ssh2.utils.generateKeyPairSync('ed25519');
    const userKey = ssh2.utils.parseKey(user.public);
    const pin =
      'SHA256:' +
      createHash('sha256')
        .update(ssh2.utils.parseKey(key.private).getPublicSSH())
        .digest('base64')
        .replace(/=+$/, '');
    let authCount = 0;
    const resized = Promise.withResolvers();
    const server = new ssh2.Server({ hostKeys: [key.private] }, (client) => {
      client.on('error', () => {});
      client.on('authentication', (ctx) => {
        authCount++;
        if (ctx.method === 'password' && ctx.username === 'test' && ctx.password === 'temporary')
          ctx.accept();
        else if (
          ctx.method === 'publickey' &&
          ctx.key.data.equals(userKey.getPublicSSH()) &&
          ctx.signature &&
          userKey.verify(ctx.blob, ctx.signature) === true
        )
          ctx.accept();
        else ctx.reject(['password', 'publickey']);
      });
      client.on('ready', () =>
        client.on('session', (accept) => {
          const session = accept();
          session.on('pty', (ok) => ok());
          session.on('window-change', (ok, _, info) => {
            ok?.();
            resized.resolve(info.cols);
          });
          session.on('shell', (ok) => {
            const stream = ok();
            stream.on('data', (data) => stream.write(data));
          });
        })
      );
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => server.close());
    function start(fingerprint) {
      const ready = Promise.withResolvers(),
        output = Promise.withResolvers(),
        closed = Promise.withResolvers();
      const browser = {
        readyState: 1,
        send(data) {
          if (typeof data === 'string') {
            const msg = JSON.parse(data);
            if (msg.event === 'shell_ready') ready.resolve();
            if (msg.type === 'error') ready.reject(new Error(msg.event));
          } else output.resolve(Buffer.from(data).toString());
        },
        close() {
          closed.resolve();
        },
      };
      const bridge = terminalBridge(
        browser,
        { ...host, fingerprint },
        () => {
          const socket = connect(server.address().port, '127.0.0.1');
          return { ...Duplex.toWeb(socket), close: () => socket.destroy() };
        },
        SSHSession
      );
      t.after(() => bridge.close());
      return { bridge, ready: ready.promise, output: output.promise, closed: closed.promise };
    }
    const auth = JSON.stringify({
      type: 'auth',
      method: 'password',
      credential: 'temporary',
      cols: 80,
      rows: 24,
    });
    const bad = start(host.fingerprint);
    await bad.bridge.receive(auth);
    await assert.rejects(bad.ready, /host_key/);
    await bad.closed;
    assert.equal(authCount, 0);
    const good = start(pin);
    await good.bridge.receive(auth);
    await good.ready;
    await good.bridge.receive(new TextEncoder().encode('terminal echo').buffer);
    assert.equal(await good.output, 'terminal echo');
    await good.bridge.receive(JSON.stringify({ type: 'resize', cols: 108, rows: 30 }));
    assert.equal(await resized.promise, 108);
    await good.bridge.receive(JSON.stringify({ type: 'agent_start' }));
    await good.closed;
    const keyLogin = start(pin);
    await keyLogin.bridge.receive(
      JSON.stringify({ type: 'auth', method: 'publickey', credential: user.private, cols: 80, rows: 24 })
    );
    await keyLogin.ready;
    keyLogin.bridge.close();
    await keyLogin.closed;
  }
);
