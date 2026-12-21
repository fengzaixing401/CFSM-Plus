import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHash } from 'node:crypto';
import { connect } from 'node:net';
import { Duplex } from 'node:stream';
import { buildSync } from 'esbuild';
import ssh2 from 'ssh2';
import { createPasskeyTestDb } from './passkey-d1.js';
import { initOps, sessionConfig } from '../src/ops/store.js';
import { OpsTerminal } from '../src/durable/OpsTerminal.js';

// Use the same TypeScript dependencies as the Worker, a real local SSH transport,
// and an in-memory SFTP server. No remote machine or actual file is touched.
async function fixture(t) {
  const bundle = buildSync({
    stdin: {
      contents: `export { fileBridge } from './src/ops/files.js';
        export { SSHSession } from 'cloudssh/src/worker/ssh-session.ts';`,
      resolveDir: process.cwd(),
    },
    bundle: true, format: 'esm', platform: 'browser', write: false,
  });
  const { fileBridge, SSHSession } = await import(
    'data:text/javascript;base64,' + Buffer.from(bundle.outputFiles[0].contents).toString('base64')
  );
  const key = ssh2.utils.generateKeyPairSync('ed25519');
  const pin = createHash('sha256').update(ssh2.utils.parseKey(key.private).getPublicSSH()).digest('base64');
  const target = {
    server: 'test', host: '1.2.3.4', port: 22, username: 'tester',
    fingerprint: 'SHA256:' + pin.slice(0, 43), version: 'v1',
  };
  const db = await createPasskeyTestDb();
  const env = { DB: db, OPS_ORIGIN: 'https://test.invalid', OPS_PASSWORD_HASH: 'test' };
  await db.prepare('CREATE TABLE servers(id TEXT PRIMARY KEY)').run();
  await db.prepare(`INSERT INTO servers VALUES ('test')`).run();
  await initOps(db);
  await db.prepare('INSERT INTO ops_hosts VALUES (?,?,?,?,?,?)').bind(...Object.values(target)).run();
  await db.prepare(`INSERT INTO ops_sessions VALUES ('sid','a','b',?,?)`)
    .bind(Date.now() + 60000, await sessionConfig(env)).run();
  const obj = new OpsTerminal({}, env);
  const files = new Map([['./existing', Buffer.from('original')]]);
  const types = new Map([['./sub', 0o40700], ['./link', 0o120777], ['./fifo', 0o10600], ['./huge', 0o100600]]);
  const calls = { auth: 0, shell: 0, open: [], reads: [], writes: [] };
  const server = new ssh2.Server({ hostKeys: [key.private] }, (peer) => {
    peer.on('error', () => {});
    peer.on('authentication', (ctx) => {
      calls.auth++;
      if (ctx.method === 'password' && ctx.username === target.username && ctx.password === 'temporary')
        ctx.accept();
      else ctx.reject(['password']);
    });
    peer.on('ready', () => peer.on('session', (ok) => {
      const channel = ok();
      for (const event of ['pty', 'shell', 'exec']) channel.on(event, (_, reject) => {
        calls.shell++;
        reject();
      });
      channel.on('sftp', (accept) => {
        const s = accept();
        s.on('error', () => {});
        s.on('LSTAT', (id, path) => {
          if (files.has(path)) return s.attrs(id, { mode: 0o100600, size: files.get(path).length });
          if (types.has(path)) return s.attrs(id, { mode: types.get(path), size: 8388609 });
          s.status(id, 2, 'private server message');
        });
        s.on('OPENDIR', (id, path) => s.handle(id, Buffer.from(path)));
        let listed = false;
        s.on('READDIR', (id, handle) => {
          if (listed) return s.status(id, 1);
          listed = true;
          const rows = handle.toString() === '.'
            ? [['sub', 0o40700], ['existing', 0o100600], ['link', 0o120777], ['../invalid', 0o100644]]
            : Array.from({ length: 505 }, (_, i) => ['f' + i, 0o100600]);
          s.name(id, rows.map(([filename, mode]) => ({ filename, longname: filename, attrs: { mode, size: 8 } })));
        });
        s.on('OPEN', (id, path, flags, attrs) => {
          calls.open.push({ path, flags, mode: attrs.mode });
          if (path === './race') files.set(path, Buffer.from('created by another user'));
          if (flags === 42 && !files.has(path)) files.set(path, Buffer.alloc(0));
          else if (flags !== 1 || !files.has(path)) return s.status(id, 4, 'private server message');
          s.handle(id, Buffer.from(path));
        });
        s.on('WRITE', (id, handle, offset, data) => {
          const path = handle.toString();
          calls.writes.push(data.length);
          if (offset !== files.get(path).length) return s.status(id, 4);
          files.set(path, Buffer.concat([files.get(path), data]));
          s.status(id, 0);
        });
        s.on('READ', (id, handle, offset, length) => {
          calls.reads.push(length);
          const bytes = files.get(handle.toString()).subarray(offset, offset + length);
          if (bytes.length) s.data(id, bytes);
          else s.status(id, 1);
        });
        s.on('CLOSE', (id) => s.status(id, 0));
      });
    }));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const pending = new Set();
  const bridges = [];
  t.after(async () => {
    for (const bridge of bridges) bridge.close();
    await Promise.all(pending);
    server.close();
    db.close();
  });
  function start(fingerprint = target.fingerprint) {
    const queue = [], waiting = [];
    const receive = () => queue.length ? Promise.resolve(queue.shift()) : new Promise((r) => waiting.push(r));
    const push = (msg) => waiting.length ? waiting.shift()(msg) : queue.push(msg);
    const ws = {
      readyState: 1,
      send: (data) => push(typeof data === 'string' ? JSON.parse(data) : Buffer.from(data)),
      close: (_, reason) => push({ type: 'closed', reason }),
    };
    const bridge = fileBridge(ws, { ...target, fingerprint }, () => {
      const socket = connect(server.address().port, '127.0.0.1');
      return { ...Duplex.toWeb(socket), close: () => socket.destroy() };
    }, SSHSession, () => {}, obj.fileHooks('sid', target));
    bridges.push(bridge);
    const send = (msg) => {
      const promise = bridge.receive(Buffer.isBuffer(msg) ? Uint8Array.from(msg).buffer : JSON.stringify(msg));
      pending.add(promise);
      promise.finally(() => pending.delete(promise));
    };
    const request = (msg) => { send(msg); return receive(); };
    const login = () => request({ type: 'auth', method: 'password', credential: 'temporary' });
    return { bridge, receive, send, request, login };
  }
  return { start, calls, files, db };
}

const upload = (path, size) => ({ type: 'upload', path, size, confirmed: true });
const local = { timeout: 15000 };
test('local SFTP: pin before auth, no shell, bounded listings, exclusive binary and empty round trips', local, async (t) => {
  const { start, files, calls, db } = await fixture(t);
  const bad = await start('SHA256:' + 'A'.repeat(43)).login();
  assert.match(bad.reason, /host_key/);
  assert.equal(calls.auth, 0);
  const { login, request, receive } = start();
  assert.equal((await login()).type, 'ready');
  const root = await request({ type: 'list', path: '' });
  assert.equal(root.type, 'list', JSON.stringify(root));
  assert.deepEqual(root.entries.map((e) => [e.name, e.kind]), [['sub', 'dir'], ['existing', 'file'], ['link', 'blocked']]);
  const sub = await request({ type: 'list', path: 'sub' });
  assert.ok(sub.truncated && sub.entries.length <= 500 && sub.entries.length > 0);
  const payload = Buffer.from(Array.from({ length: 33011 }, (_, i) => i % 256));
  const path = 'sub/测试.bin';
  assert.deepEqual(await request(upload(path, payload.length)), { type: 'ack', bytes: 0 });
  assert.deepEqual(await request(payload.subarray(0, 32768)), { type: 'ack', bytes: 32768 });
  assert.deepEqual(await request(payload.subarray(32768)), { type: 'done', bytes: payload.length });
  assert.deepEqual(calls.open[0], { path: './' + path, flags: 42, mode: 0o600 });
  assert.deepEqual(files.get('./' + path), payload);
  assert.deepEqual(await request({ type: 'download', path }), { type: 'download', size: payload.length });
  const first = await receive();
  assert.equal(calls.reads.length, 1);
  const second = await request({ type: 'ack', bytes: first.length });
  assert.deepEqual(Buffer.concat([first, second]), payload);
  assert.equal((await request({ type: 'ack', bytes: payload.length })).type, 'done');
  assert.deepEqual(await request(upload('empty', 0)), { type: 'done', bytes: 0 });
  assert.deepEqual(await request({ type: 'download', path: 'empty' }), { type: 'download', size: 0 });
  assert.deepEqual(await receive(), { type: 'done', bytes: 0 });
  assert.equal(calls.shell, 0);
  const log = (await db.prepare('SELECT * FROM ops_audit').all()).results;
  assert.equal(log.filter((e) => e.event === 'files.upload' && e.outcome === 'ok').length, 2);
  assert.doesNotMatch(JSON.stringify(log), /测试|empty|temporary|private server/);
});

test('local SFTP: reject overwrites, links, special files, invalid paths and sizes, concurrent transfers', local, async (t) => {
  const { start, calls, files } = await fixture(t);
  const { login, request } = start();
  assert.equal((await login()).type, 'ready');
  for (const path of ['../other', '/root', 'sub//a', 'a\\b', 'a\0b', '.', 'link', 'link/child', 'fifo', 'huge']) {
    assert.equal((await request({ type: 'download', path })).type, 'error', path);
  }
  for (const msg of [upload('existing', 1), upload('link/new', 1), upload('big', 8388609),
    upload('file', -1), { ...upload('unchecked', 3), confirmed: false }, { type: 'list', path: 'link' }]) {
    assert.equal((await request(msg)).type, 'error');
  }
  assert.equal(calls.open.length, 0);
  assert.equal(files.get('./existing').toString(), 'original');
  assert.equal((await request(upload('partial', 3))).type, 'ack');
  assert.equal((await request(upload('other', 1))).type, 'closed');
  assert.equal(files.has('./other'), false);
  assert.deepEqual(calls.writes, []);
  const b = start();
  await b.login();
  assert.equal((await b.request(upload('oversize', 32769))).type, 'ack');
  assert.equal((await b.request(Buffer.alloc(32769))).type, 'closed');
  assert.deepEqual(calls.writes, []);
});

test('local SFTP: revoked version and unavailable start audit fail before OPEN', local, async (t) => {
  const { start, calls, db } = await fixture(t);
  const first = start();
  await first.login();
  await db.prepare(`UPDATE ops_hosts SET version='v2'`).run();
  assert.equal((await first.request(upload('revoked', 1))).type, 'closed');
  await db.prepare(`UPDATE ops_hosts SET version='v1'`).run();
  const second = start();
  await second.login();
  await db.prepare('DROP TABLE ops_audit').run();
  assert.equal((await second.request(upload('no-audit', 1))).type, 'closed');
  assert.deepEqual(calls.open, []);
});

test('local SFTP: racing creator wins, malformed ACKs and partial upload blocks abort', local, async (t) => {
  const { start, files, calls } = await fixture(t);
  const a = start();
  await a.login();
  assert.deepEqual(await a.request(upload('race', 3)), { type: 'error', code: 'transfer_failed' });
  assert.equal(files.get('./race').toString(), 'created by another user');
  assert.equal((await a.request({ type: 'download', path: 'existing' })).type, 'download');
  assert.equal((await a.receive()).toString(), 'original');
  assert.equal((await a.request({ type: 'ack', bytes: 100 })).type, 'closed');
  const b = start();
  await b.login();
  assert.equal((await b.request(upload('short', 100))).type, 'ack');
  assert.equal((await b.request(Buffer.alloc(1))).type, 'closed');
  assert.deepEqual(calls.writes, []);
});

test('local SFTP: finish audit failure after CREATE is not acknowledged as success or retried', local, async (t) => {
  const { start, db, calls, files } = await fixture(t);
  const c = start();
  await c.login();
  await db.prepare(`CREATE TRIGGER fail_finish BEFORE INSERT ON ops_audit
    WHEN NEW.outcome='ok' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`).run();
  assert.deepEqual(await c.request(upload('new', 0)), { type: 'closed', reason: 'audit_failed' });
  assert.equal(calls.open.length, 1);
  assert.ok(files.has('./new'));
});

test('local SFTP: client cannot send shell commands or change host, stalled transfers are interrupted', local, async (t) => {
  const { start, db, calls } = await fixture(t);
  const a = start();
  await a.login();
  assert.equal((await a.request({ type: 'exec', command: 'summary' })).type, 'closed');
  const b = start();
  await b.login();
  assert.equal((await b.request({ ...upload('not-created', 0), host: 'other' })).type, 'closed');
  assert.equal(calls.open.length, 0);
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const c = start();
  await c.login();
  assert.equal((await c.request(upload('unfinished', 8388608))).type, 'ack');
  t.mock.timers.tick(61000);
  assert.deepEqual(await c.receive(), { type: 'closed', reason: 'transfer_timeout' });
  t.mock.timers.reset();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal((await db.prepare(`SELECT outcome FROM ops_audit WHERE event='files.upload'
    ORDER BY rowid DESC LIMIT 1`).first()).outcome, 'interrupted');
});
