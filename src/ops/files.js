// Note: .agents/notes/implemented/feature/2026-12-21-cfsm-sftp.md
import { pinnedSession, validTarget } from './terminal.js';
import { FileError, transfer } from './sftp.js';

const commands = {
  list: ['type', 'path'],
  download: ['type', 'path'],
  upload: ['type', 'path', 'size', 'confirmed'],
};

// One operation owns the connection until the final result has been audited.
// At most one binary frame or acknowledgement is expected at a time.
export function fileBridge(ws, target, connect, SSHSession, onClose, hooks) {
  if (!validTarget(target)) throw new Error('invalid_target');
  let socket, session, timer, pending;
  let closed = false, busy = false;
  function timeout(ms, reason) {
    clearTimeout(timer);
    timer = setTimeout(() => close(reason), ms);
  }
  timeout(15000, 'connect_timeout');

  function close(reason = 'closed') {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    pending?.reject(new Error('closed'));
    pending = null;
    try {
      if (session) session.close(true);
      else if (socket) void Promise.resolve(socket.close()).catch(() => {});
    } catch { /* already closed */ }
    try { ws.close(1000, reason); } catch { /* already closed */ }
    onClose(reason);
  }

  const client = {
    get readyState() { return ws.readyState; },
    close: () => close('remote_closed'),
    send(raw) {
      if (typeof raw !== 'string') return;
      const { type, event } = JSON.parse(raw);
      if (type === 'error') close(['host_key_changed', 'host_key_invalid'].includes(event) ? event : 'ssh_failed');
    },
  };
  function send(msg) {
    if (closed) throw new Error('closed');
    ws.send(msg instanceof Uint8Array ? msg : JSON.stringify(msg));
  }
  function complete(msg) {
    if (closed) return;
    busy = false;
    timeout(900000, 'idle_timeout');
    send(msg);
  }

  async function check() {
    try {
      await hooks.check();
    } catch {
      close('revoked');
    }
    if (closed) throw new Error('closed');
  }
  async function login(msg) {
    if (msg.type !== 'auth' || !['password', 'publickey'].includes(msg.method) ||
        typeof msg.credential !== 'string' || !msg.credential ||
        Object.keys(msg).some((k) => !['type', 'method', 'credential'].includes(k))) return close('bad_frame');
    await check();
    socket = connect({ hostname: target.host, port: target.port });
    socket.closed?.catch(() => close('remote_closed'));
    session = pinnedSession(SSHSession, client, socket, target, msg);
    msg.credential = '';
    await session.startHandshake();
    await session.waitUntilAuthenticated();
    await check();
    complete({ type: 'ready' });
  }

  function exchange(msg, expected) {
    timeout(60000, 'transfer_timeout');
    return new Promise((resolve, reject) => {
      pending = { resolve, reject, expected, download: msg instanceof Uint8Array };
      try { send(msg); } catch (err) {
        pending = null;
        reject(err);
      }
    });
  }

  async function operate(msg) {
    const { type } = msg;
    if (typeof type !== 'string' || !Object.hasOwn(commands, type) ||
        Object.keys(msg).some((k) => !commands[type].includes(k))) return close('bad_frame');
    timeout(60000, 'transfer_timeout');
    try {
      await hooks.start(type);
    } catch {
      return close('authorization_failed');
    }
    let result;
    try {
      if (closed) throw new Error('closed');
      result = await transfer(session, msg, { send, exchange, check });
    } catch (err) {
      // Only expected application errors can safely return to the idle state.
      // Transport EOF, malformed responses and uncertain closes are terminal.
      if (err instanceof FileError) result = { type: 'error', code: err.message };
    }
    const outcome = closed || !result ? 'interrupted' : result.code || 'ok';
    try {
      await hooks.finish(type, outcome);
    } catch {
      return close('audit_failed');
    }
    if (!result) return close('transfer_interrupted');
    complete(result);
  }

  async function receive(data) {
    if (closed) return;
    try {
      const binary = data instanceof ArrayBuffer;
      if (!binary && (typeof data !== 'string' || data.length > (session ? 8192 : 65536)))
        return close('bad_frame');
      const msg = binary ? null : JSON.parse(data);
      if (pending) {
        const { expected, download, resolve } = pending;
        if (download) {
          if (msg?.type !== 'ack' || msg.bytes !== expected || Object.keys(msg).length !== 2)
            return close('bad_frame');
        } else if (!binary || data.byteLength !== expected) return close('bad_frame');
        pending = null;
        resolve(binary ? new Uint8Array(data) : undefined);
        return;
      }
      if (busy || binary || !msg || typeof msg !== 'object') return close('bad_frame');
      busy = true;
      if (session) await operate(msg);
      else await login(msg);
    } catch {
      close('connection_failed');
    }
  }
  return { receive, close };
}
