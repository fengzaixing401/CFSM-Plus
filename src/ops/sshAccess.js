import { enrollmentSession, pinnedSession, validAddress, validTarget } from './terminal.js';
import { audit, deny, reply, sessionConfig } from './store.js';
import { sealLogin, validLogin, vaultReady } from './credentials.js';

// A separate, non-PTY connection per operation. No MCP context, browser shell,
// or upstream messages are shared. Do not forward diagnostics from the server.
export async function withSsh(runtime, target, login, { enroll = false, signal, timeout = 15000 } = {}, work) {
  if (!runtime || !validLogin(login) || !(enroll ? validAddress(target) : validTarget(target)))
    throw new Error('ssh_unavailable');
  const controller = new AbortController();
  const stop = () => controller.abort();
  const cancel = new Promise((_, reject) => {
    controller.signal.addEventListener('abort', () => reject(new Error('ssh_timeout')), { once: true });
  });
  const timer = setTimeout(stop, timeout);
  signal?.addEventListener('abort', stop, { once: true });
  let socket, ssh, failure;
  let fingerprint = target.fingerprint;
  const client = {
    readyState: 1,
    close() { stop(); },
    send(raw) {
      if (typeof raw !== 'string') return;
      const msg = JSON.parse(raw);
      if (enroll && !fingerprint && msg.type === 'host_key_verified' && msg.firstSeen === true)
        fingerprint = msg.fingerprint;
      if (msg.type === 'error') {
        failure ||= ['host_key_changed', 'host_key_invalid'].includes(msg.event) ? msg.event : 'ssh_failed';
        stop();
      }
    },
  };
  try {
    if (signal?.aborted) throw new Error('cancelled');
    const connect = enroll ? enrollmentSession : pinnedSession;
    const task = (async () => {
      socket = runtime.connect({ hostname: target.host, port: target.port });
      socket.closed?.catch(stop);
      ssh = connect(runtime.SSHSession, client, socket, target, login);
      await ssh.startHandshake();
      await ssh.waitUntilAuthenticated();
      controller.signal.throwIfAborted();
      if (!validTarget({ ...target, fingerprint })) throw new Error('host_key_invalid');
      return enroll ? fingerprint : work(ssh, controller.signal);
    })();
    return await Promise.race([task, cancel]);
  } catch (error) {
    throw failure ? new Error(failure) : error;
  } finally {
    signal?.removeEventListener('abort', stop);
    clearTimeout(timer);
    stop();
    try { ssh?.close(true); } catch { /* already closed */ }
    try { await socket?.close(); } catch { /* already closed */ }
  }
}

export async function enrollHost(env, runtime, session, data, signal) {
  const { server, host, port, username, method, credential } = data;
  if (!validAddress(data) || !validLogin(data)) return deny(400, 'invalid_target');
  if (!vaultReady(env)) return deny(503, 'vault_unavailable');
  if (!runtime) return deny(503, 'ssh_unavailable');
  const db = env.DB;
  const old = await db.prepare('SELECT * FROM ops_hosts WHERE server=?').bind(server).first();
  if ((old?.version ?? '') !== data.version) return deny(409, 'config_changed');
  if (!old && data.trustFirstUse !== true) return deny(400, 'trust_required');
  if (old && (!validTarget(old) || old.host !== host || old.port !== port)) return deny(409, 'unbind_required');
  const target = { server, host, port, username, method, version: crypto.randomUUID(), fingerprint: old?.fingerprint };
  await audit(db, 'admin', 'configure', server, 'started');
  try {
    target.fingerprint = await withSsh(runtime, target, { method, credential }, { enroll: true, signal });
  } catch (error) {
    const reason = ['host_key_changed', 'host_key_invalid'].includes(error.message) ? error.message : 'ssh_failed';
    await audit(db, 'admin', 'configure', server, reason);
    return deny(422, reason);
  }
  const sealed = await sealLogin(env, target, credential);
  // Commit the pin and ciphertext together only if the original session and
  // configuration still exist. REPLACE cascades to old SSH rights, not monitoring.
  const config = await sessionConfig(env);
  const [saved] = await db.batch([
    db.prepare('INSERT OR REPLACE INTO ops_hosts(server,host,port,username,fingerprint,version) ' +
      'SELECT ?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM ops_sessions WHERE sid=? AND config=? AND expires>?) ' +
      'AND EXISTS(SELECT 1 FROM servers WHERE id=?) ' +
      "AND COALESCE((SELECT version FROM ops_hosts WHERE server=?),'')=?")
      .bind(server, host, port, username, target.fingerprint, target.version, session.sid, config, Date.now(),
        server, server, data.version),
    db.prepare('INSERT INTO ops_credentials(server,version,method,sealed) SELECT server,version,?,? ' +
      'FROM ops_hosts WHERE server=? AND version=?').bind(method, sealed, server, target.version),
    db.prepare("INSERT INTO ops_audit SELECT ?,?,'admin','configure',server,'ok' FROM ops_hosts WHERE server=? AND version=?")
      .bind(crypto.randomUUID(), Date.now(), server, target.version),
  ]);
  if (!saved.meta.changes) return deny(409, 'config_changed');
  return reply({ ok: true, fingerprint: target.fingerprint });
}

export const scopes = ['file_read', 'file_write', 'exec'];
export async function checkPermissions(env, servers, permissions) {
  if (!Array.isArray(permissions) || permissions.length > servers.length) return false;
  if (!permissions.length) return true;
  if (!vaultReady(env)) return false;
  const seen = new Set();
  for (const p of permissions) {
    if (!p || !servers.includes(p.server) || seen.has(p.server) || typeof p.version !== 'string' ||
        !Array.isArray(p.scopes) || !p.scopes.length || p.scopes.length > scopes.length ||
        p.scopes.some((s) => !scopes.includes(s)) || new Set(p.scopes).size !== p.scopes.length ||
        (p.scopes.includes('file_write') && !p.scopes.includes('file_read'))) return false;
    seen.add(p.server);
  }
  const rows = await env.DB.batch(permissions.map((p) => env.DB.prepare(
    'SELECT 1 FROM ops_credentials c JOIN ops_hosts h USING(server,version) WHERE c.server=? AND c.version=?'
  ).bind(p.server, p.version)));
  return rows.every((r) => r.results.length === 1);
}
