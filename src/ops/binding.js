import { deny, record } from './store.js';

// The DO receives only server-side identifiers. Do not forward browser headers,
// admin cookies or the MCP bearer token to a terminal.
export function terminalRequest(env, sid, path, server, ticket, protocol = 'cfsm.v1') {
  const binding = env.OPS_TERMINAL;
  if (!binding) return deny(503, 'terminal_unavailable');
  const headers = new Headers({ 'X-Session': sid });
  const batch = path === 'close' && Array.isArray(server);
  if (server && !batch) headers.set('X-Server', server);
  if (ticket) {
    headers.set('Upgrade', 'websocket');
    headers.set('Sec-WebSocket-Protocol', protocol);
    headers.set('X-Ticket', ticket);
  }
  const init = batch ? { headers, method: 'POST', body: JSON.stringify(server) } : { headers };
  return binding.get(binding.idFromName(sid)).fetch(new Request('https://terminal.internal/' + path, init));
}

const activeSessions = (db) => db.prepare('SELECT sid FROM ops_sessions WHERE expires>? LIMIT 32').bind(Date.now());

async function closeSessions(env, sessions, server) {
  if (!env.OPS_TERMINAL) return;
  // The DB change is authoritative. Periodic checks also cover notification failure.
  for (let i = 0; i < sessions.length; i += 4) {
    await Promise.allSettled(
      sessions.slice(i, i + 4).map(async ({ sid }) => terminalRequest(env, sid, 'close', server))
    );
  }
}

export async function saveAndRevokeOps(env, write) {
  const db = env.DB;
  if (!env.OPS_ORIGIN || !(await db.prepare(`SELECT 1 FROM sqlite_master WHERE type='table' AND name='ops_sessions'`).first()))
    return write.run();
  // An open SSH/SFTP connection no longer sends the admin cookie. Revoke all
  // browser sessions in the same transaction, leaving client grants untouched.
  const [, sessions] = await db.batch([
    write,
    activeSessions(db),
    db.prepare('DELETE FROM ops_sessions'),
    record(db, 'admin', 'session.credentials_changed'),
  ]);
  await closeSessions(env, sessions.results);
}

export async function invalidateHost(env, server) {
  if (!env.OPS_ORIGIN || !env.OPS_TERMINAL) return;
  try {
    const { results } = await activeSessions(env.DB).all();
    await closeSessions(env, results, server);
  } catch {
    /* No ops schema on monitoring-only installations. */
  }
}
