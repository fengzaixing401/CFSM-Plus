import { deny } from './store.js';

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

export async function invalidateHost(env, server) {
  if (!env.OPS_ORIGIN || !env.OPS_TERMINAL) return;
  // The DB change is authoritative. Periodic checks also cover notification failure.
  try {
    const { results } = await env.DB.prepare('SELECT sid FROM ops_sessions WHERE expires>? LIMIT 32')
      .bind(Date.now())
      .all();
    for (let i = 0; i < results.length; i += 4) {
      await Promise.allSettled(
        results.slice(i, i + 4).map(({ sid }) => terminalRequest(env, sid, 'close', server))
      );
    }
  } catch {
    /* No ops schema on monitoring-only installations. */
  }
}
