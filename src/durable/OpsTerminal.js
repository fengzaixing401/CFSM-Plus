import { audit, deny, randomKey, reply, sessionConfig } from '../ops/store.js';
import { loginReceiver, openLogin } from '../ops/credentials.js';
import { terminalBridge, validTarget } from '../ops/terminal.js';

// One object per authenticated ops session. Neither sockets nor credentials are
// resumable. Eviction drops pending tickets rather than restoring authority.
export class OpsTerminal {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.db = env.DB;
    this.env = env;
    this.tickets = new Map();
    this.active = new Set();
  }

  async target(sid, server) {
    return this.db
      .prepare(
        `SELECT h.* FROM ops_hosts h JOIN servers s ON s.id=h.server
      JOIN ops_sessions a ON a.sid=? AND a.config=? AND a.expires>? WHERE h.server=?`
      )
      .bind(sid, await sessionConfig(this.env), Date.now(), server)
      .first();
  }

  async issue(sid, server, purpose = 'terminal') {
    const host = await this.target(sid, server);
    if (!host || !validTarget(host)) return deny(403, 'not_configured');
    for (const [key, ticket] of this.tickets) if (ticket.expires <= Date.now()) this.tickets.delete(key);
    if (this.tickets.size >= 6 || this.active.size >= 3) return deny(429, 'terminal_limit');
    const ticket = randomKey();
    this.tickets.set(ticket, { sid, server, purpose, version: host.version, expires: Date.now() + 30000 });
    return reply({ ticket, version: host.version });
  }

  async consume(sid, key, purpose = 'terminal') {
    const ticket = this.tickets.get(key);
    this.tickets.delete(key); // consume before any await, including failure paths
    if (!ticket || ticket.sid !== sid || ticket.purpose !== purpose || ticket.expires <= Date.now()) return deny();
    const host = await this.target(sid, ticket.server);
    if (!host || host.version !== ticket.version || !validTarget(host)) return deny();
    return host;
  }

  fileHooks(sid, host) {
    const check = async () => {
      if ((await this.target(sid, host.server))?.version !== host.version) throw new Error('revoked');
    };
    const finish = (action, outcome) => audit(this.db, 'admin', 'files.' + action, host.server, outcome);
    return {
      check,
      async start(action) {
        await check();
        await finish(action, 'started');
      },
      finish,
    };
  }

  async fetch(req) {
    const path = new URL(req.url).pathname;
    const sid = req.headers.get('X-Session');
    const server = req.headers.get('X-Server');
    if (path === '/close') {
      const targets = req.method === 'POST' ? new Set(await req.json()) : server ? new Set([server]) : null;
      for (const [key, t] of this.tickets) if (!targets || targets.has(t.server)) this.tickets.delete(key);
      for (const entry of this.active)
        if (!targets || targets.has(entry.server)) entry.bridge.close('revoked');
      return reply({ ok: true });
    }
    if (path === '/ticket') return this.issue(sid, server);
    if (path === '/files-ticket' && this.fileBridge) return this.issue(sid, server, 'files');
    if (path !== '/ws' || req.headers.get('Upgrade')?.toLowerCase() !== 'websocket') return deny();
    const protocol = req.headers.get('Sec-WebSocket-Protocol');
    if (!['cfsm.v1', 'cfsm.sftp.v1'].includes(protocol)) return deny();
    const files = protocol === 'cfsm.sftp.v1';
    const purpose = files ? 'files' : 'terminal';
    const createBridge = files ? this.fileBridge : terminalBridge;
    if (!createBridge) return deny();
    const host = await this.consume(sid, req.headers.get('X-Ticket'), purpose);
    if (host instanceof Response) return host;
    if (this.active.size >= 3) return deny(429, 'terminal_limit');
    let auth;
    try {
      const row = await this.db.prepare('SELECT version,method,sealed FROM ops_credentials WHERE server=?')
        .bind(host.server).first();
      if (row && row.version !== host.version) return deny();
      if (row) auth = await openLogin(this.env, { ...host, ...row });
    } catch {
      return deny(503, 'vault_unavailable');
    }
    if (this.active.size >= 3) return deny(429, 'terminal_limit');
    const [client, ws] = Object.values(new WebSocketPair());
    ws.accept();
    const entry = { server: host.server };
    const onClose = (reason) => {
      clearInterval(entry.check);
      this.active.delete(entry);
      this.ctx.waitUntil(audit(this.db, 'admin', purpose + '.close', host.server, reason));
    };
    const bridge = createBridge(ws, host, this.connect, this.SSHSession, onClose, this.fileHooks(sid, host));
    entry.bridge = bridge;
    this.active.add(entry);
    try {
      await audit(this.db, 'admin', purpose + '.open', host.server);
      // A disconnect or config update can arrive while the audit write is pending.
      const current = await this.target(sid, host.server);
      if (current?.version !== host.version || !this.active.has(entry)) {
        bridge.close('revoked');
        return deny();
      }
    } catch {
      bridge.close('revoked');
      return deny(503, 'terminal_unavailable');
    }
    entry.check = setInterval(async () => {
      try {
        if ((await this.target(sid, host.server))?.version !== host.version) bridge.close('revoked');
      } catch {
        bridge.close('revoked');
      }
    }, 20000);
    const receive = loginReceiver(bridge, auth, files);
    auth = null;
    ws.addEventListener('message', (event) => {
      this.ctx.waitUntil(receive(event.data));
    });
    ws.addEventListener('close', () => bridge.close());
    ws.addEventListener('error', () => bridge.close('transport_error'));
    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: { 'Sec-WebSocket-Protocol': protocol },
    });
  }
}
