// Note: .agents/notes/implemented/architecture/2026-12-21-cfsm-cloudflare-first.md
// Keep ops data out of the dashboard's SELECT * and the ordinary CFSM backup.
const tables = [
  `CREATE TABLE IF NOT EXISTS ops_sessions (
    sid TEXT PRIMARY KEY, admin TEXT NOT NULL, csrf TEXT NOT NULL, expires INTEGER NOT NULL,
    config TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS ops_tokens (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, digest TEXT UNIQUE NOT NULL,
    expires INTEGER NOT NULL, revoked INTEGER)`,
  `CREATE TABLE IF NOT EXISTS ops_grants (
    token TEXT REFERENCES ops_tokens(id) ON DELETE CASCADE,
    server TEXT REFERENCES servers(id) ON DELETE CASCADE, PRIMARY KEY(token,server))`,
  `CREATE INDEX IF NOT EXISTS ops_grants_server ON ops_grants(server)`,
  `CREATE TABLE IF NOT EXISTS ops_hosts (
    server TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    host TEXT NOT NULL, port INTEGER NOT NULL, username TEXT NOT NULL,
    fingerprint TEXT NOT NULL, version TEXT NOT NULL)`,
  // Keep the original hosts, grants and token layouts intact on upgrade.
  `CREATE TABLE IF NOT EXISTS ops_credentials (
    server TEXT PRIMARY KEY REFERENCES ops_hosts(server) ON DELETE CASCADE,
    version TEXT NOT NULL, method TEXT NOT NULL, sealed TEXT NOT NULL, UNIQUE(server,version))`,
  `CREATE TABLE IF NOT EXISTS ops_ssh_grants (
    token TEXT NOT NULL, server TEXT NOT NULL, version TEXT NOT NULL, scopes TEXT NOT NULL,
    PRIMARY KEY(token,server),
    FOREIGN KEY(token,server) REFERENCES ops_grants(token,server) ON DELETE CASCADE,
    FOREIGN KEY(server,version) REFERENCES ops_credentials(server,version) ON DELETE CASCADE)`,
  `CREATE TABLE IF NOT EXISTS ops_jobs (
    id TEXT PRIMARY KEY, token TEXT NOT NULL, server TEXT NOT NULL, version TEXT NOT NULL,
    pid TEXT NOT NULL, log_path TEXT NOT NULL, status_path TEXT NOT NULL,
    created INTEGER NOT NULL, expires INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS ops_memory (
    id TEXT PRIMARY KEY, token TEXT NOT NULL, host TEXT, content TEXT NOT NULL,
    importance REAL NOT NULL DEFAULT 0.5, veracity TEXT NOT NULL DEFAULT 'unknown', ts INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS ops_audit (
    id TEXT PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT, event TEXT, server TEXT, outcome TEXT)`,
  `CREATE INDEX IF NOT EXISTS ops_audit_time ON ops_audit(ts)`,
];

export function initOps(db) {
  return db.batch(tables.map((sql) => db.prepare(sql)));
}

export function record(db, actor, event, server = null, outcome = 'ok') {
  return db
    .prepare('INSERT INTO ops_audit VALUES (?,?,?,?,?,?)')
    .bind(crypto.randomUUID(), Date.now(), actor, event, server, outcome);
}

export function audit(db, ...fields) {
  return record(db, ...fields).run();
}

export async function cleanupOps(db) {
  if (!(await db.prepare(`SELECT 1 FROM sqlite_master WHERE type='table' AND name='ops_sessions'`).first()))
    return;
  const now = Date.now();
  await db.batch([
    db.prepare('DELETE FROM ops_sessions WHERE expires <= ?').bind(now),
    db.prepare('DELETE FROM ops_jobs WHERE expires <= ?').bind(now),
    db
      .prepare(
        'DELETE FROM ops_audit WHERE id IN (SELECT id FROM ops_audit WHERE ts < ? ORDER BY ts LIMIT 2000)'
      )
      .bind(now - 30 * 86400000),
  ]);
}

export function randomKey() {
  return Array.from(crypto.getRandomValues(new Uint8Array(32)), (n) => n.toString(16).padStart(2, '0')).join(
    ''
  );
}

export async function digest(value) {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(bytes), (n) => n.toString(16).padStart(2, '0')).join('');
}

// Version the binding: sessions issued under the old unlock flow cannot carry over.
export function sessionConfig(env) {
  return digest(JSON.stringify(['admin-session-v3', env.OPS_ENABLED ?? 'true']));
}

export function reply(data, status = 200, headers = {}) {
  return Response.json(data, { status, headers: { 'Cache-Control': 'no-store', ...headers } });
}

export function deny(status = 403, error = 'forbidden') {
  return reply({ error }, status);
}

export async function readJson(request) {
  const limit = 65536;
  if (!/^application\/json(?:;|$)/i.test(request.headers.get('Content-Type') || ''))
    return deny(415, 'content_type');
  if (!request.body || Number(request.headers.get('Content-Length')) > limit) return deny(413, 'body_limit');
  const reader = request.body.getReader();
  const buffer = new Uint8Array(limit);
  let offset = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (offset + value.length > limit) {
        await reader.cancel();
        return deny(413, 'body_limit');
      }
      buffer.set(value, offset);
      offset += value.length;
    }
    const obj = JSON.parse(new TextDecoder().decode(buffer.subarray(0, offset)));
    if (obj && typeof obj === 'object' && !Array.isArray(obj)) return obj;
  } catch {
    /* malformed request */
  }
  return deny(400, 'invalid_request');
}
