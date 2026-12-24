import { getOpsAdmin } from '../middleware/auth.js';
import { verifyPasswordHash } from '../utils/common.js';
import { isValidJwtSecret, loadSiteSettings } from '../utils/settings.js';
import { audit, deny, digest, initOps, randomKey, readJson, record, reply, sessionConfig } from './store.js';
import { handleMcp } from './mcp.js';
import { validTarget } from './terminal.js';
import { invalidateHost, terminalRequest } from './binding.js';

const cookieName = '__Host-cfsm_ops';
const sessionCookie = (key) =>
  `${cookieName}=${key}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${key ? 1800 : 0}`;
const cookieKey = (req) =>
  (req.headers.get('Cookie') || '')
    .split(';')
    .map((x) => x.trim())
    .find((x) => x.startsWith(cookieName + '='))
    ?.slice(cookieName.length + 1);

export function opsOrigin(url, env) {
  const configured = String(env.OPS_ORIGIN || '').trim();
  return url.protocol === 'https:' && (!configured || url.origin === configured);
}

export function isDedicatedOpsOrigin(url, env) {
  return Boolean(String(env.OPS_ORIGIN || '').trim()) && opsOrigin(url, env);
}

export function opsEnabled(url, env) {
  return opsOrigin(url, env) && String(env.OPS_ENABLED ?? 'true') === 'true';
}

// Note: .agents/notes/implemented/architecture/2026-12-21-cfsm-cloudflare-first.md
// A tab can recover its CSRF token using the HttpOnly session cookie, without
// rotating the session (and dropping another tab's live SSH connection).
const sessionCsrf = (key) => digest('cfsm-ops-csrf:' + key);

async function startSession(env, admin, sys, binding, config) {
  const db = env.DB;
  for (const shared of [env.API_SECRET, sys.app_password]) {
    if (!shared) continue;
    const check = await verifyPasswordHash(shared, sys.password);
    if (check.valid || check.algorithm === 'unknown') return deny(403, 'admin_password_required');
  }
  const key = randomKey();
  const csrf = await sessionCsrf(key);
  const expires = Math.min(Date.now() + 1800000, admin.expires);
  if (expires <= Date.now()) return deny(401, 'admin_required');
  await initOps(db);
  await db.batch([
    db.prepare('DELETE FROM ops_sessions WHERE admin=?').bind(binding),
    db
      .prepare('INSERT INTO ops_sessions VALUES (?,?,?,?,?)')
      .bind(await digest(key), binding, await digest(csrf), expires, config),
    record(db, 'admin', 'session.start'),
  ]);
  return reply({ csrf, expires }, 200, { 'Set-Cookie': sessionCookie(key) });
}

export async function endOpsSession(req, env) {
  const key = cookieKey(req);
  if (!opsOrigin(new URL(req.url), env)) return '';
  if (key) {
    const sid = await digest(key);
    const result = await env.DB.prepare('DELETE FROM ops_sessions WHERE sid=?').bind(sid).run();
    if (env.OPS_TERMINAL) await terminalRequest(env, sid, 'close').catch(() => {});
    if (result.meta.changes) await audit(env.DB, 'admin', 'session.logout');
  }
  return sessionCookie('');
}

async function issue(db, { name, servers, days }) {
  if (
    typeof name !== 'string' ||
    !name.trim() ||
    name.length > 64 ||
    !Number.isInteger(days) ||
    days < 1 ||
    days > 90 ||
    !Array.isArray(servers) ||
    servers.length > 32 ||
    !servers.length ||
    new Set(servers).size !== servers.length ||
    servers.some((id) => typeof id !== 'string' || !id || id.length > 64)
  )
    return deny(400, 'invalid_grant');
  const count = await db
    .prepare(`SELECT COUNT(*) AS n FROM servers WHERE id IN (${servers.map(() => '?').join(',')})`)
    .bind(...servers)
    .first();
  if (count.n !== servers.length) return deny(400, 'invalid_grant');
  const token = 'cfsm_' + randomKey(),
    id = crypto.randomUUID();
  await db.batch([
    db
      .prepare('INSERT INTO ops_tokens VALUES (?,?,?,?,NULL)')
      .bind(id, name.trim(), await digest(token), Date.now() + days * 86400000),
    ...servers.map((server) => db.prepare('INSERT INTO ops_grants VALUES (?,?)').bind(id, server)),
    record(db, 'admin', 'issue:' + id),
  ]);
  return reply({ id, token });
}

async function manage(env, path, data, session) {
  const db = env.DB;
  if (path === '/ops/state') {
    const [hosts, tokens, events] = await db.batch([
      db.prepare('SELECT server,host,port,username,fingerprint,version FROM ops_hosts'),
      db.prepare(`SELECT t.id,t.name,t.expires,t.revoked,group_concat(g.server) AS scope FROM ops_tokens t
        LEFT JOIN ops_grants g ON t.id=g.token GROUP BY t.id ORDER BY t.rowid DESC`),
      db.prepare('SELECT * FROM ops_audit ORDER BY ts DESC LIMIT 50'),
    ]);
    return reply({
      hosts: hosts.results,
      tokens: tokens.results,
      events: events.results,
      expires: session.expires,
    });
  }
  if (path === '/ops/issue') return issue(db, data);
  if (['/ops/configure', '/ops/remove', '/ops/ticket', '/ops/files-ticket'].includes(path)) {
    const { server, host, port, username, fingerprint } = data;
    const fields =
      path === '/ops/configure' ? ['server', 'host', 'port', 'username', 'fingerprint'] : ['server'];
    if (
      typeof server !== 'string' ||
      !/^[\w.:-]{1,64}$/.test(server) ||
      Object.keys(data).some((k) => !fields.includes(k))
    ) {
      return deny(400, 'invalid_target');
    }
    if (path === '/ops/ticket') return terminalRequest(env, session.sid, 'ticket', server);
    if (path === '/ops/files-ticket') return terminalRequest(env, session.sid, 'files-ticket', server);
    if (!(await db.prepare('SELECT 1 FROM servers WHERE id=?').bind(server).first()))
      return deny(404, 'not_found');
    if (path === '/ops/configure') {
      if (!validTarget(data)) return deny(400, 'invalid_target');
      await db.batch([
        db
          .prepare('INSERT OR REPLACE INTO ops_hosts VALUES (?,?,?,?,?,?)')
          .bind(server, host, port, username, fingerprint, crypto.randomUUID()),
        record(db, 'admin', 'configure', server),
      ]);
    } else {
      await db.batch([
        db.prepare('DELETE FROM ops_hosts WHERE server=?').bind(server),
        record(db, 'admin', 'remove', server),
      ]);
    }
    await invalidateHost(env, server);
    return reply({ ok: true });
  }
  if (path === '/ops/revoke' && typeof data.id === 'string') {
    const token = await db.prepare('SELECT id FROM ops_tokens WHERE id=?').bind(data.id).first();
    if (!token) return deny(404, 'not_found');
    await db.batch([
      db.prepare('UPDATE ops_tokens SET revoked=? WHERE id=?').bind(Date.now(), token.id),
      record(db, 'admin', 'revoke:' + token.id),
    ]);
    return reply({ ok: true });
  }
  return deny(404, 'not_found');
}

export async function routeOps(req, env) {
  const url = new URL(req.url),
    path = url.pathname;
  if (!opsEnabled(url, env)) return deny(404, 'not_found');
  const origin = req.headers.get('Origin');
  if (url.search || (origin !== url.origin && !(path === '/mcp' && origin === null))) return deny();
  try {
    if (path === '/mcp') return await handleMcp(req, env.DB);
    const upgrade =
      path === '/ops/ws' && req.method === 'GET' && req.headers.get('Upgrade')?.toLowerCase() === 'websocket';
    if (!upgrade && req.method !== 'POST') return deny(405, 'method');
    const sys = await loadSiteSettings(env.DB, { requireFresh: true });
    if (!isValidJwtSecret(sys.jwt_secret)) return deny(503, 'not_configured');
    const admin = await getOpsAdmin(req, env, sys);
    if (!admin) return deny(401, 'admin_required');
    if (admin.passwordRequired) return deny(403, 'admin_password_required');
    const data = upgrade ? null : await readJson(req);
    if (data instanceof Response) return data;
    const binding = await digest(admin.token);
    const config = await sessionConfig(env);
    const key = cookieKey(req);
    const session =
      key &&
      (await env.DB.prepare('SELECT * FROM ops_sessions WHERE sid=? AND admin=? AND config=? AND expires>?')
        .bind(await digest(key), binding, config, Date.now())
        .first());
    if (path === '/ops/session') {
      if (Object.keys(data).length) return deny(400, 'invalid_request');
      if (session) return reply({ csrf: await sessionCsrf(key), expires: session.expires });
      return await startSession(env, admin, sys, binding, config);
    }
    if (!session) return deny(401, 'session_required');
    if (upgrade) {
      const protocols = req.headers.get('Sec-WebSocket-Protocol') || '';
      const match = /^(cfsm\.(?:sftp\.)?v1),\s*([a-f0-9]{64})$/.exec(protocols);
      if (!match) return deny();
      return await terminalRequest(env, session.sid, 'ws', null, match[2], match[1]);
    }
    if ((await digest(req.headers.get('X-Ops-CSRF') || '')) !== session.csrf) return deny();
    return await manage(env, path, data, session);
  } catch {
    return deny(503, 'ops_unavailable');
  }
}
