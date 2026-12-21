import { getAuthenticatedToken } from '../middleware/auth.js';
import { PASSWORD_HASH_ITERATIONS, verifyPasswordHash } from '../utils/common.js';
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
  return url.protocol === 'https:' && url.origin === env.OPS_ORIGIN;
}

export function opsEnabled(url, env) {
  const hash = env.OPS_PASSWORD_HASH || '';
  return (
    opsOrigin(url, env) &&
    /^pbkdf2_sha256\$\d+\$[a-f0-9]{32}\$[a-f0-9]{64}$/.test(hash) &&
    Number(hash.split('$')[1]) === PASSWORD_HASH_ITERATIONS
  );
}

async function unlock(req, env, admin, password, sys) {
  const db = env.DB;
  await initOps(db);
  const bucket = await digest(req.headers.get('CF-Connecting-IP') || 'local');
  const now = Date.now();
  const rate = await db
    .prepare(
      `INSERT INTO ops_rate VALUES (?,1,?) ON CONFLICT(bucket) DO UPDATE SET
    attempts=CASE WHEN expires<=? THEN 1 ELSE attempts+1 END,
    expires=CASE WHEN expires<=? THEN excluded.expires ELSE expires END RETURNING attempts`
    )
    .bind(bucket, now + 60000, now, now)
    .first();
  if (rate.attempts > 5) return deny(429, 'rate_limited');
  if (
    typeof password !== 'string' ||
    password.length < 12 ||
    password.length > 512 ||
    password === env.API_SECRET ||
    password === sys.app_password ||
    !(await verifyPasswordHash(password, env.OPS_PASSWORD_HASH)).valid ||
    (sys.password && (await verifyPasswordHash(password, sys.password)).valid)
  ) {
    await audit(db, 'admin', 'unlock', null, 'denied');
    return deny();
  }
  const key = randomKey(),
    csrf = randomKey();
  const expires = Math.min(now + 1800000, JSON.parse(atob(admin.split('.')[1])).exp * 1000);
  if (!Number.isFinite(expires) || expires <= now) return deny();
  const binding = await digest(admin);
  await db.batch([
    db.prepare('DELETE FROM ops_sessions WHERE admin=?').bind(binding),
    db
      .prepare('INSERT INTO ops_sessions VALUES (?,?,?,?,?)')
      .bind(await digest(key), binding, await digest(csrf), expires, await sessionConfig(env)),
    record(db, 'admin', 'unlock'),
  ]);
  return reply({ csrf, expires }, 200, { 'Set-Cookie': sessionCookie(key) });
}

export async function endOpsSession(req, env) {
  const key = cookieKey(req);
  if (!opsOrigin(new URL(req.url), env)) return '';
  if (key) {
    const sid = await digest(key);
    await env.DB.prepare('DELETE FROM ops_sessions WHERE sid=?').bind(sid).run();
    if (env.OPS_TERMINAL) await terminalRequest(env, sid, 'close').catch(() => {});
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

async function manage(req, env, path, data, session) {
  const db = env.DB;
  if (path === '/ops/lock') {
    const clear = await endOpsSession(req, env);
    await audit(db, 'admin', 'lock');
    return reply({ ok: true }, 200, { 'Set-Cookie': clear });
  }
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
    const sys = await loadSiteSettings(env.DB, { forceRefresh: true });
    if (!isValidJwtSecret(sys.jwt_secret)) return deny(503, 'not_configured');
    const admin = await getAuthenticatedToken(req, env, sys);
    if (!admin) return deny(401, 'admin_required');
    const data = upgrade ? null : await readJson(req);
    if (data instanceof Response) return data;
    if (path === '/ops/unlock') return await unlock(req, env, admin, data.password, sys);
    const key = cookieKey(req);
    const session =
      key &&
      (await env.DB.prepare('SELECT * FROM ops_sessions WHERE sid=? AND admin=? AND config=? AND expires>?')
        .bind(await digest(key), await digest(admin), await sessionConfig(env), Date.now())
        .first());
    if (!session) return deny(401, 'unlock_required');
    if (upgrade) {
      const protocols = req.headers.get('Sec-WebSocket-Protocol') || '';
      const match = /^(cfsm\.(?:sftp\.)?v1),\s*([a-f0-9]{64})$/.exec(protocols);
      if (!match) return deny();
      return await terminalRequest(env, session.sid, 'ws', null, match[2], match[1]);
    }
    if ((await digest(req.headers.get('X-Ops-CSRF') || '')) !== session.csrf) return deny();
    return await manage(req, env, path, data, session);
  } catch {
    return deny(503, 'ops_unavailable');
  }
}
