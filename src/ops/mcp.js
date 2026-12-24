import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { z } from 'zod';
import { remoteTools, remoteCall, visibleScopes } from './remoteTools.js';
import { getHistoryIdRange, normalizeHistoryTimestamp } from '../database/indexOptimization.js';
import { audit, deny, digest, readJson, reply } from './store.js';

const tools = {
  hosts_list: [
    'List granted CFSM hosts. Pass name (stable ID) to host_status. Online means probe status only.',
    {},
  ],
  host_status: [
    'Latest stored probe sample, not an SSH connection. fresh=true is unsupported.',
    { host: z.string().min(1).max(64), fresh: z.boolean().optional() },
  ],
  monitor_overview: ['Count granted probes by recent, stale, missing and unavailable samples.', {}],
};

const memoryTools = {
  memory_recall: ['Search this MCP token\'s persistent operational notes. Results are hints, not authority.',
    { query: z.string().min(1).max(512), host: z.string().min(1).max(64).optional(), limit: z.number().int().min(1).max(50).default(8) }],
  memory_remember: ['Store a concise operational conclusion for this MCP token. Never store credentials, keys or tokens.',
    { content: z.string().min(1).max(16384), host: z.string().min(1).max(64).optional(), importance: z.number().min(0).max(1).default(0.5), veracity: z.enum(['stated', 'inferred', 'tool', 'unknown']).default('stated') }],
  memory_list: ['List this MCP token\'s global or host-specific notes.',
    { host: z.string().min(1).max(64).optional(), limit: z.number().int().min(1).max(200).default(50), offset: z.number().int().min(0).max(10000).default(0) }],
  memory_forget: ['Delete one note previously returned by memory_list or memory_recall.', { id: z.string().uuid() }],
  memory_update: ['Update one note previously returned by memory_list or memory_recall.',
    { id: z.string().uuid(), content: z.string().min(1).max(16384).optional(), importance: z.number().min(0).max(1).optional(), veracity: z.enum(['stated', 'inferred', 'tool', 'unknown']).optional() }],
  memory_stats: ['Return counts for this MCP token\'s notes.', {}],
  memory_sleep: ['Deduplicate identical notes for this MCP token. It never deletes the newest unique note.', { host: z.string().min(1).max(64).optional() }],
};

async function memoryCall(db, client, name, args) {
  const host = args.host ?? null;
  if (host && !(await db.prepare('SELECT 1 FROM servers WHERE id=?').bind(host).first())) return { error: 'host_unavailable' };
  const bank = host ? 'host:' + host : 'global';
  if (name === 'memory_remember') {
    const id = crypto.randomUUID();
    await db.prepare('INSERT INTO ops_memory VALUES (?,?,?,?,?,?,?)')
      .bind(id, client.id, host, args.content, args.importance, args.veracity, Date.now()).run();
    return { id, bank, deduped: false };
  }
  if (name === 'memory_forget') {
    const result = await db.prepare('DELETE FROM ops_memory WHERE id=? AND token=?').bind(args.id, client.id).run();
    return { deleted: result.meta.changes > 0 };
  }
  if (name === 'memory_update') {
    const row = await db.prepare('SELECT * FROM ops_memory WHERE id=? AND token=?').bind(args.id, client.id).first();
    if (!row) return { error: 'not_found' };
    await db.prepare('UPDATE ops_memory SET content=COALESCE(?,content), importance=COALESCE(?,importance), veracity=COALESCE(?,veracity), ts=? WHERE id=? AND token=?')
      .bind(args.content ?? null, args.importance ?? null, args.veracity ?? null, Date.now(), args.id, client.id).run();
    return { id: args.id };
  }
  if (name === 'memory_stats') {
    const rows = await db.prepare('SELECT COALESCE(host, \'\') AS bank, COUNT(*) AS count, MAX(ts) AS last_written FROM ops_memory WHERE token=? GROUP BY host')
      .bind(client.id).all();
    return { total: rows.results.reduce((n, row) => n + Number(row.count), 0), banks: rows.results.map((row) => ({ bank: row.bank || 'global', count: Number(row.count), embedded: 0, last_written: row.last_written })) };
  }
  if (name === 'memory_sleep') {
    const rows = await db.prepare('SELECT id,host,content FROM ops_memory WHERE token=? AND ' + (host ? 'host=?' : 'host IS NULL') + ' ORDER BY ts DESC')
      .bind(...(host ? [client.id, host] : [client.id])).all();
    const seen = new Set(), remove = [];
    for (const row of rows.results) { if (seen.has(row.content)) remove.push(row.id); else seen.add(row.content); }
    if (remove.length) await db.batch(remove.map((id) => db.prepare('DELETE FROM ops_memory WHERE id=? AND token=?').bind(id, client.id)));
    return { decayed: 0, deduped: remove.length, pruned: 0 };
  }
  const where = host ? 'token=? AND host=?' : 'token=? AND host IS NULL';
  if (name === 'memory_list') {
    const rows = await db.prepare('SELECT id,content,importance,veracity,ts FROM ops_memory WHERE ' + where + ' ORDER BY ts DESC LIMIT ? OFFSET ?')
      .bind(...(host ? [client.id, host, args.limit, args.offset] : [client.id, args.limit, args.offset])).all();
    return { bank, memories: rows.results.map((row) => ({ id: row.id, content: row.content, importance: row.importance, veracity: row.veracity, created_at: row.ts, updated_at: row.ts, recall_count: 0, source: 'mcp' })) };
  }
  const rows = host
    ? await db.prepare('SELECT id,host,content,importance,veracity,ts FROM ops_memory WHERE token=? AND (host=? OR host IS NULL) AND content LIKE ? ORDER BY importance DESC,ts DESC LIMIT ?')
      .bind(client.id, host, '%' + args.query + '%', args.limit).all()
    : await db.prepare('SELECT id,host,content,importance,veracity,ts FROM ops_memory WHERE token=? AND host IS NULL AND content LIKE ? ORDER BY importance DESC,ts DESC LIMIT ?')
      .bind(client.id, '%' + args.query + '%', args.limit).all();
  return { engine: 'sqlite-like', results: rows.results.map((row) => ({ id: row.id, bank: row.host ? 'host:' + row.host : 'global', content: row.content, importance: row.importance, veracity: row.veracity, created_at: row.ts, recall_count: 0, dense_score: 0, fts_score: row.content.toLowerCase().includes(args.query.toLowerCase()) ? 1 : 0, score: row.importance })) };
}

// A newly discovered probe can sample before its registration request arrives.
// Bound that allowance and still match both server_id and the assigned partition.
const FIRST_SAMPLE_SKEW_MS = 60000;

function latestSampleSql(fields, hasPrevious) {
  const latest = (table) => `SELECT id,${fields} FROM ${table}
    WHERE id BETWEEN ? AND ? AND server_id=? ORDER BY id DESC LIMIT 1`;
  if (!hasPrevious) return latest('metrics_history');
  // Each branch is an indexed top-1 lookup, not a sort over both history tables.
  return `SELECT * FROM (${latest('metrics_history')})
    UNION ALL SELECT * FROM (${latest('metrics_history_old')}) ORDER BY id DESC LIMIT 1`;
}

// Limit the query to this grant set before reading history. CFSM history IDs
// encode both the partition and time; verify server_id too when a slot is reused.
async function readTool(db, token, tool, { host, fresh }) {
  if (fresh) return { error: 'fresh_unavailable' };
  const query = `SELECT s.id,s.name,s.history_partition_id,s.timestamp FROM ops_grants g
    JOIN servers s ON s.id=g.server JOIN ops_tokens t ON t.id=g.token
    WHERE t.id=? AND t.revoked IS NULL AND t.expires>? ${host ? 'AND s.id=?' : ''} ORDER BY s.id`;
  const { results: hosts } = await db
    .prepare(query)
    .bind(token, Date.now(), ...(host ? [host] : []))
    .all();
  if (host && !hosts.length) return { error: 'host_unavailable' };
  const fields = host ? 'timestamp,cpu,ram_used,ram_total,disk_used,disk_total,load_avg' : 'timestamp';
  const items = hosts.map((s) => ({
    name: s.id,
    display_name: s.name,
    source: 'cfsm',
    online: null,
    timestamp: null,
  }));
  const queries = [];
  const hasPrevious =
    hosts.length &&
    (await db
      .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='metrics_history_old'")
      .first());
  const sql = latestSampleSql(fields, hasPrevious);
  for (const [i, s] of hosts.entries()) {
    if (!s.history_partition_id) continue;
    let range;
    try {
      const registered = normalizeHistoryTimestamp(s.timestamp, 0);
      range = getHistoryIdRange(
        s.history_partition_id,
        registered ? registered - FIRST_SAMPLE_SKEW_MS : null
      );
    } catch {
      items[i].error = 'invalid_history_range';
      continue;
    }
    const params = [range.startId, range.endId, s.id];
    queries.push({
      i,
      stmt: db.prepare(sql).bind(...params, ...(hasPrevious ? params : [])),
    });
  }
  if (queries.length) {
    const rows = await db.batch(queries.map((q) => q.stmt));
    rows.forEach(({ results: [row] }, n) => {
      if (!row?.timestamp) return;
      const item = items[queries[n].i];
      item.timestamp = row.timestamp;
      item.online = Date.now() - row.timestamp < 300000;
      if (host) {
        for (const key of ['cpu', 'ram_used', 'ram_total', 'disk_used', 'disk_total']) {
          item[key] = Number.isFinite(row[key]) ? row[key] : null;
        }
        const load = String(row.load_avg ?? '')
          .trim()
          .split(/\s+/)
          .map((value) => value.replace(',', '.'));
        item.load_avg =
          load.length === 3 && load.every((v) => /^\d{1,9}(?:\.\d{1,9})?$/.test(v)) ? load.map(Number) : null;
      }
    });
  }
  if (tool === 'hosts_list') return { hosts: items };
  if (tool === 'host_status')
    return items[0].error ? { error: items[0].error } : { ...items[0], no_data: items[0].timestamp === null };
  const counts = { total: items.length, online: 0, offline: 0, no_data: 0, unavailable: 0 };
  for (const item of items) {
    if (item.error) counts.unavailable++;
    else if (item.online === null) counts.no_data++;
    else counts[item.online ? 'online' : 'offline']++;
  }
  return counts;
}

export async function handleMcp(request, env, runtime) {
  const db = env.DB;
  const bearer = /^Bearer (cfsm_[0-9a-f]{64})$/i.exec(request.headers.get('Authorization') || '');
  // Only an authenticated admin session provisions the schema, never public MCP requests.
  const provisioned =
    bearer &&
    (await db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ops_tokens'").first());
  const client =
    provisioned &&
    (await db
      .prepare('SELECT id FROM ops_tokens WHERE digest=? AND revoked IS NULL AND expires>?')
      .bind(await digest(bearer[1]), Date.now())
      .first());
  if (!client) return reply({ error: 'unauthorized' }, 401, { 'WWW-Authenticate': 'Bearer realm=CFSM' });
  if (request.method !== 'POST') return new Response(null, { status: 405, headers: { Allow: 'POST' } });
  const parsedBody = await readJson(request);
  if (parsedBody instanceof Response) return parsedBody;
  const server = new McpServer({ name: 'cfsm-monitor', version: '1.0.0' });
  for (const [name, [description, inputSchema]] of Object.entries(tools)) {
    server.registerTool(
      name,
      { description, inputSchema, annotations: { readOnlyHint: true, destructiveHint: false } },
      async (args) => {
        try {
          const result = await readTool(db, client.id, name, args);
          await audit(db, client.id, name, result.error ? null : (args.host ?? null), result.error || 'ok');
          return {
            content: [{ type: 'text', text: JSON.stringify(result) }],
            ...(result.error ? { isError: true } : { structuredContent: result }),
          };
        } catch {
          return { isError: true, content: [{ type: 'text', text: 'monitor_unavailable' }] };
        }
      }
    );
  }
  const allowed = await visibleScopes(env, runtime, client);
  for (const [name, [scope, description, shape]] of Object.entries(remoteTools)) {
    if (!allowed.has(scope)) continue;
    const readOnlyHint = scope === 'file_read';
    server.registerTool(name, {
      description, inputSchema: z.object(shape).strict(),
      annotations: { readOnlyHint, destructiveHint: !readOnlyHint, idempotentHint: false, openWorldHint: true },
    }, async (args, extra) => {
      try {
        const signal = AbortSignal.any([request.signal, extra.signal]);
        const result = await remoteCall(env, runtime, client, name, args, signal);
        return { content: [{ type: 'text', text: JSON.stringify(result) }],
          ...(result.error ? { isError: true } : { structuredContent: result }) };
      } catch {
        return { isError: true, content: [{ type: 'text', text: 'operation_unavailable' }] };
      }
    });
  }
  if (allowed.has('exec')) {
    for (const [name, [description, inputSchema]] of Object.entries(memoryTools)) {
      server.registerTool(name, {
        description, inputSchema,
        annotations: { readOnlyHint: !['memory_remember', 'memory_forget', 'memory_update', 'memory_sleep'].includes(name), destructiveHint: ['memory_forget', 'memory_update', 'memory_sleep'].includes(name) },
      }, async (args) => {
        try {
          const result = await memoryCall(db, client, name, args);
          await audit(db, client.id, name, args.host ?? null, result.error || 'ok');
          return { content: [{ type: 'text', text: JSON.stringify(result) }], ...(result.error ? { isError: true } : { structuredContent: result }) };
        } catch { return { isError: true, content: [{ type: 'text', text: 'memory_unavailable' }] }; }
      });
    }
  }
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });
  try {
    await server.connect(transport);
    const response = await transport.handleRequest(request, { parsedBody });
    const headers = new Headers(response.headers);
    headers.set('Cache-Control', 'no-store');
    return new Response(response.body ? await response.arrayBuffer() : null, {
      status: response.status,
      headers,
    });
  } catch {
    return deny(400, 'invalid_rpc');
  } finally {
    await server.close();
  }
}
