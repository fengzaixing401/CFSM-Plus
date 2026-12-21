import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { z } from 'zod';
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

export async function handleMcp(request, db) {
  const bearer = /^Bearer (cfsm_[0-9a-f]{64})$/i.exec(request.headers.get('Authorization') || '');
  // The schema is provisioned by the first authenticated unlock, not by public MCP requests.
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
