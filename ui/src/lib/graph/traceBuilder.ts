import type { FeOrigin, Finding, UiRequestDetail } from '../api/types';
import { severityRank } from '../domain/severity';
import type { BuiltGraph, VeinGraphEdge, VeinGraphNode } from './mapBuilder';

/** Pseudo-table for queries whose SQL could not be parsed into tables. */
export const UNPARSED_TABLE = '(SQL without table)';

/**
 * Builds a 1-Endpoint Trace graph (`[FE Origin] -> HTTP Request -> 1 Node per Table -> Findings / Response`).
 * `findings` must already be scoped by the caller to this request's capture + endpoint (findings
 * are stored per route, not per request). A finding hangs off the table(s) whose queries carry its
 * `sql_fingerprint`; a finding with no such table hangs off the request node (cacat B6).
 */
export function buildTraceGraph(
  detail: UiRequestDetail,
  findings: Finding[] = [],
  feOrigins: FeOrigin[] = []
): BuiltGraph {
  const req = detail.request;
  const endpoint = req.endpoint;
  const reqNodeId = `trace:req:${req.id}`;
  const respNodeId = `trace:resp:${req.id}`;
  const reqX = feOrigins.length > 0 ? 360 : 40;

  const nodes: VeinGraphNode[] = [];
  const edges: VeinGraphEdge[] = [];

  if (feOrigins.length > 0) {
    feOrigins.forEach((origin, idx) => {
      const feId = `trace:fe:${origin.id}`;
      const label = origin.component ? `${origin.component} · ${origin.action}` : `${origin.action} · ${origin.element}`;
      const subtitle = origin.call_site
        ? `${origin.element} · ${origin.call_site}`
        : `${origin.page}${origin.dom_effect ? ` · ${origin.dom_effect}` : ''}`;
      nodes.push({
        id: feId,
        type: 'veinNode',
        position: { x: 40, y: 120 + idx * 96 },
        data: {
          kind: 'fe_origin',
          label,
          subtitle,
          feOrigin: origin,
          endpointNodeId: reqNodeId
        }
      });
      edges.push({
        id: `trace:edge:${feId}->${reqNodeId}`,
        source: feId,
        target: reqNodeId,
        label: origin.action,
        data: { kind: 'fe_origin' }
      });
    });
  }

  nodes.push({
    id: reqNodeId,
    type: 'veinNode',
    position: { x: reqX, y: 120 },
    data: {
      kind: 'endpoint',
      label: endpoint,
      subtitle: `${req.duration_ms} ms · ${detail.aggregates.query_count} SQL`,
      method: req.method,
      route: req.normalized_route,
      queryCount: detail.aggregates.query_count
    }
  });
  const tableGroups = new Map<
    string,
    {
      count: number;
      totalMs: number;
      hasAmbiguous: boolean;
      hasMysql: boolean;
      patterns: Map<string, { sqlNormalized: string; count: number; totalMs: number }>;
    }
  >();

  for (const q of detail.queries) {
    const tables = q.meta.sql_facts?.tables ?? [];
    const targets = tables.length > 0 ? tables : [UNPARSED_TABLE];
    const isMysql = q.meta.db_dialect === 'mysql';
    for (const table of targets) {
      let grp = tableGroups.get(table);
      if (!grp) {
        grp = { count: 0, totalMs: 0, hasAmbiguous: false, hasMysql: false, patterns: new Map() };
        tableGroups.set(table, grp);
      }
      grp.count += 1;
      grp.totalMs += q.duration_ms;
      if (q.attribution === 'ambiguous') grp.hasAmbiguous = true;
      if (isMysql) grp.hasMysql = true;

      const pat = grp.patterns.get(q.sql_fingerprint) ?? {
        sqlNormalized: q.sql_normalized,
        count: 0,
        totalMs: 0
      };
      if (!pat.sqlNormalized && q.sql_normalized) pat.sqlNormalized = q.sql_normalized;
      pat.count += 1;
      pat.totalMs += q.duration_ms;
      grp.patterns.set(q.sql_fingerprint, pat);
    }
  }

  const redisEvents = detail.redis_events ?? [];
  const hasRedis = redisEvents.length > 0;
  const redisNodeId = `trace:redis:${req.id}`;
  const tableX = hasRedis ? reqX + 680 : reqX + 360;

  if (hasRedis) {
    const cmdGroups = new Map<
      string,
      { command: string; keyPattern: string | null; count: number; totalMs: number; hits: number; misses: number }
    >();
    let totalMs = 0;
    let hits = 0;
    let reads = 0;
    for (const r of redisEvents) {
      totalMs += r.duration_ms;
      if (r.is_hit !== null) {
        reads += 1;
        if (r.is_hit) hits += 1;
      }
      const key = `${r.command}:${r.key_pattern ?? '*'}`;
      const grp = cmdGroups.get(key) ?? {
        command: r.command,
        keyPattern: r.key_pattern,
        count: 0,
        totalMs: 0,
        hits: 0,
        misses: 0
      };
      grp.count += 1;
      grp.totalMs += r.duration_ms;
      if (r.is_hit === true) grp.hits += 1;
      else if (r.is_hit === false) grp.misses += 1;
      cmdGroups.set(key, grp);
    }
    const redisFindings = findings.filter((f) => f.rule_id.startsWith('redis-'));
    const hitLabel = reads > 0 ? `${hits}/${reads} hit · ` : '';
    nodes.push({
      id: redisNodeId,
      type: 'veinNode',
      position: { x: reqX + 340, y: 120 },
      data: {
        kind: 'redis',
        label: 'Redis Cache',
        subtitle: `${redisEvents.length} cmds · ${hitLabel}${totalMs} ms`,
        queryCount: redisEvents.length,
        findingCount: redisFindings.length,
        severity: highestClass(redisFindings),
        redisCommands: Array.from(cmdGroups.values())
      }
    });
    edges.push({
      id: `trace:edge:${reqNodeId}->${redisNodeId}`,
      source: reqNodeId,
      target: redisNodeId,
      label: `${redisEvents.length} Redis`,
      data: { kind: 'trace_flow' }
    });
  }

  let tableIdx = 0;
  for (const [table, grp] of tableGroups.entries()) {
    const tableNodeId = `trace:table:${table}`;
    const patterns = Array.from(grp.patterns.entries()).map(([sqlFingerprint, meta]) => ({
      sqlFingerprint,
      sqlNormalized: meta.sqlNormalized,
      count: meta.count,
      totalMs: meta.totalMs
    }));
    nodes.push({
      id: tableNodeId,
      type: 'veinNode',
      position: { x: tableX, y: 40 + tableIdx * 108 },
      data: {
        kind: 'table',
        label: table,
        subtitle: `${grp.hasMysql ? 'MySQL · ' : ''}${grp.count} SQL · ${grp.totalMs} ms · ${patterns.length} ${patterns.length === 1 ? 'pattern' : 'patterns'}`,
        queryCount: grp.count,
        patternCount: patterns.length,
        patterns
      }
    });
    edges.push({
      id: `trace:edge:${reqNodeId}->${tableNodeId}`,
      source: reqNodeId,
      target: tableNodeId,
      label: `${grp.count} SQL`,
      data: { kind: 'endpoint_table', sqlCount: grp.count, hasAmbiguous: grp.hasAmbiguous }
    });
    edges.push({
      id: `trace:edge:${tableNodeId}->${respNodeId}`,
      source: tableNodeId,
      target: respNodeId,
      data: { kind: 'trace_flow' }
    });
    tableIdx += 1;
  }

  if (tableGroups.size === 0) {
    edges.push({
      id: `trace:edge:${hasRedis ? redisNodeId : reqNodeId}->${respNodeId}`,
      source: hasRedis ? redisNodeId : reqNodeId,
      target: respNodeId,
      data: { kind: 'trace_flow' }
    });
  } else if (hasRedis) {
    const firstTable = tableGroups.keys().next().value;
    if (firstTable) {
      edges.push({
        id: `trace:edge:${redisNodeId}->trace:table:${firstTable}`,
        source: redisNodeId,
        target: `trace:table:${firstTable}`,
        data: { kind: 'trace_flow' }
      });
    }
  }

  const respX = hasRedis && tableGroups.size > 0 ? reqX + 1020 : reqX + 720;
  nodes.push({
    id: respNodeId,
    type: 'veinNode',
    position: { x: respX, y: 120 },
    data: {
      kind: 'response',
      label: `HTTP ${req.status}`,
      subtitle: `${req.response_meta.body_bytes} B · tx: ${detail.aggregates.final_tx_state}`,
      severity: highestClass(findings),
      findingCount: findings.length
    }
  });

  findings.forEach((f, idx) => {
    const fId = `trace:finding:${f.id}`;
    nodes.push({
      id: fId,
      type: 'veinNode',
      position: { x: respX, y: 240 + idx * 96 },
      data: {
        kind: 'finding',
        label: f.rule_id,
        subtitle: f.summary,
        severity: f.class,
        findingId: f.id,
        ruleId: f.rule_id,
        endpointNodeId: reqNodeId
      }
    });
    if (hasRedis && f.rule_id.startsWith('redis-')) {
      edges.push({
        id: `trace:edge:${redisNodeId}->${fId}`,
        source: redisNodeId,
        target: fId,
        data: { kind: 'table_finding' }
      });
      return;
    }
    const owners = [...tableGroups.entries()]
      .filter(([, grp]) => f.sql_fingerprint !== '' && grp.patterns.has(f.sql_fingerprint))
      .map(([table]) => `trace:table:${table}`);
    if (owners.length === 0) {
      edges.push({
        id: `trace:edge:${reqNodeId}->${fId}`,
        source: reqNodeId,
        target: fId,
        data: { kind: 'endpoint_finding' }
      });
    }
    for (const owner of owners) {
      edges.push({
        id: `trace:edge:${owner}->${fId}`,
        source: owner,
        target: fId,
        data: { kind: 'table_finding' }
      });
    }
  });

  return { nodes, edges };
}

function highestClass(findings: readonly Finding[]): Finding['class'] | null {
  let best: Finding['class'] | null = null;
  for (const f of findings) {
    if (best === null || severityRank(f.class) < severityRank(best)) best = f.class;
  }
  return best;
}
