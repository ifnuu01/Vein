import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { Finding, UiRequestDetail, WorkspaceMap } from '../api/types';
import { computeConnectedSubgraph, copyChainForAi } from './highlight';
import { buildAppMapGraph, defaultFindingsOnlyForMap } from './mapBuilder';
import { buildTraceGraph } from './traceBuilder';

function live<T>(name: string): T {
  const url = new URL(`../../../tests/fixtures/live/${name}`, import.meta.url);
  return JSON.parse(readFileSync(fileURLToPath(url), 'utf8')) as T;
}

const XSS = 'GET /api/search/<script>alert(1)</script>';
const map = live<WorkspaceMap>('map_before.json');
const findings = live<Finding[]>('findings_before.json');
const idOf = (rule: string): string => {
  const f = map.findings.find((x) => x.rule_id === rule);
  if (!f) throw new Error(`seed lost finding ${rule}`);
  return f.id;
};

describe('App Map builder (live map_before.json)', () => {
  it('builds endpoint, table and finding columns with background kept separate (B1)', () => {
    const g = buildAppMapGraph(map);
    const ids = new Set(g.nodes.map((n) => n.id));
    for (const ep of map.endpoints) expect(ids.has(ep.endpoint)).toBe(true);
    for (const t of map.tables) expect(ids.has(`table:${t.table}`)).toBe(true);
    expect(ids.has('background')).toBe(true);
    expect(g.nodes.find((n) => n.id === 'background')?.data.kind).toBe('background');
    expect(g.edges.length).toBe(map.edges.length);
  });

  it('labels endpoint -> table edges with the SQL count from the API, untouched', () => {
    const g = buildAppMapGraph(map);
    for (const e of map.edges.filter((x) => x.kind === 'endpoint_table')) {
      const built = g.edges.find((b) => b.source === e.from && b.target === e.to);
      expect(built?.label).toBe(`${e.sql_count} SQL`);
    }
  });

  it('Findings only hides clean endpoints and keeps every finding', () => {
    const g = buildAppMapGraph(map, { findingsOnly: true });
    const eps = g.nodes.filter((n) => n.data.kind === 'endpoint').map((n) => n.id);
    expect(eps.sort()).toEqual(map.endpoints.filter((e) => e.finding_count > 0).map((e) => e.endpoint).sort());
    expect(g.nodes.filter((n) => n.data.kind === 'finding')).toHaveLength(map.findings.length);
    expect(defaultFindingsOnlyForMap(map)).toBe(false);
  });
});

describe('X2 path highlight is scoped per endpoint', () => {
  const g = buildAppMapGraph(map);

  it('selecting an endpoint that shares a table does not light up another endpoint finding', () => {
    const sub = computeConnectedSubgraph(XSS, g.nodes, g.edges);
    expect(sub.nodeIds.has('table:products')).toBe(true);
    expect(sub.nodeIds.has(idOf('n-plus-one'))).toBe(false);
    expect(sub.nodeIds.has('GET /api/products')).toBe(false);
  });

  it('selecting GET /api/products reaches its table and its own N+1 finding only', () => {
    const sub = computeConnectedSubgraph('GET /api/products', g.nodes, g.edges);
    expect(sub.nodeIds.has('table:products')).toBe(true);
    expect(sub.nodeIds.has(idOf('n-plus-one'))).toBe(true);
    expect(sub.nodeIds.has(idOf('mass-write'))).toBe(false);
    expect(sub.nodeIds.has(XSS)).toBe(false);
  });

  it('selecting a finding lights its endpoint and table, not other users of that table', () => {
    const sub = computeConnectedSubgraph(idOf('n-plus-one'), g.nodes, g.edges);
    expect([...sub.nodeIds].sort()).toEqual(
      ['GET /api/products', 'table:products', idOf('n-plus-one')].sort()
    );
  });

  it('selecting a shared table lights every endpoint using it and its findings', () => {
    const sub = computeConnectedSubgraph('table:products', g.nodes, g.edges);
    expect(sub.nodeIds.has('GET /api/products')).toBe(true);
    expect(sub.nodeIds.has(XSS)).toBe(true);
    expect(sub.nodeIds.has(idOf('n-plus-one'))).toBe(true);
    expect(sub.nodeIds.has('table:inventory')).toBe(false);
  });

  it('a table-less finding hangs off its endpoint (B6) and is highlighted from it', () => {
    const ep = map.endpoints[0];
    const synthetic: WorkspaceMap = {
      endpoints: [ep],
      background: null,
      tables: [],
      findings: [{ ...map.findings[0], id: 'f-leak', sql_fingerprint: '', endpoint: ep.endpoint }],
      edges: [{ from: ep.endpoint, to: 'f-leak', kind: 'endpoint_finding' }]
    };
    const sg = buildAppMapGraph(synthetic);
    const sub = computeConnectedSubgraph(ep.endpoint, sg.nodes, sg.edges);
    expect(sub.nodeIds.has('f-leak')).toBe(true);
  });

  it('Copy chain for AI only lists the scoped chain', () => {
    const md = copyChainForAi(XSS, g.nodes, g.edges);
    expect(md).toContain('table:products');
    expect(md).not.toContain('n-plus-one');
  });
});

describe('1-Endpoint Trace builder (live request detail)', () => {
  it('groups 6 identical SELECTs into one products table node with one pattern (X3)', () => {
    const d = live<UiRequestDetail>('request_b_products.json');
    const own = findings.filter((f) => f.route === d.request.normalized_route && f.method === d.request.method);
    const g = buildTraceGraph(d, own);
    const table = g.nodes.find((n) => n.id === 'trace:table:products');
    expect(table?.data.queryCount).toBe(6);
    expect(table?.data.patternCount).toBe(1);
    const fNode = g.nodes.find((n) => n.data.kind === 'finding');
    expect(fNode?.data.ruleId).toBe('n-plus-one');
    expect(g.edges.some((e) => e.source === 'trace:table:products' && e.target === fNode?.id)).toBe(true);
  });

  it('response severity is the highest finding class, not the first one', () => {
    const d = live<UiRequestDetail>('request_b_orders.json');
    const perf = findings.find((f) => f.class === 'performance');
    const crit = findings.find((f) => f.class === 'critical');
    if (!perf || !crit) throw new Error('seed lost findings');
    const g = buildTraceGraph(d, [perf, crit]);
    expect(g.nodes.find((n) => n.data.kind === 'response')?.data.severity).toBe('critical');
  });

  it('a finding whose fingerprint matches no table hangs off the request node (B6)', () => {
    const d = live<UiRequestDetail>('request_b_orders.json');
    const crit = findings.find((f) => f.class === 'critical');
    if (!crit) throw new Error('seed lost findings');
    const g = buildTraceGraph(d, [{ ...crit, sql_fingerprint: '' }]);
    const fId = `trace:finding:${crit.id}`;
    expect(g.edges.find((e) => e.target === fId)?.source).toBe(`trace:req:${d.request.id}`);
  });

  it('selecting the response node in a trace highlights the whole trace', () => {
    const d = live<UiRequestDetail>('request_b_products.json');
    const g = buildTraceGraph(d, []);
    const sub = computeConnectedSubgraph(`trace:resp:${d.request.id}`, g.nodes, g.edges);
    expect(sub.nodeIds.size).toBe(g.nodes.length);
  });

  it('renders a Redis Cache node and routes redis-* findings cleanly', () => {
    const d = live<UiRequestDetail>('request_b_products.json');
    const withRedis: UiRequestDetail = {
      ...d,
      redis_events: [
        {
          id: 'red-1',
          capture_id: d.request.capture_id,
          connection_id: 'redis-1',
          request_id: d.request.id,
          attribution: 'likely',
          command: 'SET',
          key_redacted: 'cache:k',
          key_pattern: 'cache:k',
          payload_bytes: 24,
          has_ttl: false,
          has_count: false,
          is_hit: null,
          error_message: null,
          start_ts_ms: d.request.start_ts_ms + 2,
          end_ts_ms: d.request.start_ts_ms + 4,
          duration_ms: 2
        }
      ]
    };
    const crit = findings.find((f) => f.class === 'high') ?? findings[0];
    if (!crit) throw new Error('seed lost findings');
    const redisFinding: Finding = {
      ...crit,
      id: 'f-redis-ttl',
      rule_id: 'redis-missing-ttl',
      sql_fingerprint: 'redis:redis-missing-ttl:cache:k'
    };
    const g = buildTraceGraph(withRedis, [redisFinding]);
    const redisNodeId = `trace:redis:${d.request.id}`;
    expect(g.nodes.some((n) => n.id === redisNodeId && n.data.kind === 'redis')).toBe(true);
    expect(g.edges.some((e) => e.source === redisNodeId && e.target === 'trace:finding:f-redis-ttl')).toBe(true);
  });

  it('prefixes MySQL table node subtitles while leaving PostgreSQL nodes untouched', () => {
    const d = live<UiRequestDetail>('request_b_products.json');
    const pgGraph = buildTraceGraph(d, []);
    const pgTable = pgGraph.nodes.find((n) => n.data.kind === 'table');
    expect(pgTable?.data.subtitle).not.toContain('MySQL ·');

    const withMysql: UiRequestDetail = {
      ...d,
      queries: d.queries.map((q, idx) =>
        idx === 0 ? { ...q, meta: { ...q.meta, db_dialect: 'mysql' } } : q
      )
    };
    const mysqlGraph = buildTraceGraph(withMysql, []);
    const mysqlTable = mysqlGraph.nodes.find((n) => n.data.kind === 'table');
    expect(mysqlTable?.data.subtitle).toContain('MySQL ·');
  });
});
