/**
 * C1 contract test: every TypeScript API type must match, key for key, what the real daemon serves.
 *
 * Golden JSON lives in `ui/tests/fixtures/live/` and is regenerated from a real daemon with
 * `cargo run -p vein-cli --example ui_seed -- --dump ui/tests/fixtures/live`.
 * Key lists below are checked for exhaustiveness at compile time (a key added to a type but not
 * listed here fails `npm run check`), then compared with the live JSON at runtime.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type * as T from './types';

type ReqKeys<O> = { [K in keyof O]-?: object extends Pick<O, K> ? never : K }[keyof O];
type OptKeys<O> = Exclude<keyof O, ReqKeys<O>>;
type Covers<All, Got> = [Exclude<All, Got>] extends [never] ? unknown : never;

interface Shape {
  req: readonly string[];
  opt: readonly string[];
}

function shape<O>() {
  return <const R extends readonly ReqKeys<O>[], const P extends readonly OptKeys<O>[] = []>(
    req: R & Covers<ReqKeys<O>, R[number]>,
    opt?: P & Covers<OptKeys<O>, P[number]>
  ): Shape => ({ req: req as readonly string[], opt: (opt ?? []) as readonly string[] });
}

const S = {
  capture: shape<T.Capture>()(['id', 'label', 'started_ts_ms', 'stopped_ts_ms', 'status', 'timeout_s', 'pinned']),
  captureItem: shape<T.CaptureListItem>()([
    'id', 'label', 'started_ts_ms', 'stopped_ts_ms', 'status', 'timeout_s', 'pinned', 'request_count',
    'findings_count'
  ]),
  status: shape<T.DaemonStatusResponse>()([
    'version', 'pid', 'workspace_id', 'ports', 'started_at', 'upstream_app', 'upstream_postgres',
    'upstream_tls', 'active_capture', 'rolling_buffer_events', 'rolling_buffer_live_bytes',
    'sql_parse_failure_count'
  ]),
  finding: shape<T.Finding>()(
    [
      'id', 'capture_id', 'rule_id', 'class', 'method', 'route', 'sql_fingerprint', 'attribution',
      'summary', 'why', 'fix_direction', 'evidence', 'occurrences', 'first_seen_ts_ms', 'last_seen_ts_ms'
    ],
    ['pack', 'standards']
  ),
  ruleMeta: shape<T.RuleMetaItem>()(['id', 'class', 'pack', 'standards', 'default_enabled']),
  page: shape<T.RequestsPage>()(['items', 'next_cursor', 'background_queries_count']),
  listItem: shape<T.RequestListItem>()([
    'id', 'capture_id', 'method', 'path', 'normalized_route', 'endpoint', 'status', 'start_ts_ms',
    'end_ts_ms', 'duration_ms', 'db_total_ms', 'query_count', 'rows_read', 'rows_written',
    'findings_count', 'highest_severity', 'attribution_mix', 'twin_role', 'is_noise', 'settled'
  ]),
  mix: shape<T.AttributionMix>()(['exact', 'likely', 'ambiguous']),
  detail: shape<T.UiRequestDetail>()(['request', 'aggregates', 'twin', 'attribution_mix', 'queries']),
  http: shape<T.HttpEvent>()([
    'id', 'capture_id', 'method', 'path', 'normalized_route', 'endpoint', 'query_string', 'status',
    'start_ts_ms', 'end_ts_ms', 'duration_ms', 'request_headers', 'response_headers', 'request_body',
    'response_body', 'request_meta', 'response_meta', 'traceparent'
  ]),
  meta: shape<T.IngestMeta>()([
    'json_key_paths', 'field_sizes', 'body_bytes', 'scan_truncated', 'redaction_report',
    'params_hmac', 'sql_facts', 'sqlcommenter'
  ]),
  sqlFacts: shape<T.SqlFacts>()([
    'kind', 'tables', 'write_tables', 'has_where', 'has_limit', 'has_ctes', 'insert_columns',
    'ddl_kind', 'where_columns'
  ]),
  hit: shape<T.RedactionHit>()(['target', 'location', 'pattern']),
  aggregates: shape<T.RequestAggregates>()([
    'http_total_ms', 'db_total_ms', 'query_count', 'rows_read', 'rows_written', 'final_tx_state'
  ]),
  query: shape<T.EnrichedQueryEvent>()(
    [
      'id', 'capture_id', 'connection_id', 'request_id', 'attribution', 'sql_normalized',
      'sql_fingerprint', 'param_count', 'param_types', 'params_redacted', 'command_tag',
      'rows_affected', 'tx_state', 'error_message', 'parse_failed', 'start_ts_ms', 'end_ts_ms',
      'duration_ms', 'traceparent', 'meta'
    ],
    ['candidates']
  ),
  candidate: shape<T.AttributionCandidate>()(['request_id', 'normalized_route', 'overlap_ms']),
  map: shape<T.WorkspaceMap>()(['endpoints', 'background', 'tables', 'findings', 'edges']),
  mapEndpoint: shape<T.EndpointMapNode>()([
    'endpoint', 'method', 'route', 'request_count', 'total_sql', 'finding_count', 'highest_severity', 'avg_db_ms'
  ]),
  mapBackground: shape<T.BackgroundMapNode>()(['query_count', 'tables', 'finding_count']),
  mapTable: shape<T.TableMapNode>()(['table', 'query_count', 'rows_read', 'rows_written', 'finding_count']),
  mapFinding: shape<T.MapFindingNode>()([
    'id', 'rule_id', 'class', 'endpoint', 'sql_fingerprint', 'summary', 'occurrences', 'attribution'
  ]),
  mapEdge: shape<T.MapEdge>()(['from', 'to', 'kind'], ['sql_count', 'attribution_mix']),
  edgeMix: shape<T.EdgeAttributionMix>()(['exact', 'likely', 'ambiguous', 'background']),
  compare: shape<T.CompareOutput>()([
    'status', 'message', 'before', 'after', 'endpoint_overlap_ratio', 'totals', 'only_in_before',
    'only_in_after', 'routes', 'findings_resolved', 'findings_open', 'findings_untested', 'findings_new'
  ]),
  side: shape<T.CaptureCompareSide>()(['capture_id', 'label', 'request_count', 'query_count', 'finding_count']),
  totals: shape<T.CompareTotals>()([
    'before_requests', 'after_requests', 'before_queries', 'after_queries',
    'before_avg_queries_per_req', 'after_avg_queries_per_req', 'delta_avg_queries_per_req',
    'before_p50_ms', 'after_p50_ms', 'delta_p50_ms', 'before_max_ms', 'after_max_ms', 'delta_max_ms',
    'before_p95_db_ms', 'after_p95_db_ms', 'delta_p95_db_ms', 'before_rows_written',
    'after_rows_written', 'delta_rows_written', 'findings_resolved_count', 'findings_open_count',
    'findings_untested_count', 'findings_new_count'
  ]),
  route: shape<T.RouteComparison>()([
    'endpoint', 'method', 'route', 'presence', 'before_requests', 'after_requests', 'before_queries',
    'after_queries', 'before_avg_queries_per_req', 'after_avg_queries_per_req',
    'delta_avg_queries_per_req', 'before_p50_ms', 'after_p50_ms', 'delta_p50_ms', 'before_max_ms',
    'after_max_ms', 'delta_max_ms', 'before_p95_db_ms', 'after_p95_db_ms', 'delta_p95_db_ms',
    'before_rows_written', 'after_rows_written', 'delta_rows_written', 'findings_resolved',
    'findings_open', 'findings_untested', 'findings_new'
  ]),
  diffItem: shape<T.FindingDiffItem>()([
    'rule_id', 'class', 'endpoint', 'route', 'sql_fingerprint', 'summary', 'occurrences'
  ]),
  flow: shape<T.FeatureFlow>()([
    'id', 'title', 'capture_id', 'capture_status', 'steps', 'layout', 'created_ts_ms', 'updated_ts_ms'
  ]),
  flowStep: shape<T.FlowStep>()(
    ['order', 'method', 'normalized_route'],
    ['hit_count', 'start_ts_ms', 'end_ts_ms', 'lanes']
  ),
  flowLane: shape<T.FlowLane>()(['method', 'normalized_route', 'endpoint', 'hit_count', 'request_ids']),
  feOrigin: shape<T.FeOrigin>()([
    'id', 'trace_id', 'capture_id', 'page', 'action', 'element', 'component', 'call_site', 'dom_effect', 'ts_ms'
  ]),
  explainSeqScan: shape<T.ExplainSeqScan>()(['relation', 'estimated_rows', 'total_cost', 'filter']),
  explainResponse: shape<T.ExplainResponse>()([
    'sql', 'total_cost', 'seq_scans', 'has_seq_scan_warning', 'recommendation', 'raw_plan'
  ]),
  catalogEndpoint: shape<T.CatalogEndpoint>()([
    'method', 'route', 'count', 'statuses', 'avg_duration_ms', 'request_keys', 'response_keys'
  ]),
  securityMatrixRow: shape<T.SecurityMatrixRow>()([
    'endpoint', 'sensitive_fields', 'redaction_hits', 'security_findings'
  ]),
  apiCatalog: shape<T.ApiCatalog>()(['total_endpoints', 'endpoints', 'security_matrix'])
} as const;

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
type Obj = { [k: string]: Json };

function load(name: string): Json {
  const url = new URL(`../../../tests/fixtures/live/${name}`, import.meta.url);
  return JSON.parse(readFileSync(fileURLToPath(url), 'utf8')) as Json;
}

function asObj(v: Json | undefined, where: string): Obj {
  if (v === null || v === undefined || typeof v !== 'object' || Array.isArray(v)) {
    throw new Error(`${where}: expected object, got ${JSON.stringify(v)}`);
  }
  return v;
}

function asArr(v: Json | undefined, where: string): Json[] {
  if (!Array.isArray(v)) throw new Error(`${where}: expected array`);
  return v;
}

/** Live keys must be exactly the declared keys: required all present, nothing undeclared. */
function expectShape(v: Json | undefined, s: Shape, where: string): Obj {
  const o = asObj(v, where);
  const live = Object.keys(o).sort();
  const missing = s.req.filter((k) => !(k in o));
  const extra = live.filter((k) => !s.req.includes(k) && !s.opt.includes(k));
  expect({ where, missing, extra }).toEqual({ where, missing: [], extra: [] });
  return o;
}

function each(v: Json | undefined, s: Shape, where: string): Obj[] {
  const arr = asArr(v, where);
  expect(arr.length, `${where} must not be empty in the seed`).toBeGreaterThan(0);
  return arr.map((x, i) => expectShape(x, s, `${where}[${i}]`));
}

describe('07a contract vs live daemon JSON (ui_seed)', () => {
  it('status and captures', () => {
    const st = expectShape(load('status.json'), S.status, 'status');
    expect(st.active_capture).toBeNull();
    each(load('captures.json'), S.captureItem, 'captures');
  });

  it('findings (per capture)', () => {
    each(load('findings_before.json'), S.finding, 'findings_before');
  });

  it('finding accepts optional pack and standards metadata', () => {
    const sample = asArr(load('findings_before.json'), 'findings_before')[0];
    const enriched = {
      ...asObj(sample, 'findings_before[0]'),
      pack: 'integrity',
      standards: ['OWASP API3:2023', 'CWE-89']
    };
    expectShape(enriched, S.finding, 'findings_enriched');
    expectShape(
      {
        id: 'mass-write',
        class: 'critical',
        pack: 'integrity',
        standards: ['CWE-89'],
        default_enabled: true
      },
      S.ruleMeta,
      'rule_meta'
    );
  });

  it('requests page and list items', () => {
    for (const f of ['requests_before.json', 'requests_after.json', 'requests_route_products.json']) {
      const page = expectShape(load(f), S.page, f);
      for (const it of each(page.items, S.listItem, `${f}.items`)) {
        expectShape(it.attribution_mix, S.mix, `${f}.attribution_mix`);
      }
    }
  });

  it('request detail with queries, meta, redaction and ambiguous candidates', () => {
    let sawCandidates = false;
    for (const id of ['b_products', 'b_orders', 'b_invoices', 'b_xss']) {
      const f = `request_${id}.json`;
      const d = expectShape(load(f), S.detail, f);
      const req = expectShape(d.request, S.http, `${f}.request`);
      for (const side of ['request_meta', 'response_meta'] as const) {
        const m = expectShape(req[side], S.meta, `${f}.${side}`);
        for (const h of asArr(asObj(m.redaction_report, side).hits, side)) expectShape(h, S.hit, `${f}.hit`);
      }
      expectShape(d.aggregates, S.aggregates, `${f}.aggregates`);
      expectShape(d.attribution_mix, S.mix, `${f}.attribution_mix`);
      for (const q of each(d.queries, S.query, `${f}.queries`)) {
        const m = expectShape(q.meta, S.meta, `${f}.query.meta`);
        if (m.sql_facts !== null) expectShape(m.sql_facts, S.sqlFacts, `${f}.sql_facts`);
        if (q.attribution === 'ambiguous') {
          sawCandidates = true;
          each(q.candidates, S.candidate, `${f}.candidates`);
        } else {
          expect(q.candidates, `${f}: candidates only on ambiguous`).toBeUndefined();
        }
      }
    }
    expect(sawCandidates).toBe(true);
  });

  it('workspace map (all + per capture)', () => {
    for (const f of ['map.json', 'map_before.json']) {
      const m = expectShape(load(f), S.map, f);
      each(m.endpoints, S.mapEndpoint, `${f}.endpoints`);
      each(m.tables, S.mapTable, `${f}.tables`);
      if (m.background !== null) expectShape(m.background, S.mapBackground, `${f}.background`);
      for (const e of each(m.edges, S.mapEdge, `${f}.edges`)) {
        if (e.attribution_mix !== undefined) expectShape(e.attribution_mix, S.edgeMix, `${f}.edge.mix`);
      }
    }
    each(asObj(load('map_before.json'), 'map').findings, S.mapFinding, 'map_before.findings');
  });

  it('compare output in both directions', () => {
    for (const f of ['compare_before_after.json', 'compare_after_before.json']) {
      const c = expectShape(load(f), S.compare, f);
      expectShape(c.before, S.side, `${f}.before`);
      expectShape(c.after, S.side, `${f}.after`);
      expectShape(c.totals, S.totals, `${f}.totals`);
      for (const r of each(c.routes, S.route, `${f}.routes`)) {
        for (const k of ['findings_resolved', 'findings_open', 'findings_untested', 'findings_new'] as const) {
          for (const x of asArr(r[k], k)) expectShape(x, S.diffItem, `${f}.${k}`);
        }
      }
    }
  });

  it('flows', () => {
    for (const fl of each(load('flows.json'), S.flow, 'flows')) {
      for (const step of each(fl.steps, S.flowStep, 'flows.steps')) {
        each(step.lanes, S.flowLane, 'flows.steps.lanes');
      }
    }
  });

  it('feOrigin matches frozen Vein Bridge contract', () => {
    expectShape(
      {
        id: 'fe_1',
        trace_id: '00000000000000000000000000000002',
        capture_id: 'cap_1',
        page: '/products',
        action: 'click',
        element: 'button#buy',
        component: 'BuyButton',
        call_site: 'src/BuyButton.tsx:18',
        dom_effect: 'added 1 row',
        ts_ms: 1734000000000
      },
      S.feOrigin,
      'fe_origin'
    );
  });

  it('explainResponse and apiCatalog match frozen TKT-VEIN-11 contract', () => {
    const explain = expectShape(
      {
        sql: 'SELECT id FROM products WHERE name = $1',
        total_cost: 245.5,
        seq_scans: [
          {
            relation: 'products',
            estimated_rows: 1500,
            total_cost: 245.5,
            filter: "(name = 'widget'::text)"
          }
        ],
        has_seq_scan_warning: true,
        recommendation: 'Add index on products(name)',
        raw_plan: []
      },
      S.explainResponse,
      'explain_response'
    );
    each(explain.seq_scans, S.explainSeqScan, 'explain_response.seq_scans');

    const catalog = expectShape(
      {
        total_endpoints: 1,
        endpoints: [
          {
            method: 'GET',
            route: '/api/products',
            count: 3,
            statuses: [200],
            avg_duration_ms: 12.5,
            request_keys: [],
            response_keys: ['id', 'name']
          }
        ],
        security_matrix: [
          {
            endpoint: 'GET /api/products',
            sensitive_fields: [],
            redaction_hits: 0,
            security_findings: []
          }
        ]
      },
      S.apiCatalog,
      'api_catalog'
    );
    each(catalog.endpoints, S.catalogEndpoint, 'api_catalog.endpoints');
    each(catalog.security_matrix, S.securityMatrixRow, 'api_catalog.security_matrix');
  });
});
