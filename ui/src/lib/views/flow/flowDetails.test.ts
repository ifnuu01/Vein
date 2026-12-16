import { describe, expect, it } from 'vitest';
import type { Finding, RequestListItem, UiRequestDetail, WorkspaceMap } from '../../api/types';
import {
  buildFlatRequestSteps,
  collectExpandableTableIds,
  parseTraceparentTraceId,
  toggleAllStringSet
} from './flowDetails';
import { buildFlowGraph, computeColumnLayout } from './flowGraph';
import { resolveFlowSelection } from './flowTypes';

function makeReq(overrides: Partial<RequestListItem> = {}): RequestListItem {
  return {
    id: 'req-1',
    capture_id: 'cap-1',
    method: 'GET',
    path: '/api/products?q=kopi',
    normalized_route: '/api/products',
    endpoint: 'GET /api/products',
    status: 200,
    start_ts_ms: 1000,
    end_ts_ms: 1120,
    duration_ms: 120,
    db_total_ms: 85,
    query_count: 4,
    rows_read: 10,
    rows_written: 0,
    findings_count: 1,
    highest_severity: 'high',
    attribution_mix: { exact: 4, likely: 0, ambiguous: 0 },
    twin_role: null,
    is_noise: false,
    settled: true,
    traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01',
    ...overrides
  };
}

function makeDetail(
  reqId: string,
  route: string,
  queries: { fp: string; sql: string; ms: number; table?: string }[],
  startTsMs = 1000,
  path = route
): UiRequestDetail {
  return {
    request: {
      id: reqId,
      capture_id: 'cap-1',
      method: 'GET',
      path,
      normalized_route: route,
      endpoint: `GET ${route}`,
      query_string: null,
      status: 200,
      start_ts_ms: startTsMs,
      end_ts_ms: startTsMs + 120,
      duration_ms: 120,
      request_headers: [],
      response_headers: [],
      request_body: null,
      response_body: null,
      request_meta: {
        json_key_paths: [],
        field_sizes: [],
        body_bytes: 0,
        scan_truncated: false,
        redaction_report: { hits: [] },
        params_hmac: null,
        sql_facts: null,
        sqlcommenter: null
      },
      response_meta: {
        json_key_paths: [],
        field_sizes: [],
        body_bytes: 512,
        scan_truncated: false,
        redaction_report: { hits: [] },
        params_hmac: null,
        sql_facts: null,
        sqlcommenter: null
      },
      traceparent: null
    },
    aggregates: {
      http_total_ms: 120,
      db_total_ms: queries.reduce((s, q) => s + q.ms, 0),
      query_count: queries.length,
      rows_read: 5,
      rows_written: 0,
      final_tx_state: 'idle'
    },
    twin: null,
    attribution_mix: { exact: queries.length, likely: 0, ambiguous: 0 },
    queries: queries.map((q, idx) => ({
      id: `${reqId}-q-${idx}`,
      capture_id: 'cap-1',
      connection_id: 'conn-1',
      request_id: reqId,
      attribution: 'exact',
      sql_normalized: q.sql,
      sql_fingerprint: q.fp,
      param_count: 1,
      param_types: null,
      params_redacted: ['42'],
      command_tag: 'SELECT',
      rows_affected: 1,
      tx_state: 'idle',
      error_message: null,
      parse_failed: false,
      start_ts_ms: startTsMs + idx,
      end_ts_ms: startTsMs + idx + q.ms,
      duration_ms: q.ms,
      traceparent: null,
      meta: {
        json_key_paths: [],
        field_sizes: [],
        body_bytes: 0,
        scan_truncated: false,
        redaction_report: { hits: [] },
        params_hmac: null,
        sql_facts: {
          kind: 'SELECT',
          tables: [q.table ?? 'products'],
          write_tables: [],
          has_where: true,
          has_limit: false,
          has_ctes: false,
          insert_columns: [],
          ddl_kind: null,
          where_columns: ['id']
        },
        sqlcommenter: null
      }
    }))
  };
}

describe('flowDetails, multi-run breakout, and clean layout preservation', () => {
  it('ungroups requests into chronological single-lane steps and parses traceparent', () => {
    const reqs = [
      makeReq({ id: 'r2', method: 'POST', normalized_route: '/api/cart', start_ts_ms: 2000, end_ts_ms: 2040 }),
      makeReq({ id: 'r1', method: 'GET', normalized_route: '/api/products', start_ts_ms: 1000, end_ts_ms: 1090 }),
      makeReq({ id: 'r3', method: 'GET', normalized_route: '/api/products', start_ts_ms: 1000, end_ts_ms: 1050 })
    ];
    const flat = buildFlatRequestSteps(reqs);
    expect(flat).toHaveLength(3);
    expect(flat.map((s) => s.order)).toEqual([1, 2, 3]);
    expect(flat.map((s) => s.lanes?.[0].request_ids[0])).toEqual(['r1', 'r3', 'r2']);
    expect(parseTraceparentTraceId('00-0AF7651916CD43DD8448EB211C80319C-b7ad6b7169203331-01')).toBe(
      '0af7651916cd43dd8448eb211c80319c'
    );
  });

  it('breaks out repeated hits (x2) into separate chronological runs and aligns findings to tables', () => {
    const steps = [
      {
        order: 1,
        method: 'GET',
        normalized_route: '/',
        hit_count: 4,
        lanes: [
          { method: 'GET', normalized_route: '/', endpoint: 'GET /', hit_count: 2, request_ids: ['p1', 'p2'] },
          {
            method: 'GET',
            normalized_route: '/api/products',
            endpoint: 'GET /api/products',
            hit_count: 2,
            request_ids: ['a1', 'a2']
          }
        ]
      },
      {
        order: 2,
        method: 'POST',
        normalized_route: '/api/cart',
        hit_count: 1,
        lanes: [{ method: 'POST', normalized_route: '/api/cart', endpoint: 'POST /api/cart', hit_count: 1, request_ids: ['c1'] }]
      }
    ];
    const captureMap: WorkspaceMap = {
      endpoints: [],
      background: { query_count: 0, tables: [], finding_count: 0 },
      tables: [],
      findings: [],
      edges: []
    };
    // f_prod (high) belongs to table #1 (products), f_crit (critical) belongs to table #0 (reviews) -> reviews has more SQL so sits first
    const findings: Finding[] = [
      {
        id: 'f_prod',
        capture_id: 'cap-1',
        rule_id: 'high-products-rule',
        class: 'high',
        method: 'GET',
        route: '/api/products',
        sql_fingerprint: 'fp_prod',
        attribution: 'exact',
        summary: 'Products issue.',
        why: '',
        fix_direction: '',
        evidence: {},
        occurrences: 1,
        first_seen_ts_ms: 1000,
        last_seen_ts_ms: 1100
      },
      {
        id: 'f_rev',
        capture_id: 'cap-1',
        rule_id: 'n-plus-one',
        class: 'performance',
        method: 'GET',
        route: '/api/products',
        sql_fingerprint: 'fp_rev',
        attribution: 'exact',
        summary: 'Reviews issue.',
        why: '',
        fix_direction: '',
        evidence: {},
        occurrences: 2,
        first_seen_ts_ms: 1000,
        last_seen_ts_ms: 1100
      }
    ];
    const details = new Map<string, UiRequestDetail>([
      ['p1', makeDetail('p1', '/', [], 1000)],
      [
        'a1',
        makeDetail(
          'a1',
          '/api/products',
          [
            { fp: 'fp_rev', sql: 'SELECT * FROM reviews WHERE product_id = $1', ms: 12, table: 'reviews' },
            { fp: 'fp_rev', sql: 'SELECT * FROM reviews WHERE product_id = $1', ms: 18, table: 'reviews' },
            { fp: 'fp_prod', sql: 'SELECT * FROM products', ms: 5, table: 'products' }
          ],
          1100,
          '/api/products?q=espresso'
        )
      ],
      ['p2', makeDetail('p2', '/', [], 2000)],
      [
        'a2',
        makeDetail(
          'a2',
          '/api/products',
          [{ fp: 'fp_prod', sql: 'SELECT * FROM products', ms: 4, table: 'products' }],
          2100
        )
      ]
    ]);

    const compactLayout = computeColumnLayout(steps, findings, captureMap);
    const expandedWithRuns = buildFlowGraph({
      steps,
      findings,
      captureMap,
      layoutNodes: {
        'step-1:lane:1:table:reviews': { x: 960, y: 310 }
      },
      collapseClean: false,
      selectedNodeId: null,
      playStepKey: null,
      isManual: false,
      interactive: true,
      expandedStepKeys: new Set(['step-1']),
      expandedSubIds: new Set(['step-1:lane:1:table:reviews', 'step-1:lane:1:pattern:reviews:0']),
      requestDetails: details
    });

    // All 4 chronological runs exist: p1 (lane:0), a1 (lane:1), p2 (lane:2), a2 (lane:3)
    const nodeIds = new Set(expandedWithRuns.nodes.map((n) => n.id));
    expect(nodeIds.has('step-1:lane:0')).toBe(true);
    expect(nodeIds.has('step-1:lane:1')).toBe(true);
    expect(nodeIds.has('step-1:lane:2')).toBe(true);
    expect(nodeIds.has('step-1:lane:3')).toBe(true);

    const run1Endpoint = expandedWithRuns.nodes.find((n) => n.id === 'step-1:lane:1');
    if (run1Endpoint?.type === 'veinNode') {
      expect(run1Endpoint.data.subtitle).toContain('#1');
      expect(run1Endpoint.data.route).toBe('/api/products?q=espresso');
    }

    // Dragged table stays at exact position and its expanded pattern anchors relative to it (x + 220)
    const draggedTbl = expandedWithRuns.nodes.find((n) => n.id === 'step-1:lane:1:table:reviews');
    const anchoredPat = expandedWithRuns.nodes.find((n) => n.id === 'step-1:lane:1:pattern:reviews:0');
    expect(draggedTbl?.position).toEqual({ x: 960, y: 310 });
    expect(anchoredPat?.position.x).toBe(1180);

    // Table #0 is reviews -> its finding (f_rev) sits ABOVE Table #1 (products -> f_prod) so lines never cross!
    const fRevNode = expandedWithRuns.nodes.find((n) => n.id === 'step-1:lane:1:finding:f_rev');
    const fProdNode = expandedWithRuns.nodes.find((n) => n.id === 'step-1:lane:1:finding:f_prod');
    expect(fRevNode!.position.y).toBeLessThan(fProdNode!.position.y);

    const expandable = collectExpandableTableIds(expandedWithRuns.nodes);
    expect(expandable).toContain('step-1:lane:1:table:reviews');
    const collapsedSql = toggleAllStringSet(
      new Set(['step-1:lane:1:table:reviews', 'step-1:lane:1:pattern:reviews:0']),
      expandable,
      false
    );
    expect(collapsedSql.size).toBe(0);

    const step2Expanded = expandedWithRuns.nodes.find((n) => n.id === 'step-2');
    expect(step2Expanded!.position.y).toBeGreaterThan(compactLayout['step-2'].y);

    expect(resolveFlowSelection('step-1:lane:3', steps)).toMatchObject({ order: 1, kind: 'step' });
  });
});
