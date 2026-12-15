import { describe, expect, it } from 'vitest';
import type { Finding, RequestListItem, UiRequestDetail, WorkspaceMap } from '../../api/types';
import { buildFlatRequestSteps, extractStepExpandedData, parseTraceparentTraceId } from './flowDetails';
import { computeColumnLayout } from './flowGraph';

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

function makeDetail(reqId: string, queries: { fp: string; sql: string; ms: number; err?: string }[]): UiRequestDetail {
  return {
    request: {
      id: reqId,
      capture_id: 'cap-1',
      method: 'GET',
      path: '/api/products?q=kopi',
      normalized_route: '/api/products',
      endpoint: 'GET /api/products',
      query_string: 'q=kopi',
      status: 200,
      start_ts_ms: 1000,
      end_ts_ms: 1120,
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
        body_bytes: 0,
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
      param_count: 0,
      param_types: null,
      params_redacted: [],
      command_tag: 'SELECT',
      rows_affected: 1,
      tx_state: 'idle',
      error_message: q.err ?? null,
      parse_failed: false,
      start_ts_ms: 1000 + idx,
      end_ts_ms: 1000 + idx + q.ms,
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
          tables: ['products'],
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

describe('flowDetails', () => {
  it('ungroups requests into chronological single-lane steps', () => {
    const reqs = [
      makeReq({ id: 'r2', method: 'POST', normalized_route: '/api/cart', start_ts_ms: 2000, end_ts_ms: 2040 }),
      makeReq({ id: 'r1', method: 'GET', normalized_route: '/api/products', start_ts_ms: 1000, end_ts_ms: 1090 }),
      makeReq({ id: 'r3', method: 'GET', normalized_route: '/api/products', start_ts_ms: 1000, end_ts_ms: 1050 })
    ];
    const flat = buildFlatRequestSteps(reqs);
    expect(flat).toHaveLength(3);
    expect(flat.map((s) => s.order)).toEqual([1, 2, 3]);
    expect(flat.map((s) => s.lanes?.[0].request_ids[0])).toEqual(['r1', 'r3', 'r2']);
    expect(flat.every((s) => s.hit_count === 1 && s.lanes?.length === 1)).toBe(true);
  });

  it('parses W3C traceparent trace id safely', () => {
    expect(parseTraceparentTraceId('00-0AF7651916CD43DD8448EB211C80319C-b7ad6b7169203331-01')).toBe(
      '0af7651916cd43dd8448eb211c80319c'
    );
    expect(parseTraceparentTraceId('invalid')).toBeNull();
    expect(parseTraceparentTraceId(null)).toBeNull();
  });

  it('extracts per-lane request summaries and aggregates duplicate SQL patterns', () => {
    const step = {
      order: 1,
      method: 'GET',
      normalized_route: '/api/products',
      hit_count: 2,
      lanes: [
        {
          method: 'GET',
          normalized_route: '/api/products',
          endpoint: 'GET /api/products',
          hit_count: 2,
          request_ids: ['r1', 'r2']
        }
      ]
    };
    const details = new Map<string, UiRequestDetail>([
      [
        'r1',
        makeDetail('r1', [
          { fp: 'fp_sel', sql: 'SELECT * FROM reviews WHERE product_id = $1', ms: 12 },
          { fp: 'fp_sel', sql: 'SELECT * FROM reviews WHERE product_id = $1', ms: 18 },
          { fp: 'fp_prod', sql: 'SELECT * FROM products', ms: 5 }
        ])
      ]
    ]);
    const flatById = new Map<string, RequestListItem>([
      ['r2', makeReq({ id: 'r2', status: 500, duration_ms: 44, query_count: 1 })]
    ]);

    const res = extractStepExpandedData(step, details, flatById);
    const laneReqs = res.requestsByLaneKey.get('GET /api/products') ?? [];
    expect(laneReqs).toHaveLength(2);
    expect(laneReqs[0]).toMatchObject({ id: 'r1', status: 200, queryCount: 3 });
    expect(laneReqs[1]).toMatchObject({ id: 'r2', status: 500, durationMs: 44, queryCount: 1 });

    expect(res.sqlPatterns).toHaveLength(2);
    expect(res.sqlPatterns[0]).toMatchObject({
      fingerprint: 'fp_sel',
      count: 2,
      totalMs: 30
    });
  });

  it('increases row spacing in computeColumnLayout when expandedDetails is true', () => {
    const steps = [
      {
        order: 1,
        method: 'GET',
        normalized_route: '/api/products',
        hit_count: 1,
        lanes: [{ method: 'GET', normalized_route: '/api/products', endpoint: 'GET /api/products', hit_count: 1, request_ids: ['r1'] }]
      },
      {
        order: 2,
        method: 'POST',
        normalized_route: '/api/cart',
        hit_count: 1,
        lanes: [{ method: 'POST', normalized_route: '/api/cart', endpoint: 'POST /api/cart', hit_count: 1, request_ids: ['r2'] }]
      }
    ];
    const captureMap: WorkspaceMap = {
      endpoints: [],
      background: { query_count: 0, tables: [], finding_count: 0 },
      tables: [],
      findings: [],
      edges: [
        {
          from: 'GET /api/products',
          to: 'table:products',
          kind: 'endpoint_table',
          sql_count: 3,
          attribution_mix: { exact: 3, likely: 0, ambiguous: 0, background: 0 }
        }
      ]
    };
    const findings: Finding[] = [
      {
        id: 'f1',
        capture_id: 'cap-1',
        rule_id: 'n-plus-one',
        class: 'high',
        method: 'GET',
        route: '/api/products',
        sql_fingerprint: 'fp_sel',
        attribution: 'exact',
        summary: 'Repeated SQL queries to the reviews table for each product item.',
        why: '',
        fix_direction: '',
        evidence: {},
        occurrences: 5,
        first_seen_ts_ms: 1000,
        last_seen_ts_ms: 1100
      }
    ];
    const details = new Map<string, UiRequestDetail>([
      [
        'r1',
        makeDetail('r1', [
          { fp: 'fp1', sql: 'SELECT * FROM products', ms: 10 },
          { fp: 'fp2', sql: 'SELECT * FROM reviews WHERE product_id = $1', ms: 20 }
        ])
      ]
    ]);

    const compact = computeColumnLayout(steps, findings, captureMap);
    const expanded = computeColumnLayout(steps, findings, captureMap, [], undefined, {
      expandedDetails: true,
      requestDetails: details
    });

    expect(compact['step-1'].y).toBe(expanded['step-1'].y);
    expect(expanded['step-2'].y).toBeGreaterThan(compact['step-2'].y);
  });
});
