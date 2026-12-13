import { describe, expect, it } from 'vitest';
import type { Finding, RequestListItem } from '../../api/types';
import { buildSideCompareModel, filterSideCards } from './sideCompare';

function mkReq(overrides: Partial<RequestListItem>): RequestListItem {
  return {
    id: 'req_1',
    capture_id: 'cap_a',
    method: 'GET',
    path: '/api/products',
    normalized_route: '/api/products',
    endpoint: 'GET /api/products',
    status: 200,
    start_ts_ms: 1000,
    end_ts_ms: 1020,
    duration_ms: 20,
    db_total_ms: 10,
    query_count: 1,
    rows_read: 5,
    rows_written: 0,
    attribution_mix: { exact: 1, likely: 0, ambiguous: 0 },
    findings_count: 0,
    highest_severity: null,
    twin_role: null,
    is_noise: false,
    settled: true,
    ...overrides
  };
}

function mkFinding(overrides: Partial<Finding>): Finding {
  return {
    id: 'f_1',
    capture_id: 'cap_a',
    rule_id: 'slow-db',
    class: 'performance',
    method: 'GET',
    route: '/api/reports/export',
    sql_fingerprint: 'fp1',
    summary: 'Slow SQL query',
    why: 'Missing index',
    fix_direction: 'Add index',
    attribution: 'exact',
    evidence: {},
    occurrences: 1,
    first_seen_ts_ms: 1000,
    last_seen_ts_ms: 1350,
    ...overrides
  };
}

describe('buildSideCompareModel (side-by-side workflow compare)', () => {
  it('groups endpoints chronologically per side and computes workflow deltas without broken statuses', () => {
    const beforeRequests = [
      mkReq({ id: 'b1', capture_id: 'cap_b', endpoint: 'GET /api/products', normalized_route: '/api/products', start_ts_ms: 100, duration_ms: 120, query_count: 7 }),
      mkReq({ id: 'b2', capture_id: 'cap_b', endpoint: 'GET /api/reports/export', normalized_route: '/api/reports/export', start_ts_ms: 500, duration_ms: 350, query_count: 1 })
    ];
    const afterRequests = [
      mkReq({ id: 'a1', capture_id: 'cap_a', endpoint: 'GET /api/products', normalized_route: '/api/products', start_ts_ms: 200, duration_ms: 18, query_count: 1 }),
      mkReq({ id: 'a2', capture_id: 'cap_a', method: 'DELETE', endpoint: 'DELETE /api/cart', normalized_route: '/api/cart', start_ts_ms: 600, status: 204, duration_ms: 14, query_count: 1 })
    ];

    const model = buildSideCompareModel({
      beforeRequests,
      afterRequests,
      beforeFindings: [mkFinding({ id: 'fb1', capture_id: 'cap_b' })],
      afterFindings: [
        mkFinding({
          id: 'fa1',
          capture_id: 'cap_a',
          rule_id: 'mass-write',
          class: 'critical',
          method: 'DELETE',
          route: '/api/cart'
        })
      ],
      compareData: null
    });

    expect(model.beforeCards.map((c) => c.endpoint)).toEqual([
      'GET /api/products',
      'GET /api/reports/export'
    ]);
    expect(model.afterCards.map((c) => c.endpoint)).toEqual([
      'GET /api/products',
      'DELETE /api/cart'
    ]);

    expect(model.beforeCards[1].presence).toBe('only_here');
    expect(model.afterCards[1].presence).toBe('only_here');

    const afterProducts = model.afterCards[0];
    expect(afterProducts.presence).toBe('shared');
    expect(afterProducts.deltaSql).toBe(-6);
    expect(afterProducts.deltaDurationMs).toBe(-102);

    expect(model.totals.totalSql).toEqual({ before: 8, after: 2, delta: -6 });
    expect(model.totals.totalReqMs).toEqual({ before: 470, after: 32, delta: -438 });
    expect(model.totals.endpoints).toEqual({
      before: 2,
      after: 2,
      shared: 1,
      onlyBefore: 1,
      onlyAfter: 1
    });

    expect(filterSideCards(model.beforeCards, 'changed_shape')).toHaveLength(1);
    expect(filterSideCards(model.afterCards, 'shared')).toHaveLength(1);
    expect(filterSideCards(model.afterCards, 'with_findings')).toHaveLength(1);
  });
});
