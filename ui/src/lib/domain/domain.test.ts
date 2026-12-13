import { describe, expect, it } from 'vitest';
import type { RouteComparison } from '../api/types';
import { formatAttributionLabel, formatAttributionMixSummary, formatCandidateOverlap } from './attribution';
import { deriveRouteVerdict, resolveComparePair } from './compare';
import { formatEndpoint, methodColor, severityMeta, severityRank } from './severity';
import { parseTraceparentTraceId } from './traceparent';

function mkRouteRow(overrides: Partial<RouteComparison>): RouteComparison {
  return {
    endpoint: 'GET /api/orders',
    method: 'GET',
    route: '/api/orders',
    presence: 'both',
    before_requests: 1,
    after_requests: 1,
    before_queries: 1,
    after_queries: 1,
    before_avg_queries_per_req: 1,
    after_avg_queries_per_req: 1,
    delta_avg_queries_per_req: 0,
    before_p50_ms: 10,
    after_p50_ms: 10,
    delta_p50_ms: 0,
    before_max_ms: 10,
    after_max_ms: 10,
    delta_max_ms: 0,
    before_p95_db_ms: 5,
    after_p95_db_ms: 5,
    delta_p95_db_ms: 0,
    before_rows_written: 0,
    after_rows_written: 0,
    delta_rows_written: 0,
    findings_resolved: [],
    findings_open: [],
    findings_untested: [],
    findings_new: [],
    ...overrides
  };
}

describe('domain mappers', () => {
  it('enforces U5 neutral Perf vs Critical/High colors and ranks correctly', () => {
    expect(severityMeta('critical').color).toBe('#EF4444');
    expect(severityMeta('high').color).toBe('#F59E0B');
    expect(severityMeta('performance').color).toBe('var(--muted-foreground)');
    expect(severityRank('critical')).toBeLessThan(severityRank('high'));
    expect(severityRank('high')).toBeLessThan(severityRank('performance'));
    expect(methodColor('PUT')).toBe('#3B82F6');
    expect(formatEndpoint('post', '/api/orders')).toBe('POST /api/orders');
  });

  it('formats ambiguous attribution without percentage (K4)', () => {
    const label = formatAttributionLabel('ambiguous', [
      { request_id: 'r1', normalized_route: '/api/invoices', overlap_ms: 24 },
      { request_id: 'r2', normalized_route: '/api/me', overlap_ms: 9 }
    ]);
    expect(label).toBe('ambiguous · 2 kandidat');
    expect(label).not.toContain('%');
    expect(
      formatCandidateOverlap({ request_id: 'r1', normalized_route: '/api/invoices', overlap_ms: 24 })
    ).toBe('/api/invoices (24 ms)');
    expect(formatAttributionMixSummary({ exact: 1, likely: 2, ambiguous: 3 })).toBe(
      'exact 1 · likely 2 · ambiguous 3'
    );
  });

  it('never marks BeforeOnly routes as Resolved and enforces anti-self-compare', () => {
    const beforeOnly = mkRouteRow({
      presence: 'before_only',
      findings_untested: [
        {
          rule_id: 'tenant-filter-missing',
          class: 'high',
          endpoint: 'GET /api/orders',
          route: '/api/orders',
          sql_fingerprint: 'SELECT 1',
          summary: 'Missing tenant filter',
          occurrences: 1
        }
      ]
    });
    expect(deriveRouteVerdict(beforeOnly).kind).toBe('not_tested_in_after');
    expect(deriveRouteVerdict(beforeOnly).label).toBe('Not tested in After');

    expect(resolveComparePair('cap_a', 'cap_b', 'before', 'cap_b')).toEqual({
      before: 'cap_b',
      after: 'cap_a'
    });
    expect(resolveComparePair('cap_a', 'cap_b', 'after', 'cap_a')).toEqual({
      before: 'cap_b',
      after: 'cap_a'
    });
  });

  it('parses valid W3C traceparent headers and rejects malformed ones', () => {
    expect(parseTraceparentTraceId('00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01')).toBe(
      '4bf92f3577b34da6a3ce929d0e0e4736'
    );
    expect(parseTraceparentTraceId('  00-ABCDEF1234567890ABCDEF1234567890-00F067AA0BA902B7-00  ')).toBe(
      'abcdef1234567890abcdef1234567890'
    );
    expect(parseTraceparentTraceId(null)).toBeNull();
    expect(parseTraceparentTraceId('00-00000000000000000000000000000000-00f067aa0ba902b7-01')).toBeNull();
    expect(parseTraceparentTraceId('ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01')).toBeNull();
    expect(parseTraceparentTraceId('invalid')).toBeNull();
  });
});
