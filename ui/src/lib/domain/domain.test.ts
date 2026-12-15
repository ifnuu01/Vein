import { describe, expect, it, vi } from 'vitest';
import { ApiError, apiClient } from '../api/client';
import type { EnrichedQueryEvent, RouteComparison } from '../api/types';
import type { CanvasNode } from '../canvas/types';
import { formatAttributionLabel, formatAttributionMixSummary, formatCandidateOverlap } from './attribution';
import { deriveRouteVerdict, resolveComparePair } from './compare';
import { isExplainableSelectSql, resolvePatternExplainSql } from './explain';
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
    expect(label).toBe('ambiguous · 2 candidates');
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

  it('detects explainable SELECT SQL patterns and rejects non-SELECT statements', () => {
    expect(isExplainableSelectSql('  select id, name from products where id = $1  ')).toBe(
      'select id, name from products where id = $1'
    );
    expect(isExplainableSelectSql('INSERT INTO orders (id) VALUES ($1)')).toBeNull();
    expect(isExplainableSelectSql('UPDATE products SET price = $1')).toBeNull();
    expect(isExplainableSelectSql('DELETE FROM products')).toBeNull();
    expect(isExplainableSelectSql('SELECTION')).toBeNull();

    const patternNode: CanvasNode = {
      id: 'trace:pattern:1',
      type: 'veinNode',
      position: { x: 0, y: 0 },
      data: {
        kind: 'pattern',
        label: 'SELECT id FROM products WHERE id = $1',
        subtitle: '1x · 3 ms',
        dimmed: false,
        selected: true,
        highlighted: true
      }
    };
    const tableNode: CanvasNode = {
      ...patternNode,
      id: 'trace:table:products',
      data: { ...patternNode.data, kind: 'table', label: 'products' }
    };
    const query = {
      sql_normalized: 'SELECT id, name FROM products WHERE id = $1',
      sql_fingerprint: 'SELECT id, name FROM products WHERE id = $1'
    } as EnrichedQueryEvent;

    expect(resolvePatternExplainSql(patternNode, query)).toBe(
      'SELECT id, name FROM products WHERE id = $1'
    );
    expect(resolvePatternExplainSql(patternNode, null)).toBe('SELECT id FROM products WHERE id = $1');
    expect(resolvePatternExplainSql(tableNode, null)).toBeNull();
  });

  it('calls explainSql and getCatalog with expected endpoints', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            sql: 'SELECT 1',
            total_cost: 0.01,
            seq_scans: [],
            has_seq_scan_warning: false,
            recommendation: null,
            raw_plan: []
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            total_endpoints: 0,
            endpoints: [],
            security_matrix: []
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      );

    try {
      const explain = await apiClient.explainSql('SELECT 1');
      expect(explain.has_seq_scan_warning).toBe(false);
      expect(fetchSpy).toHaveBeenNthCalledWith(
        1,
        '/api/explain',
        expect.objectContaining({
          method: 'POST',
          body: JSON.stringify({ sql: 'SELECT 1' })
        })
      );

      const catalog = await apiClient.getCatalog('cap_1');
      expect(catalog.total_endpoints).toBe(0);
      expect(fetchSpy).toHaveBeenNthCalledWith(
        2,
        '/api/catalog?format=json&capture_id=cap_1',
        expect.anything()
      );
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('calls getReportHtml and getExportOtlp with expected endpoints and propagates ApiError', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response('<!doctype html><html><body>Vein Report</body></html>', {
          status: 200,
          headers: { 'Content-Type': 'text/html' }
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ resourceSpans: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' }
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ error: 'Capture not found' }), {
          status: 404,
          headers: { 'Content-Type': 'application/json' }
        })
      );

    try {
      const html = await apiClient.getReportHtml('cap_1', 'cap_2');
      expect(html).toContain('Vein Report');
      expect(fetchSpy).toHaveBeenNthCalledWith(
        1,
        '/api/report?capture=cap_1&format=html&vs=cap_2',
        expect.objectContaining({ credentials: 'same-origin' })
      );

      const otlp = await apiClient.getExportOtlp('cap_1');
      expect(JSON.parse(otlp)).toEqual({ resourceSpans: [] });
      expect(fetchSpy).toHaveBeenNthCalledWith(
        2,
        '/api/export/otlp?capture_id=cap_1',
        expect.objectContaining({ credentials: 'same-origin' })
      );

      await expect(apiClient.getExportOtlp('missing')).rejects.toMatchObject({
        name: 'Error',
        status: 404,
        code: 'http_404',
        message: 'Capture not found'
      } satisfies Partial<ApiError>);
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
