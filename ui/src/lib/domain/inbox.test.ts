import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { CompareOutput, Finding } from '../api/types';
import { compareKpis, deriveRouteVerdict } from './compare';
import { countBySeverity, findingToAiMarkdown, groupFindingsByRoute } from './inbox';

function live<T>(name: string): T {
  const url = new URL(`../../../tests/fixtures/live/${name}`, import.meta.url);
  return JSON.parse(readFileSync(fileURLToPath(url), 'utf8')) as T;
}

const findings = live<Finding[]>('findings_before.json');

describe('inbox grouping (K7)', () => {
  it('groups per METHOD route and orders Critical before Perf', () => {
    const groups = groupFindingsByRoute(findings);
    expect(groups[0]?.endpoint).toBe('POST /api/orders');
    expect(groups[0]?.highest).toBe('critical');
    expect(groups.map((g) => g.highest)).toEqual(['critical', 'performance', 'performance']);
    expect(groups.reduce((n, g) => n + g.findings.length, 0)).toBe(findings.length);
  });

  it('within the same severity, more occurrences come first', () => {
    const base = findings[0];
    if (!base) throw new Error('seed lost findings');
    const a = { ...base, id: 'a', class: 'high' as const, route: '/a', occurrences: 2 };
    const b = { ...base, id: 'b', class: 'high' as const, route: '/b', occurrences: 9 };
    expect(groupFindingsByRoute([a, b]).map((g) => g.route)).toEqual(['/b', '/a']);
  });

  it('counts per severity straight from the rows', () => {
    expect(countBySeverity(findings)).toEqual({ critical: 1, high: 0, performance: 2 });
  });

  it('Copy for AI carries rule text verbatim, SQL and evidence, and no percentage', () => {
    const mw = findings.find((f) => f.rule_id === 'mass-write');
    if (!mw) throw new Error('seed lost mass-write');
    const md = findingToAiMarkdown(mw);
    expect(md).toContain('POST /api/orders');
    expect(md).toContain(mw.why);
    expect(md).toContain(mw.fix_direction);
    expect(md).toContain(mw.sql_fingerprint);
    expect(md).toContain('"missing_where": true');
    expect(md).not.toMatch(/\d+%/);
  });
});

describe('compare KPIs and verdicts on live compare output', () => {
  const diff = live<CompareOutput>('compare_before_after.json');

  it('KPI strip uses CompareTotals counts and counts routes as sub-text', () => {
    const k = compareKpis(diff);
    expect(k.resolved).toEqual({ findings: 2, routes: 2 });
    expect(k.regressions).toEqual({ findings: 1, routes: 1 });
    expect(k.untested).toEqual({ findings: 1, routes: 1 });
    expect(k.open).toEqual({ findings: 0, routes: 0 });
    expect(k.p95Db).toEqual({ before: 350, after: 9, delta: -341 });
  });

  it('verdicts: BeforeOnly is Not tested, AfterOnly with new finding is a regression, fixed is Resolved', () => {
    const v = (ep: string): string => {
      const row = diff.routes.find((r) => r.endpoint === ep);
      if (!row) throw new Error(`missing ${ep}`);
      return deriveRouteVerdict(row).label;
    };
    expect(v('GET /api/reports/export')).toBe('Not tested in After');
    expect(v('DELETE /api/cart')).toBe('+1 New regression');
    expect(v('POST /api/orders')).toBe('Resolved (1)');
    expect(v('GET /api/me')).toBe('Clean');
  });

  it('swapping sides never turns a BeforeOnly route into Resolved', () => {
    const swapped = live<CompareOutput>('compare_after_before.json');
    for (const r of swapped.routes) {
      if (r.presence === 'before_only') expect(deriveRouteVerdict(r).kind).not.toBe('resolved');
    }
  });
});
