import type { CompareOutput, RouteComparison } from '../api/types';

export type VerdictKind =
  | 'clean'
  | 'resolved'
  | 'open'
  | 'not_tested_in_after'
  | 'only_in_after'
  | 'regression';

export interface RouteVerdict {
  kind: VerdictKind;
  label: string;
  colorClass: string;
}

/** Classifies a single route strictly from `CompareOutput` counts (no client recomputation). */
export function deriveRouteVerdict(row: RouteComparison): RouteVerdict {
  if (row.presence === 'after_only' && row.findings_new.length === 0) {
    return { kind: 'only_in_after', label: 'Only in After', colorClass: 'text-[#F59E0B]' };
  }
  if (row.findings_new.length > 0) {
    return {
      kind: 'regression',
      label: `+${row.findings_new.length} New regression`,
      colorClass: 'text-[#EF4444]'
    };
  }
  if (row.presence === 'before_only') {
    return {
      kind: 'not_tested_in_after',
      label: 'Not tested in After',
      colorClass: 'text-[var(--muted-foreground)]'
    };
  }
  if (row.findings_open.length > 0) {
    return {
      kind: 'open',
      label: `Open (${row.findings_open.length})`,
      colorClass: 'text-[#F59E0B]'
    };
  }
  if (row.findings_resolved.length > 0) {
    return {
      kind: 'resolved',
      label: `Resolved (${row.findings_resolved.length})`,
      colorClass: 'text-[#10B981]'
    };
  }
  return { kind: 'clean', label: 'Clean', colorClass: 'text-[#10B981]' };
}

/** Anti-self-compare guard (Before !== After): swaps opposite side when user picks duplicate ID. */
export function resolveComparePair(
  currentBefore: string,
  currentAfter: string,
  role: 'before' | 'after',
  chosenId: string
): { before: string; after: string } {
  if (role === 'before') {
    if (chosenId === currentAfter) {
      return { before: chosenId, after: currentBefore };
    }
    return { before: chosenId, after: currentAfter };
  }
  if (chosenId === currentBefore) {
    return { before: currentAfter, after: chosenId };
  }
  return { before: currentBefore, after: chosenId };
}

export function shouldWarnLowOverlap(diff: CompareOutput): boolean {
  return diff.status === 'ok' && diff.endpoint_overlap_ratio < 0.5;
}

export interface KpiCount {
  /** Number of findings (from `CompareTotals.findings_*_count`). */
  findings: number;
  /** Number of routes carrying at least one such finding (counted from `CompareOutput.routes`). */
  routes: number;
}

export interface CompareKpis {
  resolved: KpiCount;
  regressions: KpiCount;
  open: KpiCount;
  untested: KpiCount;
  avgSql: { before: number; after: number; delta: number };
  p95Db: { before: number; after: number; delta: number };
}

/** KPI strip for Captures & Diff (AC#5): finding units, route counts as sub-text, no recomputed metric. */
export function compareKpis(diff: CompareOutput): CompareKpis {
  const routesWith = (pick: (r: RouteComparison) => readonly unknown[]): number =>
    diff.routes.filter((r) => pick(r).length > 0).length;
  const t = diff.totals;
  return {
    resolved: { findings: t.findings_resolved_count, routes: routesWith((r) => r.findings_resolved) },
    regressions: { findings: t.findings_new_count, routes: routesWith((r) => r.findings_new) },
    open: { findings: t.findings_open_count, routes: routesWith((r) => r.findings_open) },
    untested: { findings: t.findings_untested_count, routes: routesWith((r) => r.findings_untested) },
    avgSql: {
      before: t.before_avg_queries_per_req,
      after: t.after_avg_queries_per_req,
      delta: t.delta_avg_queries_per_req
    },
    p95Db: { before: t.before_p95_db_ms, after: t.after_p95_db_ms, delta: t.delta_p95_db_ms }
  };
}
