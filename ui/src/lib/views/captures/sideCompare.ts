import type {
  CompareOutput,
  Finding,
  RequestListItem,
  RouteComparison,
  RuleClass
} from '../../api/types';
import { formatEndpoint, severityRank } from '../../domain/severity';

export type SideCompareFilter = 'all' | 'shared' | 'changed_shape' | 'with_findings';

export interface SideEndpointCard {
  endpoint: string;
  method: string;
  route: string;
  requestCount: number;
  firstRequestId: string | null;
  firstStartTsMs: number;
  statuses: number[];
  totalDurationMs: number;
  avgDurationMs: number;
  maxDurationMs: number;
  totalSql: number;
  avgSql: number;
  p95DbMs: number;
  findings: Finding[];
  highestSeverity: RuleClass | null;
  presence: 'shared' | 'only_here';
  deltaSql?: number;
  deltaAvgSql?: number;
  deltaDurationMs?: number;
  deltaDbMs?: number;
  deltaFindings?: number;
}

export interface MetricDelta {
  before: number;
  after: number;
  delta: number;
}

export interface SideCompareTotals {
  requests: MetricDelta;
  endpoints: { before: number; after: number; shared: number; onlyBefore: number; onlyAfter: number };
  totalSql: MetricDelta;
  avgSqlPerReq: MetricDelta;
  p95DbMs: MetricDelta;
  totalReqMs: MetricDelta;
  findings: MetricDelta & {
    beforeByClass: Record<RuleClass, number>;
    afterByClass: Record<RuleClass, number>;
  };
}

export interface SideCompareModel {
  beforeCards: SideEndpointCard[];
  afterCards: SideEndpointCard[];
  totals: SideCompareTotals;
  maxSql: number;
  maxMs: number;
}

function highestSev(items: readonly Finding[]): RuleClass | null {
  let best: RuleClass | null = null;
  for (const item of items) {
    if (severityRank(item.class) < severityRank(best)) best = item.class;
  }
  return best;
}

function countByClass(items: readonly Finding[]): Record<RuleClass, number> {
  const counts: Record<RuleClass, number> = { critical: 0, high: 0, performance: 0 };
  for (const f of items) counts[f.class] += 1;
  return counts;
}

function buildCardsFromRequests(
  side: 'before' | 'after',
  requests: readonly RequestListItem[],
  findings: readonly Finding[],
  routeByEndpoint: ReadonlyMap<string, RouteComparison>
): SideEndpointCard[] {
  const grouped = new Map<
    string,
    {
      endpoint: string;
      method: string;
      route: string;
      firstRequestId: string;
      firstStartTsMs: number;
      statuses: Set<number>;
      requestCount: number;
      totalDurationMs: number;
      maxDurationMs: number;
      totalSql: number;
    }
  >();

  const sorted = [...requests].sort(
    (a, b) => a.start_ts_ms - b.start_ts_ms || (a.id < b.id ? -1 : 1)
  );

  for (const req of sorted) {
    const endpoint = req.endpoint || formatEndpoint(req.method, req.normalized_route);
    const existing = grouped.get(endpoint);
    if (existing) {
      existing.requestCount += 1;
      existing.totalDurationMs += req.duration_ms;
      existing.maxDurationMs = Math.max(existing.maxDurationMs, req.duration_ms);
      existing.totalSql += req.query_count;
      existing.statuses.add(req.status);
    } else {
      grouped.set(endpoint, {
        endpoint,
        method: req.method,
        route: req.normalized_route,
        firstRequestId: req.id,
        firstStartTsMs: req.start_ts_ms,
        statuses: new Set([req.status]),
        requestCount: 1,
        totalDurationMs: req.duration_ms,
        maxDurationMs: req.duration_ms,
        totalSql: req.query_count
      });
    }
  }

  return [...grouped.values()].map((g) => {
    const matchedFindings = findings.filter(
      (f) => f.method.toUpperCase() === g.method.toUpperCase() && f.route === g.route
    );
    const cmpRow = routeByEndpoint.get(g.endpoint);
    const avgDurationMs = Math.round(g.totalDurationMs / Math.max(1, g.requestCount));
    const p95DbMs = cmpRow
      ? side === 'before'
        ? cmpRow.before_p95_db_ms
        : cmpRow.after_p95_db_ms
      : g.maxDurationMs;

    return {
      endpoint: g.endpoint,
      method: g.method,
      route: g.route,
      requestCount: g.requestCount,
      firstRequestId: g.firstRequestId,
      firstStartTsMs: g.firstStartTsMs,
      statuses: [...g.statuses],
      totalDurationMs: g.totalDurationMs,
      avgDurationMs,
      maxDurationMs: g.maxDurationMs,
      totalSql: g.totalSql,
      avgSql: g.totalSql / Math.max(1, g.requestCount),
      p95DbMs,
      findings: matchedFindings,
      highestSeverity: highestSev(matchedFindings),
      presence: 'only_here'
    };
  });
}

export function buildSideCompareModel(params: {
  beforeRequests: readonly RequestListItem[];
  afterRequests: readonly RequestListItem[];
  beforeFindings: readonly Finding[];
  afterFindings: readonly Finding[];
  compareData: CompareOutput | null;
}): SideCompareModel {
  const routeByEndpoint = new Map<string, RouteComparison>();
  for (const r of params.compareData?.routes ?? []) {
    routeByEndpoint.set(r.endpoint, r);
  }

  const beforeCards = buildCardsFromRequests(
    'before',
    params.beforeRequests,
    params.beforeFindings,
    routeByEndpoint
  );
  const afterCards = buildCardsFromRequests(
    'after',
    params.afterRequests,
    params.afterFindings,
    routeByEndpoint
  );

  const beforeMap = new Map(beforeCards.map((c) => [c.endpoint, c]));
  const afterMap = new Map(afterCards.map((c) => [c.endpoint, c]));

  let shared = 0;
  for (const card of beforeCards) {
    if (afterMap.has(card.endpoint)) {
      card.presence = 'shared';
      shared += 1;
    }
  }

  for (const card of afterCards) {
    const match = beforeMap.get(card.endpoint);
    if (match) {
      card.presence = 'shared';
      card.deltaSql = card.totalSql - match.totalSql;
      card.deltaAvgSql = Number((card.avgSql - match.avgSql).toFixed(1));
      card.deltaDurationMs = card.avgDurationMs - match.avgDurationMs;
      card.deltaDbMs = Number((card.p95DbMs - match.p95DbMs).toFixed(1));
      card.deltaFindings = card.findings.length - match.findings.length;
    }
  }

  const beforeReqs = params.beforeRequests.length;
  const afterReqs = params.afterRequests.length;
  const beforeSql = beforeCards.reduce((s, c) => s + c.totalSql, 0);
  const afterSql = afterCards.reduce((s, c) => s + c.totalSql, 0);
  const beforeReqMs = beforeCards.reduce((s, c) => s + c.totalDurationMs, 0);
  const afterReqMs = afterCards.reduce((s, c) => s + c.totalDurationMs, 0);

  const t = params.compareData?.totals;
  const avgSqlBefore = t ? t.before_avg_queries_per_req : beforeSql / Math.max(1, beforeReqs);
  const avgSqlAfter = t ? t.after_avg_queries_per_req : afterSql / Math.max(1, afterReqs);
  const p95DbBefore = t
    ? t.before_p95_db_ms
    : Math.max(0, ...beforeCards.map((c) => c.p95DbMs));
  const p95DbAfter = t ? t.after_p95_db_ms : Math.max(0, ...afterCards.map((c) => c.p95DbMs));

  const totals: SideCompareTotals = {
    requests: { before: beforeReqs, after: afterReqs, delta: afterReqs - beforeReqs },
    endpoints: {
      before: beforeCards.length,
      after: afterCards.length,
      shared,
      onlyBefore: beforeCards.length - shared,
      onlyAfter: afterCards.length - shared
    },
    totalSql: { before: beforeSql, after: afterSql, delta: afterSql - beforeSql },
    avgSqlPerReq: {
      before: avgSqlBefore,
      after: avgSqlAfter,
      delta: t ? t.delta_avg_queries_per_req : Number((avgSqlAfter - avgSqlBefore).toFixed(1))
    },
    p95DbMs: {
      before: p95DbBefore,
      after: p95DbAfter,
      delta: t ? t.delta_p95_db_ms : p95DbAfter - p95DbBefore
    },
    totalReqMs: { before: beforeReqMs, after: afterReqMs, delta: afterReqMs - beforeReqMs },
    findings: {
      before: params.beforeFindings.length,
      after: params.afterFindings.length,
      delta: params.afterFindings.length - params.beforeFindings.length,
      beforeByClass: countByClass(params.beforeFindings),
      afterByClass: countByClass(params.afterFindings)
    }
  };

  const maxSql = Math.max(
    1,
    ...beforeCards.map((c) => c.totalSql),
    ...afterCards.map((c) => c.totalSql)
  );
  const maxMs = Math.max(
    1,
    ...beforeCards.map((c) => Math.max(c.avgDurationMs, c.p95DbMs)),
    ...afterCards.map((c) => Math.max(c.avgDurationMs, c.p95DbMs))
  );

  return { beforeCards, afterCards, totals, maxSql, maxMs };
}

export interface AlignedDiffRow {
  endpoint: string;
  method: string;
  route: string;
  presence: 'shared' | 'only_before' | 'only_after';
  before: SideEndpointCard | null;
  after: SideEndpointCard | null;
  deltaSql: number | null;
  deltaDurationMs: number | null;
  deltaDbMs: number | null;
  deltaFindings: number | null;
  hasFindings: boolean;
}

export function buildAlignedDiffRows(
  model: SideCompareModel,
  filter: SideCompareFilter
): AlignedDiffRow[] {
  const beforeByEp = new Map(model.beforeCards.map((c) => [c.endpoint, c]));
  const afterByEp = new Map(model.afterCards.map((c) => [c.endpoint, c]));
  const shared: AlignedDiffRow[] = [];
  const onlyBefore: AlignedDiffRow[] = [];
  const onlyAfter: AlignedDiffRow[] = [];

  for (const b of model.beforeCards) {
    const a = afterByEp.get(b.endpoint) ?? null;
    if (a) {
      shared.push({
        endpoint: b.endpoint,
        method: b.method,
        route: b.route,
        presence: 'shared',
        before: b,
        after: a,
        deltaSql: a.totalSql - b.totalSql,
        deltaDurationMs: a.avgDurationMs - b.avgDurationMs,
        deltaDbMs: Number((a.p95DbMs - b.p95DbMs).toFixed(1)),
        deltaFindings: a.findings.length - b.findings.length,
        hasFindings: b.findings.length > 0 || a.findings.length > 0
      });
    } else {
      onlyBefore.push({
        endpoint: b.endpoint,
        method: b.method,
        route: b.route,
        presence: 'only_before',
        before: b,
        after: null,
        deltaSql: null,
        deltaDurationMs: null,
        deltaDbMs: null,
        deltaFindings: null,
        hasFindings: b.findings.length > 0
      });
    }
  }

  for (const a of model.afterCards) {
    if (beforeByEp.has(a.endpoint)) continue;
    onlyAfter.push({
      endpoint: a.endpoint,
      method: a.method,
      route: a.route,
      presence: 'only_after',
      before: null,
      after: a,
      deltaSql: null,
      deltaDurationMs: null,
      deltaDbMs: null,
      deltaFindings: null,
      hasFindings: a.findings.length > 0
    });
  }

  shared.sort(
    (x, y) =>
      Math.abs(y.deltaDurationMs ?? 0) - Math.abs(x.deltaDurationMs ?? 0) ||
      Math.abs(y.deltaSql ?? 0) - Math.abs(x.deltaSql ?? 0) ||
      x.endpoint.localeCompare(y.endpoint)
  );

  let rows: AlignedDiffRow[];
  if (filter === 'shared') {
    rows = shared;
  } else if (filter === 'changed_shape') {
    rows = [...onlyBefore, ...onlyAfter];
  } else if (filter === 'with_findings') {
    rows = [...shared, ...onlyBefore, ...onlyAfter].filter((r) => r.hasFindings);
  } else {
    rows = [...shared, ...onlyBefore, ...onlyAfter];
  }

  return rows;
}

export function filterSideCards(
  cards: readonly SideEndpointCard[],
  filter: SideCompareFilter
): SideEndpointCard[] {
  if (filter === 'shared') return cards.filter((c) => c.presence === 'shared');
  if (filter === 'changed_shape') return cards.filter((c) => c.presence === 'only_here');
  if (filter === 'with_findings') return cards.filter((c) => c.findings.length > 0);
  return [...cards];
}
