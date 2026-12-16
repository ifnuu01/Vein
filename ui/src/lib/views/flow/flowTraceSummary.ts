import type {
  Finding,
  FlowStep,
  RequestListItem,
  UiRequestDetail,
  WorkspaceMap
} from '../../api/types';
import type { PatternQueryRun } from '../../canvas/types';
import { severityRank } from '../../domain/severity';
import { stepLanes } from '../../flow/steps';

export const MAX_PATTERNS_PER_TABLE = 6;
export const MAX_EXPANDED_RUNS_PER_STEP = 8;
export const LANE_GAP_Y = 32;
export const TABLE_SLOT_H = 122;
const ENDPOINT_SLOT_H = 100;
const PATTERN_SLOT_H = 72;
const RIGHT_SLOT_H = 122;
const EXPANDED_EXTRA_GAP_Y = 24;
const UNPARSED_TABLE = '(SQL without table)';

export const stepLaneNodeId = (stepKey: string, laneIdx: number): string =>
  `${stepKey}:lane:${laneIdx}`;
export const stepTableNodeId = (prefix: string, table: string): string =>
  `${prefix}:table:${table}`;

export interface ExpandedPatternSummary {
  sqlFingerprint: string;
  sqlNormalized: string;
  count: number;
  totalMs: number;
  hasAmbiguous: boolean;
  runs: PatternQueryRun[];
}

export interface ExpandedTableSummary {
  table: string;
  sqlCount: number;
  totalMs: number;
  hasAmbiguous: boolean;
  hasDetail: boolean;
  patterns: ExpandedPatternSummary[];
}

export interface LaneResponseSummary {
  status: number;
  durationMs: number;
  bodyBytes: number;
  txState: string;
  requestCount: number;
}

export interface LaneTraceSummary {
  laneIndex: number;
  prefix: string;
  method: string;
  normalizedRoute: string;
  requestPath?: string;
  runNumber?: number;
  endpoint: string;
  requestIds: string[];
  hitCount: number;
  totalSql: number;
  durationMs: number;
  hasDetail: boolean;
  tables: ExpandedTableSummary[];
  response: LaneResponseSummary | null;
  findingIds: string[];
}

export interface StepTraceSummary {
  isMultiLane: boolean;
  hasDetail: boolean;
  lanes: LaneTraceSummary[];
}

export function expandedPatternHeight(
  pat: ExpandedPatternSummary,
  isExpanded: boolean
): number {
  if (!isExpanded || pat.runs.length === 0) return PATTERN_SLOT_H;
  const visible = Math.min(pat.runs.length, 5);
  return 112 + visible * 24 + (pat.runs.length > 5 ? 18 : 0) + 18;
}

export function tableExpandedPatternsHeight(
  prefix: string,
  tbl: ExpandedTableSummary,
  expandedSubIds?: ReadonlySet<string>
): number {
  const tId = stepTableNodeId(prefix, tbl.table);
  if (!expandedSubIds?.has(tId) || tbl.patterns.length === 0) return TABLE_SLOT_H;
  let sum = 0;
  tbl.patterns.slice(0, MAX_PATTERNS_PER_TABLE).forEach((pat, idx) => {
    sum += expandedPatternHeight(pat, expandedSubIds.has(`${prefix}:pattern:${tbl.table}:${idx}`));
  });
  return Math.max(TABLE_SLOT_H, sum);
}

export function laneBandHeight(
  lane: LaneTraceSummary,
  expandedSubIds?: ReadonlySet<string>
): number {
  let tablesColH = 0;
  for (const tbl of lane.tables) {
    tablesColH += tableExpandedPatternsHeight(lane.prefix, tbl, expandedSubIds);
  }
  const rightSlots = (lane.response ? 1 : 0) + lane.findingIds.length;
  return Math.max(ENDPOINT_SLOT_H, tablesColH, rightSlots * RIGHT_SLOT_H);
}

export function computeExpandedStepHeight(
  summary: StepTraceSummary,
  expandedSubIds?: ReadonlySet<string>
): number {
  if (summary.lanes.length === 0) return TABLE_SLOT_H + EXPANDED_EXTRA_GAP_Y;
  let total = 0;
  summary.lanes.forEach((lane, idx) => {
    total += laneBandHeight(lane, expandedSubIds);
    if (idx > 0) total += LANE_GAP_Y;
  });
  return total + EXPANDED_EXTRA_GAP_Y;
}

function normalizeEndpointKey(method: string, route: string): string {
  return `${method.trim().toUpperCase()} ${route.trim()}`;
}

function parseEdgeEndpointKey(from: string): string {
  const spaceIdx = from.indexOf(' ');
  if (spaceIdx <= 0) return from.trim();
  return normalizeEndpointKey(from.slice(0, spaceIdx), from.slice(spaceIdx + 1));
}

function fallbackTablesForLane(
  endpointKey: string,
  captureMap: WorkspaceMap | null
): ExpandedTableSummary[] {
  if (!captureMap) return [];
  const byTable = new Map<string, { sqlCount: number; hasAmbiguous: boolean }>();
  for (const edge of captureMap.edges) {
    if (edge.kind !== 'endpoint_table') continue;
    if (parseEdgeEndpointKey(edge.from) !== endpointKey) continue;
    const table = edge.to.replace(/^table:/, '');
    const sqlCount = edge.sql_count ?? 0;
    const hasAmbiguous = (edge.attribution_mix?.ambiguous ?? 0) > 0;
    const prev = byTable.get(table);
    if (prev) {
      prev.sqlCount += sqlCount;
      prev.hasAmbiguous = prev.hasAmbiguous || hasAmbiguous;
    } else {
      byTable.set(table, { sqlCount, hasAmbiguous });
    }
  }
  return Array.from(byTable.entries())
    .map(([table, m]) => ({
      table,
      sqlCount: m.sqlCount,
      totalMs: 0,
      hasAmbiguous: m.hasAmbiguous,
      hasDetail: false,
      patterns: []
    }))
    .sort((a, b) => b.sqlCount - a.sqlCount || a.table.localeCompare(b.table));
}

function summarizeLaneRequests(params: {
  laneIndex: number;
  prefix: string;
  method: string;
  normalizedRoute: string;
  endpoint: string;
  hitCount: number;
  runNumber?: number;
  requestIds: readonly string[];
  details: ReadonlyMap<string, UiRequestDetail>;
  captureMap: WorkspaceMap | null;
  findings: readonly Finding[];
  flatRequestsById?: ReadonlyMap<string, RequestListItem>;
}): LaneTraceSummary {
  const epKey = normalizeEndpointKey(params.method, params.normalizedRoute);
  const loadedDetails: UiRequestDetail[] = [];
  const flatItems: RequestListItem[] = [];
  const seenReq = new Set<string>();

  for (const reqId of params.requestIds) {
    if (!reqId || seenReq.has(reqId)) continue;
    seenReq.add(reqId);
    const detail = params.details.get(reqId);
    if (detail) loadedDetails.push(detail);
    const flat = params.flatRequestsById?.get(reqId);
    if (flat) flatItems.push(flat);
  }

  const tableGroups = new Map<
    string,
    { count: number; totalMs: number; hasAmbiguous: boolean; patterns: Map<string, ExpandedPatternSummary> }
  >();

  for (const detail of loadedDetails) {
    for (const q of detail.queries) {
      const tables = q.meta.sql_facts?.tables ?? [];
      const targets = tables.length > 0 ? tables : [UNPARSED_TABLE];
      const sql = q.sql_normalized.replace(/\s+/g, ' ').trim();
      const fp = q.sql_fingerprint || sql;
      const run: PatternQueryRun = {
        id: q.id,
        durationMs: q.duration_ms,
        rowsAffected: q.rows_affected,
        txState: q.tx_state,
        attribution: q.attribution,
        connectionId: q.connection_id,
        ...(q.params_redacted.length > 0 ? { paramsSummary: q.params_redacted.slice(0, 4).join(', ') } : {}),
        ...(q.error_message ? { errorMessage: q.error_message } : {})
      };

      for (const table of targets) {
        let grp = tableGroups.get(table);
        if (!grp) {
          grp = { count: 0, totalMs: 0, hasAmbiguous: false, patterns: new Map() };
          tableGroups.set(table, grp);
        }
        grp.count += 1;
        grp.totalMs += q.duration_ms;
        if (q.attribution === 'ambiguous') grp.hasAmbiguous = true;

        const prevPat = grp.patterns.get(fp);
        if (prevPat) {
          prevPat.count += 1;
          prevPat.totalMs += q.duration_ms;
          prevPat.hasAmbiguous = prevPat.hasAmbiguous || q.attribution === 'ambiguous';
          prevPat.runs.push(run);
        } else {
          grp.patterns.set(fp, {
            sqlFingerprint: fp,
            sqlNormalized: sql,
            count: 1,
            totalMs: q.duration_ms,
            hasAmbiguous: q.attribution === 'ambiguous',
            runs: [run]
          });
        }
      }
    }
  }

  const tables: ExpandedTableSummary[] =
    tableGroups.size > 0
      ? Array.from(tableGroups.entries())
          .map(([table, grp]) => ({
            table,
            sqlCount: grp.count,
            totalMs: grp.totalMs,
            hasAmbiguous: grp.hasAmbiguous,
            hasDetail: true,
            patterns: Array.from(grp.patterns.values()).sort(
              (a, b) => b.count - a.count || b.totalMs - a.totalMs || a.sqlNormalized.localeCompare(b.sqlNormalized)
            )
          }))
          .sort((a, b) => b.sqlCount - a.sqlCount || a.table.localeCompare(b.table))
      : loadedDetails.length > 0
        ? []
        : fallbackTablesForLane(epKey, params.captureMap);

  let response: LaneResponseSummary | null = null;
  if (loadedDetails.length > 0) {
    let worstStatus = loadedDetails[0].request.status;
    let totalDur = 0;
    let totalBytes = 0;
    let txState = loadedDetails[0].aggregates.final_tx_state;
    for (const d of loadedDetails) {
      if (d.request.status > worstStatus) worstStatus = d.request.status;
      totalDur += d.request.duration_ms;
      totalBytes += d.request.response_meta.body_bytes;
      if (d.aggregates.final_tx_state !== 'idle') txState = d.aggregates.final_tx_state;
    }
    response = {
      status: worstStatus,
      durationMs: Math.round(totalDur / loadedDetails.length),
      bodyBytes: totalBytes,
      txState,
      requestCount: loadedDetails.length
    };
  } else if (flatItems.length > 0) {
    let worstStatus = flatItems[0].status;
    let totalDur = 0;
    for (const r of flatItems) {
      if (r.status > worstStatus) worstStatus = r.status;
      totalDur += r.duration_ms;
    }
    response = {
      status: worstStatus,
      durationMs: Math.round(totalDur / flatItems.length),
      bodyBytes: 0,
      txState: 'idle',
      requestCount: flatItems.length
    };
  }

  const findingIds = params.findings
    .filter((f) => normalizeEndpointKey(f.method, f.route) === epKey)
    .sort((a, b) => severityRank(a.class) - severityRank(b.class) || a.rule_id.localeCompare(b.rule_id))
    .map((f) => f.id);

  const requestPath = loadedDetails[0]?.request.path ?? flatItems[0]?.path;
  return {
    laneIndex: params.laneIndex,
    prefix: params.prefix,
    method: params.method,
    normalizedRoute: params.normalizedRoute,
    ...(requestPath ? { requestPath } : {}),
    ...(params.runNumber !== undefined ? { runNumber: params.runNumber } : {}),
    endpoint: params.endpoint,
    requestIds: Array.from(seenReq),
    hitCount: params.hitCount,
    totalSql: tables.reduce((s, t) => s + t.sqlCount, 0),
    durationMs: response?.durationMs ?? 0,
    hasDetail: loadedDetails.length > 0,
    tables,
    response,
    findingIds
  };
}

export function extractStepTraceSummary(
  step: FlowStep,
  details: ReadonlyMap<string, UiRequestDetail>,
  captureMap: WorkspaceMap | null,
  findings: readonly Finding[],
  flatRequestsById?: ReadonlyMap<string, RequestListItem>
): StepTraceSummary {
  const stepKey = `step-${step.order}`;
  const rawLanes = stepLanes(step);
  const rawEntries: { lane: (typeof rawLanes)[number]; reqId: string | null; origIdx: number; startTs: number }[] = [];

  for (const lane of rawLanes) {
    if (lane.request_ids.length > 0) {
      for (const reqId of lane.request_ids) {
        const ts =
          details.get(reqId)?.request.start_ts_ms ??
          flatRequestsById?.get(reqId)?.start_ts_ms ??
          Number.MAX_SAFE_INTEGER;
        rawEntries.push({ lane, reqId, origIdx: rawEntries.length, startTs: ts });
      }
    } else {
      rawEntries.push({ lane, reqId: null, origIdx: rawEntries.length, startTs: Number.MAX_SAFE_INTEGER });
    }
  }

  const isMultiLane = rawEntries.length > 1;
  const entries = (
    isMultiLane ? [...rawEntries].sort((a, b) => a.startTs - b.startTs || a.origIdx - b.origIdx) : rawEntries
  ).slice(0, MAX_EXPANDED_RUNS_PER_STEP);

  const epTotals = new Map<string, number>();
  for (const e of entries) {
    const k = normalizeEndpointKey(e.lane.method, e.lane.normalized_route);
    epTotals.set(k, (epTotals.get(k) ?? 0) + 1);
  }
  const epSeen = new Map<string, number>();

  const lanes: LaneTraceSummary[] = entries.map((e, laneIndex) => {
    const k = normalizeEndpointKey(e.lane.method, e.lane.normalized_route);
    let runNumber: number | undefined;
    if ((epTotals.get(k) ?? 1) > 1) {
      const next = (epSeen.get(k) ?? 0) + 1;
      epSeen.set(k, next);
      runNumber = next;
    }
    return summarizeLaneRequests({
      laneIndex,
      prefix: isMultiLane ? stepLaneNodeId(stepKey, laneIndex) : stepKey,
      method: e.lane.method,
      normalizedRoute: e.lane.normalized_route,
      endpoint: e.lane.endpoint || `${e.lane.method} ${e.lane.normalized_route}`,
      hitCount: isMultiLane && e.reqId !== null ? 1 : e.lane.hit_count,
      runNumber,
      requestIds: e.reqId !== null ? [e.reqId] : e.lane.request_ids,
      details,
      captureMap,
      findings,
      flatRequestsById
    });
  });

  return {
    isMultiLane,
    hasDetail: lanes.some((l) => l.hasDetail),
    lanes
  };
}
