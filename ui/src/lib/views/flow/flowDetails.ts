import { apiClient } from '../../api/client';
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
import type { FlowCanvasNode } from './flowTypes';

export const MAX_PATTERNS_PER_TABLE = 6;
export const LANE_GAP_Y = 28;
const ENDPOINT_SLOT_H = 96;
const TABLE_SLOT_H = 118;
const PATTERN_SLOT_H = 72;
const RIGHT_SLOT_H = 118;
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
  endpoint: string;
  hitCount: number;
  totalSql: number;
  durationMs: number;
  tables: ExpandedTableSummary[];
  response: LaneResponseSummary | null;
  findingIds: string[];
}

export interface StepTraceSummary {
  isMultiLane: boolean;
  lanes: LaneTraceSummary[];
}

export function expandedPatternHeight(
  pat: ExpandedPatternSummary,
  isExpanded: boolean
): number {
  if (!isExpanded || pat.runs.length === 0) return PATTERN_SLOT_H;
  const visible = Math.min(pat.runs.length, 5);
  return 104 + visible * 24 + (pat.runs.length > 5 ? 18 : 0) + 16;
}

export function laneBandHeight(
  lane: LaneTraceSummary,
  expandedSubIds?: ReadonlySet<string>
): number {
  let tablesColH = 0;
  for (const tbl of lane.tables) {
    const tId = stepTableNodeId(lane.prefix, tbl.table);
    if (expandedSubIds?.has(tId) && tbl.patterns.length > 0) {
      let patSumH = 0;
      const visible = tbl.patterns.slice(0, MAX_PATTERNS_PER_TABLE);
      visible.forEach((pat, idx) => {
        const pId = `${lane.prefix}:pattern:${tbl.table}:${idx}`;
        patSumH += expandedPatternHeight(pat, expandedSubIds.has(pId));
      });
      tablesColH += Math.max(TABLE_SLOT_H, patSumH);
    } else {
      tablesColH += TABLE_SLOT_H;
    }
  }
  const rightSlots = (lane.response ? 1 : 0) + lane.findingIds.length;
  const rightColH = rightSlots * RIGHT_SLOT_H;
  return Math.max(ENDPOINT_SLOT_H, tablesColH, rightColH);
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

export function extractStepTraceSummary(
  step: FlowStep,
  details: ReadonlyMap<string, UiRequestDetail>,
  captureMap: WorkspaceMap | null,
  findings: readonly Finding[],
  flatRequestsById?: ReadonlyMap<string, RequestListItem>
): StepTraceSummary {
  const stepKey = `step-${step.order}`;
  const rawLanes = stepLanes(step);
  const isMultiLane = rawLanes.length > 1;

  const lanes: LaneTraceSummary[] = rawLanes.map((lane, laneIndex) => {
    const prefix = isMultiLane ? stepLaneNodeId(stepKey, laneIndex) : stepKey;
    const epKey = normalizeEndpointKey(lane.method, lane.normalized_route);
    const loadedDetails: UiRequestDetail[] = [];
    const flatItems: RequestListItem[] = [];
    const seenReq = new Set<string>();

    for (const reqId of lane.request_ids) {
      if (!reqId || seenReq.has(reqId)) continue;
      seenReq.add(reqId);
      const detail = details.get(reqId);
      if (detail) loadedDetails.push(detail);
      const flat = flatRequestsById?.get(reqId);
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
          ...(q.params_redacted.length > 0
            ? { paramsSummary: q.params_redacted.slice(0, 4).join(', ') }
            : {}),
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
        : fallbackTablesForLane(epKey, captureMap);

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

    const findingIds = findings
      .filter((f) => normalizeEndpointKey(f.method, f.route) === epKey)
      .sort((a, b) => severityRank(a.class) - severityRank(b.class) || a.rule_id.localeCompare(b.rule_id))
      .map((f) => f.id);

    const totalSql = tables.reduce((s, t) => s + t.sqlCount, 0);
    const durationMs = response?.durationMs ?? 0;

    return {
      laneIndex,
      prefix,
      method: lane.method,
      normalizedRoute: lane.normalized_route,
      endpoint: lane.endpoint || `${lane.method} ${lane.normalized_route}`,
      hitCount: lane.hit_count,
      totalSql,
      durationMs,
      tables,
      response,
      findingIds
    };
  });

  return { isMultiLane, lanes };
}

export const MAX_DETAIL_REQUESTS = 80;
const DETAIL_CONCURRENCY = 6;
const FLAT_PAGE_LIMIT = 200;
const MAX_FLAT_PAGES = 2;

export function createEmptyDetailsMap(): Map<string, UiRequestDetail> {
  return new Map();
}

export function createEmptyStringSet(values: readonly string[] = []): Set<string> {
  return new Set(values);
}

export function toggleStringSet(set: ReadonlySet<string>, value: string): Set<string> {
  const next = new Set(set);
  if (next.has(value)) next.delete(value);
  else next.add(value);
  return next;
}

export function dropStringSetPrefix(set: ReadonlySet<string>, prefix: string): Set<string> {
  const next = new Set<string>();
  for (const item of set) {
    if (!item.startsWith(prefix)) next.add(item);
  }
  return next;
}

export function collectExpandableTableIds(nodes: readonly FlowCanvasNode[]): string[] {
  const ids: string[] = [];
  for (const n of nodes) {
    if (n.type === 'veinNode' && n.data.kind === 'table' && n.data.canExpand) {
      ids.push(n.id);
    }
  }
  return ids;
}

export function toggleAllStringSet(
  current: ReadonlySet<string>,
  tableTargets: readonly string[],
  enable: boolean
): Set<string> {
  const next = new Set(current);
  if (enable) {
    for (const id of tableTargets) next.add(id);
    return next;
  }
  for (const id of tableTargets) next.delete(id);
  for (const item of Array.from(next)) {
    if (item.includes(':pattern:')) next.delete(item);
  }
  return next;
}

export function indexRequestsById(
  requests: readonly RequestListItem[]
): Map<string, RequestListItem> {
  const map = new Map<string, RequestListItem>();
  for (const r of requests) map.set(r.id, r);
  return map;
}

export function parseTraceparentTraceId(tp: string | null | undefined): string | null {
  if (!tp) return null;
  const parts = tp.trim().split('-');
  if (parts.length < 2 || parts[1].length !== 32) return null;
  return parts[1].toLowerCase();
}

export function mergeRequestTraceIds(
  existing: ReadonlyMap<string, string | null>,
  requests: readonly RequestListItem[]
): Map<string, string | null> {
  const next = new Map(existing);
  for (const r of requests) {
    if (!next.has(r.id)) next.set(r.id, parseTraceparentTraceId(r.traceparent));
  }
  return next;
}

export function buildFlatRequestSteps(requests: readonly RequestListItem[]): FlowStep[] {
  const sorted = [...requests].sort(
    (a, b) => a.start_ts_ms - b.start_ts_ms || a.id.localeCompare(b.id)
  );
  return sorted.map((r, idx) => ({
    order: idx + 1,
    method: r.method,
    normalized_route: r.normalized_route,
    hit_count: 1,
    lanes: [
      {
        method: r.method,
        normalized_route: r.normalized_route,
        endpoint: r.endpoint || `${r.method} ${r.normalized_route}`,
        hit_count: 1,
        request_ids: [r.id]
      }
    ],
    start_ts_ms: r.start_ts_ms,
    end_ts_ms: r.end_ts_ms
  }));
}

export async function fetchCaptureFlatRequests(captureId: string): Promise<RequestListItem[]> {
  const byId = new Map<string, RequestListItem>();
  let cursor: string | null = null;
  for (let page = 0; page < MAX_FLAT_PAGES; page += 1) {
    const res = await apiClient.getRequests({ captureId, limit: FLAT_PAGE_LIMIT, cursor });
    for (const item of res.items) byId.set(item.id, item);
    if (!res.next_cursor || res.items.length === 0) break;
    cursor = res.next_cursor;
  }
  return Array.from(byId.values()).sort(
    (a, b) => a.start_ts_ms - b.start_ts_ms || a.id.localeCompare(b.id)
  );
}

export async function fetchFlowRequestDetails(
  steps: readonly FlowStep[],
  existing: ReadonlyMap<string, UiRequestDetail>
): Promise<Map<string, UiRequestDetail>> {
  const missingIds: string[] = [];
  const seen = new Set<string>();
  for (const step of steps) {
    for (const lane of stepLanes(step)) {
      for (const reqId of lane.request_ids) {
        if (!reqId || existing.has(reqId) || seen.has(reqId)) continue;
        seen.add(reqId);
        missingIds.push(reqId);
        if (missingIds.length >= MAX_DETAIL_REQUESTS) break;
      }
      if (missingIds.length >= MAX_DETAIL_REQUESTS) break;
    }
    if (missingIds.length >= MAX_DETAIL_REQUESTS) break;
  }

  const next = new Map(existing);
  if (missingIds.length === 0) return next;

  let cursor = 0;
  async function worker(): Promise<void> {
    while (cursor < missingIds.length) {
      const id = missingIds[cursor];
      cursor += 1;
      try {
        next.set(id, await apiClient.getRequestDetail(id));
      } catch {
        // Ignore individual missing/expired request details so partial views still render.
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(DETAIL_CONCURRENCY, missingIds.length) }, () => worker()));
  return next;
}
