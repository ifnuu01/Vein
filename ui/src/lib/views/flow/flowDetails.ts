import { apiClient } from '../../api/client';
import type { FlowStep, RequestListItem, UiRequestDetail } from '../../api/types';
import { stepLanes } from '../../flow/steps';
import type { FlowDbTableView } from './flowTypes';

export const MAX_PATTERNS_PER_TABLE = 6;
const TABLE_SLOT_H = 118;
const PATTERN_SLOT_H = 72;
const RIGHT_SLOT_H = 118;
const EXPANDED_EXTRA_GAP_Y = 24;
const UNPARSED_TABLE = '(SQL without table)';

export const stepTableNodeId = (stepKey: string, table: string): string => `${stepKey}:table:${table}`;

export interface ExpandedPatternSummary {
  sqlFingerprint: string;
  sqlNormalized: string;
  count: number;
  totalMs: number;
  hasAmbiguous: boolean;
}

export interface ExpandedTableSummary {
  table: string;
  sqlCount: number;
  totalMs: number;
  hasAmbiguous: boolean;
  hasDetail: boolean;
  patterns: ExpandedPatternSummary[];
}

export interface StepTraceSummary {
  tables: ExpandedTableSummary[];
  response: {
    status: number;
    durationMs: number;
    bodyBytes: number;
    txState: string;
    requestCount: number;
  } | null;
}

export function extractStepTraceSummary(
  step: FlowStep,
  details: ReadonlyMap<string, UiRequestDetail>,
  fallbackTables: readonly FlowDbTableView[],
  flatRequestsById?: ReadonlyMap<string, RequestListItem>
): StepTraceSummary {
  const loadedDetails: UiRequestDetail[] = [];
  const flatItems: RequestListItem[] = [];
  const seenReqIds = new Set<string>();

  for (const lane of stepLanes(step)) {
    for (const reqId of lane.request_ids) {
      if (!reqId || seenReqIds.has(reqId)) continue;
      seenReqIds.add(reqId);
      const detail = details.get(reqId);
      if (detail) loadedDetails.push(detail);
      const flat = flatRequestsById?.get(reqId);
      if (flat) flatItems.push(flat);
    }
  }

  const tableGroups = new Map<
    string,
    {
      count: number;
      totalMs: number;
      hasAmbiguous: boolean;
      patterns: Map<string, ExpandedPatternSummary>;
    }
  >();

  for (const detail of loadedDetails) {
    for (const q of detail.queries) {
      const tables = q.meta.sql_facts?.tables ?? [];
      const targets = tables.length > 0 ? tables : [UNPARSED_TABLE];
      const sql = q.sql_normalized.replace(/\s+/g, ' ').trim();
      const fp = q.sql_fingerprint || sql;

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
        } else {
          grp.patterns.set(fp, {
            sqlFingerprint: fp,
            sqlNormalized: sql,
            count: 1,
            totalMs: q.duration_ms,
            hasAmbiguous: q.attribution === 'ambiguous'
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
      : fallbackTables.map((t) => ({
          table: t.table,
          sqlCount: t.sqlCount,
          totalMs: 0,
          hasAmbiguous: t.hasAmbiguous,
          hasDetail: false,
          patterns: []
        }));

  let response: StepTraceSummary['response'] = null;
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

  return { tables, response };
}

export function computeExpandedStepHeight(
  stepKey: string,
  summary: StepTraceSummary,
  stepFindingsCount: number,
  expandedTableIds?: ReadonlySet<string>
): number {
  let tablesColH = 0;
  for (const tbl of summary.tables) {
    const tId = stepTableNodeId(stepKey, tbl.table);
    const expandedPatterns = expandedTableIds?.has(tId)
      ? Math.min(tbl.patterns.length, MAX_PATTERNS_PER_TABLE)
      : 0;
    tablesColH += Math.max(TABLE_SLOT_H, expandedPatterns * PATTERN_SLOT_H);
  }
  const rightSlots = (summary.response ? 1 : 0) + stepFindingsCount;
  const rightColH = rightSlots * RIGHT_SLOT_H;
  return Math.max(tablesColH, rightColH, TABLE_SLOT_H) + EXPANDED_EXTRA_GAP_Y;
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

export function indexRequestsById(
  requests: readonly RequestListItem[]
): Map<string, RequestListItem> {
  const map = new Map<string, RequestListItem>();
  for (const r of requests) {
    map.set(r.id, r);
  }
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
    if (!next.has(r.id)) {
      next.set(r.id, parseTraceparentTraceId(r.traceparent));
    }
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
    const res = await apiClient.getRequests({
      captureId,
      limit: FLAT_PAGE_LIMIT,
      cursor
    });
    for (const item of res.items) {
      byId.set(item.id, item);
    }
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
        const detail = await apiClient.getRequestDetail(id);
        next.set(id, detail);
      } catch {
        // Ignore individual missing/expired request details so partial views still render.
      }
    }
  }

  const workerCount = Math.min(DETAIL_CONCURRENCY, missingIds.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return next;
}
