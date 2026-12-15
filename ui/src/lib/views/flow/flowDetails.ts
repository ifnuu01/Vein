import { apiClient } from '../../api/client';
import type { FlowStep, RequestListItem, UiRequestDetail } from '../../api/types';
import { stepLanes } from '../../flow/steps';
import type {
  FlowDbSqlPatternView,
  FlowStepLaneView,
  FlowStepRequestView
} from './flowTypes';

export const MAX_VISIBLE_LANE_REQUESTS = 5;
export const MAX_VISIBLE_SQL_PATTERNS = 5;
export const MAX_DETAIL_REQUESTS = 80;
const DETAIL_CONCURRENCY = 6;
const FLAT_PAGE_LIMIT = 200;
const MAX_FLAT_PAGES = 2;

export function createEmptyDetailsMap(): Map<string, UiRequestDetail> {
  return new Map();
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

export function extractStepExpandedData(
  step: FlowStep,
  details: ReadonlyMap<string, UiRequestDetail>,
  flatRequestsById?: ReadonlyMap<string, RequestListItem>
): {
  requestsByLaneKey: Map<string, FlowStepRequestView[]>;
  sqlPatterns: FlowDbSqlPatternView[];
} {
  const requestsByLaneKey = new Map<string, FlowStepRequestView[]>();
  const patternMap = new Map<string, FlowDbSqlPatternView>();
  const seenReqIds = new Set<string>();

  for (const lane of stepLanes(step)) {
    const laneKey = `${lane.method.trim().toUpperCase()} ${lane.normalized_route.trim()}`;
    const laneReqs: FlowStepRequestView[] = requestsByLaneKey.get(laneKey) ?? [];

    for (const reqId of lane.request_ids) {
      const detail = details.get(reqId);
      const flat = flatRequestsById?.get(reqId);

      if (detail) {
        laneReqs.push({
          id: reqId,
          path: detail.request.path,
          status: detail.request.status,
          durationMs: detail.request.duration_ms,
          queryCount: detail.aggregates.query_count,
          dbTotalMs: detail.aggregates.db_total_ms
        });
      } else if (flat) {
        laneReqs.push({
          id: reqId,
          path: flat.path,
          status: flat.status,
          durationMs: flat.duration_ms,
          queryCount: flat.query_count,
          dbTotalMs: flat.db_total_ms
        });
      }

      if (!detail || seenReqIds.has(reqId)) continue;
      seenReqIds.add(reqId);

      for (const q of detail.queries) {
        const sql = q.sql_normalized.replace(/\s+/g, ' ').trim();
        const fp = q.sql_fingerprint || sql;
        const prev = patternMap.get(fp);
        const failed = Boolean(q.error_message || q.parse_failed);
        if (prev) {
          prev.count += 1;
          prev.totalMs += q.duration_ms;
          prev.failed = prev.failed || failed;
        } else {
          patternMap.set(fp, {
            fingerprint: fp,
            sql,
            count: 1,
            totalMs: q.duration_ms,
            table: q.meta.sql_facts?.tables?.[0] ?? null,
            failed
          });
        }
      }
    }

    requestsByLaneKey.set(laneKey, laneReqs);
  }

  const sqlPatterns = Array.from(patternMap.values()).sort(
    (a, b) => b.count - a.count || b.totalMs - a.totalMs || a.sql.localeCompare(b.sql)
  );
  return { requestsByLaneKey, sqlPatterns };
}

export function computeExpandedRowExtras(
  lanes: readonly FlowStepLaneView[],
  sqlPatternCount: number
): { stepExtraH: number; dbExtraH: number; findingRowH: number } {
  let stepExtraH = 0;
  for (const lane of lanes) {
    const count = lane.requests?.length ?? 0;
    if (count > 0) {
      const visible = Math.min(count, MAX_VISIBLE_LANE_REQUESTS);
      stepExtraH += 10 + visible * 22 + (count > MAX_VISIBLE_LANE_REQUESTS ? 20 : 0);
    }
  }

  const visiblePatterns = Math.min(sqlPatternCount, MAX_VISIBLE_SQL_PATTERNS);
  const dbExtraH =
    sqlPatternCount > 0
      ? 28 + visiblePatterns * 38 + (sqlPatternCount > MAX_VISIBLE_SQL_PATTERNS ? 20 : 0)
      : 0;

  return { stepExtraH, dbExtraH, findingRowH: 78 };
}
