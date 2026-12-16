import { apiClient } from '../../api/client';
import type { FlowStep, RequestListItem, UiRequestDetail } from '../../api/types';
import { stepLanes } from '../../flow/steps';
import type { FlowCanvasNode } from './flowTypes';

export {
  computeExpandedStepHeight,
  expandedPatternHeight,
  extractStepTraceSummary,
  LANE_GAP_Y,
  laneBandHeight,
  MAX_EXPANDED_RUNS_PER_STEP,
  MAX_PATTERNS_PER_TABLE,
  stepLaneNodeId,
  stepTableNodeId,
  type ExpandedPatternSummary,
  type ExpandedTableSummary,
  type LaneResponseSummary,
  type LaneTraceSummary,
  type StepTraceSummary
} from './flowTraceSummary';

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
