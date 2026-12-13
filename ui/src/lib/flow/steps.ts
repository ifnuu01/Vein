/**
 * Feature Flow step rule, shared with the daemon (`crates/vein-cli/src/ui_server/flow_steps.rs`).
 * Both sides are tested against `ui/tests/fixtures/flow-step-vectors.json`, so a live recording
 * shows the same steps the stored flow will have after Stop & Save (owner decision 2026-12-10).
 *
 * Sort by `start_ts_ms` then id. A request joins the running step when it repeats the previous
 * request's `METHOD route` (any gap), or when it starts less than `STEP_GAP_MS` after the latest
 * end seen in that step. Otherwise it opens a new step. One lane per `METHOD route` inside a step,
 * in first-seen order.
 */
import type { FlowLane, FlowStep } from '../api/types';
import { formatEndpoint } from '../domain/severity';

export const STEP_GAP_MS = 1000;

export interface StepItem {
  id: string;
  method: string;
  route: string;
  start: number;
  end: number;
}

export interface GroupedLane<T extends StepItem> {
  method: string;
  route: string;
  endpoint: string;
  items: T[];
}

export interface GroupedStep<T extends StepItem> {
  order: number;
  start: number;
  end: number;
  lanes: GroupedLane<T>[];
}

export function groupSteps<T extends StepItem>(items: readonly T[]): GroupedStep<T>[] {
  const sorted = [...items].sort((a, b) => a.start - b.start || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const steps: GroupedStep<T>[] = [];
  let previousKey: string | null = null;
  for (const item of sorted) {
    const key = `${item.method} ${item.route}`;
    const current = steps.at(-1);
    const joins = current !== undefined && (previousKey === key || item.start < current.end + STEP_GAP_MS);
    if (current && joins) {
      addToStep(current, item);
    } else {
      const step: GroupedStep<T> = { order: steps.length + 1, start: item.start, end: item.end, lanes: [] };
      addToStep(step, item);
      steps.push(step);
    }
    previousKey = key;
  }
  return steps;
}

function addToStep<T extends StepItem>(step: GroupedStep<T>, item: T): void {
  step.end = Math.max(step.end, item.end);
  const lane = step.lanes.find((l) => l.method === item.method && l.route === item.route);
  if (lane) {
    lane.items.push(item);
    return;
  }
  step.lanes.push({
    method: item.method,
    route: item.route,
    endpoint: formatEndpoint(item.method, item.route),
    items: [item]
  });
}

/**
 * Lanes of a stored step. Flows saved before 07b-2 (and hand-written steps) carry only the
 * single `method`/`normalized_route`/`hit_count` triple: read that as one lane.
 */
export function stepLanes(step: FlowStep): FlowLane[] {
  if (step.lanes && step.lanes.length > 0) return step.lanes;
  return [
    {
      method: step.method,
      normalized_route: step.normalized_route,
      endpoint: formatEndpoint(step.method, step.normalized_route),
      hit_count: step.hit_count ?? 1,
      request_ids: []
    }
  ];
}

/**
 * Mirrors the daemon's request-list noise rule (`sql_exclude_noise_clause` in
 * `vein-store/src/sqlite/ui_queries.rs`): dev-server and static-asset requests never become flow
 * steps. WS events carry only the route, which equals the path for these assets.
 */
const NOISE_PREFIXES = ['/_next/webpack-hmr', '/@vite/client', '/__vite_ping', '/_next/static/'];
const NOISE_EXTENSIONS = ['.js', '.css', '.map', '.png', '.jpg', '.svg', '.woff2', '.ico'];

export function isNoiseRoute(route: string): boolean {
  if (NOISE_PREFIXES.some((p) => route.startsWith(p))) return true;
  const lower = route.toLowerCase();
  return NOISE_EXTENSIONS.some((ext) => lower.endsWith(ext) || lower.includes(`${ext}?`));
}
