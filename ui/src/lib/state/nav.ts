/**
 * Navigation model shared by every view (C-package contract, pure + unit tested).
 * Views never import each other: they call the `NavActions` they are given.
 */
import type { Capture, DaemonStatusResponse } from '../api/types';

export type FixedTab = 'findings' | 'map' | 'captures';

/** One 1-Endpoint Trace tab per endpoint (`METHOD route`, K11). Switching run reuses the tab. */
export interface TraceTab {
  key: string;
  endpoint: string;
  method: string;
  route: string;
  captureId: string | null;
  requestId: string | null;
}

export type TabKey = FixedTab | string;

export interface NavState {
  active: TabKey;
  traces: TraceTab[];
  /** Node to select and center when the map opens (`Show on map`). */
  mapFocus: string | null;
  /** Pair to open in Captures & Diff (`Full diff`). */
  diffPair: { before: string; after: string } | null;
}

export interface NavActions {
  openTrace(t: Omit<TraceTab, 'key'>): void;
  showOnMap(nodeId: string): void;
  openDiff(before: string, after: string): void;
  select(tab: TabKey): void;
  closeTrace(key: string): void;
}

export const initialNav = (): NavState => ({ active: 'findings', traces: [], mapFocus: null, diffPair: null });

export const traceKey = (endpoint: string, captureId: string | null): string =>
  `trace:${captureId ?? 'rolling'}:${endpoint}`;

export function openTrace(s: NavState, t: Omit<TraceTab, 'key'>): NavState {
  const key = traceKey(t.endpoint, t.captureId);
  const exists = s.traces.some((x) => x.key === key);
  const traces = exists
    ? s.traces.map((x) => (x.key === key ? { ...t, key } : x))
    : [...s.traces, { ...t, key }];
  return { ...s, traces, active: key };
}

export function closeTrace(s: NavState, key: string): NavState {
  const traces = s.traces.filter((x) => x.key !== key);
  return { ...s, traces, active: s.active === key ? 'findings' : s.active };
}

/**
 * Which data set the screens show. `capture` = a stored capture window; `rolling` = traffic seen
 * outside any capture (the daemon's rolling buffer, `GET /api/findings` without `capture_id`).
 */
export type Scope = { kind: 'capture'; id: string } | { kind: 'rolling' };

/** Default scope: the running capture, else the newest capture, else the rolling buffer. */
export function defaultScope(status: DaemonStatusResponse | null, captures: readonly Capture[]): Scope {
  if (status?.active_capture) return { kind: 'capture', id: status.active_capture.id };
  const newest = [...captures].sort((a, b) => b.started_ts_ms - a.started_ts_ms)[0];
  return newest ? { kind: 'capture', id: newest.id } : { kind: 'rolling' };
}

export const scopeCaptureId = (s: Scope): string | null => (s.kind === 'capture' ? s.id : null);
