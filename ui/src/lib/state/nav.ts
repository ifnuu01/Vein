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

/**
 * A Feature Flow tab (07b-2). While `recording`, it shows the live canvas of `captureId`; Stop &
 * Save keeps the same tab (same key) and fills `flowId` from the server (K6). A manual flow starts
 * with `flowId === null` until its first save.
 */
export interface FlowTab {
  key: string;
  title: string;
  flowId: string | null;
  captureId: string | null;
  recording: boolean;
}

export type TabKey = FixedTab | string;

export interface NavState {
  active: TabKey;
  traces: TraceTab[];
  flows: FlowTab[];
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
  /** Opens (or selects) a stored flow; `flowId: null` opens a new manual flow draft. */
  openFlow(f: { flowId: string | null; captureId: string | null; title: string }): void;
  /** After `POST /api/captures/start`: opens the recording tab of that capture. */
  startRecording(captureId: string, label: string): void;
  /** After Stop & Save (or a `capture_stopped` event): same tab, now showing the stored flow. */
  finishRecording(captureId: string, flowId: string | null): void;
  /** A manual draft got its id on first save, or a flow was renamed. */
  updateFlowTab(key: string, patch: Partial<Pick<FlowTab, 'flowId' | 'title'>>): void;
  closeFlow(key: string): void;
}

export const initialNav = (): NavState => ({
  active: 'findings',
  traces: [],
  flows: [],
  mapFocus: null,
  diffPair: null
});

export const recordingKey = (captureId: string): string => `flow:rec:${captureId}`;

export function openFlow(
  s: NavState,
  f: { flowId: string | null; captureId: string | null; title: string }
): NavState {
  const existing = f.flowId ? s.flows.find((x) => x.flowId === f.flowId) : undefined;
  if (existing) return { ...s, active: existing.key };
  const key = f.flowId ? `flow:${f.flowId}` : `flow:draft:${s.flows.length + 1}:${Date.now()}`;
  return {
    ...s,
    flows: [...s.flows, { key, title: f.title, flowId: f.flowId, captureId: f.captureId, recording: false }],
    active: key
  };
}

export function startRecording(s: NavState, captureId: string, label: string): NavState {
  const key = recordingKey(captureId);
  if (s.flows.some((x) => x.key === key)) return { ...s, active: key };
  return {
    ...s,
    flows: [...s.flows, { key, title: label, flowId: null, captureId, recording: true }],
    active: key
  };
}

export function finishRecording(s: NavState, captureId: string, flowId: string | null): NavState {
  const key = recordingKey(captureId);
  return {
    ...s,
    flows: s.flows.map((x) => (x.key === key ? { ...x, recording: false, flowId } : x))
  };
}

export function updateFlowTab(
  s: NavState,
  key: string,
  patch: Partial<Pick<FlowTab, 'flowId' | 'title'>>
): NavState {
  return { ...s, flows: s.flows.map((x) => (x.key === key ? { ...x, ...patch } : x)) };
}

export function closeFlow(s: NavState, key: string): NavState {
  const flows = s.flows.filter((x) => x.key !== key);
  return { ...s, flows, active: s.active === key ? 'findings' : s.active };
}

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

/** Default scope: the running capture, else the newest non-empty capture, else rolling if it has events. */
export function defaultScope(
  status: DaemonStatusResponse | null,
  captures: readonly (Capture & { request_count?: number })[]
): Scope {
  if (status?.active_capture) return { kind: 'capture', id: status.active_capture.id };
  const sorted = [...captures].sort((a, b) => b.started_ts_ms - a.started_ts_ms);
  const nonEmpty = sorted.find((c) => (c.request_count ?? 1) > 0);
  if (nonEmpty) return { kind: 'capture', id: nonEmpty.id };
  if ((status?.rolling_buffer_events ?? 0) > 0) return { kind: 'rolling' };
  return sorted[0] ? { kind: 'capture', id: sorted[0].id } : { kind: 'rolling' };
}

export const scopeCaptureId = (s: Scope): string | null => (s.kind === 'capture' ? s.id : null);
