/**
 * C1: live recording state machine, WS events -> requests -> steps.
 *
 * - `request_completed` adds a request as `settling`; `request_settled` fills it in. A settle with
 *   a higher `revision` replaces the previous one; an equal or lower one is ignored. A settle that
 *   arrives before its `request_completed` is parked and applied when the request shows up.
 * - Only events of the capture being recorded count; noise (assets, dev-server pings) is dropped
 *   with the daemon's own rule, so the live steps equal the steps of the flow saved on Stop.
 * - `query_ingested.count_unattributed` is a delta since the daemon's previous emit (it drains its
 *   counter), so the banner sums it and subtracts SQL that settled into requests.
 * - `resync_needed` only raises a flag: the view reloads `GET /api/requests?capture_id=` and feeds
 *   it to `applyResync`.
 *
 * Every function is pure and returns a new state, so the view can batch events per frame.
 */
import type { AttributionMix, RequestListItem, RuleClass, UiEvent } from '../api/types';
import { severityRank } from '../domain/severity';
import { groupSteps, isNoiseRoute, type GroupedStep } from '../flow/steps';

export type RequestPhase = 'settling' | 'settled';

export interface SettleInfo {
  revision: number;
  queryCount: number;
  dbTotalMs: number;
  attributionMix: AttributionMix | null;
  findingsCount: number;
  highestSeverity: RuleClass | null;
  findingIds: string[];
}

export interface LiveRequest {
  id: string;
  method: string;
  route: string;
  endpoint: string;
  status: number;
  start: number;
  end: number;
  durationMs: number;
  phase: RequestPhase;
  /** `null` while settling. */
  settle: SettleInfo | null;
}

export interface RecordingState {
  captureId: string | null;
  label: string;
  stopped: boolean;
  flowId: string | null;
  requests: Readonly<Record<string, LiveRequest>>;
  pendingSettles: Readonly<Record<string, SettleInfo>>;
  /** Sum of `count_unattributed` deltas seen during this capture. */
  sqlIngested: number;
  needsResync: boolean;
}

export function initialRecording(): RecordingState {
  return {
    captureId: null,
    label: '',
    stopped: false,
    flowId: null,
    requests: {},
    pendingSettles: {},
    sqlIngested: 0,
    needsResync: false
  };
}

/** State right after `POST /api/captures/start` answered, before its WS echo arrives. */
export function startRecording(captureId: string, label: string): RecordingState {
  return { ...initialRecording(), captureId, label };
}

function settleFromEvent(e: Extract<UiEvent, { type: 'request_settled' }>): SettleInfo {
  return {
    revision: e.revision,
    queryCount: e.query_count,
    dbTotalMs: e.db_total_ms,
    attributionMix: e.attribution_mix,
    findingsCount: e.findings_count,
    highestSeverity: e.highest_severity,
    findingIds: e.finding_ids
  };
}

function withSettle(req: LiveRequest, settle: SettleInfo): LiveRequest {
  if (req.settle && settle.revision <= req.settle.revision) return req;
  return { ...req, phase: 'settled', settle };
}

export function applyEvent(state: RecordingState, event: UiEvent): RecordingState {
  switch (event.type) {
    case 'capture_started':
      if (state.captureId === event.capture_id) return { ...state, label: event.label };
      return startRecording(event.capture_id, event.label);
    case 'capture_stopped':
      if (event.capture_id !== state.captureId) return state;
      return { ...state, stopped: true, flowId: event.flow_id, label: event.label };
    case 'resync_needed':
      return state.captureId === null ? state : { ...state, needsResync: true };
    case 'query_ingested':
      if (!isOurs(state, event.capture_id)) return state;
      return { ...state, sqlIngested: state.sqlIngested + event.count_unattributed };
    case 'request_completed':
      return applyCompleted(state, event);
    case 'request_settled':
      return applySettled(state, event);
    case 'finding_detected':
      return state;
  }
}

function isOurs(state: RecordingState, captureId: string | null): boolean {
  return state.captureId !== null && !state.stopped && captureId === state.captureId;
}

function applyCompleted(
  state: RecordingState,
  e: Extract<UiEvent, { type: 'request_completed' }>
): RecordingState {
  if (!isOurs(state, e.capture_id) || isNoiseRoute(e.normalized_route)) return state;
  const existing = state.requests[e.request_id];
  if (existing) return state;
  let req: LiveRequest = {
    id: e.request_id,
    method: e.method,
    route: e.normalized_route,
    endpoint: e.endpoint,
    status: e.status,
    start: e.start_ts_ms,
    end: e.end_ts_ms,
    durationMs: e.duration_ms,
    phase: 'settling',
    settle: null
  };
  const parked = state.pendingSettles[e.request_id];
  let pendingSettles = state.pendingSettles;
  if (parked) {
    req = withSettle(req, parked);
    pendingSettles = Object.fromEntries(
      Object.entries(state.pendingSettles).filter(([id]) => id !== e.request_id)
    );
  }
  return { ...state, requests: { ...state.requests, [req.id]: req }, pendingSettles };
}

function applySettled(
  state: RecordingState,
  e: Extract<UiEvent, { type: 'request_settled' }>
): RecordingState {
  if (!isOurs(state, e.capture_id)) return state;
  const settle = settleFromEvent(e);
  const existing = state.requests[e.request_id];
  if (!existing) {
    const parked = state.pendingSettles[e.request_id];
    if (parked && parked.revision >= settle.revision) return state;
    return { ...state, pendingSettles: { ...state.pendingSettles, [e.request_id]: settle } };
  }
  const next = withSettle(existing, settle);
  if (next === existing) return state;
  return { ...state, requests: { ...state.requests, [next.id]: next } };
}

/**
 * Replaces the request set with the daemon's list after a WS gap. List rows do not carry a
 * settle revision: a settled row gets revision 0, so any later WS settle (revision >= 1) wins.
 */
export function applyResync(state: RecordingState, items: readonly RequestListItem[]): RecordingState {
  const requests: Record<string, LiveRequest> = {};
  for (const item of items) {
    if (item.capture_id !== state.captureId || item.is_noise || isNoiseRoute(item.normalized_route)) continue;
    requests[item.id] = {
      id: item.id,
      method: item.method,
      route: item.normalized_route,
      endpoint: item.endpoint,
      status: item.status,
      start: item.start_ts_ms,
      end: item.end_ts_ms,
      durationMs: item.duration_ms,
      phase: item.settled ? 'settled' : 'settling',
      settle: item.settled
        ? {
            revision: 0,
            queryCount: item.query_count,
            dbTotalMs: item.db_total_ms,
            attributionMix: item.attribution_mix,
            findingsCount: item.findings_count,
            highestSeverity: item.highest_severity,
            findingIds: []
          }
        : null
    };
  }
  return { ...state, requests, pendingSettles: {}, needsResync: false };
}

export interface LiveLane {
  /** Stable while recording: the lane's endpoint plus its first request id. */
  key: string;
  method: string;
  route: string;
  endpoint: string;
  hitCount: number;
  requests: LiveRequest[];
  /** `settling` until every request of the lane settled. */
  phase: RequestPhase;
  findingsCount: number;
  highestSeverity: RuleClass | null;
  queryCount: number;
}

export interface LiveStep {
  /** Stable while recording: the id of the step's earliest request. */
  key: string;
  order: number;
  start: number;
  end: number;
  lanes: LiveLane[];
}

export function liveSteps(state: RecordingState): LiveStep[] {
  return groupSteps(Object.values(state.requests)).map((step: GroupedStep<LiveRequest>) => ({
    key: step.lanes[0]?.items[0]?.id ?? `step-${step.order}`,
    order: step.order,
    start: step.start,
    end: step.end,
    lanes: step.lanes.map((lane) => {
      const requests = lane.items;
      let highest: RuleClass | null = null;
      for (const r of requests) {
        const sev = r.settle?.highestSeverity ?? null;
        if (severityRank(sev) < severityRank(highest)) highest = sev;
      }
      return {
        key: `${lane.endpoint}@${requests[0]?.id ?? ''}`,
        method: lane.method,
        route: lane.route,
        endpoint: lane.endpoint,
        hitCount: requests.length,
        requests,
        phase: requests.every((r) => r.phase === 'settled') ? 'settled' : 'settling',
        findingsCount: requests.reduce((n, r) => n + (r.settle?.findingsCount ?? 0), 0),
        highestSeverity: highest,
        queryCount: requests.reduce((n, r) => n + (r.settle?.queryCount ?? 0), 0)
      };
    })
  }));
}

/** SQL seen during the capture that has not (yet) settled into a request; never negative. */
export function unattributedSql(state: RecordingState): number {
  let attributed = 0;
  for (const r of Object.values(state.requests)) attributed += r.settle?.queryCount ?? 0;
  return Math.max(0, state.sqlIngested - attributed);
}
