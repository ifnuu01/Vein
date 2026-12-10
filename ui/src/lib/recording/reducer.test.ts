import { describe, expect, it } from 'vitest';
import type { RequestListItem, UiEvent } from '../api/types';
import { applyEvent, applyResync, initialRecording, liveSteps, startRecording, unattributedSql, type RecordingState } from './reducer';

const CAP = 'cap-live';

function completed(id: string, method: string, route: string, start: number, dur = 40, capture: string | null = CAP): UiEvent {
  return {
    type: 'request_completed',
    ts_ms: start + dur,
    capture_id: capture,
    id,
    request_id: id,
    method,
    normalized_route: route,
    endpoint: `${method} ${route}`,
    status: 200,
    start_ts_ms: start,
    end_ts_ms: start + dur,
    duration_ms: dur
  };
}

function settled(id: string, revision: number, extra: Partial<Extract<UiEvent, { type: 'request_settled' }>> = {}): UiEvent {
  return {
    type: 'request_settled',
    ts_ms: 0,
    capture_id: CAP,
    request_id: id,
    revision,
    query_count: 1,
    db_total_ms: 5,
    attribution_mix: { exact: 1, likely: 0, ambiguous: 0 },
    findings_count: 0,
    highest_severity: null,
    finding_ids: [],
    ...extra
  };
}

const run = (events: UiEvent[], from: RecordingState = startRecording(CAP, 'checkout')) =>
  events.reduce(applyEvent, from);

describe('recording reducer (C1)', () => {
  it('a clean request ends settled with 0 findings, not analyzing forever (AC#1)', () => {
    const s1 = run([completed('r1', 'GET', '/api/products', 0)]);
    expect(liveSteps(s1)[0]?.lanes[0]?.phase).toBe('settling');
    const s2 = applyEvent(s1, settled('r1', 1));
    const lane = liveSteps(s2)[0]?.lanes[0];
    expect(lane?.phase).toBe('settled');
    expect(lane?.findingsCount).toBe(0);
  });

  it('a higher revision replaces, an equal or lower one is ignored (AC#1 re-settle)', () => {
    const s = run([
      completed('r1', 'POST', '/api/orders', 0),
      settled('r1', 1),
      settled('r1', 2, { findings_count: 1, highest_severity: 'critical', finding_ids: ['f1'] }),
      settled('r1', 1)
    ]);
    expect(s.requests.r1?.settle?.revision).toBe(2);
    expect(liveSteps(s)[0]?.lanes[0]?.highestSeverity).toBe('critical');
  });

  it('a settle that beats its completed event is applied when the request arrives', () => {
    const s = run([settled('r1', 1, { findings_count: 2 }), completed('r1', 'GET', '/api/a', 0)]);
    expect(s.requests.r1?.phase).toBe('settled');
    expect(s.requests.r1?.settle?.findingsCount).toBe(2);
    expect(s.pendingSettles).toEqual({});
  });

  it('five requests within 100 ms are one step with five lanes (AC#3)', () => {
    const s = run(['/a', '/b', '/c', '/d', '/e'].map((r, i) => completed(`r${i}`, 'GET', r, i * 20)));
    const steps = liveSteps(s);
    expect(steps).toHaveLength(1);
    expect(steps[0]?.lanes).toHaveLength(5);
  });

  it('orders steps by start time, not by arrival (AC#3)', () => {
    const s = run([completed('late', 'GET', '/second', 3000), completed('early', 'GET', '/first', 0, 100)]);
    expect(liveSteps(s).map((st) => st.lanes.map((l) => l.endpoint))).toEqual([['GET /first'], ['GET /second']]);
  });

  it('A, B, A apart are 3 steps; A, A, A in a row is 1 step 3x (AC#3)', () => {
    const aba = run([completed('1', 'GET', '/a', 0), completed('2', 'GET', '/b', 2000), completed('3', 'GET', '/a', 4000)]);
    expect(liveSteps(aba)).toHaveLength(3);
    const aaa = run([completed('1', 'GET', '/a', 0), completed('2', 'GET', '/a', 5000), completed('3', 'GET', '/a', 9000)]);
    const steps = liveSteps(aaa);
    expect(steps).toHaveLength(1);
    expect(steps[0]?.lanes[0]?.hitCount).toBe(3);
  });

  it('step and lane keys stay stable when a new request joins', () => {
    const s1 = run([completed('r1', 'GET', '/a', 0)]);
    const s2 = applyEvent(s1, completed('r2', 'GET', '/b', 100));
    expect(liveSteps(s2)[0]?.key).toBe(liveSteps(s1)[0]?.key);
    expect(liveSteps(s2)[0]?.lanes[0]?.key).toBe(liveSteps(s1)[0]?.lanes[0]?.key);
  });

  it('ignores other captures, noise, and anything after stop', () => {
    const s = run([
      completed('other', 'GET', '/x', 0, 10, 'cap-other'),
      completed('rolling', 'GET', '/x', 0, 10, null),
      completed('asset', 'GET', '/_next/static/chunks/app.js', 0),
      { type: 'capture_stopped', ts_ms: 1, capture_id: CAP, label: 'checkout', flow_id: 'flow_x' },
      completed('late', 'GET', '/x', 50)
    ]);
    expect(Object.keys(s.requests)).toEqual([]);
    expect(s.stopped).toBe(true);
    expect(s.flowId).toBe('flow_x');
  });

  it('an empty recording stops with no flow (edge case 3)', () => {
    const s = run([{ type: 'capture_stopped', ts_ms: 1, capture_id: CAP, label: 'empty', flow_id: null }]);
    expect(s.stopped).toBe(true);
    expect(s.flowId).toBeNull();
    expect(liveSteps(s)).toEqual([]);
  });

  it('capture_started for a new capture resets; for the same one keeps requests', () => {
    const s1 = run([completed('r1', 'GET', '/a', 0)]);
    const same = applyEvent(s1, { type: 'capture_started', ts_ms: 0, capture_id: CAP, label: 'renamed' });
    expect(Object.keys(same.requests)).toEqual(['r1']);
    expect(same.label).toBe('renamed');
    const other = applyEvent(s1, { type: 'capture_started', ts_ms: 0, capture_id: 'cap-2', label: 'next' });
    expect(other.captureId).toBe('cap-2');
    expect(other.requests).toEqual({});
  });

  it('sums unattributed SQL deltas and subtracts SQL that settled into requests', () => {
    const s = run([
      { type: 'query_ingested', ts_ms: 0, capture_id: CAP, count_unattributed: 4 },
      { type: 'query_ingested', ts_ms: 0, capture_id: 'cap-other', count_unattributed: 9 },
      { type: 'query_ingested', ts_ms: 0, capture_id: CAP, count_unattributed: 3 },
      completed('r1', 'GET', '/a', 0),
      settled('r1', 1, { query_count: 6 })
    ]);
    expect(s.sqlIngested).toBe(7);
    expect(unattributedSql(s)).toBe(1);
  });

  it('resync_needed raises a flag; applyResync replaces requests and clears it (edge case 2)', () => {
    const flagged = run([completed('r1', 'GET', '/a', 0), { type: 'resync_needed', dropped: 12 }]);
    expect(flagged.needsResync).toBe(true);
    expect(applyEvent(initialRecording(), { type: 'resync_needed', dropped: 1 }).needsResync).toBe(false);

    const item = (id: string, settledFlag: boolean, extra: Partial<RequestListItem> = {}): RequestListItem => ({
      id,
      capture_id: CAP,
      method: 'GET',
      path: '/b',
      normalized_route: '/b',
      endpoint: 'GET /b',
      status: 200,
      start_ts_ms: 10,
      end_ts_ms: 50,
      duration_ms: 40,
      db_total_ms: 3,
      query_count: 2,
      rows_read: 0,
      rows_written: 0,
      findings_count: 1,
      highest_severity: 'performance',
      attribution_mix: { exact: 2, likely: 0, ambiguous: 0 },
      twin_role: null,
      is_noise: false,
      settled: settledFlag,
      ...extra
    });
    const synced = applyResync(flagged, [item('r2', true), item('r3', false), item('n', true, { is_noise: true })]);
    expect(synced.needsResync).toBe(false);
    expect(Object.keys(synced.requests).sort()).toEqual(['r2', 'r3']);
    expect(synced.requests.r2?.settle?.findingsCount).toBe(1);
    expect(synced.requests.r3?.phase).toBe('settling');
    const later = applyEvent(synced, settled('r2', 1, { findings_count: 0 }));
    expect(later.requests.r2?.settle?.findingsCount).toBe(0);
  });
});
