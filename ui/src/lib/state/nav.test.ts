import { describe, expect, it } from 'vitest';
import type { Capture, DaemonStatusResponse } from '../api/types';
import {
  closeFlow,
  closeTrace,
  defaultScope,
  finishRecording,
  initialNav,
  openFlow,
  openTrace,
  recordingKey,
  startRecording,
  updateFlowTab
} from './nav';

const cap = (id: string, started: number): Capture => ({
  id,
  label: id,
  started_ts_ms: started,
  stopped_ts_ms: started + 10,
  status: 'stopped',
  timeout_s: 300,
  pinned: false
});

describe('nav model', () => {
  it('switching run on the same endpoint reuses the tab instead of duplicating it', () => {
    const t = { endpoint: 'GET /api/products', method: 'GET', route: '/api/products', captureId: 'c1' };
    let s = openTrace(initialNav(), { ...t, requestId: 'r1' });
    s = openTrace(s, { ...t, requestId: 'r2' });
    expect(s.traces).toHaveLength(1);
    expect(s.traces[0]?.requestId).toBe('r2');
    expect(s.active).toBe(s.traces[0]?.key);
  });

  it('the same endpoint in another capture is a different tab; closing falls back to App Map', () => {
    const t = { endpoint: 'GET /api/products', method: 'GET', route: '/api/products', requestId: null };
    let s = openTrace(initialNav(), { ...t, captureId: 'c1' });
    s = openTrace(s, { ...t, captureId: 'c2' });
    expect(s.traces).toHaveLength(2);
    s = closeTrace(s, s.active);
    expect(s.active).toBe('map');
  });

  it('default scope: active capture, else newest capture, else rolling buffer', () => {
    const caps = [cap('old', 1), cap('new', 5)];
    expect(defaultScope(null, caps)).toEqual({ kind: 'capture', id: 'new' });
    expect(defaultScope(null, [])).toEqual({ kind: 'rolling' });
    const active = { active_capture: { ...cap('live', 9), status: 'active' } } as DaemonStatusResponse;
    expect(defaultScope(active, caps)).toEqual({ kind: 'capture', id: 'live' });

    const pruned = [{ ...cap('empty', 10), request_count: 0 }];
    const withRolling = { active_capture: null, rolling_buffer_events: 4 } as DaemonStatusResponse;
    expect(defaultScope(withRolling, pruned)).toEqual({ kind: 'rolling' });
    expect(defaultScope(withRolling, [{ ...cap('populated', 2), request_count: 3 }, ...pruned])).toEqual({
      kind: 'capture',
      id: 'populated'
    });
  });
});

describe('flow tabs (07b-2)', () => {
  it('recording keeps one tab per capture and Stop & Save keeps the same tab with the flow id (K6)', () => {
    let s = startRecording(initialNav(), 'cap-1', 'checkout');
    s = startRecording(s, 'cap-1', 'checkout');
    expect(s.flows).toHaveLength(1);
    expect(s.active).toBe(recordingKey('cap-1'));
    expect(s.flows[0]?.recording).toBe(true);
    s = finishRecording(s, 'cap-1', 'flow_cap-1');
    expect(s.flows).toEqual([
      { key: recordingKey('cap-1'), title: 'checkout', flowId: 'flow_cap-1', captureId: 'cap-1', recording: false }
    ]);
    expect(s.active).toBe(recordingKey('cap-1'));
  });

  it('opening a stored flow twice selects its tab; drafts are separate tabs', () => {
    let s = openFlow(initialNav(), { flowId: 'f1', captureId: 'c1', title: 'Checkout' });
    s = openFlow({ ...s, active: 'map' }, { flowId: 'f1', captureId: 'c1', title: 'Checkout' });
    expect(s.flows).toHaveLength(1);
    expect(s.active).toBe('flow:f1');
    s = openFlow(s, { flowId: null, captureId: null, title: 'Flow baru' });
    const draft = s.active;
    expect(s.flows).toHaveLength(2);
    s = updateFlowTab(s, draft, { flowId: 'f2', title: 'Refund' });
    expect(s.flows[1]).toMatchObject({ key: draft, flowId: 'f2', title: 'Refund' });
    expect(initialNav().active).toBe('map');
    s = closeFlow(s, draft);
    expect(s.active).toBe('map');
    expect(s.flows).toHaveLength(1);
  });
});
