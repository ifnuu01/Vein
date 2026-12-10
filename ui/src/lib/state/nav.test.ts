import { describe, expect, it } from 'vitest';
import type { Capture, DaemonStatusResponse } from '../api/types';
import { closeTrace, defaultScope, initialNav, openTrace } from './nav';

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

  it('the same endpoint in another capture is a different tab; closing falls back to Findings', () => {
    const t = { endpoint: 'GET /api/products', method: 'GET', route: '/api/products', requestId: null };
    let s = openTrace(initialNav(), { ...t, captureId: 'c1' });
    s = openTrace(s, { ...t, captureId: 'c2' });
    expect(s.traces).toHaveLength(2);
    s = closeTrace(s, s.active);
    expect(s.active).toBe('findings');
  });

  it('default scope: active capture, else newest capture, else rolling buffer', () => {
    const caps = [cap('old', 1), cap('new', 5)];
    expect(defaultScope(null, caps)).toEqual({ kind: 'capture', id: 'new' });
    expect(defaultScope(null, [])).toEqual({ kind: 'rolling' });
    const active = { active_capture: { ...cap('live', 9), status: 'active' } } as DaemonStatusResponse;
    expect(defaultScope(active, caps)).toEqual({ kind: 'capture', id: 'live' });
  });
});
