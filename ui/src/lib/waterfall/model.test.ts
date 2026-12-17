import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { EnrichedQueryEvent, RedisEvent, UiRequestDetail } from '../api/types';
import { buildWaterfall, mergeIntervals, stepFrames, waterfallFrames } from './model';

function live(name: string): UiRequestDetail {
  const url = new URL(`../../../tests/fixtures/live/${name}`, import.meta.url);
  return JSON.parse(readFileSync(fileURLToPath(url), 'utf8')) as UiRequestDetail;
}

function q(id: string, conn: string, start: number, dur: number, extra: Partial<EnrichedQueryEvent> = {}): EnrichedQueryEvent {
  const base = live('request_b_products.json').queries[0];
  if (!base) throw new Error('seed has no products query');
  return {
    ...base,
    id,
    connection_id: conn,
    start_ts_ms: start,
    end_ts_ms: start + dur,
    duration_ms: dur,
    tx_state: 'idle',
    error_message: null,
    sql_fingerprint: `fp-${id}`,
    ...extra
  };
}

describe('waterfall model (C2)', () => {
  it('the seeded N+1 is one lane of six ticks sharing one fingerprint (AC#6)', () => {
    const d = live('request_b_products.json');
    const m = buildWaterfall(d.queries, { start: d.request.start_ts_ms, end: d.request.end_ts_ms });
    expect(m.lanes).toHaveLength(1);
    expect(m.lanes[0]?.label).toBe('PG conn-1 · 6 SQL');
    expect(m.lanes[0]?.tooltip).toContain('c1');
    expect(m.lanes[0]?.ticks.map((t) => t.repeat)).toEqual([6, 6, 6, 6, 6, 6]);
    expect(m.lanes[0]?.ticks.every((t) => t.tables.includes('products'))).toBe(true);
    const offsets = m.lanes[0]?.ticks.map((t) => t.offsetMs) ?? [];
    expect(offsets).toEqual([...offsets].sort((a, b) => a - b));
    expect(offsets[0]).toBeGreaterThan(0);
  });

  it('numbers lanes by first query time, not by raw id, and labels SQL counts', () => {
    const m = buildWaterfall([q('a', 'c9', 50, 5), q('b', 'c2', 10, 5), q('c', 'c9', 60, 5)]);
    expect(m.lanes.map((l) => [l.connectionId, l.label])).toEqual([
      ['c2', 'PG conn-1 · 1 SQL'],
      ['c9', 'PG conn-2 · 2 SQL']
    ]);
  });

  it('marks transaction state I/T/E and failures', () => {
    const m = buildWaterfall([
      q('a', 'c1', 0, 2, { tx_state: 'idle' }),
      q('b', 'c1', 5, 2, { tx_state: 'in_transaction' }),
      q('c', 'c1', 9, 2, { tx_state: 'failed', error_message: 'deadlock' })
    ]);
    expect(m.lanes[0]?.ticks.map((t) => [t.tx, t.failed])).toEqual([
      ['I', false],
      ['T', false],
      ['E', true]
    ]);
  });

  it('DB time is the union of parallel work; the rest of the window is app time', () => {
    const m = buildWaterfall([q('a', 'c1', 10, 20), q('b', 'c2', 20, 20), q('c', 'c1', 70, 10)], {
      start: 0,
      end: 100
    });
    expect(m.dbTimeMs).toBe(40);
    expect(m.appTimeMs).toBe(60);
    expect(m.appGaps).toEqual([
      { start: 0, end: 10 },
      { start: 40, end: 70 },
      { start: 80, end: 100 }
    ]);
  });

  it('a query outside the given window widens it instead of falling off the axis', () => {
    const m = buildWaterfall([q('a', 'c1', -5, 10)], { start: 0, end: 50 });
    expect(m.windowStart).toBe(-5);
    expect(m.lanes[0]?.ticks[0]?.offsetMs).toBe(0);
  });

  it('no queries: no lanes, the whole window is app time', () => {
    expect(buildWaterfall([], { start: 0, end: 30 })).toEqual({
      windowStart: 0,
      windowEnd: 30,
      lanes: [],
      dbTimeMs: 0,
      appTimeMs: 30,
      appGaps: [{ start: 0, end: 30 }]
    });
  });

  it('frames play every tick in time order across lanes with a caption', () => {
    const m = buildWaterfall([q('late', 'c1', 50, 5), q('early', 'c2', 10, 3, { tx_state: 'in_transaction' })]);
    const frames = waterfallFrames(m);
    expect(frames.map((f) => f.tickIds[0])).toEqual(['early', 'late']);
    expect(frames[0]?.caption).toBe('Step 1/2 · PG conn-1 · products · 3 ms · Tx T');
  });

  it('step frames light the ticks of each step and focus the step', () => {
    const m = buildWaterfall([
      q('a', 'c1', 0, 5, { request_id: 'r1' }),
      q('b', 'c2', 10, 5, { request_id: 'r2' }),
      q('c', 'c1', 2000, 5, { request_id: 'r3' })
    ]);
    const frames = stepFrames(
      [
        { key: 's1', label: 'GET /a', start: 0, end: 50, requestIds: ['r1', 'r2'] },
        { key: 's2', label: 'POST /b', start: 2000, end: 2050, requestIds: ['r3'] }
      ],
      m
    );
    expect(frames.map((f) => [f.caption, f.tickIds, f.focusKey])).toEqual([
      ['Step 1/2 · GET /a', ['a', 'b'], 's1'],
      ['Step 2/2 · POST /b', ['c'], 's2']
    ]);
  });

  it('mergeIntervals joins touching and overlapping spans', () => {
    expect(mergeIntervals([{ start: 5, end: 8 }, { start: 0, end: 5 }, { start: 10, end: 12 }])).toEqual([
      { start: 0, end: 8 },
      { start: 10, end: 12 }
    ]);
  });

  it('appends Redis connection lanes alongside Postgres lanes', () => {
    const redisEvents: RedisEvent[] = [
      {
        id: 'red-1',
        capture_id: null,
        connection_id: 'redis-c1',
        request_id: 'r1',
        attribution: 'likely',
        command: 'GET',
        key_redacted: 'user:1',
        key_pattern: 'user::id',
        payload_bytes: 32,
        has_ttl: false,
        has_count: false,
        is_hit: true,
        error_message: null,
        start_ts_ms: 20,
        end_ts_ms: 23,
        duration_ms: 3
      },
      {
        id: 'red-2',
        capture_id: null,
        connection_id: 'redis-c1',
        request_id: 'r1',
        attribution: 'likely',
        command: 'SET',
        key_redacted: 'user:1',
        key_pattern: 'user::id',
        payload_bytes: 40,
        has_ttl: false,
        has_count: false,
        is_hit: null,
        error_message: null,
        start_ts_ms: 25,
        end_ts_ms: 28,
        duration_ms: 3
      }
    ];
    const m = buildWaterfall([q('q1', 'pg-c1', 10, 5)], { start: 0, end: 40 }, redisEvents);
    expect(m.lanes.map((l) => l.label)).toEqual(['PG conn-1 · 1 SQL', 'Redis conn-1 · 2 cmds']);
    expect(m.dbTimeMs).toBe(11);
  });
});
