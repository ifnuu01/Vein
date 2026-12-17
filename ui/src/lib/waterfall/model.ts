/**
 * C2: connection waterfall. Queries -> one lane per Postgres connection, one tick per query at its
 * real time position, gaps between DB work = app time, transaction state per tick.
 *
 * - Lanes are numbered `PG conn-1..N` by the time of their first query (raw ids like `c3` stay in
 *   the tooltip), and labelled with their SQL count.
 * - `repeat` on a tick counts how often its fingerprint runs on that connection, so an N+1 shows
 *   as a row of ticks sharing one high number.
 * - DB time is the union of query intervals (parallel connections are not double counted); app
 *   time is the rest of the window.
 */
import type { EnrichedQueryEvent, RedisEvent, TxState } from '../api/types';

export type TxMark = 'I' | 'T' | 'E';

export const TX_MARK: Record<TxState, TxMark> = { idle: 'I', in_transaction: 'T', failed: 'E' };

export interface WaterfallTick {
  queryId: string;
  requestId: string | null;
  connectionId: string;
  start: number;
  end: number;
  durationMs: number;
  /** Offset from the window start, ms. */
  offsetMs: number;
  tx: TxMark;
  fingerprint: string;
  sqlNormalized?: string;
  tables: string[];
  /** How many queries on this lane share the fingerprint (>1 = repeated, the N+1 signal). */
  repeat: number;
  failed: boolean;
}

export interface WaterfallLane {
  connectionId: string;
  /** `PG conn-N · M SQL` */
  label: string;
  tooltip: string;
  ticks: WaterfallTick[];
}

export interface Interval {
  start: number;
  end: number;
}

export interface WaterfallModel {
  windowStart: number;
  windowEnd: number;
  lanes: WaterfallLane[];
  dbTimeMs: number;
  appTimeMs: number;
  appGaps: Interval[];
}

export interface WaterfallWindow {
  start: number;
  end: number;
}

/**
 * @param window the request (or flow step) span; defaults to the span of the queries. Queries
 *   outside it widen it, so no tick is ever drawn off the axis.
 */
export function buildWaterfall(
  queries: readonly EnrichedQueryEvent[],
  window?: WaterfallWindow,
  redisEvents: readonly RedisEvent[] = []
): WaterfallModel {
  const sorted = [...queries].sort((a, b) => a.start_ts_ms - b.start_ts_ms || (a.id < b.id ? -1 : 1));
  const sortedRedis = [...redisEvents].sort(
    (a, b) => a.start_ts_ms - b.start_ts_ms || (a.id < b.id ? -1 : 1)
  );
  const windowStart = Math.min(
    window?.start ?? Infinity,
    ...sorted.map((q) => q.start_ts_ms),
    ...sortedRedis.map((r) => r.start_ts_ms)
  );
  const windowEnd = Math.max(
    window?.end ?? -Infinity,
    ...sorted.map((q) => q.end_ts_ms),
    ...sortedRedis.map((r) => r.end_ts_ms)
  );
  if (sorted.length === 0 && sortedRedis.length === 0) {
    const start = Number.isFinite(windowStart) ? windowStart : 0;
    const end = Number.isFinite(windowEnd) ? windowEnd : start;
    return {
      windowStart: start,
      windowEnd: end,
      lanes: [],
      dbTimeMs: 0,
      appTimeMs: Math.max(0, end - start),
      appGaps: end > start ? [{ start, end }] : []
    };
  }

  const byConnection = new Map<string, EnrichedQueryEvent[]>();
  for (const q of sorted) {
    const list = byConnection.get(q.connection_id) ?? [];
    list.push(q);
    byConnection.set(q.connection_id, list);
  }

  const lanes: WaterfallLane[] = [...byConnection.entries()].map(([connectionId, list], index) => {
    const repeats = new Map<string, number>();
    for (const q of list) repeats.set(q.sql_fingerprint, (repeats.get(q.sql_fingerprint) ?? 0) + 1);
    const n = index + 1;
    const sql = `${list.length} SQL`;
    const span = (list.at(-1)?.end_ts_ms ?? 0) - (list[0]?.start_ts_ms ?? 0);
    return {
      connectionId,
      label: `PG conn-${n} · ${sql}`,
      tooltip: `Postgres connection ${connectionId} · ${sql} · ${span} ms from first to last query`,
      ticks: list.map((q) => ({
        queryId: q.id,
        requestId: q.request_id,
        connectionId,
        start: q.start_ts_ms,
        end: q.end_ts_ms,
        durationMs: q.duration_ms,
        offsetMs: q.start_ts_ms - windowStart,
        tx: TX_MARK[q.tx_state],
        fingerprint: q.sql_fingerprint,
        sqlNormalized: q.sql_normalized,
        tables: q.meta.sql_facts?.tables ?? [],
        repeat: repeats.get(q.sql_fingerprint) ?? 1,
        failed: q.error_message !== null || q.tx_state === 'failed'
      }))
    };
  });

  const byRedisConn = new Map<string, RedisEvent[]>();
  for (const r of sortedRedis) {
    const list = byRedisConn.get(r.connection_id) ?? [];
    list.push(r);
    byRedisConn.set(r.connection_id, list);
  }
  const redisLanes: WaterfallLane[] = [...byRedisConn.entries()].map(
    ([connectionId, list], index) => {
      const repeats = new Map<string, number>();
      for (const r of list) {
        const key = `${r.command}:${r.key_pattern ?? '*'}`;
        repeats.set(key, (repeats.get(key) ?? 0) + 1);
      }
      const n = index + 1;
      const cmds = `${list.length} cmds`;
      return {
        connectionId,
        label: `Redis conn-${n} · ${cmds}`,
        tooltip: `Redis connection ${connectionId} · ${cmds}`,
        ticks: list.map((r) => {
          const patKey = `${r.command}:${r.key_pattern ?? '*'}`;
          return {
            queryId: r.id,
            requestId: r.request_id,
            connectionId,
            start: r.start_ts_ms,
            end: r.end_ts_ms,
            durationMs: r.duration_ms,
            offsetMs: r.start_ts_ms - windowStart,
            tx: 'I' as TxMark,
            fingerprint: patKey,
            sqlNormalized: `${r.command} ${r.key_redacted ?? ''}`.trim(),
            tables: ['redis'],
            repeat: repeats.get(patKey) ?? 1,
            failed: r.error_message !== null
          };
        })
      };
    }
  );
  const allLanes = [...lanes, ...redisLanes];

  const busy = mergeIntervals([
    ...sorted.map((q) => ({ start: q.start_ts_ms, end: q.end_ts_ms })),
    ...sortedRedis.map((r) => ({ start: r.start_ts_ms, end: r.end_ts_ms }))
  ]);
  const dbTimeMs = busy.reduce((sum, iv) => sum + (iv.end - iv.start), 0);
  const appGaps: Interval[] = [];
  let cursor = windowStart;
  for (const iv of busy) {
    if (iv.start > cursor) appGaps.push({ start: cursor, end: iv.start });
    cursor = Math.max(cursor, iv.end);
  }
  if (windowEnd > cursor) appGaps.push({ start: cursor, end: windowEnd });

  return {
    windowStart,
    windowEnd,
    lanes: allLanes,
    dbTimeMs,
    appTimeMs: Math.max(0, windowEnd - windowStart - dbTimeMs),
    appGaps
  };
}

export function mergeIntervals(intervals: readonly Interval[]): Interval[] {
  const sorted = [...intervals].sort((a, b) => a.start - b.start);
  const out: Interval[] = [];
  for (const iv of sorted) {
    const last = out.at(-1);
    if (last && iv.start <= last.end) last.end = Math.max(last.end, iv.end);
    else out.push({ ...iv });
  }
  return out;
}

/**
 * One Step Play position. Trace plays every query (`waterfallFrames`); Feature Flow plays every
 * step (`stepFrames`). `tickIds` are the ticks to light up; `focusKey` is the canvas item to
 * highlight (a step key in a flow, `null` for a query frame: the view maps the tick to its node).
 */
export interface PlayFrame {
  index: number;
  start: number;
  end: number;
  caption: string;
  tickIds: string[];
  focusKey: string | null;
}

export function waterfallFrames(model: WaterfallModel): PlayFrame[] {
  const all = model.lanes.flatMap((lane) => lane.ticks.map((tick) => ({ tick, lane })));
  all.sort((a, b) => a.tick.start - b.tick.start || (a.tick.queryId < b.tick.queryId ? -1 : 1));
  return all.map(({ tick, lane }, i) => {
    const connLabel = lane.label.split(' · ')[0] ?? lane.connectionId;
    const table = tick.tables[0] ?? 'SQL';
    return {
      index: i,
      start: tick.start,
      end: tick.end,
      caption: `Step ${i + 1}/${all.length} · ${connLabel} · ${table} · ${tick.durationMs} ms · Tx ${tick.tx}`,
      tickIds: [tick.queryId],
      focusKey: null
    };
  });
}

export interface PlayableStep {
  key: string;
  label: string;
  start: number;
  end: number;
  requestIds: readonly string[];
}

/** Feature Flow: one frame per step, lighting the ticks of that step's requests. */
export function stepFrames(steps: readonly PlayableStep[], model: WaterfallModel): PlayFrame[] {
  const ticks = model.lanes.flatMap((l) => l.ticks);
  return steps.map((step, i) => {
    const ids = new Set(step.requestIds);
    return {
      index: i,
      start: step.start,
      end: step.end,
      caption: `Step ${i + 1}/${steps.length} · ${step.label}`,
      tickIds: ticks.filter((t) => t.requestId !== null && ids.has(t.requestId)).map((t) => t.queryId),
      focusKey: step.key
    };
  });
}
