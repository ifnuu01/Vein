export function fmtTime(tsMs: number): string {
  return new Date(tsMs).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  });
}

export function fmtNum(n: number): string {
  if (!Number.isFinite(n)) return '–';
  return Number.isInteger(n) ? String(n) : n.toFixed(1);
}

/** Signed value as served by the API (e.g. `delta_avg_queries_per_req`); never recomputed. */
export function fmtSignedNum(delta: number): string {
  if (!Number.isFinite(delta)) return '–';
  return `${delta > 0 ? '+' : ''}${fmtNum(delta)}`;
}

export function fmtSignedMs(delta: number): string {
  if (!Number.isFinite(delta)) return '–';
  return `${delta > 0 ? '+' : ''}${fmtNum(delta)}ms`;
}
