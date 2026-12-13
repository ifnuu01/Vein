/**
 * Extracts the 32-hex-char trace ID from a W3C `traceparent` header
 * (`00-<traceId>-<spanId>-<flags>`), returning lowercase hex or `null`.
 */
export function parseTraceparentTraceId(traceparent: string | null | undefined): string | null {
  if (!traceparent) return null;
  const parts = traceparent.trim().split('-');
  if (parts.length !== 4) return null;
  const [version, traceId, spanId, flags] = parts;
  if (!/^[0-9a-f]{2}$/i.test(version) || version.toLowerCase() === 'ff') return null;
  if (!/^[0-9a-f]{32}$/i.test(traceId) || /^0+$/.test(traceId)) return null;
  if (!/^[0-9a-f]{16}$/i.test(spanId) || /^0+$/.test(spanId)) return null;
  if (!/^[0-9a-f]{2}$/i.test(flags)) return null;
  return traceId.toLowerCase();
}
