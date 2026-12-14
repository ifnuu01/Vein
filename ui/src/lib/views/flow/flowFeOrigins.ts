import { apiClient } from '../../api/client';
import type { FeOrigin, FlowStep } from '../../api/types';
import { parseTraceparentTraceId } from '../../domain/traceparent';
import { stepLanes } from '../../flow/steps';

const CONCURRENCY = 6;

export interface FeOriginsNotice {
  kind: 'error' | 'empty';
  message: string;
}

export async function resolveStepTraceMap(
  steps: readonly FlowStep[],
  existing: ReadonlyMap<string, string | null>
): Promise<Map<string, string | null>> {
  const next = new Map(existing);
  const missing: string[] = [];

  for (const step of steps) {
    for (const lane of stepLanes(step)) {
      for (const reqId of lane.request_ids) {
        if (!next.has(reqId) && !missing.includes(reqId)) missing.push(reqId);
      }
    }
  }

  for (let i = 0; i < missing.length; i += CONCURRENCY) {
    const batch = missing.slice(i, i + CONCURRENCY);
    const results = await Promise.allSettled(
      batch.map((id) => apiClient.getRequestDetail(id))
    );
    batch.forEach((id, idx) => {
      const res = results[idx];
      next.set(
        id,
        res?.status === 'fulfilled' ? parseTraceparentTraceId(res.value.request.traceparent) : null
      );
    });
  }

  return next;
}

export async function fetchFeOriginsWithTraces(
  captureId: string | null,
  steps: readonly FlowStep[],
  existingTraceMap: ReadonlyMap<string, string | null>
): Promise<{ origins: FeOrigin[]; traceMap: Map<string, string | null> }> {
  const origins = await apiClient.getFeOrigins(captureId);
  if (origins.length === 0) {
    return { origins: [], traceMap: new Map(existingTraceMap) };
  }
  const traceMap = await resolveStepTraceMap(steps, existingTraceMap);
  return { origins, traceMap };
}

export interface FeOriginsControllerOpts {
  getShow: () => boolean;
  setShow: (next: boolean) => void;
  getCaptureId: () => string | null;
  getSteps: () => readonly FlowStep[];
  getTraceMap: () => ReadonlyMap<string, string | null>;
  setTraceMap: (next: Map<string, string | null>) => void;
  setOrigins: (next: FeOrigin[]) => void;
  setNotice: (next: FeOriginsNotice | null) => void;
  onClearSelectedFeOrigin: () => void;
  onOriginsLoaded: () => void;
}

export function createFeOriginsController(opts: FeOriginsControllerOpts): {
  toggle: () => Promise<void>;
  ensureLoadedForPlay: () => Promise<boolean>;
  reset: () => void;
} {
  let seq = 0;
  let loadedOriginsCount = 0;

  function reset(): void {
    seq += 1;
    loadedOriginsCount = 0;
    opts.setShow(false);
    opts.setOrigins([]);
    opts.setNotice(null);
    opts.setTraceMap(new Map());
  }

  async function toggle(): Promise<void> {
    if (opts.getShow()) {
      opts.setShow(false);
      opts.setNotice(null);
      opts.onClearSelectedFeOrigin();
      return;
    }
    opts.setShow(true);
    opts.setNotice(null);
    const curSeq = ++seq;
    try {
      const res = await fetchFeOriginsWithTraces(
        opts.getCaptureId(),
        opts.getSteps(),
        opts.getTraceMap()
      );
      if (curSeq !== seq || !opts.getShow()) return;
      loadedOriginsCount = res.origins.length;
      opts.setOrigins(res.origins);
      opts.setTraceMap(res.traceMap);
      if (res.origins.length === 0) {
        opts.setNotice({ kind: 'empty', message: 'Belum ada data FE Origins untuk capture ini.' });
      } else {
        opts.onOriginsLoaded();
      }
    } catch (err: unknown) {
      if (curSeq !== seq || !opts.getShow()) return;
      loadedOriginsCount = 0;
      opts.setOrigins([]);
      opts.setNotice({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Gagal memuat FE Origins.'
      });
    }
  }

  async function ensureLoadedForPlay(): Promise<boolean> {
    if (opts.getShow()) {
      return loadedOriginsCount > 0;
    }
    const captureId = opts.getCaptureId();
    if (!captureId) return false;
    const curSeq = ++seq;
    try {
      const res = await fetchFeOriginsWithTraces(
        captureId,
        opts.getSteps(),
        opts.getTraceMap()
      );
      if (curSeq !== seq) return false;
      loadedOriginsCount = res.origins.length;
      if (res.origins.length === 0) {
        return false;
      }
      opts.setOrigins(res.origins);
      opts.setTraceMap(res.traceMap);
      opts.setNotice(null);
      opts.setShow(true);
      opts.onOriginsLoaded();
      return true;
    } catch {
      return false;
    }
  }

  return { toggle, ensureLoadedForPlay, reset };
}
