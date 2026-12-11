import { apiClient } from '../../api/client';
import type { FeatureFlow, Finding, FlowWrite, WorkspaceMap } from '../../api/types';

export interface LoadedFlowBundle {
  flow: FeatureFlow;
  findings: Finding[];
  captureMap: WorkspaceMap | null;
}

export async function fetchFlowBundle(flowId: string): Promise<LoadedFlowBundle> {
  const flow = await apiClient.getFlow(flowId);
  if (flow.capture_id && flow.capture_status !== 'expired') {
    const [findings, captureMap] = await Promise.all([
      apiClient.getFindings(flow.capture_id),
      apiClient.getMap(flow.capture_id)
    ]);
    return { flow, findings, captureMap };
  }
  return { flow, findings: [], captureMap: null };
}

export function createManualFlowId(): string {
  return `manual_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
}

export interface FlowSaverOptions {
  getFlowId: () => string | null;
  onAssignFlowId: (id: string) => void;
  buildPayload: () => FlowWrite;
  onError: (message: string | null) => void;
  debounceMs?: number;
}

export interface FlowSaver {
  schedule: (immediate?: boolean) => void;
  flush: () => Promise<void>;
  dispose: () => void;
}

/** Creates a debounced, serialized saver that assigns an id on first manual save. */
export function createFlowSaver(opts: FlowSaverOptions): FlowSaver {
  const debounceMs = opts.debounceMs ?? 400;
  let saveTimer: ReturnType<typeof setTimeout> | null = null;
  let saveInFlight = false;
  let saveQueued = false;

  async function flush(): Promise<void> {
    if (saveTimer) {
      clearTimeout(saveTimer);
      saveTimer = null;
    }
    if (saveInFlight) {
      saveQueued = true;
      return;
    }
    saveInFlight = true;
    try {
      let flowId = opts.getFlowId();
      if (flowId === null) {
        flowId = createManualFlowId();
        opts.onAssignFlowId(flowId);
      }
      await apiClient.saveFlow(flowId, opts.buildPayload());
      opts.onError(null);
    } catch (err: unknown) {
      opts.onError(err instanceof Error ? err.message : 'Gagal menyimpan Feature Flow.');
    } finally {
      saveInFlight = false;
      if (saveQueued) {
        saveQueued = false;
        void flush();
      }
    }
  }

  function schedule(immediate = false): void {
    if (saveTimer) {
      clearTimeout(saveTimer);
      saveTimer = null;
    }
    if (immediate) {
      void flush();
      return;
    }
    saveTimer = setTimeout(() => {
      saveTimer = null;
      void flush();
    }, debounceMs);
  }

  function dispose(): void {
    if (saveTimer) {
      clearTimeout(saveTimer);
      saveTimer = null;
    }
  }

  return { schedule, flush, dispose };
}
