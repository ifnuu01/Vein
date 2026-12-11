import { apiClient } from '../../api/client';
import type { FeatureFlow, Finding, WorkspaceMap } from '../../api/types';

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
