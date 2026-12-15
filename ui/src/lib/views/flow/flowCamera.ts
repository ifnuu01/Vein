import type { FeOrigin, FlowStep } from '../../api/types';
import { matchFeOriginsToSteps } from './flowGraph';
import { stepDbNodeKey, stepFindingNodeKey, stepNodeKey, type FlowCanvasNode } from './flowTypes';

export const LONG_FLOW_THRESHOLD = 5;

/** Collects all canvas node IDs belonging to one step row in left-to-right causal order. */
export function rowNodeIdsForStep(stepKey: string, nodes: readonly FlowCanvasNode[]): string[] {
  const order = Number(stepKey.replace(/^step-/, ''));
  const dbId = Number.isFinite(order) ? stepDbNodeKey(order) : `${stepKey}:db`;
  const findingId = Number.isFinite(order) ? stepFindingNodeKey(order) : `${stepKey}:findings`;

  const feIds: string[] = [];
  let hasStep = false;
  let hasDb = false;
  let hasFinding = false;

  for (const n of nodes) {
    if (n.type === 'fe_origin' && n.data.stepKey === stepKey) {
      feIds.push(n.id);
    } else if (n.id === stepKey) {
      hasStep = true;
    } else if (n.id === dbId) {
      hasDb = true;
    } else if (n.id === findingId) {
      hasFinding = true;
    }
  }

  const out = [...feIds];
  if (hasStep) out.push(stepKey);
  if (hasDb) out.push(dbId);
  if (hasFinding) out.push(findingId);
  return out;
}

/**
 * For long flows (>5 steps), returns the node IDs of the first 3 steps so the initial viewport
 * frames them at a readable zoom instead of shrinking 15+ steps down to 20%.
 */
export function initialFocusIdsForFlow(
  steps: readonly FlowStep[],
  nodes: readonly FlowCanvasNode[]
): string[] | undefined {
  if (steps.length <= LONG_FLOW_THRESHOLD || nodes.length === 0) return undefined;
  const ids: string[] = [];
  for (const s of steps.slice(0, 3)) {
    ids.push(...rowNodeIdsForStep(stepNodeKey(s.order), nodes));
  }
  return ids.length > 0 ? ids : undefined;
}

export interface FlowPageGroup {
  key: string;
  page: string;
  steps: FlowStep[];
}

/** Groups consecutive steps that originated on the same FE page route. */
export function groupStepsByPage(
  steps: readonly FlowStep[],
  feOrigins: readonly FeOrigin[],
  requestTraceIds?: ReadonlyMap<string, string | null>
): FlowPageGroup[] {
  if (steps.length === 0) return [];
  const { byStepOrder } = matchFeOriginsToSteps(feOrigins, steps, requestTraceIds);
  const groups: FlowPageGroup[] = [];

  for (const step of steps) {
    const origins = byStepOrder.get(step.order);
    const page = origins && origins.length > 0 ? origins[0].page : 'Initial / Server';
    const last = groups.at(-1);
    if (last && last.page === page) {
      last.steps.push(step);
    } else {
      groups.push({ key: `${groups.length}:${page}`, page, steps: [step] });
    }
  }
  return groups;
}
