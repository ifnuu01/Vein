import type { FeOrigin, FlowStep } from '../../api/types';
import { matchFeOriginsToSteps } from './flowGraph';
import type { FlowActivePlayTarget } from './flowReplay';
import { stepTableNodeId } from './flowTraceExpand';
import { stepNodeKey, type FlowCanvasNode } from './flowTypes';

export const LONG_FLOW_THRESHOLD = 5;

/** Collects all canvas node IDs belonging to one step row in left-to-right causal order. */
export function rowNodeIdsForStep(stepKey: string, nodes: readonly FlowCanvasNode[]): string[] {
  const feIds: string[] = [];
  let hasStep = false;
  const subIds: string[] = [];

  for (const n of nodes) {
    if (n.type === 'fe_origin' && n.data.stepKey === stepKey) {
      feIds.push(n.id);
    } else if (n.id === stepKey) {
      hasStep = true;
    } else if (n.id.startsWith(`${stepKey}:`)) {
      subIds.push(n.id);
    }
  }

  const out = [...feIds];
  if (hasStep) out.push(stepKey);
  out.push(...subIds);
  return out;
}

/** Picks readable focus nodes for Step Play, narrowing multi-lane or SQL-expanded rows to the active lane. */
export function focusIdsForPlayTarget(
  stepKey: string,
  playTarget: FlowActivePlayTarget | null,
  nodes: readonly FlowCanvasNode[]
): string[] {
  if (!playTarget || playTarget.lanePrefix === null) {
    return rowNodeIdsForStep(stepKey, nodes);
  }

  const prefix = playTarget.lanePrefix;
  const isMultiLane = prefix !== stepKey;
  const subNodes = nodes.filter((n) => n.id === prefix || n.id.startsWith(`${prefix}:`));
  const tableCount = subNodes.filter((n) => n.data.kind === 'table').length;
  const hasExpandedPatternCard = subNodes.some((n) => n.data.kind === 'pattern' && n.data.expanded);

  const ids: string[] = [];
  if (!isMultiLane && playTarget.isFirstInStep) {
    for (const n of nodes) {
      if (n.type === 'fe_origin' && n.data.stepKey === stepKey && n.data.playActive) {
        ids.push(n.id);
      }
    }
  }
  if (!isMultiLane) ids.push(stepKey);

  if (hasExpandedPatternCard || tableCount > 2) {
    if (isMultiLane) ids.push(prefix);
    if (playTarget.table) {
      const activeTblId = stepTableNodeId(prefix, playTarget.table);
      ids.push(activeTblId);
      for (const n of subNodes) {
        if (
          n.data.kind === 'pattern' &&
          n.data.tableNodeId === activeTblId &&
          n.data.sqlFingerprint === playTarget.fingerprint
        ) {
          ids.push(n.id);
        }
      }
    }
    const resp = subNodes.find((n) => n.data.kind === 'response');
    if (resp) ids.push(resp.id);
    return ids.length > 0 ? ids : rowNodeIdsForStep(stepKey, nodes);
  }

  for (const n of subNodes) {
    if (!ids.includes(n.id)) ids.push(n.id);
  }
  return ids.length > 0 ? ids : rowNodeIdsForStep(stepKey, nodes);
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
