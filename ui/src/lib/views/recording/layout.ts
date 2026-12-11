import type { Node } from '@xyflow/svelte';
import type { CanvasEdge } from '../../canvas/types';
import type { LiveStep } from '../../recording/reducer';

export const STEP_NODE_WIDTH = 500;
const TOP_START_Y = 64;
const STEP_GAP_Y = 36;
const STEP_HEADER_HEIGHT = 38;
const LANE_ROW_HEIGHT = 44;
const STEP_PADDING_Y = 12;

export interface LiveStepNodeData extends Record<string, unknown> {
  step: LiveStep;
}

export type LiveStepNode = Node<LiveStepNodeData, 'liveStep'>;

export function estimateStepHeight(step: LiveStep): number {
  const laneCount = Math.max(1, step.lanes.length);
  return STEP_HEADER_HEIGHT + laneCount * LANE_ROW_HEIGHT + STEP_PADDING_Y;
}

/**
 * Builds SvelteFlow nodes and sequential vertical edges for `steps`.
 * Existing step positions in `positions` are never overwritten, so new steps never shift older ones.
 */
export function buildLiveRecordingGraph(
  steps: readonly LiveStep[],
  positions: Map<string, { x: number; y: number }>,
  anchorX: number
): {
  nodes: LiveStepNode[];
  edges: CanvasEdge[];
  addedStepIds: string[];
} {
  const addedStepIds: string[] = [];

  let maxBottom = TOP_START_Y - STEP_GAP_Y;
  for (const step of steps) {
    const existing = positions.get(step.key);
    if (existing) {
      maxBottom = Math.max(maxBottom, existing.y + estimateStepHeight(step));
    }
  }

  const nodes: LiveStepNode[] = steps.map((step) => {
    let pos = positions.get(step.key);
    if (!pos) {
      const y = maxBottom + STEP_GAP_Y;
      pos = { x: anchorX, y };
      positions.set(step.key, pos);
      maxBottom = y + estimateStepHeight(step);
      addedStepIds.push(step.key);
    }
    return {
      id: step.key,
      type: 'liveStep',
      position: pos,
      data: { step }
    };
  });

  const edges: CanvasEdge[] = [];
  for (let i = 0; i < steps.length - 1; i++) {
    const from = steps[i];
    const to = steps[i + 1];
    edges.push({
      id: `live-edge:${from.key}->${to.key}`,
      type: 'veinEdge',
      source: from.key,
      target: to.key,
      data: {
        kind: 'trace_flow',
        dimmed: false,
        highlighted: false,
        severity: null
      }
    });
  }

  return { nodes, edges, addedStepIds };
}
