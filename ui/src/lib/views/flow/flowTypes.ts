import type { Node } from '@xyflow/svelte';
import type { CanvasTextAnnotation, Finding, FlowStep, RuleClass } from '../../api/types';
import type { CanvasEdge } from '../../canvas/types';
import { formatEndpoint, severityRank } from '../../domain/severity';
import { stepLanes } from '../../flow/steps';

export interface FlowStepLaneView {
  method: string;
  normalized_route: string;
  endpoint: string;
  hit_count: number;
  findingCount: number;
  highestSeverity: RuleClass | null;
}

export interface FlowStepNodeData extends Record<string, unknown> {
  kind: 'endpoint';
  order: number;
  stepKey: string;
  firstLaneEndpoint: string;
  lanes: FlowStepLaneView[];
  isManual: boolean;
  selected: boolean;
  highestSeverity: RuleClass | null;
  interactive: boolean;
  /** Step Play: the step of the active frame. */
  playActive?: boolean;
  onRemoveStep?: (order: number) => void;
}

export type FlowStepCanvasNode = Node<FlowStepNodeData, 'flowStep'>;

export const FONT_SIZE_STEPS = [10, 11, 12, 13, 15, 18, 22, 28, 36, 48] as const;

export const TEXT_COLOR_SWATCHES: readonly { value: string; label: string; bg: string }[] = [
  { value: '', label: 'Default', bg: 'var(--foreground)' },
  { value: '#8A93A5', label: 'Muted', bg: '#8A93A5' },
  { value: '#EA4B3E', label: 'Accent', bg: '#EA4B3E' },
  { value: '#F59E0B', label: 'Amber', bg: '#F59E0B' },
  { value: '#10B981', label: 'Emerald', bg: '#10B981' }
];

export const stepNodeKey = (order: number): string => `step-${order}`;

export function highestSeverityOf(items: readonly { class: RuleClass }[]): RuleClass | null {
  let best: RuleClass | null = null;
  for (const item of items) {
    if (severityRank(item.class) < severityRank(best)) {
      best = item.class;
    }
  }
  return best;
}

export function buildLaneViews(step: FlowStep, findings: readonly Finding[]): FlowStepLaneView[] {
  return stepLanes(step).map((lane) => {
    const matched = findings.filter(
      (f) =>
        f.method.toUpperCase() === lane.method.toUpperCase() &&
        f.route === lane.normalized_route
    );
    return {
      method: lane.method,
      normalized_route: lane.normalized_route,
      endpoint: lane.endpoint || formatEndpoint(lane.method, lane.normalized_route),
      hit_count: lane.hit_count,
      findingCount: matched.length,
      highestSeverity: highestSeverityOf(matched)
    };
  });
}

export function isStepClean(lanes: readonly FlowStepLaneView[]): boolean {
  return lanes.every((lane) => lane.findingCount === 0);
}

export function computeColumnLayout(
  steps: readonly FlowStep[]
): Record<string, { x: number; y: number }> {
  const out: Record<string, { x: number; y: number }> = {};
  let y = 110;
  for (const step of steps) {
    const lanes = stepLanes(step);
    out[stepNodeKey(step.order)] = { x: 70, y };
    y += 54 + Math.max(1, lanes.length) * 40 + 36;
  }
  return out;
}

export function createDefaultHeaders(): CanvasTextAnnotation[] {
  return [
    {
      id: 'hdr_flow_steps',
      x: 70,
      y: 56,
      text: 'Flow Steps',
      fontSize: 13,
      fontWeight: 700,
      color: '',
      isHeader: true
    },
    {
      id: 'hdr_db_activity',
      x: 438,
      y: 56,
      text: 'Database Activity',
      fontSize: 13,
      fontWeight: 700,
      color: '',
      isHeader: true
    },
    {
      id: 'hdr_findings',
      x: 748,
      y: 56,
      text: 'Findings',
      fontSize: 13,
      fontWeight: 700,
      color: '',
      isHeader: true
    }
  ];
}

export function normalizeCanvasTexts(items: readonly CanvasTextAnnotation[]): CanvasTextAnnotation[] {
  return items.map((item) => ({
    id: item.id,
    x: item.x,
    y: item.y,
    text: item.text,
    fontSize: Math.min(48, Math.max(10, item.fontSize || 13)),
    fontWeight: item.fontWeight >= 600 ? 700 : 400,
    color: item.color ?? '',
    ...(item.isHeader ? { isHeader: true } : {})
  }));
}

export function buildFlowGraph(params: {
  steps: readonly FlowStep[];
  findings: readonly Finding[];
  layoutNodes: Readonly<Record<string, { x: number; y: number }>>;
  collapseClean: boolean;
  selectedStepKey: string | null;
  isManual: boolean;
  interactive: boolean;
  onRemoveStep?: (order: number) => void;
}): { nodes: FlowStepCanvasNode[]; edges: CanvasEdge[] } {
  const defaultPos = computeColumnLayout(params.steps);
  const nodes: FlowStepCanvasNode[] = [];
  const edges: CanvasEdge[] = [];

  for (const step of params.steps) {
    const key = stepNodeKey(step.order);
    const lanes = buildLaneViews(step, params.findings);
    if (params.collapseClean && isStepClean(lanes)) continue;

    const pos = params.layoutNodes[key] ?? defaultPos[key] ?? { x: 70, y: 110 };
    const stepSev = highestSeverityOf(
      lanes.flatMap((l) => (l.highestSeverity ? [{ class: l.highestSeverity }] : []))
    );
    const firstEndpoint =
      lanes[0]?.endpoint ?? formatEndpoint(step.method, step.normalized_route);

    nodes.push({
      id: key,
      type: 'flowStep',
      position: { x: pos.x, y: pos.y },
      data: {
        kind: 'endpoint',
        order: step.order,
        stepKey: key,
        firstLaneEndpoint: firstEndpoint,
        lanes,
        isManual: params.isManual,
        selected: params.selectedStepKey === key,
        highestSeverity: stepSev,
        interactive: params.interactive,
        onRemoveStep: params.onRemoveStep
      }
    });
  }

  for (let i = 1; i < nodes.length; i++) {
    const prev = nodes[i - 1];
    const curr = nodes[i];
    edges.push({
      id: `flow-seq:${prev.id}->${curr.id}`,
      type: 'veinEdge',
      source: prev.id,
      target: curr.id,
      data: {
        kind: 'endpoint_table',
        dimmed: false,
        highlighted: false
      }
    });
  }

  return { nodes, edges };
}
