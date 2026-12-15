import type { Node } from '@xyflow/svelte';
import type { CanvasTextAnnotation, FeOrigin, Finding, FlowStep, RuleClass } from '../../api/types';
import { formatEndpoint, severityRank } from '../../domain/severity';
import { stepLanes } from '../../flow/steps';

export interface FlowStepRequestView {
  id: string;
  path: string;
  status: number;
  durationMs: number;
  queryCount: number;
  dbTotalMs: number;
}

export interface FlowDbSqlPatternView {
  fingerprint: string;
  sql: string;
  count: number;
  totalMs: number;
  table: string | null;
  failed: boolean;
}

export interface FlowStepLaneView {
  method: string;
  normalized_route: string;
  endpoint: string;
  hit_count: number;
  sqlCount?: number;
  avgDbMs?: number;
  findingCount: number;
  highestSeverity: RuleClass | null;
  requests?: FlowStepRequestView[];
}

export interface FlowStepNodeData extends Record<string, unknown> {
  kind: 'endpoint';
  order: number;
  stepKey: string;
  firstLaneEndpoint: string;
  lanes: FlowStepLaneView[];
  totalSql: number;
  avgDbMs: number;
  hasCaptureMetrics: boolean;
  hasFindings: boolean;
  isManual: boolean;
  selected: boolean;
  dimmed?: boolean;
  highestSeverity: RuleClass | null;
  interactive: boolean;
  /** Step Play: the step of the active frame. */
  playActive?: boolean;
  expanded?: boolean;
  detailsLoading?: boolean;
  onRemoveStep?: (order: number) => void;
}

export type FlowStepCanvasNode = Node<FlowStepNodeData, 'flowStep'>;

export interface FlowDbTableView {
  table: string;
  sqlCount: number;
  hasAmbiguous: boolean;
}

export interface FlowDbNodeData extends Record<string, unknown> {
  kind: 'db';
  order: number;
  stepKey: string;
  tables: FlowDbTableView[];
  totalSql: number;
  hasAmbiguous: boolean;
  hasFindings: boolean;
  selected: boolean;
  dimmed?: boolean;
  interactive: boolean;
  playActive?: boolean;
  expanded?: boolean;
  detailsLoading?: boolean;
  sqlPatterns?: FlowDbSqlPatternView[];
}

export type FlowDbCanvasNode = Node<FlowDbNodeData, 'flowDb'>;

export interface FlowFindingItemView {
  id: string;
  ruleId: string;
  severity: RuleClass;
  summary: string;
  occurrences: number;
}

export interface FlowFindingNodeData extends Record<string, unknown> {
  kind: 'finding';
  order: number;
  stepKey: string;
  findings: FlowFindingItemView[];
  highestSeverity: RuleClass;
  selected: boolean;
  dimmed?: boolean;
  interactive: boolean;
  playActive?: boolean;
  expanded?: boolean;
}

export type FlowFindingCanvasNode = Node<FlowFindingNodeData, 'flowFinding'>;

export interface FlowFeOriginNodeData extends Record<string, unknown> {
  kind: 'fe_origin';
  origin: FeOrigin;
  stepOrder: number;
  stepKey: string;
  selected: boolean;
  dimmed?: boolean;
  interactive: boolean;
  playActive?: boolean;
}

export type FlowFeOriginCanvasNode = Node<FlowFeOriginNodeData, 'fe_origin'>;

export type FlowCanvasNode =
  | FlowStepCanvasNode
  | FlowDbCanvasNode
  | FlowFindingCanvasNode
  | FlowFeOriginCanvasNode;

export const FONT_SIZE_STEPS = [10, 11, 12, 13, 15, 18, 22, 28, 36, 48] as const;

export const TEXT_COLOR_SWATCHES: readonly { value: string; label: string; bg: string }[] = [
  { value: '', label: 'Default', bg: 'var(--foreground)' },
  { value: '#8A93A5', label: 'Muted', bg: '#8A93A5' },
  { value: '#EA4B3E', label: 'Accent', bg: '#EA4B3E' },
  { value: '#F59E0B', label: 'Amber', bg: '#F59E0B' },
  { value: '#10B981', label: 'Emerald', bg: '#10B981' }
];

export const stepNodeKey = (order: number): string => `step-${order}`;
export const stepDbNodeKey = (order: number): string => `step-${order}:db`;
export const stepFindingNodeKey = (order: number): string => `step-${order}:findings`;
export const feOriginNodeKey = (id: string): string => `fe-origin:${id}`;

export interface FlowSelectionTarget {
  nodeId: string;
  order: number;
  kind: 'step' | 'db' | 'findings' | 'fe_origin';
  step: FlowStep;
  feOrigin?: FeOrigin;
}

export function resolveFlowSelection(
  nodeId: string | null,
  steps: readonly FlowStep[],
  feOriginMatches?: ReadonlyMap<string, { origin: FeOrigin; step: FlowStep }>
): FlowSelectionTarget | null {
  if (!nodeId) return null;
  if (nodeId.startsWith('fe-origin:')) {
    const match = feOriginMatches?.get(nodeId);
    return match
      ? {
          nodeId,
          order: match.step.order,
          kind: 'fe_origin',
          step: match.step,
          feOrigin: match.origin
        }
      : null;
  }
  const m = /^step-(\d+)(?::(db|findings))?$/.exec(nodeId);
  if (!m) return null;
  const order = Number(m[1]);
  const kind: FlowSelectionTarget['kind'] =
    m[2] === 'db' ? 'db' : m[2] === 'findings' ? 'findings' : 'step';
  const step = steps.find((s) => s.order === order);
  return step ? { nodeId, order, kind, step } : null;
}

export function highestSeverityOf(items: readonly { class: RuleClass }[]): RuleClass | null {
  let best: RuleClass | null = null;
  for (const item of items) {
    if (severityRank(item.class) < severityRank(best)) {
      best = item.class;
    }
  }
  return best;
}

export function buildLaneViews(
  step: FlowStep,
  findings: readonly Finding[],
  endpointMetrics?: ReadonlyMap<string, { totalSql: number; avgDbMs: number }>
): FlowStepLaneView[] {
  return stepLanes(step).map((lane) => {
    const methodUpper = lane.method.toUpperCase();
    const matched = findings.filter(
      (f) => f.method.toUpperCase() === methodUpper && f.route === lane.normalized_route
    );
    const metrics = endpointMetrics?.get(`${methodUpper} ${lane.normalized_route}`);
    return {
      method: lane.method,
      normalized_route: lane.normalized_route,
      endpoint: lane.endpoint || formatEndpoint(lane.method, lane.normalized_route),
      hit_count: lane.hit_count,
      ...(metrics ? { sqlCount: metrics.totalSql, avgDbMs: metrics.avgDbMs } : {}),
      findingCount: matched.length,
      highestSeverity: highestSeverityOf(matched)
    };
  });
}

export function isStepClean(lanes: readonly FlowStepLaneView[]): boolean {
  return lanes.every((lane) => lane.findingCount === 0);
}

export function createDefaultHeaders(): CanvasTextAnnotation[] {
  return [
    {
      id: 'hdr_flow_steps',
      x: 60,
      y: 52,
      text: 'Flow Steps',
      fontSize: 13,
      fontWeight: 700,
      color: '',
      isHeader: true
    },
    {
      id: 'hdr_db_activity',
      x: 560,
      y: 52,
      text: 'Database Activity',
      fontSize: 13,
      fontWeight: 700,
      color: '',
      isHeader: true
    },
    {
      id: 'hdr_findings',
      x: 1010,
      y: 52,
      text: 'Findings',
      fontSize: 13,
      fontWeight: 700,
      color: '',
      isHeader: true
    }
  ];
}

export function resetDefaultHeaderPositions(
  texts: readonly CanvasTextAnnotation[]
): CanvasTextAnnotation[] {
  const defaults = new Map(createDefaultHeaders().map((h) => [h.id, h]));
  return texts.map((item) => {
    const def = item.isHeader ? defaults.get(item.id) : undefined;
    return def ? { ...item, x: def.x, y: def.y } : item;
  });
}

export function normalizeCanvasTexts(items: readonly CanvasTextAnnotation[]): CanvasTextAnnotation[] {
  return items.map((item) => {
    let x = item.x;
    if (item.isHeader) {
      if (item.id === 'hdr_flow_steps' && x === 70) x = 60;
      else if (item.id === 'hdr_db_activity' && x === 472) x = 560;
      else if (item.id === 'hdr_findings' && x === 816) x = 1010;
    }
    return {
      id: item.id,
      x,
      y: item.y,
      text: item.text,
      fontSize: Math.min(48, Math.max(10, item.fontSize || 13)),
      fontWeight: item.fontWeight >= 600 ? 700 : 400,
      color: item.color ?? '',
      ...(item.isHeader ? { isHeader: true } : {})
    };
  });
}
