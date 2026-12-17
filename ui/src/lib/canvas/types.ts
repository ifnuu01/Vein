import type { Edge, Node } from '@xyflow/svelte';
import type { FeOrigin, RuleClass } from '../api/types';
import type { VeinGraphEdge, VeinGraphNodeData } from '../graph/mapBuilder';

export type CanvasNodeKind = VeinGraphNodeData['kind'] | 'pattern';

export interface PatternQueryRun {
  id: string;
  durationMs: number;
  rowsAffected: number | null;
  txState: string;
  attribution: string;
  connectionId: string;
  paramsSummary?: string;
  errorMessage?: string | null;
}

export interface CanvasNodeData extends Record<string, unknown> {
  kind: CanvasNodeKind;
  label: string;
  subtitle: string;
  method?: string;
  route?: string;
  severity?: RuleClass | null;
  findingCount?: number;
  queryCount?: number;
  patternCount?: number;
  patterns?: { sqlFingerprint: string; sqlNormalized?: string; count: number; totalMs: number }[];
  redisCommands?: {
    command: string;
    keyPattern: string | null;
    count: number;
    totalMs: number;
    hits: number;
    misses: number;
  }[];
  queryRuns?: PatternQueryRun[];
  findingId?: string;
  ruleId?: string;
  endpointNodeId?: string;
  /** Trace-only: true on table nodes that can expand to SQL patterns. */
  canExpand?: boolean;
  expanded?: boolean;
  /** Pattern-only fields. */
  tableNodeId?: string;
  tableName?: string;
  sqlFingerprint?: string;
  totalMs?: number;
  hasAmbiguous?: boolean;
  /** FE Origin metadata when kind === 'fe_origin'. */
  feOrigin?: FeOrigin;
  /** True on the primary HTTP request node of a trace graph. */
  isTraceEntry?: boolean;
  /** Step Play: the node of the active frame. */
  playActive?: boolean;
  /** Step Play: momentary arrival pulse when a replay packet lands on this node. */
  playArrived?: boolean;
  /** Selection & highlight state (X2). */
  dimmed: boolean;
  selected: boolean;
  highlighted: boolean;
}

export type CanvasNode = Node<CanvasNodeData, 'veinNode'>;

export interface CanvasEdgeData extends Record<string, unknown> {
  kind: VeinGraphEdge['data']['kind'] | 'pattern_link' | 'fe_origin';
  sqlCount?: number;
  hasAmbiguous?: boolean;
  severity?: RuleClass | null;
  dashed?: boolean;
  dimmed: boolean;
  highlighted: boolean;
  /** Step Play progressive packet animation state. */
  playFlow?: 'active' | 'done';
  playColor?: string;
  playDurationMs?: number;
  playPulseKey?: string;
  playBadge?: string;
}

export type CanvasEdge = Edge<CanvasEdgeData, 'veinEdge'>;

export const HUB_WIDTH = 256;
export const HUB_HEIGHT = 72;
export const ICON_BOX_SIZE = 68;
export const ICON_ELK_WIDTH = 152;
export const ICON_ELK_HEIGHT = 112;
export const PATTERN_WIDTH = 216;
export const PATTERN_HEIGHT = 64;

export interface NodeDimensions {
  width: number;
  height: number;
  elkWidth: number;
  elkHeight: number;
  /** Horizontal offset from ELK box left to the rendered SvelteFlow node left. */
  offsetX: number;
}

export function nodeDimensionsForKind(kind: CanvasNodeKind): NodeDimensions {
  if (kind === 'endpoint' || kind === 'background' || kind === 'fe_origin' || kind === 'redis') {
    return {
      width: HUB_WIDTH,
      height: HUB_HEIGHT,
      elkWidth: HUB_WIDTH,
      elkHeight: HUB_HEIGHT,
      offsetX: 0
    };
  }
  if (kind === 'pattern') {
    return {
      width: PATTERN_WIDTH,
      height: PATTERN_HEIGHT,
      elkWidth: PATTERN_WIDTH,
      elkHeight: PATTERN_HEIGHT,
      offsetX: 0
    };
  }
  return {
    width: ICON_BOX_SIZE,
    height: ICON_BOX_SIZE,
    elkWidth: ICON_ELK_WIDTH,
    elkHeight: ICON_ELK_HEIGHT,
    offsetX: (ICON_ELK_WIDTH - ICON_BOX_SIZE) / 2
  };
}

/** Fit padding, same shape as xyflow's `Padding` (not exported by @xyflow/svelte). */
type FitPaddingValue = number | `${number}px` | `${number}%`;
export type FitPadding =
  | FitPaddingValue
  | {
      top?: FitPaddingValue;
      right?: FitPaddingValue;
      bottom?: FitPaddingValue;
      left?: FitPaddingValue;
      x?: FitPaddingValue;
      y?: FitPaddingValue;
    };
