import ELK from 'elkjs/lib/elk.bundled.js';
import type { ElkExtendedEdge, ElkNode } from 'elkjs/lib/elk-api';
import { nodeDimensionsForKind, type CanvasNodeKind } from './types';

export interface LayoutInputNode {
  id: string;
  kind: CanvasNodeKind;
  fallbackPosition: { x: number; y: number };
}

export interface LayoutInputEdge {
  id: string;
  source: string;
  target: string;
}

export interface LayoutOptions {
  hasPatternNodes?: boolean;
}

const elk = new ELK();

function partitionForKind(
  kind: CanvasNodeKind,
  hasPatternNodes: boolean,
  hasFeOrigins = false
): string {
  const offset = hasFeOrigins ? 1 : 0;
  switch (kind) {
    case 'fe_origin':
      return '0';
    case 'endpoint':
    case 'background':
      return String(offset);
    case 'table':
      return String(1 + offset);
    case 'pattern':
      return String(2 + offset);
    case 'finding':
    case 'response':
      return String((hasPatternNodes ? 3 : 2) + offset);
  }
}

const COLUMN_GAP_Y = 24;

/**
 * ELK partitions only order layers; a partition can still span several layers (an endpoint
 * drifting into the table column). Snap every partition to one column and push overlapping
 * nodes down, keeping ELK's vertical order.
 */
function snapToColumns(
  positions: Map<string, { x: number; y: number }>,
  nodes: readonly LayoutInputNode[],
  hasPatterns: boolean,
  hasFeOrigins: boolean,
  dimsById: Map<string, ReturnType<typeof nodeDimensionsForKind>>
): void {
  const byPartition = new Map<string, LayoutInputNode[]>();
  for (const n of nodes) {
    if (!positions.has(n.id)) continue;
    const key = partitionForKind(n.kind, hasPatterns, hasFeOrigins);
    const list = byPartition.get(key) ?? [];
    list.push(n);
    byPartition.set(key, list);
  }
  for (const list of byPartition.values()) {
    const columnLeft = Math.min(
      ...list.map((n) => (positions.get(n.id)?.x ?? 0) - (dimsById.get(n.id)?.offsetX ?? 0))
    );
    const ordered = [...list].sort((a, b) => (positions.get(a.id)?.y ?? 0) - (positions.get(b.id)?.y ?? 0));
    let nextFreeY = -Infinity;
    for (const n of ordered) {
      const pos = positions.get(n.id);
      const dims = dimsById.get(n.id);
      if (!pos || !dims) continue;
      const y = Math.max(pos.y, nextFreeY);
      positions.set(n.id, { x: Math.round(columnLeft + dims.offsetX), y });
      nextFreeY = y + dims.elkHeight + COLUMN_GAP_Y;
    }
  }
}

/**
 * Computes left-to-right layered positions via `elkjs` while enforcing column order
 * (`Endpoints / Background` -> `Tables` -> `[SQL Patterns]` -> `Findings / Response`).
 */
export async function layoutGraphWithElk(
  nodes: readonly LayoutInputNode[],
  edges: readonly LayoutInputEdge[],
  options: LayoutOptions = {}
): Promise<Map<string, { x: number; y: number }>> {
  const positions = new Map<string, { x: number; y: number }>();
  if (nodes.length === 0) return positions;

  const hasPatterns = Boolean(options.hasPatternNodes) || nodes.some((n) => n.kind === 'pattern');
  const hasFeOrigins = nodes.some((n) => n.kind === 'fe_origin');
  const nodeIds = new Set(nodes.map((n) => n.id));
  const dimsById = new Map(nodes.map((n) => [n.id, nodeDimensionsForKind(n.kind)]));

  const elkChildren: ElkNode[] = nodes.map((n) => {
    const dims = nodeDimensionsForKind(n.kind);
    return {
      id: n.id,
      width: dims.elkWidth,
      height: dims.elkHeight,
      layoutOptions: {
        'elk.partitioning.partition': partitionForKind(n.kind, hasPatterns, hasFeOrigins)
      }
    };
  });

  const elkEdges: ElkExtendedEdge[] = edges
    .filter((e) => nodeIds.has(e.source) && nodeIds.has(e.target) && e.source !== e.target)
    .map((e) => ({
      id: e.id,
      sources: [e.source],
      targets: [e.target]
    }));

  const graph: ElkNode = {
    id: 'vein-root',
    layoutOptions: {
      'elk.algorithm': 'layered',
      'elk.direction': 'RIGHT',
      'elk.partitioning.activate': 'true',
      'elk.layered.spacing.nodeNodeBetweenLayers': '120',
      'elk.spacing.nodeNode': '40',
      'elk.layered.crossingMinimization.strategy': 'LAYER_SWEEP',
      'elk.layered.nodePlacement.strategy': 'NETWORK_SIMPLEX',
      'elk.padding': '[top=24,left=24,bottom=24,right=24]'
    },
    children: elkChildren,
    edges: elkEdges
  };

  try {
    const laidOut = await elk.layout(graph);
    for (const child of laidOut.children ?? []) {
      const dims = dimsById.get(child.id);
      const offsetX = dims?.offsetX ?? 0;
      if (typeof child.x === 'number' && typeof child.y === 'number') {
        positions.set(child.id, {
          x: Math.round(child.x + offsetX),
          y: Math.round(child.y)
        });
      }
    }
    snapToColumns(positions, nodes, hasPatterns, hasFeOrigins, dimsById);
  } catch {
    // Fallback to builder coordinates if ELK rejects an unusual graph shape.
  }

  for (const n of nodes) {
    if (!positions.has(n.id)) {
      positions.set(n.id, n.fallbackPosition);
    }
  }

  return positions;
}
