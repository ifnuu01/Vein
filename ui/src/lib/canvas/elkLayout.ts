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

function partitionForKind(kind: CanvasNodeKind, hasPatternNodes: boolean): string {
  switch (kind) {
    case 'endpoint':
    case 'background':
      return '0';
    case 'table':
      return '1';
    case 'pattern':
      return '2';
    case 'finding':
    case 'response':
      return hasPatternNodes ? '3' : '2';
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
  const nodeIds = new Set(nodes.map((n) => n.id));
  const dimsById = new Map(nodes.map((n) => [n.id, nodeDimensionsForKind(n.kind)]));

  const elkChildren: ElkNode[] = nodes.map((n) => {
    const dims = nodeDimensionsForKind(n.kind);
    return {
      id: n.id,
      width: dims.elkWidth,
      height: dims.elkHeight,
      layoutOptions: {
        'elk.partitioning.partition': partitionForKind(n.kind, hasPatterns)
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
