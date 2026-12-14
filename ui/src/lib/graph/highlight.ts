import type { VeinGraphEdge, VeinGraphNode } from './mapBuilder';

export interface HighlightSubgraph {
  nodeIds: Set<string>;
  edgeIds: Set<string>;
}

/**
 * Upstream + downstream chain of `selectedNodeId` (X2), scoped to the endpoint(s) it belongs to.
 *
 * A plain BFS is wrong here: tables are shared, so walking endpoint -> table -> finding would pull
 * in findings raised by *other* endpoints on that table. Scope rules:
 * - endpoint / background: its tables, and only findings whose `endpointNodeId` is that endpoint;
 * - table: endpoints that touch it, findings on it;
 * - finding: its own endpoint, the tables that link it, nothing else;
 * - response (trace): the whole trace (it is one request already).
 */
export function computeConnectedSubgraph(
  selectedNodeId: string | null,
  nodes: readonly VeinGraphNode[],
  edges: readonly VeinGraphEdge[]
): HighlightSubgraph {
  const empty: HighlightSubgraph = { nodeIds: new Set(), edgeIds: new Set() };
  if (!selectedNodeId) return empty;
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const selected = byId.get(selectedNodeId);
  if (!selected) return empty;

  const kind = selected.data.kind;
  if (kind === 'response') {
    return {
      nodeIds: new Set(nodes.map((n) => n.id)),
      edgeIds: new Set(edges.map((e) => e.id))
    };
  }

  const findingEndpoint = (id: string): string | undefined => byId.get(id)?.data.endpointNodeId;
  const anchors = new Set<string>();
  if (kind === 'endpoint' || kind === 'background') anchors.add(selectedNodeId);
  if (kind === 'fe_origin') {
    for (const e of edges) {
      if (e.data.kind === 'fe_origin' && e.source === selectedNodeId) anchors.add(e.target);
    }
  }
  if (kind === 'finding') {
    const ep = selected.data.endpointNodeId;
    if (ep && byId.has(ep)) anchors.add(ep);
  }
  if (kind === 'table') {
    for (const e of edges) {
      if (e.data.kind === 'endpoint_table' && e.target === selectedNodeId) anchors.add(e.source);
    }
  }

  const findingTables = new Set(
    kind === 'finding'
      ? edges
          .filter((e) => e.data.kind === 'table_finding' && e.target === selectedNodeId)
          .map((e) => e.source)
      : []
  );
  const tableAllowed = (t: string): boolean =>
    kind === 'table' ? t === selectedNodeId : kind === 'finding' ? findingTables.has(t) : true;
  const findingAllowed = (f: string): boolean => {
    if (kind === 'finding') return f === selectedNodeId;
    const ep = findingEndpoint(f);
    return ep === undefined || anchors.has(ep);
  };

  const nodeIds = new Set<string>([selectedNodeId]);
  const edgeIds = new Set<string>();
  const take = (e: VeinGraphEdge): void => {
    edgeIds.add(e.id);
    nodeIds.add(e.source);
    nodeIds.add(e.target);
  };

  for (const e of edges) {
    if (e.data.kind === 'fe_origin' && anchors.has(e.target)) {
      if (kind !== 'fe_origin' || e.source === selectedNodeId) take(e);
    }
    if (e.data.kind === 'endpoint_table' && anchors.has(e.source) && tableAllowed(e.target)) take(e);
  }
  for (const e of edges) {
    if (e.data.kind === 'endpoint_finding' && anchors.has(e.source) && findingAllowed(e.target)) {
      if (kind !== 'table') take(e);
    }
    if (e.data.kind === 'table_finding' && tableAllowed(e.source) && findingAllowed(e.target)) {
      if (kind === 'table' || nodeIds.has(e.source)) take(e);
    }
    if (e.data.kind === 'trace_flow' && nodeIds.has(e.source)) take(e);
  }
  return { nodeIds, edgeIds };
}

/** Builds a clean Markdown summary of the connected chain for pasting into an AI assistant (X2). */
export function copyChainForAi(
  selectedNodeId: string,
  nodes: readonly VeinGraphNode[],
  edges: readonly VeinGraphEdge[]
): string {
  const { nodeIds } = computeConnectedSubgraph(selectedNodeId, nodes, edges);
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const lines: string[] = [`# Vein Connected Chain (${selectedNodeId})`, ''];
  for (const id of nodeIds) {
    const node = byId.get(id);
    if (!node) continue;
    lines.push(`- [${node.data.kind}] **${node.data.label}**: ${node.data.subtitle}`);
  }
  lines.push('', '## Edges');
  for (const edge of edges) {
    if (nodeIds.has(edge.source) && nodeIds.has(edge.target)) {
      const label = edge.label ? ` (${edge.label})` : '';
      lines.push(`- ${edge.source} -> ${edge.target}${label}`);
    }
  }
  return lines.join('\n');
}
