import type {
  BackgroundMapNode,
  EndpointMapNode,
  MapEdge,
  MapFindingNode,
  RuleClass,
  TableMapNode,
  WorkspaceMap
} from '../api/types';

export interface VeinGraphNodeData extends Record<string, unknown> {
  kind: 'endpoint' | 'background' | 'redis' | 'table' | 'finding' | 'response' | 'fe_origin';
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
  findingId?: string;
  ruleId?: string;
  /** For finding nodes: id of the endpoint node the finding belongs to (scopes the X2 highlight). */
  endpointNodeId?: string;
}

export interface VeinGraphNode {
  id: string;
  type: 'veinNode';
  position: { x: number; y: number };
  data: VeinGraphNodeData;
}

export interface VeinGraphEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
  animated?: boolean;
  data: {
    kind: MapEdge['kind'] | 'trace_flow' | 'fe_origin';
    sqlCount?: number;
    hasAmbiguous?: boolean;
  };
}

export interface BuiltGraph {
  nodes: VeinGraphNode[];
  edges: VeinGraphEdge[];
}

export interface MapFilterOptions {
  findingsOnly?: boolean;
  search?: string;
}

/** Converts `WorkspaceMap` from `GET /api/map` into columns (`HTTP Endpoints` / `Background` -> `Tables` -> `Findings`). */
export function buildAppMapGraph(map: WorkspaceMap, opts: MapFilterOptions = {}): BuiltGraph {
  const query = (opts.search ?? '').trim().toLowerCase();
  const nodes: VeinGraphNode[] = [];

  const endpoints = map.endpoints.filter((ep) => {
    if (opts.findingsOnly && ep.finding_count === 0) return false;
    if (query && !ep.endpoint.toLowerCase().includes(query)) return false;
    return true;
  });

  const visibleEndpointIds = new Set(endpoints.map((e) => e.endpoint));
  const includeBg =
    Boolean(map.background) &&
    (!opts.findingsOnly || (map.background?.finding_count ?? 0) > 0) &&
    (!query || 'background'.includes(query));

  if (includeBg && map.background) {
    visibleEndpointIds.add('background');
  }

  const candidateEdges = map.edges.filter((edge) => {
    if (edge.kind === 'endpoint_table') {
      return visibleEndpointIds.has(edge.from);
    }
    if (edge.kind === 'endpoint_finding') {
      return visibleEndpointIds.has(edge.from);
    }
    return true;
  });

  const referencedTables = new Set<string>();
  const referencedFindings = new Set<string>();

  for (const edge of candidateEdges) {
    if (edge.kind === 'endpoint_table') {
      referencedTables.add(edge.to.replace(/^table:/, ''));
    } else if (edge.kind === 'endpoint_finding') {
      referencedFindings.add(edge.to);
    }
  }

  const tables = map.tables.filter((t) => {
    if (query && t.table.toLowerCase().includes(query)) return true;
    return !opts.findingsOnly && !query ? true : referencedTables.has(t.table) || t.finding_count > 0;
  });

  const visibleTableIds = new Set(tables.map((t) => `table:${t.table}`));
  for (const edge of candidateEdges) {
    if (edge.kind === 'table_finding' && visibleTableIds.has(edge.from)) {
      referencedFindings.add(edge.to);
    }
  }

  const findings = map.findings.filter((f) => {
    if (query && (f.rule_id.toLowerCase().includes(query) || f.summary.toLowerCase().includes(query))) {
      return true;
    }
    return !opts.findingsOnly && !query ? true : referencedFindings.has(f.id);
  });

  endpoints.forEach((ep: EndpointMapNode, idx: number) => {
    nodes.push({
      id: ep.endpoint,
      type: 'veinNode',
      position: { x: 40, y: 40 + idx * 104 },
      data: {
        kind: 'endpoint',
        label: ep.endpoint,
        subtitle: `${ep.request_count} reqs · ${ep.total_sql} SQL · ${ep.avg_db_ms} ms DB`,
        method: ep.method,
        route: ep.route,
        severity: ep.highest_severity,
        findingCount: ep.finding_count,
        queryCount: ep.total_sql
      }
    });
  });

  if (includeBg && map.background) {
    const bg: BackgroundMapNode = map.background;
    nodes.push({
      id: 'background',
      type: 'veinNode',
      position: { x: 40, y: 40 + endpoints.length * 104 },
      data: {
        kind: 'background',
        label: 'Background SQL',
        subtitle: `${bg.query_count} queries · ${bg.tables.length} tables`,
        findingCount: bg.finding_count,
        queryCount: bg.query_count
      }
    });
  }

  tables.forEach((tbl: TableMapNode, idx: number) => {
    nodes.push({
      id: `table:${tbl.table}`,
      type: 'veinNode',
      position: { x: 420, y: 40 + idx * 104 },
      data: {
        kind: 'table',
        label: tbl.table,
        subtitle: `${tbl.query_count} SQL · R ${tbl.rows_read} / W ${tbl.rows_written}`,
        findingCount: tbl.finding_count,
        queryCount: tbl.query_count
      }
    });
  });

  findings.forEach((f: MapFindingNode, idx: number) => {
    nodes.push({
      id: f.id,
      type: 'veinNode',
      position: { x: 800, y: 40 + idx * 104 },
      data: {
        kind: 'finding',
        label: f.rule_id,
        subtitle: f.summary,
        severity: f.class,
        findingId: f.id,
        ruleId: f.rule_id,
        endpointNodeId: f.endpoint
      }
    });
  });

  const visibleNodeIds = new Set(nodes.map((n) => n.id));
  const edges: VeinGraphEdge[] = map.edges
    .filter((edge) => visibleNodeIds.has(edge.from) && visibleNodeIds.has(edge.to))
    .map((edge, idx) => ({
      id: `edge:${idx}:${edge.from}->${edge.to}`,
      source: edge.from,
      target: edge.to,
      label: edge.sql_count ? `${edge.sql_count} SQL` : undefined,
      data: {
        kind: edge.kind,
        sqlCount: edge.sql_count,
        hasAmbiguous: (edge.attribution_mix?.ambiguous ?? 0) > 0
      }
    }));

  return { nodes, edges };
}

/** Auto-threshold from `TKT-VEIN-07b-1` AC#3: enable `Findings only` when endpoints > 30. */
export function defaultFindingsOnlyForMap(map: WorkspaceMap): boolean {
  return map.endpoints.length > 30;
}
