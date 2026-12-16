import type {
  FeOrigin,
  Finding,
  FlowStep,
  RequestListItem,
  UiRequestDetail,
  WorkspaceMap
} from '../../api/types';
import type { CanvasEdge } from '../../canvas/types';
import { formatEndpoint, severityRank } from '../../domain/severity';
import { stepLanes } from '../../flow/steps';
import type { FlowActivePlayTarget, FlowPlayHop } from './flowReplay';
import {
  buildExpandedStepSubgraph,
  computeExpandedStepHeight,
  extractStepTraceSummary
} from './flowTraceExpand';
import {
  buildLaneViews,
  feOriginNodeKey,
  highestSeverityOf,
  isStepClean,
  stepDbNodeKey,
  stepFindingNodeKey,
  stepNodeKey,
  type FlowCanvasNode,
  type FlowDbTableView,
  type FlowFindingItemView,
  type FlowStepCanvasNode
} from './flowTypes';

export const FLOW_FE_X = -320;
export const FLOW_STEP_X = 60;
export const FLOW_DB_X = 560;
export const FLOW_FINDING_X = 1010;
const LEGACY_STEP_X = 70;
const LEGACY_DB_X = 472;
const LEGACY_FINDING_X = 816;
const STEP_TOP_Y = 104;
const STEP_GAP_Y = 46;
const FE_STACK_GAP_Y = 112;

export function upgradeLegacyColumnLayout(
  nodes: Record<string, { x: number; y: number }>
): Record<string, { x: number; y: number }> {
  const out: Record<string, { x: number; y: number }> = {};
  for (const [key, pos] of Object.entries(nodes)) {
    if (key.endsWith(':db') && pos.x === LEGACY_DB_X) {
      out[key] = { x: FLOW_DB_X, y: pos.y };
    } else if (key.endsWith(':findings') && pos.x === LEGACY_FINDING_X) {
      out[key] = { x: FLOW_FINDING_X, y: pos.y };
    } else if (key.startsWith('step-') && !key.includes(':') && pos.x === LEGACY_STEP_X) {
      out[key] = { x: FLOW_STEP_X, y: pos.y };
    } else {
      out[key] = pos;
    }
  }
  return out;
}

function buildEndpointMetricsMap(
  captureMap: WorkspaceMap | null
): Map<string, { totalSql: number; avgDbMs: number }> {
  const out = new Map<string, { totalSql: number; avgDbMs: number }>();
  if (!captureMap) return out;
  for (const ep of captureMap.endpoints) {
    out.set(normalizeEndpointKey(ep.method, ep.route), {
      totalSql: ep.total_sql,
      avgDbMs: ep.avg_db_ms
    });
  }
  return out;
}

function formatStepGap(prev: FlowStep, curr: FlowStep): string | undefined {
  if (typeof prev.start_ts_ms !== 'number' || typeof curr.start_ts_ms !== 'number') {
    return undefined;
  }
  const base = typeof prev.end_ts_ms === 'number' && prev.end_ts_ms >= prev.start_ts_ms
    ? prev.end_ts_ms
    : prev.start_ts_ms;
  const delta = Math.max(0, curr.start_ts_ms - base);
  if (delta >= 1000) return `+${(delta / 1000).toFixed(1)}s`;
  return `+${Math.round(delta)} ms`;
}

function normalizeEndpointKey(method: string, route: string): string {
  return `${method.trim().toUpperCase()} ${route.trim()}`;
}

function parseEndpointFromEdge(from: string): string {
  const spaceIdx = from.indexOf(' ');
  if (spaceIdx <= 0) return from.trim();
  const method = from.slice(0, spaceIdx).trim().toUpperCase();
  const route = from.slice(spaceIdx + 1).trim();
  return `${method} ${route}`;
}

function stepEndpointKeySet(step: FlowStep): Set<string> {
  const keys = new Set<string>();
  for (const lane of stepLanes(step)) {
    keys.add(normalizeEndpointKey(lane.method, lane.normalized_route));
  }
  return keys;
}

export function stepTablesFor(step: FlowStep, captureMap: WorkspaceMap | null): FlowDbTableView[] {
  if (!captureMap) return [];
  const stepKeys = stepEndpointKeySet(step);
  const byTable = new Map<string, FlowDbTableView>();

  for (const edge of captureMap.edges) {
    if (edge.kind !== 'endpoint_table') continue;
    if (!stepKeys.has(parseEndpointFromEdge(edge.from))) continue;

    const table = edge.to.replace(/^table:/, '');
    const sqlCount = edge.sql_count ?? 0;
    const hasAmbiguous = (edge.attribution_mix?.ambiguous ?? 0) > 0;
    const prev = byTable.get(table);
    if (prev) {
      prev.sqlCount += sqlCount;
      prev.hasAmbiguous = prev.hasAmbiguous || hasAmbiguous;
    } else {
      byTable.set(table, { table, sqlCount, hasAmbiguous });
    }
  }

  return Array.from(byTable.values()).sort(
    (a, b) => b.sqlCount - a.sqlCount || a.table.localeCompare(b.table)
  );
}

export function stepFindingsFor(
  step: FlowStep,
  findings: readonly Finding[]
): FlowFindingItemView[] {
  const stepKeys = stepEndpointKeySet(step);
  const seen = new Set<string>();
  const matched: FlowFindingItemView[] = [];

  for (const f of findings) {
    if (!stepKeys.has(normalizeEndpointKey(f.method, f.route))) continue;
    if (seen.has(f.id)) continue;
    seen.add(f.id);
    matched.push({
      id: f.id,
      ruleId: f.rule_id,
      severity: f.class,
      summary: f.summary,
      occurrences: f.occurrences
    });
  }

  return matched.sort(
    (a, b) => severityRank(a.severity) - severityRank(b.severity) || a.ruleId.localeCompare(b.ruleId)
  );
}

export function matchFeOriginsToSteps(
  feOrigins: readonly FeOrigin[],
  steps: readonly FlowStep[],
  requestTraceIds?: ReadonlyMap<string, string | null>
): {
  byStepOrder: Map<number, FeOrigin[]>;
  byNodeId: Map<string, { origin: FeOrigin; step: FlowStep }>;
} {
  const byStepOrder = new Map<number, FeOrigin[]>();
  const byNodeId = new Map<string, { origin: FeOrigin; step: FlowStep }>();
  if (feOrigins.length === 0 || steps.length === 0) {
    return { byStepOrder, byNodeId };
  }

  const stepTraceSets = new Map<number, Set<string>>();
  for (const step of steps) {
    const traces = new Set<string>();
    for (const lane of stepLanes(step)) {
      for (const reqId of lane.request_ids) {
        const tid = requestTraceIds?.get(reqId);
        if (tid) traces.add(tid.toLowerCase());
      }
    }
    stepTraceSets.set(step.order, traces);
  }

  const groupedRaw = new Map<number, { origin: FeOrigin; step: FlowStep }[]>();

  for (const origin of feOrigins) {
    const traceLower = origin.trace_id.trim().toLowerCase();
    let matchedStep: FlowStep | undefined = traceLower
      ? steps.find((s) => stepTraceSets.get(s.order)?.has(traceLower))
      : undefined;

    if (!matchedStep) {
      let bestDist = Infinity;
      for (const s of steps) {
        if (typeof s.start_ts_ms !== 'number') continue;
        const end = typeof s.end_ts_ms === 'number' && s.end_ts_ms >= s.start_ts_ms
          ? s.end_ts_ms
          : s.start_ts_ms;
        if (origin.ts_ms >= s.start_ts_ms - 5000 && origin.ts_ms <= end + 1000) {
          const dist = Math.abs(s.start_ts_ms - origin.ts_ms);
          if (dist < bestDist) {
            bestDist = dist;
            matchedStep = s;
          }
        }
      }
    }

    if (!matchedStep) continue;
    const list = groupedRaw.get(matchedStep.order) ?? [];
    list.push({ origin, step: matchedStep });
    groupedRaw.set(matchedStep.order, list);
  }

  for (const [order, entries] of groupedRaw) {
    if (entries.length > 1) entries.sort((a, b) => a.origin.ts_ms - b.origin.ts_ms);
    const submits = entries.filter((e) => e.origin.action === 'submit');
    const kept =
      submits.length === 0
        ? entries
        : entries.filter(
            (e) =>
              e.origin.action !== 'click' ||
              !submits.some(
                (s) =>
                  s.origin.page === e.origin.page &&
                  Math.abs(s.origin.ts_ms - e.origin.ts_ms) <= 150
              )
          );
    byStepOrder.set(
      order,
      kept.map((e) => e.origin)
    );
    for (const e of kept) {
      byNodeId.set(feOriginNodeKey(e.origin.id), e);
    }
  }

  return { byStepOrder, byNodeId };
}

export interface FlowColumnExpandOptions {
  expandedStepKeys?: ReadonlySet<string>;
  expandedSubIds?: ReadonlySet<string>;
  requestDetails?: ReadonlyMap<string, UiRequestDetail>;
  flatRequestsById?: ReadonlyMap<string, RequestListItem>;
}

export function computeColumnLayout(
  steps: readonly FlowStep[],
  findings: readonly Finding[] = [],
  captureMap: WorkspaceMap | null = null,
  feOrigins: readonly FeOrigin[] = [],
  requestTraceIds?: ReadonlyMap<string, string | null>,
  expandOpts?: FlowColumnExpandOptions
): Record<string, { x: number; y: number }> {
  const out: Record<string, { x: number; y: number }> = {};
  const { byStepOrder } = matchFeOriginsToSteps(feOrigins, steps, requestTraceIds);
  const expandedStepKeys = expandOpts?.expandedStepKeys;
  const emptyDetails = new Map<string, UiRequestDetail>();
  let y = STEP_TOP_Y;

  for (const step of steps) {
    const stepKey = stepNodeKey(step.order);
    const lanes = stepLanes(step);
    const tables = stepTablesFor(step, captureMap);
    const stepFindings = stepFindingsFor(step, findings);
    const stepOrigins = byStepOrder.get(step.order) ?? [];

    stepOrigins.forEach((origin, idx) => {
      out[feOriginNodeKey(origin.id)] = { x: FLOW_FE_X, y: y + idx * FE_STACK_GAP_Y };
    });
    out[stepKey] = { x: FLOW_STEP_X, y };
    if (tables.length > 0) {
      out[stepDbNodeKey(step.order)] = { x: FLOW_DB_X, y };
    }
    if (stepFindings.length > 0) {
      out[stepFindingNodeKey(step.order)] = { x: FLOW_FINDING_X, y };
    }

    const stepH = 54 + Math.max(1, lanes.length) * 40;
    const dbH = tables.length > 0 ? 42 + tables.length * 32 : 0;
    const findingH = stepFindings.length > 0 ? 40 + stepFindings.length * 46 : 0;
    const feH = stepOrigins.length > 0 ? stepOrigins.length * FE_STACK_GAP_Y - 16 : 0;

    if (expandedStepKeys?.has(stepKey)) {
      const summary = extractStepTraceSummary(
        step,
        expandOpts?.requestDetails ?? emptyDetails,
        captureMap,
        findings,
        expandOpts?.flatRequestsById
      );
      const expandedH = computeExpandedStepHeight(summary, expandOpts?.expandedSubIds);
      y += Math.max(stepH, expandedH, feH) + STEP_GAP_Y;
    } else {
      y += Math.max(stepH, dbH, findingH, feH) + STEP_GAP_Y;
    }
  }

  return out;
}

export type { FlowActivePlayTarget, FlowPlayHop } from './flowReplay';

export function buildFlowGraph(params: {
  steps: readonly FlowStep[];
  findings: readonly Finding[];
  captureMap: WorkspaceMap | null;
  layoutNodes: Readonly<Record<string, { x: number; y: number }>>;
  collapseClean: boolean;
  selectedNodeId: string | null;
  playStepKey: string | null;
  playHop?: FlowPlayHop;
  playTarget?: FlowActivePlayTarget | null;
  playPulseKey?: string;
  playDurationMs?: number;
  isPlaying?: boolean;
  isManual: boolean;
  interactive: boolean;
  feOrigins?: readonly FeOrigin[];
  requestTraceIds?: ReadonlyMap<string, string | null>;
  expandedStepKeys?: ReadonlySet<string>;
  expandedSubIds?: ReadonlySet<string>;
  requestDetails?: ReadonlyMap<string, UiRequestDetail>;
  flatRequestsById?: ReadonlyMap<string, RequestListItem>;
  onRemoveStep?: (order: number) => void;
  onToggleStepExpand?: (stepKey: string) => void;
}): { nodes: FlowCanvasNode[]; edges: CanvasEdge[] } {
  const feOrigins = params.feOrigins ?? [];
  const expandedStepKeys = params.expandedStepKeys ?? new Set<string>();
  const expandedSubIds = params.expandedSubIds ?? new Set<string>();
  const requestDetails = params.requestDetails ?? new Map<string, UiRequestDetail>();
  const expandOpts: FlowColumnExpandOptions | undefined =
    expandedStepKeys.size > 0
      ? {
          expandedStepKeys,
          expandedSubIds,
          requestDetails,
          flatRequestsById: params.flatRequestsById
        }
      : undefined;
  const defaultPos = computeColumnLayout(
    params.steps,
    params.findings,
    params.captureMap,
    feOrigins,
    params.requestTraceIds,
    expandOpts
  );
  const { byStepOrder: originsByStep } = matchFeOriginsToSteps(
    feOrigins,
    params.steps,
    params.requestTraceIds
  );
  const endpointMetrics = buildEndpointMetricsMap(params.captureMap);
  const hasFocus = params.playStepKey !== null || params.selectedNodeId !== null;
  const nodes: FlowCanvasNode[] = [];
  const stepNodes: { node: FlowStepCanvasNode; step: FlowStep; highlighted: boolean }[] = [];
  const edges: CanvasEdge[] = [];

  for (const step of params.steps) {
    const stepKey = stepNodeKey(step.order);
    const lanes = buildLaneViews(step, params.findings, endpointMetrics);
    if (params.collapseClean && isStepClean(lanes)) continue;

    const dbId = stepDbNodeKey(step.order);
    const findingId = stepFindingNodeKey(step.order);
    const tables = stepTablesFor(step, params.captureMap);
    const stepFindings = stepFindingsFor(step, params.findings);
    const stepOrigins = originsByStep.get(step.order) ?? [];
    const isStepExpanded = expandedStepKeys.has(stepKey);
    const isFeSelected = stepOrigins.some((o) => feOriginNodeKey(o.id) === params.selectedNodeId);
    const isSubNodeSelected = Boolean(params.selectedNodeId?.startsWith(`${stepKey}:`));
    const isPlayActive = params.playStepKey === stepKey;
    const isRowHighlighted =
      isPlayActive ||
      isFeSelected ||
      isSubNodeSelected ||
      params.selectedNodeId === stepKey ||
      params.selectedNodeId === dbId ||
      params.selectedNodeId === findingId;
    const dimmed = hasFocus && !isRowHighlighted;

    const pos = params.layoutNodes[stepKey] ?? defaultPos[stepKey] ?? { x: FLOW_STEP_X, y: STEP_TOP_Y };
    const stepSev = highestSeverityOf(
      lanes.flatMap((l) => (l.highestSeverity ? [{ class: l.highestSeverity }] : []))
    );
    const expandedSummary = isStepExpanded
      ? extractStepTraceSummary(
          step,
          requestDetails,
          params.captureMap,
          params.findings,
          params.flatRequestsById
        )
      : null;

    const firstEndpoint =
      lanes[0]?.endpoint ?? formatEndpoint(step.method, step.normalized_route);
    const laneSqlSum = lanes.reduce((sum, l) => sum + (l.sqlCount ?? 0), 0);
    const tableSqlSum = tables.reduce((sum, t) => sum + t.sqlCount, 0);
    const stepExpandedSqlSum = expandedSummary
      ? expandedSummary.lanes.reduce((sum, l) => sum + l.totalSql, 0)
      : 0;
    const totalSql =
      expandedSummary?.hasDetail ? stepExpandedSqlSum : Math.max(laneSqlSum, tableSqlSum);
    const avgDbMs = lanes.reduce((sum, l) => sum + (l.avgDbMs ?? 0), 0);
    const hasFe = stepOrigins.length > 0;
    const hop: FlowPlayHop = params.playHop ?? 2;

    const activeReqId = params.playTarget?.stepKey === stepKey ? params.playTarget.requestId : null;
    const activeReqTrace = activeReqId
      ? params.requestTraceIds?.get(activeReqId)?.trim().toLowerCase()
      : undefined;
    const activeOriginId: string | null = !isPlayActive || stepOrigins.length === 0
      ? null
      : activeReqTrace
        ? (stepOrigins.find((o) => o.trace_id.trim().toLowerCase() === activeReqTrace)?.id ?? null)
        : (stepOrigins[0]?.id ?? null);

    stepOrigins.forEach((origin, idx) => {
      const feId = feOriginNodeKey(origin.id);
      const fePos =
        params.layoutNodes[feId] ??
        defaultPos[feId] ?? { x: FLOW_FE_X, y: pos.y + idx * FE_STACK_GAP_Y };
      const isOriginPlayActive = isPlayActive && origin.id === activeOriginId;
      const feDimmed = dimmed || (isPlayActive && !isOriginPlayActive);
      nodes.push({
        id: feId,
        type: 'fe_origin',
        position: { x: fePos.x, y: fePos.y },
        data: {
          kind: 'fe_origin',
          origin,
          stepOrder: step.order,
          stepKey,
          selected: params.selectedNodeId === feId,
          dimmed: feDimmed,
          interactive: params.interactive,
          playActive: isOriginPlayActive
        }
      });
      const feIntroDone =
        params.playTarget?.stepKey === stepKey &&
        params.playTarget.lanePrefix !== null &&
        !params.playTarget.isFirstInStep;
      const fePlayFlow: 'active' | 'done' | undefined = isOriginPlayActive
        ? !params.isPlaying || hop >= 1 || feIntroDone
          ? 'done'
          : 'active'
        : undefined;
      edges.push({
        id: `flow-fe:${feId}->${stepKey}`,
        type: 'veinEdge',
        source: feId,
        sourceHandle: 'right',
        target: stepKey,
        targetHandle: 'left',
        label: origin.action,
        data: {
          kind: 'fe_origin',
          dimmed: feDimmed,
          highlighted: isRowHighlighted && (!isPlayActive || isOriginPlayActive),
          playFlow: fePlayFlow,
          playColor: fePlayFlow ? '#60A5FA' : undefined,
          playDurationMs: fePlayFlow === 'active' ? params.playDurationMs : undefined,
          playPulseKey:
            fePlayFlow === 'active' && params.playPulseKey ? `${params.playPulseKey}-fe` : undefined
        }
      });
    });

    const stepNode: FlowStepCanvasNode = {
      id: stepKey,
      type: 'flowStep',
      position: { x: pos.x, y: pos.y },
      data: {
        kind: 'endpoint',
        order: step.order,
        stepKey,
        firstLaneEndpoint: firstEndpoint,
        lanes,
        totalSql,
        avgDbMs,
        hasCaptureMetrics: params.captureMap !== null,
        hasFindings: stepFindings.length > 0,
        isManual: params.isManual,
        selected: params.selectedNodeId === stepKey,
        dimmed,
        highestSeverity: stepSev,
        interactive: params.interactive,
        playActive: isPlayActive,
        expanded: isStepExpanded,
        onRemoveStep: params.onRemoveStep,
        onToggleStepExpand: params.onToggleStepExpand
      }
    };
    nodes.push(stepNode);
    stepNodes.push({ node: stepNode, step, highlighted: isRowHighlighted });

    if (expandedSummary) {
      const sub = buildExpandedStepSubgraph({
        step,
        stepKey,
        baseY: pos.y,
        summary: expandedSummary,
        stepFindings,
        allStepRawFindings: params.findings,
        expandedSubIds,
        selectedNodeId: params.selectedNodeId,
        dimmed,
        isPlayActive,
        isPlaying: params.isPlaying,
        playHop: hop,
        playTarget: params.playTarget,
        hasFe,
        playPulseKey: params.playPulseKey,
        playDurationMs: params.playDurationMs,
        layoutNodes: params.layoutNodes
      });
      nodes.push(...sub.nodes);
      edges.push(...sub.edges);
      continue;
    }

    if (tables.length > 0) {
      const dbPos = params.layoutNodes[dbId] ?? defaultPos[dbId] ?? { x: FLOW_DB_X, y: pos.y };
      const dbTotalSql = tables.reduce((sum, t) => sum + t.sqlCount, 0);
      const hasAmbiguous = tables.some((t) => t.hasAmbiguous);
      nodes.push({
        id: dbId,
        type: 'flowDb',
        position: { x: dbPos.x, y: dbPos.y },
        data: {
          kind: 'db',
          order: step.order,
          stepKey,
          tables,
          totalSql: dbTotalSql,
          hasAmbiguous,
          hasFindings: stepFindings.length > 0,
          selected: params.selectedNodeId === dbId,
          dimmed,
          interactive: params.interactive,
          playActive: isPlayActive
        }
      });
      const dbHopTarget = hasFe ? 1 : 0;
      const dbPlayFlow: 'active' | 'done' | undefined = isPlayActive
        ? !params.isPlaying || hop > dbHopTarget
          ? 'done'
          : hop === dbHopTarget
            ? 'active'
            : undefined
        : undefined;
      edges.push({
        id: `flow-db:${stepKey}->${dbId}`,
        type: 'veinEdge',
        source: stepKey,
        sourceHandle: 'right',
        target: dbId,
        targetHandle: 'left',
        label: `${dbTotalSql} SQL`,
        data: {
          kind: 'endpoint_table',
          sqlCount: dbTotalSql,
          hasAmbiguous,
          dimmed,
          highlighted: isRowHighlighted,
          playFlow: dbPlayFlow,
          playColor: dbPlayFlow ? '#EA4B3E' : undefined,
          playDurationMs: dbPlayFlow === 'active' ? params.playDurationMs : undefined,
          playPulseKey:
            dbPlayFlow === 'active' && params.playPulseKey ? `${params.playPulseKey}-db` : undefined
        }
      });
    }

    if (stepFindings.length > 0) {
      const findingPos =
        params.layoutNodes[findingId] ?? defaultPos[findingId] ?? { x: FLOW_FINDING_X, y: pos.y };
      const highestSev = stepFindings[0].severity;
      const sourceId = tables.length > 0 ? dbId : stepKey;
      const findingHopTarget = (hasFe ? 1 : 0) + (tables.length > 0 ? 1 : 0);
      const fColor =
        highestSev === 'critical'
          ? '#EF4444'
          : highestSev === 'high'
            ? '#F59E0B'
            : '#EA4B3E';
      const findingPlayFlow: 'active' | 'done' | undefined = isPlayActive
        ? !params.isPlaying || hop > findingHopTarget
          ? 'done'
          : hop === findingHopTarget
            ? 'active'
            : undefined
        : undefined;
      nodes.push({
        id: findingId,
        type: 'flowFinding',
        position: { x: findingPos.x, y: findingPos.y },
        data: {
          kind: 'finding',
          order: step.order,
          stepKey,
          findings: stepFindings,
          highestSeverity: highestSev,
          selected: params.selectedNodeId === findingId,
          dimmed,
          interactive: params.interactive,
          playActive: isPlayActive
        }
      });
      edges.push({
        id: `flow-finding:${sourceId}->${findingId}`,
        type: 'veinEdge',
        source: sourceId,
        sourceHandle: 'right',
        target: findingId,
        targetHandle: 'left',
        label: `${stepFindings.length} ${stepFindings.length === 1 ? 'finding' : 'findings'}`,
        data: {
          kind: 'table_finding',
          severity: highestSev,
          dashed: true,
          dimmed,
          highlighted: isRowHighlighted,
          playFlow: findingPlayFlow,
          playColor: findingPlayFlow ? fColor : undefined,
          playDurationMs: findingPlayFlow === 'active' ? params.playDurationMs : undefined,
          playPulseKey:
            findingPlayFlow === 'active' && params.playPulseKey
              ? `${params.playPulseKey}-finding`
              : undefined
        }
      });
    }
  }

  const activeStepIdx = params.playStepKey
    ? stepNodes.findIndex((s) => s.node.id === params.playStepKey)
    : -1;
  const currentHop: FlowPlayHop = params.playHop ?? 2;

  for (let i = 1; i < stepNodes.length; i++) {
    const prev = stepNodes[i - 1];
    const curr = stepNodes[i];
    const seqActive = curr.node.id === params.playStepKey;
    const seqVisited = activeStepIdx > 0 && i < activeStepIdx;
    const seqIntroDone = Boolean(
      params.playTarget &&
        params.playTarget.stepKey === curr.node.id &&
        params.playTarget.lanePrefix !== null &&
        !params.playTarget.isFirstInStep
    );
    const seqPlayFlow: 'active' | 'done' | undefined = seqActive
      ? !params.isPlaying || currentHop >= 1 || seqIntroDone
        ? 'done'
        : 'active'
      : seqVisited
        ? 'done'
        : undefined;
    edges.push({
      id: `flow-seq:${prev.node.id}->${curr.node.id}`,
      type: 'veinEdge',
      source: prev.node.id,
      sourceHandle: 'bottom',
      target: curr.node.id,
      targetHandle: 'top',
      label: formatStepGap(prev.step, curr.step),
      data: {
        kind: 'endpoint_table',
        dimmed: hasFocus && !curr.highlighted && !prev.highlighted && !seqVisited,
        highlighted: seqActive,
        playFlow: seqPlayFlow,
        playColor: seqActive ? '#EA4B3E' : seqVisited ? 'rgba(234, 75, 62, 0.45)' : undefined,
        playDurationMs: seqPlayFlow === 'active' ? params.playDurationMs : undefined,
        playPulseKey:
          seqPlayFlow === 'active' && params.playPulseKey ? `${params.playPulseKey}-seq` : undefined
      }
    });
  }

  return { nodes, edges };
}

export function snapshotNodePositions(
  nodes: readonly FlowCanvasNode[]
): Record<string, { x: number; y: number }> {
  const out: Record<string, { x: number; y: number }> = {};
  for (const node of nodes) {
    out[node.id] = { x: Math.round(node.position.x), y: Math.round(node.position.y) };
  }
  return out;
}

export function removeStepAndRenumber(
  steps: readonly FlowStep[],
  layoutNodes: Readonly<Record<string, { x: number; y: number }>>,
  order: number
): { steps: FlowStep[]; layoutNodes: Record<string, { x: number; y: number }> } {
  const remaining = steps.filter((s) => s.order !== order);
  const nextNodes: Record<string, { x: number; y: number }> = {};
  const defaultPos = computeColumnLayout(remaining);

  const renumbered = remaining.map((step, idx) => {
    const nextOrder = idx + 1;
    const oldKey = stepNodeKey(step.order);
    const newKey = stepNodeKey(nextOrder);
    const saved = layoutNodes[oldKey];
    if (saved) {
      nextNodes[newKey] = saved;
    } else if (defaultPos[newKey]) {
      nextNodes[newKey] = defaultPos[newKey];
    }
    return { ...step, order: nextOrder };
  });

  return { steps: renumbered, layoutNodes: nextNodes };
}

