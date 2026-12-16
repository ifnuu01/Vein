import type { Finding, FlowStep, RuleClass } from '../../api/types';
import type { CanvasEdge, CanvasNode } from '../../canvas/types';
import { severityRank } from '../../domain/severity';
import {
  computeExpandedStepHeight,
  expandedPatternHeight,
  extractStepTraceSummary,
  LANE_GAP_Y,
  laneBandHeight,
  MAX_PATTERNS_PER_TABLE,
  stepTableNodeId,
  tableExpandedPatternsHeight,
  type LaneTraceSummary,
  type StepTraceSummary
} from './flowTraceSummary';
import type { FlowFindingItemView } from './flowTypes';

export { computeExpandedStepHeight, extractStepTraceSummary, MAX_PATTERNS_PER_TABLE, stepTableNodeId };

export const FLOW_EXP_ENDPOINT_X = 500;
const RIGHT_SLOT_H = 122;

export const stepPatternNodeId = (prefix: string, table: string, idx: number): string =>
  `${prefix}:pattern:${table}:${idx}`;
export const stepRespNodeId = (prefix: string): string => `${prefix}:resp`;
export const stepExpandedFindingNodeId = (prefix: string, findingId: string): string =>
  `${prefix}:finding:${findingId}`;

function severityColorHex(sev: RuleClass): string {
  if (sev === 'critical') return '#EF4444';
  if (sev === 'high') return '#F59E0B';
  return '#EA4B3E';
}

function stepRightColumnX(
  summary: StepTraceSummary,
  expandedSubIds: ReadonlySet<string>
): number {
  let anyTableExpanded = false;
  let hasExpandedPatternCard = false;
  for (const lane of summary.lanes) {
    for (const tbl of lane.tables) {
      const tId = stepTableNodeId(lane.prefix, tbl.table);
      if (tbl.patterns.length > 0 && expandedSubIds.has(tId)) {
        anyTableExpanded = true;
        tbl.patterns.slice(0, MAX_PATTERNS_PER_TABLE).forEach((pat, idx) => {
          if (pat.runs.length > 0 && expandedSubIds.has(stepPatternNodeId(lane.prefix, tbl.table, idx))) {
            hasExpandedPatternCard = true;
          }
        });
      }
    }
  }
  if (summary.isMultiLane) {
    return hasExpandedPatternCard ? 1568 : anyTableExpanded ? 1500 : 1220;
  }
  return hasExpandedPatternCard ? 1248 : anyTableExpanded ? 1180 : 900;
}

function buildLaneSubgraph(params: {
  stepKey: string;
  isMultiLane: boolean;
  lane: LaneTraceSummary;
  baseY: number;
  rightX: number;
  findingById: ReadonlyMap<string, FlowFindingItemView>;
  rawFindingById: ReadonlyMap<string, Finding>;
  expandedSubIds: ReadonlySet<string>;
  selectedNodeId: string | null;
  dimmed: boolean;
  isPlayActive: boolean;
  isPlaying?: boolean;
  playHop: 0 | 1 | 2;
  hasFe: boolean;
  playPulseKey?: string;
  playDurationMs?: number;
  layoutNodes: Readonly<Record<string, { x: number; y: number }>>;
}): { nodes: CanvasNode[]; edges: CanvasEdge[] } {
  const { stepKey, isMultiLane, lane, baseY, rightX } = params;
  const nodes: CanvasNode[] = [];
  const edges: CanvasEdge[] = [];
  const prefix = lane.prefix;
  const bandH = laneBandHeight(lane, params.expandedSubIds);

  const tableX = isMultiLane ? 900 : 580;
  const patternX = isMultiLane ? 1120 : 800;

  const hasTables = lane.tables.length > 0;
  const dbHopTarget = params.hasFe ? 1 : 0;
  const findingHopTarget = (params.hasFe ? 1 : 0) + (hasTables ? 1 : 0);
  const dbPlayFlow: 'active' | 'done' | undefined = params.isPlayActive
    ? !params.isPlaying || params.playHop > dbHopTarget
      ? 'done'
      : params.playHop === dbHopTarget
        ? 'active'
        : undefined
    : undefined;
  const rightPlayFlow: 'active' | 'done' | undefined = params.isPlayActive
    ? !params.isPlaying || params.playHop > findingHopTarget
      ? 'done'
      : params.playHop === findingHopTarget
        ? 'active'
        : undefined
    : undefined;

  const tableIndexByName = new Map(lane.tables.map((t, idx) => [t.table, idx]));
  const rawLaneFindings = lane.findingIds
    .map((id) => params.findingById.get(id))
    .filter((f): f is FlowFindingItemView => Boolean(f));

  const tableFindingCounts = new Map<string, number>();
  const findingOwners = new Map<string, { tables: string[]; fp: string; minTblIdx: number }>();
  for (const item of rawLaneFindings) {
    const fp = params.rawFindingById.get(item.id)?.sql_fingerprint ?? '';
    const owners: string[] = [];
    let minTblIdx = Infinity;
    if (fp) {
      for (const tbl of lane.tables) {
        if (tbl.patterns.some((p) => p.sqlFingerprint === fp)) {
          owners.push(tbl.table);
          tableFindingCounts.set(tbl.table, (tableFindingCounts.get(tbl.table) ?? 0) + 1);
          minTblIdx = Math.min(minTblIdx, tableIndexByName.get(tbl.table) ?? Infinity);
        }
      }
    }
    findingOwners.set(item.id, { tables: owners, fp, minTblIdx });
  }

  // Sort findings by their owning table's vertical position so edges never cross in an X.
  const laneFindings = [...rawLaneFindings].sort((a, b) => {
    const ia = findingOwners.get(a.id)?.minTblIdx ?? Infinity;
    const ib = findingOwners.get(b.id)?.minTblIdx ?? Infinity;
    return ia - ib || severityRank(a.severity) - severityRank(b.severity) || a.ruleId.localeCompare(b.ruleId);
  });

  const sourceId = isMultiLane ? prefix : stepKey;
  const sourceHandle = isMultiLane ? undefined : 'right';

  if (isMultiLane) {
    const defaultEpY = baseY + Math.max(0, Math.round((bandH - 72) / 2));
    const epPos = params.layoutNodes[prefix] ?? { x: FLOW_EXP_ENDPOINT_X, y: defaultEpY };
    const highestLaneSev = laneFindings.length > 0 ? laneFindings[0].severity : null;
    const subParts: string[] = [];
    if (lane.runNumber !== undefined) subParts.push(`#${lane.runNumber}`);
    if (lane.durationMs > 0) subParts.push(`${lane.durationMs} ms`);
    subParts.push(`${lane.totalSql} SQL`);
    if (lane.runNumber === undefined && lane.hitCount > 1) subParts.push(`${lane.hitCount}x`);

    nodes.push({
      id: prefix,
      type: 'veinNode',
      position: { x: epPos.x, y: epPos.y },
      data: {
        kind: 'endpoint',
        label: lane.endpoint,
        subtitle: subParts.join(' · '),
        method: lane.method,
        route: lane.requestPath ?? lane.normalizedRoute,
        queryCount: lane.totalSql,
        findingCount: laneFindings.length,
        severity: highestLaneSev,
        selected: params.selectedNodeId === prefix,
        highlighted: !params.dimmed && params.selectedNodeId === prefix,
        dimmed: params.dimmed,
        playActive: params.isPlayActive
      }
    });
    edges.push({
      id: `flow-exp:${stepKey}->${prefix}`,
      type: 'veinEdge',
      source: stepKey,
      sourceHandle: 'right',
      target: prefix,
      ...(lane.runNumber !== undefined
        ? { label: `#${lane.runNumber}` }
        : lane.hitCount > 1
          ? { label: `${lane.hitCount}x` }
          : {}),
      data: {
        kind: 'trace_flow',
        dimmed: params.dimmed,
        highlighted: !params.dimmed,
        playFlow: dbPlayFlow,
        playColor: dbPlayFlow ? '#EA4B3E' : undefined,
        playDurationMs: dbPlayFlow === 'active' ? params.playDurationMs : undefined,
        playPulseKey:
          dbPlayFlow === 'active' && params.playPulseKey ? `${params.playPulseKey}-${prefix}` : undefined
      }
    });
  }

  let cursorY = baseY;
  let tablesColH = 0;
  const tableTargetsForResp: string[] = [];

  for (const tbl of lane.tables) {
    const tId = stepTableNodeId(prefix, tbl.table);
    const visiblePatterns = params.expandedSubIds.has(tId)
      ? tbl.patterns.slice(0, MAX_PATTERNS_PER_TABLE)
      : [];
    const patBandH = tableExpandedPatternsHeight(prefix, tbl, params.expandedSubIds);
    const defaultTY =
      visiblePatterns.length > 1
        ? cursorY + Math.max(0, Math.round((patBandH - 68) / 2))
        : cursorY;
    const tPos = params.layoutNodes[tId] ?? { x: tableX, y: defaultTY };
    const tWasDragged = Boolean(params.layoutNodes[tId]);

    nodes.push({
      id: tId,
      type: 'veinNode',
      position: { x: tPos.x, y: tPos.y },
      data: {
        kind: 'table',
        label: tbl.table,
        subtitle: tbl.hasDetail
          ? `${tbl.sqlCount} SQL · ${Math.round(tbl.totalMs)} ms · ${tbl.patterns.length} ${tbl.patterns.length === 1 ? 'pattern' : 'patterns'}`
          : `${tbl.sqlCount} SQL`,
        queryCount: tbl.sqlCount,
        patternCount: tbl.patterns.length,
        canExpand: tbl.patterns.length > 0,
        expanded: visiblePatterns.length > 0,
        findingCount: tableFindingCounts.get(tbl.table) ?? 0,
        selected: params.selectedNodeId === tId,
        highlighted: !params.dimmed && params.selectedNodeId === tId,
        dimmed: params.dimmed,
        playActive: params.isPlayActive
      }
    });
    edges.push({
      id: `flow-exp:${sourceId}->${tId}`,
      type: 'veinEdge',
      source: sourceId,
      ...(sourceHandle ? { sourceHandle } : {}),
      target: tId,
      label: `${tbl.sqlCount} SQL`,
      data: {
        kind: 'endpoint_table',
        sqlCount: tbl.sqlCount,
        hasAmbiguous: tbl.hasAmbiguous,
        dimmed: params.dimmed,
        highlighted: !params.dimmed,
        playFlow: dbPlayFlow,
        playColor: dbPlayFlow ? '#EA4B3E' : undefined,
        playDurationMs: dbPlayFlow === 'active' ? params.playDurationMs : undefined,
        playPulseKey:
          dbPlayFlow === 'active' && params.playPulseKey ? `${params.playPulseKey}-db-${prefix}-${tbl.table}` : undefined
      }
    });

    let patY = tWasDragged ? tPos.y : cursorY;
    const patColX = tWasDragged ? tPos.x + 220 : patternX;
    visiblePatterns.forEach((pat, idx) => {
      const pId = stepPatternNodeId(prefix, tbl.table, idx);
      const isPatExpanded = params.expandedSubIds.has(pId);
      const pPos = params.layoutNodes[pId] ?? { x: patColX, y: patY };
      nodes.push({
        id: pId,
        type: 'veinNode',
        position: { x: pPos.x, y: pPos.y },
        data: {
          kind: 'pattern',
          label: pat.sqlNormalized,
          subtitle: `${pat.count}x · ${Math.round(pat.totalMs)} ms`,
          tableNodeId: tId,
          tableName: tbl.table,
          sqlFingerprint: pat.sqlFingerprint,
          totalMs: pat.totalMs,
          hasAmbiguous: pat.hasAmbiguous,
          canExpand: pat.runs.length > 0,
          expanded: isPatExpanded,
          queryRuns: pat.runs,
          selected: params.selectedNodeId === pId,
          highlighted: !params.dimmed && params.selectedNodeId === pId,
          dimmed: params.dimmed,
          playActive: params.isPlayActive
        }
      });
      edges.push({
        id: `flow-exp:${tId}->${pId}`,
        type: 'veinEdge',
        source: tId,
        target: pId,
        label: `${pat.count}x`,
        data: {
          kind: 'pattern_link',
          hasAmbiguous: pat.hasAmbiguous,
          dimmed: params.dimmed,
          highlighted: !params.dimmed,
          playFlow: dbPlayFlow,
          playColor: dbPlayFlow ? '#EA4B3E' : undefined
        }
      });
      tableTargetsForResp.push(pId);
      patY += expandedPatternHeight(pat, isPatExpanded);
    });

    if (visiblePatterns.length === 0) tableTargetsForResp.push(tId);
    cursorY += patBandH;
    tablesColH += patBandH;
  }

  let rightY = baseY;
  const respId = stepRespNodeId(prefix);
  if (lane.response) {
    const defaultRespY =
      laneFindings.length === 0 && tablesColH > RIGHT_SLOT_H
        ? baseY + Math.round((tablesColH - 68) / 2)
        : rightY;
    const rPos = params.layoutNodes[respId] ?? { x: rightX, y: defaultRespY };
    const topSev = laneFindings.length > 0 ? laneFindings[0].severity : null;
    nodes.push({
      id: respId,
      type: 'veinNode',
      position: { x: rPos.x, y: rPos.y },
      data: {
        kind: 'response',
        label: `HTTP ${lane.response.status}`,
        subtitle:
          lane.response.requestCount > 1
            ? `${lane.response.durationMs} ms · ${lane.response.requestCount} reqs`
            : `${lane.response.durationMs} ms · tx: ${lane.response.txState}`,
        severity: topSev,
        findingCount: laneFindings.length,
        selected: params.selectedNodeId === respId,
        highlighted: !params.dimmed && params.selectedNodeId === respId,
        dimmed: params.dimmed,
        playActive: params.isPlayActive
      }
    });

    const respSources = tableTargetsForResp.length > 0 ? tableTargetsForResp : [sourceId];
    for (const src of respSources) {
      edges.push({
        id: `flow-exp:${src}->${respId}`,
        type: 'veinEdge',
        source: src,
        ...(src === stepKey && !isMultiLane ? { sourceHandle: 'right' } : {}),
        target: respId,
        data: {
          kind: 'trace_flow',
          dimmed: params.dimmed,
          highlighted: !params.dimmed,
          playFlow: rightPlayFlow,
          playColor: rightPlayFlow ? '#10B981' : undefined,
          playDurationMs: rightPlayFlow === 'active' ? params.playDurationMs : undefined,
          playPulseKey:
            rightPlayFlow === 'active' && params.playPulseKey ? `${params.playPulseKey}-resp-${prefix}` : undefined
        }
      });
    }
    rightY += RIGHT_SLOT_H;
  }

  for (const item of laneFindings) {
    const fId = stepExpandedFindingNodeId(prefix, item.id);
    const fPos = params.layoutNodes[fId] ?? { x: rightX, y: rightY };
    const fColor = severityColorHex(item.severity);
    let worst = item.severity;
    if (severityRank(worst) > severityRank(item.severity)) worst = item.severity;

    nodes.push({
      id: fId,
      type: 'veinNode',
      position: { x: fPos.x, y: fPos.y },
      data: {
        kind: 'finding',
        label: item.ruleId,
        subtitle: item.summary,
        severity: worst,
        findingId: item.id,
        ruleId: item.ruleId,
        endpointNodeId: sourceId,
        selected: params.selectedNodeId === fId,
        highlighted: !params.dimmed && params.selectedNodeId === fId,
        dimmed: params.dimmed,
        playActive: params.isPlayActive
      }
    });

    const ownerInfo = findingOwners.get(item.id);
    if (!ownerInfo || ownerInfo.tables.length === 0) {
      edges.push({
        id: `flow-exp:${sourceId}->${fId}`,
        type: 'veinEdge',
        source: sourceId,
        ...(sourceHandle ? { sourceHandle } : {}),
        target: fId,
        data: {
          kind: 'endpoint_finding',
          severity: item.severity,
          dashed: true,
          dimmed: params.dimmed,
          highlighted: !params.dimmed,
          playFlow: rightPlayFlow,
          playColor: rightPlayFlow ? fColor : undefined
        }
      });
    } else {
      for (const tblName of ownerInfo.tables) {
        const tId = stepTableNodeId(prefix, tblName);
        const tblSummary = lane.tables.find((t) => t.table === tblName);
        let ownerSrc = tId;
        if (tblSummary && params.expandedSubIds.has(tId) && ownerInfo.fp) {
          const pIdx = tblSummary.patterns
            .slice(0, MAX_PATTERNS_PER_TABLE)
            .findIndex((p) => p.sqlFingerprint === ownerInfo.fp);
          if (pIdx >= 0) ownerSrc = stepPatternNodeId(prefix, tblName, pIdx);
        }
        edges.push({
          id: `flow-exp:${ownerSrc}->${fId}`,
          type: 'veinEdge',
          source: ownerSrc,
          target: fId,
          data: {
            kind: 'table_finding',
            severity: item.severity,
            dashed: true,
            dimmed: params.dimmed,
            highlighted: !params.dimmed,
            playFlow: rightPlayFlow,
            playColor: rightPlayFlow ? fColor : undefined,
            playDurationMs: rightPlayFlow === 'active' ? params.playDurationMs : undefined,
            playPulseKey:
              rightPlayFlow === 'active' && params.playPulseKey ? `${params.playPulseKey}-f-${prefix}-${item.id}` : undefined
          }
        });
      }
    }
    rightY += RIGHT_SLOT_H;
  }

  return { nodes, edges };
}

export function buildExpandedStepSubgraph(params: {
  step: FlowStep;
  stepKey: string;
  baseY: number;
  summary: StepTraceSummary;
  stepFindings: readonly FlowFindingItemView[];
  allStepRawFindings: readonly Finding[];
  expandedSubIds: ReadonlySet<string>;
  selectedNodeId: string | null;
  dimmed: boolean;
  isPlayActive: boolean;
  isPlaying?: boolean;
  playHop: 0 | 1 | 2;
  hasFe: boolean;
  playPulseKey?: string;
  playDurationMs?: number;
  layoutNodes: Readonly<Record<string, { x: number; y: number }>>;
}): { nodes: CanvasNode[]; edges: CanvasEdge[] } {
  const nodes: CanvasNode[] = [];
  const edges: CanvasEdge[] = [];
  const rightX = stepRightColumnX(params.summary, params.expandedSubIds);

  const findingById = new Map(params.stepFindings.map((f) => [f.id, f]));
  const rawFindingById = new Map(params.allStepRawFindings.map((f) => [f.id, f]));

  let laneY = params.baseY;
  for (const lane of params.summary.lanes) {
    const laneOut = buildLaneSubgraph({
      stepKey: params.stepKey,
      isMultiLane: params.summary.isMultiLane,
      lane,
      baseY: laneY,
      rightX,
      findingById,
      rawFindingById,
      expandedSubIds: params.expandedSubIds,
      selectedNodeId: params.selectedNodeId,
      dimmed: params.dimmed,
      isPlayActive: params.isPlayActive,
      isPlaying: params.isPlaying,
      playHop: params.playHop,
      hasFe: params.hasFe,
      playPulseKey: params.playPulseKey,
      playDurationMs: params.playDurationMs,
      layoutNodes: params.layoutNodes
    });
    nodes.push(...laneOut.nodes);
    edges.push(...laneOut.edges);
    laneY += laneBandHeight(lane, params.expandedSubIds) + LANE_GAP_Y;
  }

  return { nodes, edges };
}
