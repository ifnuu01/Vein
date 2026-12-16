import type { Finding, FlowStep, RuleClass } from '../../api/types';
import type { CanvasEdge, CanvasNode } from '../../canvas/types';
import { severityRank } from '../../domain/severity';
import { stepLanes } from '../../flow/steps';
import {
  computeExpandedStepHeight,
  extractStepTraceSummary,
  MAX_PATTERNS_PER_TABLE,
  stepTableNodeId,
  type StepTraceSummary
} from './flowDetails';
import type { FlowFindingItemView } from './flowTypes';

export { computeExpandedStepHeight, extractStepTraceSummary, MAX_PATTERNS_PER_TABLE, stepTableNodeId };

export const FLOW_EXP_TABLE_X = 560;
export const FLOW_EXP_PATTERN_X = 760;
export const FLOW_EXP_RIGHT_X = 860;
export const FLOW_EXP_RIGHT_WIDE_X = 1120;
const TABLE_SLOT_H = 118;
const PATTERN_SLOT_H = 72;
const RIGHT_SLOT_H = 118;

export const stepPatternNodeId = (stepKey: string, table: string, idx: number): string =>
  `${stepKey}:pattern:${table}:${idx}`;
export const stepRespNodeId = (stepKey: string): string => `${stepKey}:resp`;
export const stepExpandedFindingNodeId = (stepKey: string, findingId: string): string =>
  `${stepKey}:finding:${findingId}`;

function stepEndpointKeySet(step: FlowStep): Set<string> {
  const keys = new Set<string>();
  for (const lane of stepLanes(step)) {
    keys.add(`${lane.method.trim().toUpperCase()} ${lane.normalized_route.trim()}`);
  }
  return keys;
}

function severityColorHex(sev: RuleClass): string {
  if (sev === 'critical') return '#EF4444';
  if (sev === 'high') return '#F59E0B';
  return '#EA4B3E';
}

export function buildExpandedStepSubgraph(params: {
  step: FlowStep;
  stepKey: string;
  baseY: number;
  summary: StepTraceSummary;
  stepFindings: readonly FlowFindingItemView[];
  allStepRawFindings: readonly Finding[];
  expandedTableIds: ReadonlySet<string>;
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
  const { stepKey, baseY, summary, stepFindings } = params;
  const nodes: CanvasNode[] = [];
  const edges: CanvasEdge[] = [];

  const stepKeys = stepEndpointKeySet(params.step);
  const rawFindingById = new Map<string, Finding>();
  for (const f of params.allStepRawFindings) {
    if (stepKeys.has(`${f.method.trim().toUpperCase()} ${f.route.trim()}`)) {
      rawFindingById.set(f.id, f);
    }
  }

  let anyTableExpanded = false;
  for (const tbl of summary.tables) {
    if (tbl.patterns.length > 0 && params.expandedTableIds.has(stepTableNodeId(stepKey, tbl.table))) {
      anyTableExpanded = true;
      break;
    }
  }
  const rightX = anyTableExpanded ? FLOW_EXP_RIGHT_WIDE_X : FLOW_EXP_RIGHT_X;

  const respId = stepRespNodeId(stepKey);
  const hasTables = summary.tables.length > 0;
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

  const tableFindingCounts = new Map<string, number>();
  const findingOwners = new Map<string, { tables: string[]; fp: string }>();
  for (const item of stepFindings) {
    const raw = rawFindingById.get(item.id);
    const fp = raw?.sql_fingerprint ?? '';
    const owners: string[] = [];
    if (fp) {
      for (const tbl of summary.tables) {
        if (tbl.patterns.some((p) => p.sqlFingerprint === fp)) {
          owners.push(tbl.table);
          tableFindingCounts.set(tbl.table, (tableFindingCounts.get(tbl.table) ?? 0) + 1);
        }
      }
    }
    findingOwners.set(item.id, { tables: owners, fp });
  }

  let cursorY = baseY;
  const tableTargetsForResp: { id: string; playColor?: string }[] = [];

  for (const tbl of summary.tables) {
    const tId = stepTableNodeId(stepKey, tbl.table);
    const visiblePatterns = params.expandedTableIds.has(tId)
      ? tbl.patterns.slice(0, MAX_PATTERNS_PER_TABLE)
      : [];
    const slotH = Math.max(TABLE_SLOT_H, visiblePatterns.length * PATTERN_SLOT_H);
    const tPos = params.layoutNodes[tId] ?? { x: FLOW_EXP_TABLE_X, y: cursorY };
    const fCount = tableFindingCounts.get(tbl.table) ?? 0;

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
        findingCount: fCount,
        selected: params.selectedNodeId === tId,
        highlighted: !params.dimmed && params.selectedNodeId === tId,
        dimmed: params.dimmed,
        playActive: params.isPlayActive
      }
    });

    edges.push({
      id: `flow-exp:${stepKey}->${tId}`,
      type: 'veinEdge',
      source: stepKey,
      sourceHandle: 'right',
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
          dbPlayFlow === 'active' && params.playPulseKey ? `${params.playPulseKey}-db-${tbl.table}` : undefined
      }
    });

    if (visiblePatterns.length > 0) {
      visiblePatterns.forEach((pat, idx) => {
        const pId = stepPatternNodeId(stepKey, tbl.table, idx);
        const pPos = params.layoutNodes[pId] ?? {
          x: FLOW_EXP_PATTERN_X,
          y: cursorY + idx * PATTERN_SLOT_H
        };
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
        tableTargetsForResp.push({ id: pId });
      });
    } else {
      tableTargetsForResp.push({ id: tId });
    }

    cursorY += slotH;
  }

  let rightY = baseY;
  if (summary.response) {
    const rPos = params.layoutNodes[respId] ?? { x: rightX, y: rightY };
    const topSev = stepFindings.length > 0 ? stepFindings[0].severity : null;
    nodes.push({
      id: respId,
      type: 'veinNode',
      position: { x: rPos.x, y: rPos.y },
      data: {
        kind: 'response',
        label: `HTTP ${summary.response.status}`,
        subtitle:
          summary.response.requestCount > 1
            ? `${summary.response.durationMs} ms · ${summary.response.requestCount} reqs`
            : `${summary.response.durationMs} ms · tx: ${summary.response.txState}`,
        severity: topSev,
        findingCount: stepFindings.length,
        selected: params.selectedNodeId === respId,
        highlighted: !params.dimmed && params.selectedNodeId === respId,
        dimmed: params.dimmed,
        playActive: params.isPlayActive
      }
    });

    if (tableTargetsForResp.length > 0) {
      for (const src of tableTargetsForResp) {
        edges.push({
          id: `flow-exp:${src.id}->${respId}`,
          type: 'veinEdge',
          source: src.id,
          target: respId,
          data: {
            kind: 'trace_flow',
            dimmed: params.dimmed,
            highlighted: !params.dimmed,
            playFlow: rightPlayFlow,
            playColor: rightPlayFlow ? '#10B981' : undefined,
            playDurationMs: rightPlayFlow === 'active' ? params.playDurationMs : undefined,
            playPulseKey:
              rightPlayFlow === 'active' && params.playPulseKey ? `${params.playPulseKey}-resp` : undefined
          }
        });
      }
    } else {
      edges.push({
        id: `flow-exp:${stepKey}->${respId}`,
        type: 'veinEdge',
        source: stepKey,
        sourceHandle: 'right',
        target: respId,
        data: {
          kind: 'trace_flow',
          dimmed: params.dimmed,
          highlighted: !params.dimmed,
          playFlow: rightPlayFlow,
          playColor: rightPlayFlow ? '#10B981' : undefined
        }
      });
    }
    rightY += RIGHT_SLOT_H;
  }

  for (const item of stepFindings) {
    const fId = stepExpandedFindingNodeId(stepKey, item.id);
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
        endpointNodeId: stepKey,
        selected: params.selectedNodeId === fId,
        highlighted: !params.dimmed && params.selectedNodeId === fId,
        dimmed: params.dimmed,
        playActive: params.isPlayActive
      }
    });

    const ownerInfo = findingOwners.get(item.id);
    if (!ownerInfo || ownerInfo.tables.length === 0) {
      edges.push({
        id: `flow-exp:${stepKey}->${fId}`,
        type: 'veinEdge',
        source: stepKey,
        sourceHandle: 'right',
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
        const tId = stepTableNodeId(stepKey, tblName);
        const tblSummary = summary.tables.find((t) => t.table === tblName);
        let sourceId = tId;
        if (tblSummary && params.expandedTableIds.has(tId) && ownerInfo.fp) {
          const pIdx = tblSummary.patterns
            .slice(0, MAX_PATTERNS_PER_TABLE)
            .findIndex((p) => p.sqlFingerprint === ownerInfo.fp);
          if (pIdx >= 0) sourceId = stepPatternNodeId(stepKey, tblName, pIdx);
        }
        edges.push({
          id: `flow-exp:${sourceId}->${fId}`,
          type: 'veinEdge',
          source: sourceId,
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
              rightPlayFlow === 'active' && params.playPulseKey ? `${params.playPulseKey}-f-${item.id}` : undefined
          }
        });
      }
    }

    rightY += RIGHT_SLOT_H;
  }

  return { nodes, edges };
}
