import type { TxMark } from '../../waterfall/model';
import { stepTableNodeId } from './flowTraceSummary';

export type FlowPlayHop = 0 | 1 | 2 | 3;

export interface FlowActivePlayTarget {
  stepKey: string;
  lanePrefix: string | null;
  requestId: string | null;
  endpoint: string;
  runNumber?: number;
  table: string | null;
  fingerprint: string | null;
  queryId: string | null;
  tx: TxMark;
  durationMs: number;
  repeatIndex: number;
  repeatTotal: number;
  queryIndexInStep: number;
  queryCountInStep: number;
  isFirstInStep: boolean;
  isLastInLane: boolean;
  isLastInStep: boolean;
}

export interface ExpandedHopPlan {
  hasFeIntro: boolean;
  dbHop: number;
  patHop: number;
  finalHop: number;
  hasPat: boolean;
  txColor: string;
  repeatBadge: string | undefined;
}

export interface ResolvedExpandedEdgePlay {
  playFlow?: 'active' | 'done';
  playColor?: string;
  playDurationMs?: number;
  playPulseKey?: string;
  playBadge?: string;
}

export interface LanePlayContext {
  seqActive: boolean;
  lanePlayActive: boolean;
  epEdge: ResolvedExpandedEdgePlay;
  isTableActive: (table: string) => boolean;
  isTableArrived: (table: string) => boolean;
  tableEdge: (table: string) => ResolvedExpandedEdgePlay;
  isPatternActive: (table: string, fp: string) => boolean;
  isPatternArrived: (table: string, fp: string) => boolean;
  patternEdge: (table: string, fp: string) => ResolvedExpandedEdgePlay;
  isRespActive: () => boolean;
  isRespArrived: () => boolean;
  respEdge: (srcId: string, activeSourceIds: ReadonlySet<string>, status: number) => ResolvedExpandedEdgePlay;
  isFindingActive: (fp: string, hasTableOwners: boolean) => boolean;
  isFindingArrived: (fp: string, hasTableOwners: boolean) => boolean;
  findingEdge: (params: {
    findingId: string;
    severityColor: string;
    fp: string;
    ownerTable?: string;
    ownerPatId?: string;
    activePatId?: string | null;
  }) => ResolvedExpandedEdgePlay;
}

export function flowTxPlayColor(tx: TxMark): string {
  if (tx === 'E') return '#EF4444';
  if (tx === 'T') return '#F59E0B';
  return '#EA4B3E';
}

export function flowStatusPlayColor(status: number): string {
  if (status >= 500) return '#EF4444';
  if (status >= 400) return '#F59E0B';
  return '#10B981';
}

export function expandedPlayHopPlan(
  target: FlowActivePlayTarget,
  hasFe: boolean,
  expandedSubIds: ReadonlySet<string>
): ExpandedHopPlan {
  const hasFeIntro = hasFe && target.isFirstInStep;
  const dbHop = hasFeIntro ? 1 : 0;
  const hasPat = Boolean(
    target.table &&
      target.lanePrefix &&
      expandedSubIds.has(stepTableNodeId(target.lanePrefix, target.table))
  );
  const patHop = dbHop + 1;
  const finalHop = target.table === null ? dbHop : hasPat ? dbHop + 2 : dbHop + 1;
  return {
    hasFeIntro,
    dbHop,
    patHop,
    finalHop,
    hasPat,
    txColor: flowTxPlayColor(target.tx),
    repeatBadge: target.repeatTotal > 1 ? `${target.repeatIndex}/${target.repeatTotal}` : undefined
  };
}

export function computeFlowHopDurationMs(
  speed: 1 | 2,
  hasFe: boolean,
  target: FlowActivePlayTarget | null,
  expandedSubIds: ReadonlySet<string>
): number {
  const stepMs = speed === 2 ? 900 : 1800;
  if (target && target.lanePrefix !== null) {
    const plan = expandedPlayHopPlan(target, hasFe, expandedSubIds);
    const hopCount = plan.finalHop + 1;
    if (hopCount >= 4) return Math.max(160, Math.round(stepMs * 0.24));
    if (hopCount === 3) return Math.max(180, Math.round(stepMs * 0.32));
    if (hopCount === 2) return Math.max(200, Math.round(stepMs * 0.45));
    return Math.max(240, Math.round(stepMs * 0.65));
  }
  return hasFe ? Math.round(stepMs * 0.33) : Math.round(stepMs * 0.46);
}

export function resolveEdgeHopPlay(params: {
  isPlaying?: boolean;
  playHop: number;
  targetHop: number;
  color: string;
  durationMs?: number;
  pulseKey?: string;
  badge?: string;
  isFinalEdge?: boolean;
}): ResolvedExpandedEdgePlay {
  const { isPlaying, playHop, targetHop, color, durationMs, pulseKey, badge, isFinalEdge } = params;
  if (!isPlaying) {
    return { playFlow: 'done', playColor: color, ...(badge ? { playBadge: badge } : {}) };
  }
  const active = isFinalEdge ? playHop >= targetHop : playHop === targetHop;
  const done = !isFinalEdge && playHop >= targetHop + 1;
  if (done) {
    return { playFlow: 'done', playColor: color, ...(badge ? { playBadge: badge } : {}) };
  }
  if (active) {
    return {
      playFlow: 'active',
      playColor: color,
      ...(durationMs !== undefined ? { playDurationMs: durationMs } : {}),
      ...(pulseKey ? { playPulseKey: pulseKey } : {}),
      ...(badge ? { playBadge: badge } : {})
    };
  }
  return {};
}

export function createLanePlayContext(params: {
  isPlayActive: boolean;
  isPlaying?: boolean;
  playHop: FlowPlayHop;
  hasFe: boolean;
  hasTables: boolean;
  lanePrefix: string;
  playTarget?: FlowActivePlayTarget | null;
  expandedSubIds: ReadonlySet<string>;
  playDurationMs?: number;
  playPulseKey?: string;
}): LanePlayContext {
  const { isPlayActive, isPlaying, playHop, hasFe, hasTables, lanePrefix, expandedSubIds } = params;
  const seqTarget =
    isPlayActive && params.playTarget && params.playTarget.lanePrefix !== null ? params.playTarget : null;
  const seqMatch = Boolean(seqTarget && seqTarget.lanePrefix === lanePrefix);
  const pulseBase = params.playPulseKey ?? '';
  const dur = params.playDurationMs;

  if (!isPlayActive || (seqTarget && !seqMatch)) {
    const empty: ResolvedExpandedEdgePlay = {};
    return {
      seqActive: Boolean(seqTarget),
      lanePlayActive: false,
      epEdge: empty,
      isTableActive: () => false,
      isTableArrived: () => false,
      tableEdge: () => empty,
      isPatternActive: () => false,
      isPatternArrived: () => false,
      patternEdge: () => empty,
      isRespActive: () => false,
      isRespArrived: () => false,
      respEdge: () => empty,
      isFindingActive: () => false,
      isFindingArrived: () => false,
      findingEdge: () => empty
    };
  }

  if (!seqTarget) {
    const dbHopTarget = hasFe ? 1 : 0;
    const findingHopTarget = (hasFe ? 1 : 0) + (hasTables ? 1 : 0);
    const dbPlayFlow: 'active' | 'done' | undefined =
      !isPlaying || playHop > dbHopTarget ? 'done' : playHop === dbHopTarget ? 'active' : undefined;
    const rightPlayFlow: 'active' | 'done' | undefined =
      !isPlaying || playHop > findingHopTarget ? 'done' : playHop === findingHopTarget ? 'active' : undefined;

    const mkDb = (suffix: string): ResolvedExpandedEdgePlay => ({
      playFlow: dbPlayFlow,
      playColor: dbPlayFlow ? '#EA4B3E' : undefined,
      playDurationMs: dbPlayFlow === 'active' ? dur : undefined,
      playPulseKey: dbPlayFlow === 'active' && pulseBase ? `${pulseBase}-${suffix}` : undefined
    });
    const mkRight = (color: string, suffix?: string): ResolvedExpandedEdgePlay => ({
      playFlow: rightPlayFlow,
      playColor: rightPlayFlow ? color : undefined,
      playDurationMs: rightPlayFlow === 'active' && suffix ? dur : undefined,
      playPulseKey:
        rightPlayFlow === 'active' && suffix && pulseBase ? `${pulseBase}-${suffix}` : undefined
    });

    return {
      seqActive: false,
      lanePlayActive: true,
      epEdge: mkDb(lanePrefix),
      isTableActive: () => true,
      isTableArrived: () => false,
      tableEdge: (table) => mkDb(`db-${lanePrefix}-${table}`),
      isPatternActive: () => true,
      isPatternArrived: () => false,
      patternEdge: () => ({ playFlow: dbPlayFlow, playColor: dbPlayFlow ? '#EA4B3E' : undefined }),
      isRespActive: () => true,
      isRespArrived: () => false,
      respEdge: () => mkRight('#10B981', `resp-${lanePrefix}`),
      isFindingActive: () => true,
      isFindingArrived: () => false,
      findingEdge: ({ findingId, severityColor, ownerTable }) =>
        mkRight(severityColor, ownerTable ? `f-${lanePrefix}-${findingId}` : undefined)
    };
  }

  const plan = expandedPlayHopPlan(seqTarget, hasFe, expandedSubIds);
  const reachedFinal = !isPlaying || playHop >= plan.finalHop;
  const findingMatches = (fp: string, hasTableOwners: boolean): boolean =>
    (fp !== '' && fp === seqTarget.fingerprint) || (fp === '' && !hasTableOwners && seqTarget.isLastInLane);

  return {
    seqActive: true,
    lanePlayActive: true,
    epEdge: resolveEdgeHopPlay({
      isPlaying,
      playHop,
      targetHop: plan.dbHop,
      color: plan.txColor,
      durationMs: dur,
      pulseKey: pulseBase ? `${pulseBase}-${lanePrefix}` : undefined
    }),
    isTableActive: (table) => seqTarget.table === table && (!isPlaying || playHop >= plan.dbHop),
    isTableArrived: (table) => Boolean(isPlaying && seqTarget.table === table && playHop === plan.dbHop + 1),
    tableEdge: (table) =>
      seqTarget.table === table
        ? resolveEdgeHopPlay({
            isPlaying,
            playHop,
            targetHop: plan.dbHop,
            color: plan.txColor,
            durationMs: dur,
            pulseKey: pulseBase ? `${pulseBase}-db-${lanePrefix}-${table}` : undefined,
            badge: plan.repeatBadge
          })
        : {},
    isPatternActive: (table, fp) =>
      seqTarget.table === table && seqTarget.fingerprint === fp && (!isPlaying || playHop >= plan.patHop),
    isPatternArrived: (table, fp) =>
      Boolean(isPlaying && seqTarget.table === table && seqTarget.fingerprint === fp && playHop === plan.patHop + 1),
    patternEdge: (table, fp) =>
      seqTarget.table === table && seqTarget.fingerprint === fp
        ? resolveEdgeHopPlay({
            isPlaying,
            playHop,
            targetHop: plan.patHop,
            color: plan.txColor,
            durationMs: dur,
            pulseKey: pulseBase ? `${pulseBase}-pat-${lanePrefix}-${table}` : undefined,
            badge: plan.repeatBadge
          })
        : {},
    isRespActive: () => seqTarget.isLastInLane && reachedFinal,
    isRespArrived: () => Boolean(isPlaying && seqTarget.isLastInLane && playHop >= plan.finalHop),
    respEdge: (srcId, activeSourceIds, status) =>
      seqTarget.isLastInLane && activeSourceIds.has(srcId)
        ? resolveEdgeHopPlay({
            isPlaying,
            playHop,
            targetHop: plan.finalHop,
            color: flowStatusPlayColor(status),
            durationMs: dur,
            pulseKey: pulseBase ? `${pulseBase}-resp-${lanePrefix}` : undefined,
            isFinalEdge: true
          })
        : {},
    isFindingActive: (fp, hasTableOwners) => reachedFinal && findingMatches(fp, hasTableOwners),
    isFindingArrived: (fp, hasTableOwners) =>
      Boolean(isPlaying && playHop >= plan.finalHop && findingMatches(fp, hasTableOwners)),
    findingEdge: ({ findingId, severityColor, fp, ownerTable, ownerPatId, activePatId }) => {
      const hasTableOwners = Boolean(ownerTable);
      if (!findingMatches(fp, hasTableOwners)) return {};
      if (hasTableOwners && ownerTable !== seqTarget.table) return {};
      if (activePatId && ownerPatId && ownerPatId !== activePatId) return {};
      return resolveEdgeHopPlay({
        isPlaying,
        playHop,
        targetHop: plan.finalHop,
        color: severityColor,
        durationMs: dur,
        pulseKey: pulseBase ? `${pulseBase}-f-${lanePrefix}-${findingId}` : undefined,
        isFinalEdge: true
      });
    }
  };
}
