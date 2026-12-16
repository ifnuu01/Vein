import type {
  EnrichedQueryEvent,
  Finding,
  FlowStep,
  RequestListItem,
  UiRequestDetail,
  WorkspaceMap
} from '../../api/types';
import { stepFrames, TX_MARK, type PlayableStep, type PlayFrame, type WaterfallModel } from '../../waterfall/model';
import { extractStepTraceSummary } from './flowTraceSummary';
import type { FlowActivePlayTarget } from './flowReplayPlan';

export {
  computeFlowHopDurationMs,
  createLanePlayContext,
  expandedPlayHopPlan,
  flowStatusPlayColor,
  flowTxPlayColor,
  resolveEdgeHopPlay,
  type ExpandedHopPlan,
  type FlowActivePlayTarget,
  type FlowPlayHop,
  type LanePlayContext,
  type ResolvedExpandedEdgePlay
} from './flowReplayPlan';

export interface BuiltFlowReplay {
  frames: PlayFrame[];
  targets: (FlowActivePlayTarget | null)[];
}

const UNPARSED_TABLE = '(SQL without table)';

export function buildFlowPlayFrames(params: {
  steps: readonly FlowStep[];
  playable: readonly PlayableStep[];
  model: WaterfallModel;
  expandedStepKeys: ReadonlySet<string>;
  queries: readonly EnrichedQueryEvent[];
  requestDetails: ReadonlyMap<string, UiRequestDetail>;
  captureMap: WorkspaceMap | null;
  findings: readonly Finding[];
  flatRequestsById?: ReadonlyMap<string, RequestListItem>;
}): BuiltFlowReplay {
  const { playable, model, expandedStepKeys } = params;
  if (expandedStepKeys.size === 0) {
    const baseFrames = stepFrames(playable, model);
    return {
      frames: baseFrames,
      targets: baseFrames.map(() => null)
    };
  }

  const stepByKey = new Map<string, FlowStep>();
  for (const s of params.steps) {
    stepByKey.set(`step-${s.order}`, s);
  }

  const queriesByReq = new Map<string, EnrichedQueryEvent[]>();
  const sortedQueries = [...params.queries].sort(
    (a, b) => a.start_ts_ms - b.start_ts_ms || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
  );
  for (const q of sortedQueries) {
    if (!q.request_id) continue;
    const list = queriesByReq.get(q.request_id) ?? [];
    list.push(q);
    queriesByReq.set(q.request_id, list);
  }

  for (const [reqId, detail] of params.requestDetails) {
    if (!queriesByReq.has(reqId) && detail.queries.length > 0) {
      const sorted = [...detail.queries].sort(
        (a, b) => a.start_ts_ms - b.start_ts_ms || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
      );
      queriesByReq.set(reqId, sorted);
    }
  }

  const ticksByReq = new Map<string, string[]>();
  for (const lane of model.lanes) {
    for (const tick of lane.ticks) {
      if (!tick.requestId) continue;
      const list = ticksByReq.get(tick.requestId) ?? [];
      list.push(tick.queryId);
      ticksByReq.set(tick.requestId, list);
    }
  }

  const outFrames: PlayFrame[] = [];
  const outTargets: (FlowActivePlayTarget | null)[] = [];

  for (let sIdx = 0; sIdx < playable.length; sIdx++) {
    const pStep = playable[sIdx];
    const step = stepByKey.get(pStep.key);

    if (!step || !expandedStepKeys.has(pStep.key)) {
      const reqIds = new Set(pStep.requestIds);
      const tickIds: string[] = [];
      for (const reqId of reqIds) {
        const tIds = ticksByReq.get(reqId);
        if (tIds) tickIds.push(...tIds);
      }
      outFrames.push({
        index: outFrames.length,
        start: pStep.start,
        end: pStep.end,
        caption: `Step ${sIdx + 1}/${playable.length} · ${pStep.label}`,
        tickIds,
        focusKey: pStep.key
      });
      outTargets.push(null);
      continue;
    }

    const summary = extractStepTraceSummary(
      step,
      params.requestDetails,
      params.captureMap,
      params.findings,
      params.flatRequestsById
    );
    if (!summary.hasDetail || summary.lanes.length === 0) {
      const tickIds: string[] = [];
      for (const reqId of pStep.requestIds) {
        const tIds = ticksByReq.get(reqId);
        if (tIds) tickIds.push(...tIds);
      }
      outFrames.push({
        index: outFrames.length,
        start: pStep.start,
        end: pStep.end,
        caption: `Step ${sIdx + 1}/${playable.length} · ${pStep.label}`,
        tickIds,
        focusKey: pStep.key
      });
      outTargets.push(null);
      continue;
    }

    const stepTargets: FlowActivePlayTarget[] = [];
    const stepFramesRaw: PlayFrame[] = [];

    for (const lane of summary.lanes) {
      const laneQueries: EnrichedQueryEvent[] = [];
      for (const reqId of lane.requestIds) {
        const list = queriesByReq.get(reqId);
        if (list) laneQueries.push(...list);
      }
      laneQueries.sort(
        (a, b) => a.start_ts_ms - b.start_ts_ms || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
      );

      if (laneQueries.length === 0) {
        stepFramesRaw.push({
          index: 0,
          start: pStep.start,
          end: pStep.end,
          caption: `Step ${step.order} · ${lane.endpoint} · No SQL`,
          tickIds: [],
          focusKey: pStep.key
        });
        stepTargets.push({
          stepKey: pStep.key,
          lanePrefix: lane.prefix,
          requestId: lane.requestIds[0] ?? null,
          endpoint: lane.endpoint,
          ...(lane.runNumber !== undefined ? { runNumber: lane.runNumber } : {}),
          table: null,
          fingerprint: null,
          queryId: null,
          tx: 'I',
          durationMs: lane.durationMs,
          repeatIndex: 1,
          repeatTotal: 1,
          queryIndexInStep: 1,
          queryCountInStep: 1,
          isFirstInStep: false,
          isLastInLane: true,
          isLastInStep: false
        });
        continue;
      }

      const totalsByPat = new Map<string, number>();
      const queryMeta = laneQueries.map((q) => {
        const table = q.meta.sql_facts?.tables?.[0] ?? UNPARSED_TABLE;
        const fp = q.sql_fingerprint || q.sql_normalized.replace(/\s+/g, ' ').trim();
        const key = `${table}::${fp}`;
        totalsByPat.set(key, (totalsByPat.get(key) ?? 0) + 1);
        return { q, table, fp, key };
      });

      const seenByPat = new Map<string, number>();
      queryMeta.forEach(({ q, table, fp, key }, idx) => {
        const repeatIndex = (seenByPat.get(key) ?? 0) + 1;
        seenByPat.set(key, repeatIndex);
        const repeatTotal = totalsByPat.get(key) ?? 1;
        const tx = TX_MARK[q.tx_state];
        const repeatText = repeatTotal > 1 ? ` (${repeatIndex}/${repeatTotal})` : '';
        stepFramesRaw.push({
          index: 0,
          start: q.start_ts_ms,
          end: q.end_ts_ms,
          caption: `Step ${step.order} · ${table}${repeatText} · ${q.duration_ms} ms · Tx ${tx}`,
          tickIds: [q.id],
          focusKey: pStep.key
        });
        stepTargets.push({
          stepKey: pStep.key,
          lanePrefix: lane.prefix,
          requestId: q.request_id,
          endpoint: lane.endpoint,
          ...(lane.runNumber !== undefined ? { runNumber: lane.runNumber } : {}),
          table,
          fingerprint: fp,
          queryId: q.id,
          tx,
          durationMs: q.duration_ms,
          repeatIndex,
          repeatTotal,
          queryIndexInStep: 1,
          queryCountInStep: 1,
          isFirstInStep: false,
          isLastInLane: idx === queryMeta.length - 1,
          isLastInStep: false
        });
      });
    }

    const totalInStep = stepTargets.length;
    for (let i = 0; i < totalInStep; i++) {
      const target = stepTargets[i];
      target.queryIndexInStep = i + 1;
      target.queryCountInStep = totalInStep;
      target.isFirstInStep = i === 0;
      target.isLastInStep = i === totalInStep - 1;
      stepFramesRaw[i].index = outFrames.length;
      outFrames.push(stepFramesRaw[i]);
      outTargets.push(target);
    }
  }

  return { frames: outFrames, targets: outTargets };
}
