<script module lang="ts">
  import type { EnrichedQueryEvent } from '../../api/types';
  import type { WaterfallTick } from '../../waterfall/model';

  export interface TraceReplayStep {
    nodeId: string;
    fingerprint: string;
    tick: WaterfallTick;
    stepIndex: number;
    totalSteps: number;
    repeatIndex: number;
    repeatTotal: number;
    query: EnrichedQueryEvent | null;
  }
</script>

<script lang="ts">
  import type { Snippet } from 'svelte';
  import { SvelteMap } from 'svelte/reactivity';
  import type { UiRequestDetail } from '../../api/types';
  import { UNPARSED_TABLE } from '../../graph/traceBuilder';
  import {
    buildWaterfall,
    waterfallFrames,
    type PlayFrame,
    type WaterfallTick as TickType
  } from '../../waterfall/model';
  import WaterfallPanel from '../waterfall/WaterfallPanel.svelte';

  interface Props {
    detail: UiRequestDetail | null;
    disabled?: boolean;
    open?: boolean;
    stepActive?: boolean;
    playing?: boolean;
    playSpeed?: 1 | 2;
    pulseSeq?: number;
    telemetry?: Snippet;
    onSelectNode: (nodeId: string) => void;
    onPlayNodeChange: (
      nodeId: string | null,
      fingerprint?: string | null,
      step?: TraceReplayStep | null
    ) => void;
  }

  let {
    detail,
    disabled = false,
    open = $bindable(false),
    stepActive = $bindable(false),
    playing = $bindable(false),
    playSpeed = $bindable<1 | 2>(1),
    pulseSeq = $bindable(0),
    telemetry,
    onSelectNode,
    onPlayNodeChange
  }: Props = $props();

  let panelRef = $state<WaterfallPanel | null>(null);

  const model = $derived(
    detail
      ? buildWaterfall(
          detail.queries,
          {
            start: detail.request.start_ts_ms,
            end: detail.request.end_ts_ms
          },
          detail.redis_events ?? []
        )
      : null
  );

  const frames = $derived(model ? waterfallFrames(model) : []);

  const tickById = $derived.by(() => {
    const map = new SvelteMap<string, TickType>();
    if (!model) return map;
    for (const lane of model.lanes) {
      for (const tick of lane.ticks) {
        map.set(tick.queryId, tick);
      }
    }
    return map;
  });

  const queryById = $derived.by(() => {
    const map = new SvelteMap<string, EnrichedQueryEvent>();
    if (!detail) return map;
    for (const q of detail.queries) map.set(q.id, q);
    return map;
  });

  const repeatIndexByQueryId = $derived.by(() => {
    const counts = new SvelteMap<string, number>();
    const out = new SvelteMap<string, number>();
    for (const frame of frames) {
      const tickId = frame.tickIds[0];
      const tick = tickId ? tickById.get(tickId) : undefined;
      if (!tick) continue;
      const key = `${tick.connectionId}:${tick.fingerprint}`;
      const next = (counts.get(key) ?? 0) + 1;
      counts.set(key, next);
      out.set(tick.queryId, next);
    }
    return out;
  });

  function handleSelectTick(tick: TickType): void {
    const table = tick.tables[0] ?? UNPARSED_TABLE;
    onSelectNode(`trace:table:${table}`);
  }

  function handleFrame(frame: PlayFrame | null): void {
    if (!frame) {
      onPlayNodeChange(null, null, null);
      return;
    }
    const tickId = frame.tickIds[0];
    const tick = tickId ? tickById.get(tickId) : undefined;
    if (!tick) {
      onPlayNodeChange(null, null, null);
      return;
    }
    const table = tick.tables[0] ?? UNPARSED_TABLE;
    const nodeId = `trace:table:${table}`;
    onPlayNodeChange(nodeId, tick.fingerprint, {
      nodeId,
      fingerprint: tick.fingerprint,
      tick,
      stepIndex: frame.index,
      totalSteps: frames.length,
      repeatIndex: repeatIndexByQueryId.get(tick.queryId) ?? 1,
      repeatTotal: tick.repeat,
      query: queryById.get(tick.queryId) ?? null
    });
  }

  export function toggleWaterfall(): void {
    panelRef?.toggleUser();
  }

  export function toggleStepPlay(): void {
    panelRef?.toggleStepPlay();
  }
</script>

<WaterfallPanel
  bind:this={panelRef}
  bind:open
  bind:stepActive
  bind:playing
  bind:playSpeed
  bind:pulseSeq
  {model}
  {frames}
  {disabled}
  {telemetry}
  onSelectTick={handleSelectTick}
  onFrame={handleFrame}
/>
