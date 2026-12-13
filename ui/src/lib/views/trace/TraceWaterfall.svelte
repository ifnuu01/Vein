<script lang="ts">
  import { SvelteMap } from 'svelte/reactivity';
  import type { UiRequestDetail } from '../../api/types';
  import { UNPARSED_TABLE } from '../../graph/traceBuilder';
  import {
    buildWaterfall,
    waterfallFrames,
    type PlayFrame,
    type WaterfallTick
  } from '../../waterfall/model';
  import WaterfallPanel from '../waterfall/WaterfallPanel.svelte';

  interface Props {
    detail: UiRequestDetail | null;
    disabled?: boolean;
    open?: boolean;
    stepActive?: boolean;
    onSelectNode: (nodeId: string) => void;
    onPlayNodeChange: (nodeId: string | null, fingerprint?: string | null) => void;
  }

  let {
    detail,
    disabled = false,
    open = $bindable(false),
    stepActive = $bindable(false),
    onSelectNode,
    onPlayNodeChange
  }: Props = $props();

  let panelRef = $state<WaterfallPanel | null>(null);

  const model = $derived(
    detail
      ? buildWaterfall(detail.queries, {
          start: detail.request.start_ts_ms,
          end: detail.request.end_ts_ms
        })
      : null
  );

  const frames = $derived(model ? waterfallFrames(model) : []);

  const tickById = $derived.by(() => {
    const map = new SvelteMap<string, WaterfallTick>();
    if (!model) return map;
    for (const lane of model.lanes) {
      for (const tick of lane.ticks) {
        map.set(tick.queryId, tick);
      }
    }
    return map;
  });

  function handleSelectTick(tick: WaterfallTick): void {
    const table = tick.tables[0] ?? UNPARSED_TABLE;
    onSelectNode(`trace:table:${table}`);
  }

  function handleFrame(frame: PlayFrame | null): void {
    if (!frame) {
      onPlayNodeChange(null, null);
      return;
    }
    const tickId = frame.tickIds[0];
    const tick = tickId ? tickById.get(tickId) : undefined;
    const table = tick?.tables[0] ?? (tick ? UNPARSED_TABLE : null);
    onPlayNodeChange(table ? `trace:table:${table}` : null, tick?.fingerprint ?? null);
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
  {model}
  {frames}
  {disabled}
  onSelectTick={handleSelectTick}
  onFrame={handleFrame}
/>
