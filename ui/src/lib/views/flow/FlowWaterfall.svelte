<script lang="ts">
  /**
   * Feature Flow waterfall + Step Play (AC#6, AC#7 on a flow tab).
   *
   * The daemon has no per-capture query list, so the SQL comes from the request details of the
   * requests the flow's lanes recorded (`lanes[].request_ids`). They are fetched only when the
   * Waterfall or Step Play is first opened, a few at a time, capped at `MAX_REQUESTS`.
   * A flow without request ids (manual, or saved before 07b-2) has nothing to play.
   */
  import { tick } from 'svelte';
  import { apiClient } from '../../api/client';
  import type { EnrichedQueryEvent, FeOrigin, Finding, FlowStep, WorkspaceMap } from '../../api/types';
  import { stepLanes } from '../../flow/steps';
  import {
    buildWaterfall,
    stepFrames,
    type PlayableStep,
    type PlayFrame,
    type WaterfallModel
  } from '../../waterfall/model';
  import WaterfallPanel from '../waterfall/WaterfallPanel.svelte';
  import { matchFeOriginsToSteps, type FlowPlayHop } from './flowGraph';
  import FlowReplayBanner from './FlowReplayBanner.svelte';
  import { stepNodeKey } from './flowTypes';

  const MAX_REQUESTS = 200;
  const CONCURRENCY = 6;

  interface Props {
    steps: FlowStep[];
    findings?: Finding[];
    captureMap?: WorkspaceMap | null;
    feOrigins?: FeOrigin[];
    requestTraceIds?: ReadonlyMap<string, string | null>;
    /** Flow's capture; null or expired means no SQL to show. */
    captureAvailable: boolean;
    disabled?: boolean;
    open?: boolean;
    stepActive?: boolean;
    playing?: boolean;
    playHop?: FlowPlayHop;
    playSpeed?: 1 | 2;
    pulseSeq?: number;
    onSelectStep: (stepKey: string) => void;
    onPlayStepChange: (stepKey: string | null) => void;
  }

  let {
    steps,
    findings = [],
    captureMap = null,
    feOrigins = [],
    requestTraceIds,
    captureAvailable,
    disabled = false,
    open = $bindable(false),
    stepActive = $bindable(false),
    playing = $bindable(false),
    playHop = $bindable<FlowPlayHop>(0),
    playSpeed = $bindable<1 | 2>(1),
    pulseSeq = $bindable(0),
    onSelectStep,
    onPlayStepChange
  }: Props = $props();

  let activeStepKey = $state<string | null>(null);
  const activeStep = $derived(
    activeStepKey ? (steps.find((s) => stepNodeKey(s.order) === activeStepKey) ?? null) : null
  );
  const originsByStep = $derived(
    feOrigins.length > 0 ? matchFeOriginsToSteps(feOrigins, steps, requestTraceIds).byStepOrder : null
  );
  const activeStepOrigins = $derived(
    activeStep && originsByStep ? (originsByStep.get(activeStep.order) ?? []) : []
  );

  $effect(() => {
    const key = activeStepKey;
    const running = playing;
    const speed = playSpeed;
    const hasFe = activeStepOrigins.length > 0;
    void pulseSeq;
    if (!key) {
      playHop = 0;
      return;
    }
    if (!running) {
      playHop = 2;
      return;
    }
    const stepMs = speed === 2 ? 900 : 1800;
    playHop = 0;
    if (hasFe) {
      const t1 = window.setTimeout(() => {
        playHop = 1;
      }, Math.round(stepMs * 0.34));
      const t2 = window.setTimeout(() => {
        playHop = 2;
      }, Math.round(stepMs * 0.68));
      return () => {
        window.clearTimeout(t1);
        window.clearTimeout(t2);
      };
    }
    const timer = window.setTimeout(() => {
      playHop = 1;
    }, Math.round(stepMs * 0.48));
    return () => window.clearTimeout(timer);
  });

  let panelRef = $state<WaterfallPanel | null>(null);
  let queries = $state<EnrichedQueryEvent[] | null>(null);
  let loadedFor = '';
  let loading = $state(false);
  let loadError = $state<string | null>(null);
  let truncated = $state(false);

  const playable = $derived<PlayableStep[]>(
    steps
      .filter((s) => typeof s.start_ts_ms === 'number' && typeof s.end_ts_ms === 'number')
      .map((s) => {
        const lanes = stepLanes(s);
        return {
          key: stepNodeKey(s.order),
          label: lanes[0]?.endpoint ?? `${s.method} ${s.normalized_route}`,
          start: s.start_ts_ms ?? 0,
          end: s.end_ts_ms ?? 0,
          requestIds: lanes.flatMap((l) => l.request_ids)
        };
      })
  );
  const requestIds = $derived(playable.flatMap((s) => s.requestIds));
  const canPlay = (): boolean => captureAvailable && playable.length > 0;

  const model = $derived<WaterfallModel | null>(
    queries && playable.length > 0
      ? buildWaterfall(queries, {
          start: Math.min(...playable.map((s) => s.start)),
          end: Math.max(...playable.map((s) => s.end))
        })
      : null
  );
  const frames = $derived<PlayFrame[]>(model ? stepFrames(playable, model) : []);

  async function loadQueries(): Promise<void> {
    const ids = requestIds.slice(0, MAX_REQUESTS);
    const key = ids.join(',');
    if (key === loadedFor || loading) return;
    loading = true;
    loadError = null;
    truncated = requestIds.length > MAX_REQUESTS;
    try {
      const out: EnrichedQueryEvent[] = [];
      for (let i = 0; i < ids.length; i += CONCURRENCY) {
        const batch = await Promise.all(ids.slice(i, i + CONCURRENCY).map((id) => apiClient.getRequestDetail(id)));
        for (const d of batch) out.push(...d.queries);
      }
      queries = out;
      loadedFor = key;
    } catch (err: unknown) {
      loadError = err instanceof Error ? err.message : 'Failed to load flow SQL.';
    } finally {
      loading = false;
    }
  }

  export async function toggleWaterfall(): Promise<void> {
    if (canPlay()) {
      await loadQueries();
      await tick();
    }
    panelRef?.toggleUser();
  }

  export async function toggleStepPlay(): Promise<void> {
    if (!canPlay()) return;
    await loadQueries();
    await tick();
    panelRef?.toggleStepPlay();
  }

  function handleFrame(frame: PlayFrame | null): void {
    activeStepKey = frame?.focusKey ?? null;
    onPlayStepChange(activeStepKey);
  }
</script>

{#if loading || loadError || truncated}
  <div
    role="status"
    class="fixed bottom-14 left-1/2 z-40 -translate-x-1/2 rounded-lg border px-3 py-1.5 text-xs shadow-sm"
    style="background-color: var(--card); border-color: var(--border); color: {loadError
      ? 'var(--vein-critical)'
      : 'var(--muted-foreground)'};"
  >
    {#if loading}
      Loading SQL from {Math.min(requestIds.length, MAX_REQUESTS)} {Math.min(requestIds.length, MAX_REQUESTS) === 1 ? 'request' : 'requests'}…
    {:else if loadError}
      {loadError}
    {:else}
      Waterfall shows the first {MAX_REQUESTS} of {requestIds.length} requests.
    {/if}
  </div>
{/if}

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
  onSelectTick={(tick) => {
    const step = playable.find((s) => tick.requestId !== null && s.requestIds.includes(tick.requestId));
    if (step) onSelectStep(step.key);
  }}
  onFrame={handleFrame}
>
  {#snippet telemetry()}
    {#if activeStep}
      <FlowReplayBanner step={activeStep} totalSteps={steps.length} {findings} {captureMap} feOrigins={activeStepOrigins} {playHop} />
    {/if}
  {/snippet}
</WaterfallPanel>
