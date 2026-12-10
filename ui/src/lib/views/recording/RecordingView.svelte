<script lang="ts">
  import { untrack } from 'svelte';
  import { SvelteMap } from 'svelte/reactivity';
  import {
    GitCompare,
    LayoutGrid,
    Play,
    Radio,
    Square,
    Type,
    WifiOff
  } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import type { RequestListItem, UiEvent } from '../../api/types';
  import type { CanvasApi } from '../../canvas/CanvasControls.svelte';
  import FlowCanvas from '../../canvas/FlowCanvas.svelte';
  import type { CanvasEdge } from '../../canvas/types';
  import type { LiveBus } from '../../recording/bus';
  import {
    applyEvent,
    applyResync,
    liveSteps,
    startRecording,
    unattributedSql,
    type RecordingState
  } from '../../recording/reducer';
  import type { FlowTab, NavActions } from '../../state/nav';
  import LiveStepNodeComponent from './LiveStepNode.svelte';
  import { buildLiveRecordingGraph, STEP_NODE_WIDTH, type LiveStepNode } from './layout';

  interface Props {
    tab: FlowTab;
    bus: LiveBus;
    nav: NavActions;
    /** Reload status + captures after the capture stopped. */
    onCapturesChanged: () => Promise<void>;
  }

  const props: Props = $props();

  let recordingState = $state<RecordingState>(
    untrack(() => startRecording(props.tab.captureId ?? '', props.tab.title))
  );
  let flowNodes = $state.raw<LiveStepNode[]>([]);
  let flowEdges = $state.raw<CanvasEdge[]>([]);
  let canvasApi = $state<CanvasApi | null>(null);
  let containerWidth = $state(0);

  let stopping = $state(false);
  let stopError = $state<string | null>(null);

  const startedAtMs = Date.now();
  let nowMs = $state(startedAtMs);

  const stepPositions = new SvelteMap<string, { x: number; y: number }>();
  let anchorX: number | null = null;
  let resyncInFlight = false;
  let initialSynced = false;

  const isEmptyStopped = $derived(
    (!props.tab.recording && props.tab.flowId === null) ||
      (recordingState.stopped && recordingState.flowId === null)
  );
  const steps = $derived(liveSteps(recordingState));
  const requestCount = $derived(Object.keys(recordingState.requests).length);
  const unattributed = $derived(unattributedSql(recordingState));

  const elapsedFormatted = $derived.by(() => {
    const totalSec = Math.max(0, Math.floor((nowMs - startedAtMs) / 1000));
    const min = Math.floor(totalSec / 60);
    const sec = totalSec % 60;
    return `${String(min).padStart(2, '0')}:${String(sec).padStart(2, '0')}`;
  });

  function stopCanvasEvent(e: Event): void {
    e.stopPropagation();
  }

  async function fetchAllCaptureRequests(captureId: string): Promise<RequestListItem[]> {
    const items: RequestListItem[] = [];
    let cursor: string | null = null;
    do {
      const page = await apiClient.getRequests({ captureId, limit: 500, cursor });
      items.push(...page.items);
      cursor = page.next_cursor;
    } while (cursor !== null);
    return items;
  }

  async function resyncCapture(captureId: string): Promise<void> {
    if (resyncInFlight || !captureId) return;
    resyncInFlight = true;
    try {
      const items = await fetchAllCaptureRequests(captureId);
      recordingState = applyResync(recordingState, items);
    } catch {
      // Keep needsResync true so user sees syncing state; retry on next trigger or timer.
    } finally {
      resyncInFlight = false;
    }
  }

  // Subscribe to WS LiveBus and batch events per animation frame (edge case 1).
  $effect(() => {
    let pending: UiEvent[] = [];
    let rafId: number | null = null;

    function flush(): void {
      rafId = null;
      if (pending.length === 0) return;
      const batch = pending;
      pending = [];
      let next = untrack(() => recordingState);
      for (const ev of batch) {
        next = applyEvent(next, ev);
      }
      recordingState = next;
    }

    const unsub = props.bus.subscribe((event) => {
      pending.push(event);
      if (rafId === null) {
        rafId = requestAnimationFrame(flush);
      }
    });

    return () => {
      unsub();
      if (rafId !== null) {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
      pending = [];
    };
  });

  // Restore already-recorded requests if returning to an active recording tab.
  $effect(() => {
    const captureId = props.tab.captureId;
    if (initialSynced || !captureId || !props.tab.recording) return;
    initialSynced = true;
    void fetchAllCaptureRequests(captureId)
      .then((items) => {
        if (items.length === 0) return;
        const current = untrack(() => recordingState);
        if (Object.keys(current.requests).length === 0) {
          recordingState = applyResync(current, items);
        }
      })
      .catch(() => {
        // Ignore initial backfill failure; live WS stream remains active.
      });
  });

  // Edge case 2: WS reconnect / dropped events -> resync from GET /api/requests.
  $effect(() => {
    if (!recordingState.needsResync) return;
    const captureId = recordingState.captureId;
    if (!captureId) return;
    void resyncCapture(captureId);
  });

  // Elapsed timer while recording is active.
  $effect(() => {
    if (isEmptyStopped) return;
    const id = setInterval(() => {
      nowMs = Date.now();
    }, 1000);
    return () => clearInterval(id);
  });

  // Update canvas graph incrementally without moving existing steps; auto-pan only if new step overflows.
  $effect(() => {
    const currentSteps = steps;
    if (anchorX === null && containerWidth > 0) {
      anchorX = Math.max(48, Math.round((containerWidth - STEP_NODE_WIDTH) / 2));
    }
    const x = anchorX ?? 320;
    const built = untrack(() => buildLiveRecordingGraph(currentSteps, stepPositions, x));
    flowNodes = built.nodes;
    flowEdges = built.edges;

    const newestId = built.addedStepIds.at(-1);
    if (newestId) {
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          void canvasApi?.ensureNodeVisible(newestId, false);
        });
      });
    }
  });

  async function handleStopAndSave(): Promise<void> {
    if (stopping) return;
    stopping = true;
    stopError = null;
    try {
      const res = await apiClient.stopCapture(true);
      const captureId = props.tab.captureId ?? res.capture.id;
      recordingState = { ...recordingState, stopped: true, flowId: res.flow_id };
      props.nav.finishRecording(captureId, res.flow_id);
      await props.onCapturesChanged();
    } catch (err: unknown) {
      stopError = err instanceof Error ? err.message : 'Gagal menghentikan rekaman.';
    } finally {
      stopping = false;
    }
  }
</script>

<section
  data-testid="recording-view"
  data-capture-id={props.tab.captureId}
  aria-label="Live recording"
  bind:clientWidth={containerWidth}
  class="relative h-full w-full overflow-hidden"
>
  {#if isEmptyStopped}
    <div class="flex h-full w-full items-center justify-center p-6">
      <div
        data-testid="recording-empty"
        class="selectable w-full max-w-md rounded-xl border p-5 text-center shadow-sm"
        style="background-color: var(--card); border-color: var(--border);"
      >
        <div class="mb-2 flex items-center justify-center gap-2">
          <Radio class="h-4 w-4" style="color: var(--muted-foreground);" />
          <span class="code-font truncate text-xs font-semibold" style="color: var(--foreground);">
            {recordingState.label || props.tab.title}
          </span>
        </div>
        <p class="text-xs" style="color: var(--muted-foreground);">
          Capture ini tersimpan, tapi tidak ada request yang terekam, jadi flow tidak dibuat.
        </p>
      </div>
    </div>
  {:else}
    <div
      data-testid="recording-banner"
      role="status"
      class="hud-overlay nowheel nopan overscroll-contain selectable fixed left-1/2 z-30 flex max-w-[calc(100vw-24px)] -translate-x-1/2 flex-wrap items-center gap-2.5 rounded-[10px] border px-3 py-1.5 text-xs shadow-sm"
      style="top: var(--hud-top, 60px); background-color: var(--card); border-color: color-mix(in srgb, var(--vein-primary) 60%, transparent);"
      onwheel={stopCanvasEvent}
      onpointerdown={stopCanvasEvent}
    >
      <span
        class="h-2 w-2 shrink-0 rounded-full animate-pulse"
        style="background-color: var(--vein-critical);"
        aria-hidden="true"
      ></span>
      <span class="max-w-[180px] truncate font-semibold" style="color: var(--foreground);">
        {recordingState.label}
      </span>

      <div class="h-3.5 w-px" style="background-color: var(--border);"></div>

      <span class="code-font num-tabular" style="color: var(--muted-foreground);">
        {elapsedFormatted}
      </span>

      <span class="code-font num-tabular" style="color: var(--muted-foreground);">
        {requestCount} req
      </span>

      <span
        data-testid="unattributed-sql"
        class="code-font num-tabular"
        style="color: var(--muted-foreground);"
      >
        {unattributed} SQL belum terhubung
      </span>

      {#if recordingState.needsResync}
        <span
          class="inline-flex items-center gap-1 text-[11px] font-medium"
          style="color: var(--vein-high);"
        >
          <WifiOff class="h-3 w-3 shrink-0" />
          <span>koneksi terputus, menyinkronkan…</span>
        </span>
      {/if}

      <button
        type="button"
        disabled={stopping}
        onclick={() => void handleStopAndSave()}
        class="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium text-white transition-opacity hover:opacity-90"
        style="background-color: var(--vein-primary);"
      >
        <Square class="h-3 w-3 fill-current" />
        <span>Stop &amp; Save</span>
      </button>

      {#if stopError}
        <span role="alert" class="w-full text-[11px]" style="color: var(--vein-critical);">
          {stopError}
        </span>
      {/if}
    </div>

    <FlowCanvas
      bind:nodes={flowNodes}
      bind:edges={flowEdges}
      layoutVersion={0}
      extraNodeTypes={{ liveStep: LiveStepNodeComponent }}
      onNodeClick={() => {}}
      onPaneClick={() => {}}
      onNodeDragStop={(nodeId, pos) => {
        stepPositions.set(nodeId, pos);
      }}
      onApiReady={(api) => {
        canvasApi = api;
      }}
    >
      {#snippet dockExtra()}
        <button
          type="button"
          disabled
          title="Selesaikan rekaman dulu"
          class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium whitespace-nowrap"
          style="color: var(--muted-foreground);"
        >
          <Play class="h-3.5 w-3.5 shrink-0" />
          <span>Step Play</span>
        </button>

        <button
          type="button"
          disabled
          title="Selesaikan rekaman dulu"
          class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium whitespace-nowrap"
          style="color: var(--muted-foreground);"
        >
          <GitCompare class="h-3.5 w-3.5 shrink-0" />
          <span>Compare</span>
        </button>

        <button
          type="button"
          disabled
          title="Selesaikan rekaman dulu"
          class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium whitespace-nowrap"
          style="color: var(--muted-foreground);"
        >
          <Type class="h-3.5 w-3.5 shrink-0" />
          <span>Add Text</span>
        </button>

        <button
          type="button"
          disabled
          title="Selesaikan rekaman dulu"
          class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium whitespace-nowrap"
          style="color: var(--muted-foreground);"
        >
          <LayoutGrid class="h-3.5 w-3.5 shrink-0" />
          <span>Tidy</span>
        </button>

        <div class="mx-0.5 h-4 w-px" style="background-color: var(--border);"></div>
      {/snippet}
    </FlowCanvas>
  {/if}
</section>

<style>
  section[data-testid='recording-view'] :global(#zoom-pill) {
    display: none;
  }
</style>
