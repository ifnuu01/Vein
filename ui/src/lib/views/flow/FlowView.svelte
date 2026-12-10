<script lang="ts">
  import { untrack } from 'svelte';
  import type { NodeTypes } from '@xyflow/svelte';
  import { AlignLeft, Play, RefreshCw, ShieldAlert } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import type {
    CanvasTextAnnotation,
    CaptureListItem,
    EndpointMapNode,
    Finding,
    FlowCaptureStatus,
    FlowStep,
    FlowWrite
  } from '../../api/types';
  import type { CanvasApi } from '../../canvas/CanvasControls.svelte';
  import FlowCanvas from '../../canvas/FlowCanvas.svelte';
  import type { CanvasEdge } from '../../canvas/types';
  import type { FlowTab, NavActions } from '../../state/nav';
  import CanvasTextLayer from './CanvasTextLayer.svelte';
  import FlowDockActions from './FlowDockActions.svelte';
  import FlowStepNode from './FlowStepNode.svelte';
  import FlowSubbar from './FlowSubbar.svelte';
  import FlowWaterfall from './FlowWaterfall.svelte';
  import {
    buildFlowGraph,
    computeColumnLayout,
    createDefaultHeaders,
    normalizeCanvasTexts,
    stepNodeKey,
    type FlowStepCanvasNode
  } from './flowTypes';

  interface Props {
    tab: FlowTab;
    captures: CaptureListItem[];
    nav: NavActions;
    onCapturesChanged: () => Promise<void>;
  }

  let { tab, captures, nav }: Props = $props();

  const extraNodeTypes: NodeTypes = {
    flowStep: FlowStepNode
  } as unknown as NodeTypes;

  let currentFlowId = $state<string | null>(untrack(() => tab.flowId));
  let loadedFlowId: string | null = null;
  let loadingFlowId: string | null = null;
  let draftInitialized = false;

  let title = $state(untrack(() => tab.title));
  let captureId = $state<string | null>(untrack(() => tab.captureId));
  let captureStatus = $state<FlowCaptureStatus>(
    untrack(() => (tab.captureId ? 'available' : 'none'))
  );
  let steps = $state<FlowStep[]>([]);
  let findings = $state<Finding[]>([]);
  let layoutNodes = $state<Record<string, { x: number; y: number }>>({});
  let canvasTexts = $state<CanvasTextAnnotation[]>([]);

  let loading = $state(untrack(() => tab.flowId !== null));
  let loadError = $state<string | null>(null);
  let saveError = $state<string | null>(null);

  let collapseClean = $state(false);
  let selectedStepKey = $state<string | null>(null);
  let selectedTextId = $state<string | null>(null);
  let editingTextId = $state<string | null>(null);
  let addTextMode = $state(false);
  let tidyUndoSnapshot = $state<Record<string, { x: number; y: number }> | null>(null);

  let availableEndpoints = $state<EndpointMapNode[]>([]);
  let endpointsLoading = $state(false);
  let endpointsError = $state<string | null>(null);

  let layoutVersion = $state(0);
  let canvasApi = $state<CanvasApi | null>(null);
  let flowNodes = $state.raw<FlowStepCanvasNode[]>([]);
  let flowEdges = $state.raw<CanvasEdge[]>([]);
  let textLayerRef = $state<{ flushActiveEdit: () => void } | null>(null);
  let waterfallRef = $state<FlowWaterfall | null>(null);
  let playStepKey = $state<string | null>(null);
  const canPlay = $derived(
    captureId !== null &&
      captureStatus !== 'expired' &&
      steps.some((s) => typeof s.start_ts_ms === 'number')
  );

  let fetchSeq = 0;
  let endpointsSeq = 0;
  let saveTimer: ReturnType<typeof setTimeout> | null = null;
  let saveInFlight = false;
  let saveQueued = false;

  const selectedText = $derived(
    selectedTextId ? (canvasTexts.find((t) => t.id === selectedTextId) ?? null) : null
  );

  async function loadSavedFlow(flowId: string): Promise<void> {
    const seq = ++fetchSeq;
    loadingFlowId = flowId;
    loading = true;
    loadError = null;
    try {
      const flow = await apiClient.getFlow(flowId);
      if (seq !== fetchSeq) return;

      let loadedFindings: Finding[] = [];
      if (flow.capture_id && flow.capture_status !== 'expired') {
        loadedFindings = await apiClient.getFindings(flow.capture_id);
        if (seq !== fetchSeq) return;
      }

      currentFlowId = flow.id;
      loadedFlowId = flow.id;
      loadingFlowId = null;
      title = flow.title;
      captureId = flow.capture_id;
      captureStatus = flow.capture_status;
      steps = flow.steps;
      findings = loadedFindings;
      layoutNodes = flow.layout?.nodes ? { ...flow.layout.nodes } : {};
      canvasTexts = flow.layout?.canvas_texts
        ? normalizeCanvasTexts(flow.layout.canvas_texts)
        : createDefaultHeaders();
      tidyUndoSnapshot = null;
      selectedStepKey = null;
      selectedTextId = null;
      editingTextId = null;
      addTextMode = false;
      layoutVersion += 1;
    } catch (err: unknown) {
      if (seq !== fetchSeq) return;
      loadingFlowId = null;
      loadError = err instanceof Error ? err.message : 'Gagal memuat Feature Flow.';
    } finally {
      if (seq === fetchSeq) loading = false;
    }
  }

  $effect(() => {
    const incomingId = tab.flowId;
    if (incomingId !== null) {
      if (incomingId !== loadedFlowId && incomingId !== loadingFlowId) {
        void loadSavedFlow(incomingId);
      }
      return;
    }

    if (!draftInitialized) {
      draftInitialized = true;
      currentFlowId = null;
      loadedFlowId = null;
      title = tab.title || 'Flow baru';
      captureId = null;
      captureStatus = 'none';
      steps = [];
      findings = [];
      layoutNodes = {};
      canvasTexts = createDefaultHeaders();
      loading = false;
      loadError = null;
    }
  });

  $effect(() => {
    return () => {
      if (saveTimer) {
        clearTimeout(saveTimer);
        saveTimer = null;
      }
    };
  });

  async function flushSave(): Promise<void> {
    if (saveTimer) {
      clearTimeout(saveTimer);
      saveTimer = null;
    }
    if (saveInFlight) {
      saveQueued = true;
      return;
    }
    saveInFlight = true;
    try {
      if (currentFlowId === null) {
        const nextId = `manual_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
        currentFlowId = nextId;
        loadedFlowId = nextId;
        nav.updateFlowTab(tab.key, { flowId: nextId });
      }
      const payload: FlowWrite = {
        title,
        capture_id: captureId,
        steps,
        layout: {
          nodes: layoutNodes,
          canvas_texts: canvasTexts
        }
      };
      await apiClient.saveFlow(currentFlowId, payload);
      saveError = null;
    } catch (err: unknown) {
      saveError = err instanceof Error ? err.message : 'Gagal menyimpan Feature Flow.';
    } finally {
      saveInFlight = false;
      if (saveQueued) {
        saveQueued = false;
        void flushSave();
      }
    }
  }

  function scheduleSave(immediate = false): void {
    if (saveTimer) {
      clearTimeout(saveTimer);
      saveTimer = null;
    }
    if (immediate) {
      void flushSave();
      return;
    }
    saveTimer = setTimeout(() => {
      saveTimer = null;
      void flushSave();
    }, 400);
  }

  function removeManualStep(order: number): void {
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

    if (selectedStepKey === stepNodeKey(order)) {
      selectedStepKey = null;
    }
    steps = renumbered;
    layoutNodes = nextNodes;
    scheduleSave(true);
  }

  $effect(() => {
    const isManual = captureId === null;
    const graph = buildFlowGraph({
      steps,
      findings,
      layoutNodes,
      collapseClean,
      selectedStepKey,
      isManual,
      interactive: !addTextMode,
      onRemoveStep: isManual ? removeManualStep : undefined
    });
    flowNodes = graph.nodes.map((n) =>
      n.id === playStepKey ? { ...n, data: { ...n.data, playActive: true } } : n
    );
    flowEdges = graph.edges;
  });

  function handleRenameTitle(nextTitle: string): void {
    title = nextTitle;
    nav.updateFlowTab(tab.key, { title: nextTitle });
    scheduleSave(true);
  }

  async function loadManualEndpoints(): Promise<void> {
    const seq = ++endpointsSeq;
    endpointsLoading = true;
    endpointsError = null;
    try {
      const map = await apiClient.getMap(null);
      if (seq !== endpointsSeq) return;
      availableEndpoints = map.endpoints;
    } catch (err: unknown) {
      if (seq !== endpointsSeq) return;
      endpointsError = err instanceof Error ? err.message : 'Gagal memuat daftar endpoint.';
    } finally {
      if (seq === endpointsSeq) endpointsLoading = false;
    }
  }

  function addManualStep(ep: EndpointMapNode): void {
    const nextOrder = steps.length + 1;
    const nextSteps: FlowStep[] = [
      ...steps,
      {
        order: nextOrder,
        method: ep.method,
        normalized_route: ep.route,
        hit_count: 1
      }
    ];
    const defaults = computeColumnLayout(nextSteps);
    const key = stepNodeKey(nextOrder);
    if (!layoutNodes[key] && defaults[key]) {
      layoutNodes = { ...layoutNodes, [key]: defaults[key] };
    }
    steps = nextSteps;
    scheduleSave(true);
  }

  function handleNodeDragStop(nodeId: string, position: { x: number; y: number }): void {
    layoutNodes = {
      ...layoutNodes,
      [nodeId]: { x: Math.round(position.x), y: Math.round(position.y) }
    };
    scheduleSave(true);
  }

  function handleTidy(): void {
    const currentPositions: Record<string, { x: number; y: number }> = {};
    const defaults = computeColumnLayout(steps);
    for (const step of steps) {
      const key = stepNodeKey(step.order);
      const rendered = flowNodes.find((n) => n.id === key);
      currentPositions[key] = rendered
        ? { x: Math.round(rendered.position.x), y: Math.round(rendered.position.y) }
        : (layoutNodes[key] ?? defaults[key] ?? { x: 70, y: 110 });
    }
    tidyUndoSnapshot = currentPositions;
    layoutNodes = defaults;
    scheduleSave(true);
  }

  function handleUndo(): void {
    if (!tidyUndoSnapshot) return;
    layoutNodes = tidyUndoSnapshot;
    tidyUndoSnapshot = null;
    scheduleSave(true);
  }

  function toggleAddTextMode(): void {
    addTextMode = !addTextMode;
    if (addTextMode) {
      selectedStepKey = null;
    }
  }

  function handleNodeClick(nodeId: string): void {
    if (addTextMode) return;
    if (editingTextId) {
      textLayerRef?.flushActiveEdit();
    }
    selectedTextId = null;
    selectedStepKey = nodeId;
  }

  function handlePaneClick(event: MouseEvent): void {
    if (editingTextId) {
      textLayerRef?.flushActiveEdit();
      selectedTextId = null;
      return;
    }
    if (addTextMode) {
      const pt = canvasApi
        ? canvasApi.screenToFlow(event.clientX, event.clientY)
        : { x: event.offsetX, y: event.offsetY };
      const id = `txt_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
      const nextItem: CanvasTextAnnotation = {
        id,
        x: Math.round(pt.x),
        y: Math.round(pt.y),
        text: '',
        fontSize: 13,
        fontWeight: 400,
        color: ''
      };
      canvasTexts = [...canvasTexts, nextItem];
      addTextMode = false;
      selectedStepKey = null;
      selectedTextId = id;
      editingTextId = id;
      return;
    }
    selectedStepKey = null;
    selectedTextId = null;
  }

  function handleSelectText(id: string): void {
    if (editingTextId && editingTextId !== id) {
      textLayerRef?.flushActiveEdit();
    }
    selectedStepKey = null;
    selectedTextId = id;
  }

  function handleStartTextEdit(id: string): void {
    if (editingTextId && editingTextId !== id) {
      textLayerRef?.flushActiveEdit();
    }
    selectedStepKey = null;
    selectedTextId = id;
    editingTextId = id;
  }

  function handleCommitTextEdit(id: string, rawText: string): void {
    const clean = rawText.replace(/\s+$/, '');
    const current = canvasTexts.find((t) => t.id === id);
    editingTextId = null;

    if (!clean.trim()) {
      const existedWithContent = Boolean(current && current.text.trim().length > 0);
      canvasTexts = canvasTexts.filter((t) => t.id !== id);
      if (selectedTextId === id) selectedTextId = null;
      if (existedWithContent) scheduleSave(true);
      return;
    }

    canvasTexts = canvasTexts.map((t) => {
      if (t.id !== id) return t;
      const changed = t.text !== clean;
      return {
        ...t,
        text: clean,
        ...(changed && t.isHeader ? { isHeader: false } : t.isHeader ? { isHeader: true } : {})
      };
    });
    selectedTextId = id;
    scheduleSave(true);
  }

  function handleMoveText(id: string, x: number, y: number, commit: boolean): void {
    canvasTexts = canvasTexts.map((t) => (t.id === id ? { ...t, x, y } : t));
    if (commit) scheduleSave(true);
  }

  function updateSelectedTextStyle(
    updater: (item: CanvasTextAnnotation) => CanvasTextAnnotation
  ): void {
    if (!selectedTextId) return;
    canvasTexts = canvasTexts.map((t) => (t.id === selectedTextId ? updater(t) : t));
    scheduleSave(false);
  }

  function deleteCanvasText(id: string): void {
    canvasTexts = canvasTexts.filter((t) => t.id !== id);
    if (editingTextId === id) editingTextId = null;
    if (selectedTextId === id) selectedTextId = null;
    scheduleSave(true);
  }

  function isTypingTarget(target: EventTarget | null): boolean {
    if (!(target instanceof HTMLElement)) return false;
    const tag = target.tagName;
    return tag === 'INPUT' || tag === 'TEXTAREA' || target.isContentEditable;
  }

  function handleWindowPointerDown(e: PointerEvent): void {
    if (!editingTextId) return;
    const target = e.target;
    if (target instanceof Element) {
      if (target.closest(`[data-canvas-text-id="${editingTextId}"]`)) return;
      if (target.closest('[data-testid="text-style-toolbar"]')) return;
    }
    textLayerRef?.flushActiveEdit();
    if (
      target instanceof Element &&
      !target.closest('[data-testid="canvas-text"]') &&
      !target.closest('[data-testid="text-style-toolbar"]')
    ) {
      selectedTextId = null;
    }
  }

  function handleWindowKeyDown(e: KeyboardEvent): void {
    if (e.key === 'Escape') {
      if (addTextMode) {
        addTextMode = false;
        return;
      }
      if (editingTextId) {
        textLayerRef?.flushActiveEdit();
        return;
      }
      if (selectedTextId) {
        selectedTextId = null;
        return;
      }
      if (selectedStepKey) {
        selectedStepKey = null;
      }
      return;
    }

    if (isTypingTarget(e.target) || editingTextId !== null) return;

    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z') {
      if (tidyUndoSnapshot) {
        e.preventDefault();
        handleUndo();
      }
      return;
    }

    if ((e.key === 'Delete' || e.key === 'Backspace') && selectedTextId) {
      e.preventDefault();
      deleteCanvasText(selectedTextId);
      return;
    }

    if (!e.ctrlKey && !e.metaKey && !e.altKey && e.key.toLowerCase() === 't') {
      e.preventDefault();
      toggleAddTextMode();
    }
  }
</script>

<svelte:window onpointerdowncapture={handleWindowPointerDown} onkeydown={handleWindowKeyDown} />

<section
  data-testid="flow-view"
  data-flow-id={currentFlowId ?? ''}
  aria-label="Feature Flow"
  class="relative h-full w-full overflow-hidden"
>
  {#if loading}
    <div class="flex h-full w-full items-center justify-center p-6">
      <div
        class="rounded-xl border px-4 py-3 text-xs"
        style="background-color: var(--card); border-color: var(--border); color: var(--muted-foreground);"
      >
        Memuat Feature Flow&hellip;
      </div>
    </div>
  {:else if loadError}
    <div class="flex h-full w-full items-center justify-center p-6">
      <div
        class="w-full max-w-md rounded-xl border p-5"
        style="background-color: var(--card); border-color: var(--border);"
      >
        <div class="mb-2 flex items-center gap-2">
          <ShieldAlert class="h-4 w-4" style="color: var(--vein-critical);" />
          <h2 class="text-sm font-semibold">Gagal Memuat Feature Flow</h2>
        </div>
        <p class="mb-4 text-xs" style="color: var(--muted-foreground);">{loadError}</p>
        {#if tab.flowId}
          <button
            type="button"
            onclick={() => {
              if (tab.flowId) void loadSavedFlow(tab.flowId);
            }}
            class="inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-xs font-medium text-white"
            style="background-color: var(--vein-primary);"
          >
            <RefreshCw class="h-3.5 w-3.5" />
            <span>Coba Lagi</span>
          </button>
        {/if}
      </div>
    </div>
  {:else}
    <div
      data-testid="flow-canvas"
      class="relative h-full w-full"
      style:cursor={addTextMode ? 'text' : undefined}
    >
      <FlowCanvas
        bind:nodes={flowNodes}
        bind:edges={flowEdges}
        {layoutVersion}
        {extraNodeTypes}
        fitPadding={{ top: '170px', bottom: '90px', x: '12%' }}
        onNodeClick={handleNodeClick}
        onPaneClick={handlePaneClick}
        onNodeDragStop={handleNodeDragStop}
        onApiReady={(api) => {
          canvasApi = api;
        }}
      >
        {#snippet viewportLayer()}
          <CanvasTextLayer
            bind:this={textLayerRef}
            texts={canvasTexts}
            selectedId={selectedTextId}
            editingId={editingTextId}
            {addTextMode}
            getZoom={() => canvasApi?.zoom() ?? 1}
            onSelect={handleSelectText}
            onStartEdit={handleStartTextEdit}
            onCommitEdit={handleCommitTextEdit}
            onMove={handleMoveText}
          />
        {/snippet}

        {#snippet subbar()}
          <FlowSubbar
            {title}
            {captureId}
            {captureStatus}
            {captures}
            {nav}
            {addTextMode}
            {selectedText}
            {availableEndpoints}
            {endpointsLoading}
            {endpointsError}
            onRenameTitle={handleRenameTitle}
            onOpenEndpointPicker={() => void loadManualEndpoints()}
            onAddManualStep={addManualStep}
            onChangeTextFontSize={(nextSize) =>
              updateSelectedTextStyle((t) => ({ ...t, fontSize: nextSize }))}
            onToggleTextBold={() =>
              updateSelectedTextStyle((t) => ({ ...t, fontWeight: t.fontWeight >= 700 ? 400 : 700 }))}
            onSetTextColor={(color) => updateSelectedTextStyle((t) => ({ ...t, color }))}
            onDeleteText={deleteCanvasText}
          />
        {/snippet}

        {#snippet dockExtra()}
          <button
            type="button"
            disabled={!canPlay}
            onclick={() => void waterfallRef?.toggleStepPlay()}
            title={canPlay ? 'Step Play' : 'Butuh flow hasil rekaman dengan capture yang masih ada'}
            class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium transition-colors hover:bg-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-50"
            style="color: var(--foreground);"
          >
            <Play class="h-3.5 w-3.5" />
            <span>Step Play</span>
          </button>
          <button
            type="button"
            onclick={() => void waterfallRef?.toggleWaterfall()}
            title="Connection Waterfall"
            class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium transition-colors hover:bg-[var(--accent)]"
            style="color: var(--muted-foreground);"
          >
            <AlignLeft class="h-3.5 w-3.5" />
            <span>Waterfall</span>
          </button>
          <FlowDockActions
            {collapseClean}
            {addTextMode}
            canUndoTidy={tidyUndoSnapshot !== null}
            onToggleCollapseClean={() => (collapseClean = !collapseClean)}
            onToggleAddText={toggleAddTextMode}
            onTidy={handleTidy}
            onUndo={handleUndo}
          />
        {/snippet}
      </FlowCanvas>

      {#if saveError}
        <div
          role="alert"
          class="fixed right-4 bottom-14 z-40 rounded-lg border px-3 py-2 text-xs shadow-md"
          style="background-color: var(--card); border-color: var(--vein-critical); color: var(--vein-critical);"
        >
          {saveError}
        </div>
      {/if}

      <FlowWaterfall
        bind:this={waterfallRef}
        {steps}
        captureAvailable={captureId !== null && captureStatus !== 'expired'}
        onSelectStep={(key) => (selectedStepKey = key)}
        onPlayStepChange={(key) => (playStepKey = key)}
      />
    </div>
  {/if}
</section>
