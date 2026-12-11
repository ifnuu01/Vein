<script lang="ts">
  import { untrack } from 'svelte';
  import type { NodeTypes } from '@xyflow/svelte';
  import { apiClient } from '../../api/client';
  import type {
    CanvasTextAnnotation,
    CaptureListItem,
    EndpointMapNode,
    Finding,
    FlowCaptureStatus,
    FlowStep,
    FlowWrite,
    WorkspaceMap
  } from '../../api/types';
  import type { CanvasApi } from '../../canvas/CanvasControls.svelte';
  import FlowCanvas from '../../canvas/FlowCanvas.svelte';
  import type { CanvasEdge } from '../../canvas/types';
  import type { FlowTab, NavActions } from '../../state/nav';
  import CanvasTextLayer from './CanvasTextLayer.svelte';
  import FlowDbNode from './FlowDbNode.svelte';
  import FlowDockActions from './FlowDockActions.svelte';
  import FlowFindingNode from './FlowFindingNode.svelte';
  import FlowLoadState from './FlowLoadState.svelte';
  import FlowStepNode from './FlowStepNode.svelte';
  import FlowSubbar from './FlowSubbar.svelte';
  import FlowWaterfall from './FlowWaterfall.svelte';
  import {
    commitCanvasTextEdit,
    createCanvasTextAnnotation,
    handleFlowKeyDown,
    handleFlowPointerDown,
    moveCanvasText,
    removeCanvasText,
    updateCanvasTextStyle,
    type FlowWindowHandlersContext
  } from './canvasTextController';
  import {
    buildFlowGraph,
    computeColumnLayout,
    removeStepAndRenumber,
    snapshotNodePositions
  } from './flowGraph';
  import { createManualFlowId, fetchFlowBundle } from './flowPersistence';
  import {
    createDefaultHeaders,
    normalizeCanvasTexts,
    stepNodeKey,
    type FlowCanvasNode
  } from './flowTypes';

  interface Props {
    tab: FlowTab;
    captures: CaptureListItem[];
    nav: NavActions;
    onCapturesChanged: () => Promise<void>;
  }

  let { tab, captures, nav }: Props = $props();

  const extraNodeTypes: NodeTypes = {
    flowStep: FlowStepNode,
    flowDb: FlowDbNode,
    flowFinding: FlowFindingNode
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
  let captureMap = $state<WorkspaceMap | null>(null);
  let layoutNodes = $state<Record<string, { x: number; y: number }>>({});
  let canvasTexts = $state<CanvasTextAnnotation[]>([]);

  let loading = $state(untrack(() => tab.flowId !== null));
  let loadError = $state<string | null>(null);
  let saveError = $state<string | null>(null);

  let collapseClean = $state(false);
  let selectedNodeId = $state<string | null>(null);
  let selectedTextId = $state<string | null>(null);
  let editingTextId = $state<string | null>(null);
  let addTextMode = $state(false);
  let tidyUndoSnapshot = $state<Record<string, { x: number; y: number }> | null>(null);

  let availableEndpoints = $state<EndpointMapNode[]>([]);
  let endpointsLoading = $state(false);
  let endpointsError = $state<string | null>(null);

  let layoutVersion = $state(0);
  let canvasApi = $state<CanvasApi | null>(null);
  let flowNodes = $state.raw<FlowCanvasNode[]>([]);
  let flowEdges = $state.raw<CanvasEdge[]>([]);
  let textLayerRef = $state<{ flushActiveEdit: () => void } | null>(null);
  let waterfallRef = $state<FlowWaterfall | null>(null);
  let playStepKey = $state<string | null>(null);

  const canPlay = $derived(
    captureId !== null &&
      captureStatus !== 'expired' &&
      steps.some((s) => typeof s.start_ts_ms === 'number')
  );
  const selectedText = $derived(
    selectedTextId ? (canvasTexts.find((t) => t.id === selectedTextId) ?? null) : null
  );

  let fetchSeq = 0;
  let endpointsSeq = 0;
  let saveTimer: ReturnType<typeof setTimeout> | null = null;
  let saveInFlight = false;
  let saveQueued = false;

  async function loadSavedFlow(flowId: string): Promise<void> {
    const seq = ++fetchSeq;
    loadingFlowId = flowId;
    loading = true;
    loadError = null;
    try {
      const { flow, findings: loadedFindings, captureMap: loadedMap } = await fetchFlowBundle(flowId);
      if (seq !== fetchSeq) return;

      currentFlowId = flow.id;
      loadedFlowId = flow.id;
      loadingFlowId = null;
      title = flow.title;
      captureId = flow.capture_id;
      captureStatus = flow.capture_status;
      steps = flow.steps;
      findings = loadedFindings;
      captureMap = loadedMap;
      layoutNodes = flow.layout?.nodes ? { ...flow.layout.nodes } : {};
      canvasTexts = flow.layout?.canvas_texts
        ? normalizeCanvasTexts(flow.layout.canvas_texts)
        : createDefaultHeaders();
      tidyUndoSnapshot = null;
      selectedNodeId = null;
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
      captureMap = null;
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
        const nextId = createManualFlowId();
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
    const next = removeStepAndRenumber(steps, layoutNodes, order);
    if (selectedNodeId === stepNodeKey(order)) selectedNodeId = null;
    steps = next.steps;
    layoutNodes = next.layoutNodes;
    scheduleSave(true);
  }

  $effect(() => {
    const isManual = captureId === null;
    const graph = buildFlowGraph({
      steps,
      findings,
      captureMap,
      layoutNodes,
      collapseClean,
      selectedNodeId,
      playStepKey,
      isManual,
      interactive: !addTextMode,
      onRemoveStep: isManual ? removeManualStep : undefined
    });
    flowNodes = graph.nodes;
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
      { order: nextOrder, method: ep.method, normalized_route: ep.route, hit_count: 1 }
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
    tidyUndoSnapshot = snapshotNodePositions(flowNodes);
    layoutNodes = computeColumnLayout(steps, findings, captureMap);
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
    if (addTextMode) selectedNodeId = null;
  }

  function handleNodeClick(nodeId: string): void {
    if (addTextMode) return;
    if (editingTextId) textLayerRef?.flushActiveEdit();
    selectedTextId = null;
    selectedNodeId = nodeId;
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
      const nextItem = createCanvasTextAnnotation(pt);
      canvasTexts = [...canvasTexts, nextItem];
      addTextMode = false;
      selectedNodeId = null;
      selectedTextId = nextItem.id;
      editingTextId = nextItem.id;
      return;
    }
    selectedNodeId = null;
    selectedTextId = null;
  }

  function handleSelectText(id: string): void {
    if (editingTextId && editingTextId !== id) textLayerRef?.flushActiveEdit();
    selectedNodeId = null;
    selectedTextId = id;
  }

  function handleStartTextEdit(id: string): void {
    if (editingTextId && editingTextId !== id) textLayerRef?.flushActiveEdit();
    selectedNodeId = null;
    selectedTextId = id;
    editingTextId = id;
  }

  function handleCommitTextEdit(id: string, rawText: string): void {
    const res = commitCanvasTextEdit(canvasTexts, id, rawText);
    editingTextId = null;
    canvasTexts = res.texts;
    if (!res.kept) {
      if (selectedTextId === id) selectedTextId = null;
      if (res.removedWithContent) scheduleSave(true);
      return;
    }
    selectedTextId = id;
    scheduleSave(true);
  }

  function handleMoveText(id: string, x: number, y: number, commit: boolean): void {
    canvasTexts = moveCanvasText(canvasTexts, id, x, y);
    if (commit) scheduleSave(true);
  }

  function updateSelectedText(updater: (item: CanvasTextAnnotation) => CanvasTextAnnotation): void {
    if (!selectedTextId) return;
    canvasTexts = updateCanvasTextStyle(canvasTexts, selectedTextId, updater);
    scheduleSave(false);
  }

  function deleteCanvasText(id: string): void {
    canvasTexts = removeCanvasText(canvasTexts, id);
    if (editingTextId === id) editingTextId = null;
    if (selectedTextId === id) selectedTextId = null;
    scheduleSave(true);
  }

  const windowHandlersCtx: FlowWindowHandlersContext = {
    getAddTextMode: () => addTextMode,
    setAddTextMode: (next) => (addTextMode = next),
    getEditingTextId: () => editingTextId,
    getSelectedTextId: () => selectedTextId,
    setSelectedTextId: (next) => (selectedTextId = next),
    getSelectedNodeId: () => selectedNodeId,
    setSelectedNodeId: (next) => (selectedNodeId = next),
    canUndoTidy: () => tidyUndoSnapshot !== null,
    flushActiveEdit: () => textLayerRef?.flushActiveEdit(),
    onUndo: handleUndo,
    onDeleteText: deleteCanvasText,
    onToggleAddTextMode: toggleAddTextMode
  };
</script>

<svelte:window
  onpointerdowncapture={(e) => handleFlowPointerDown(e, windowHandlersCtx)}
  onkeydown={(e) => handleFlowKeyDown(e, windowHandlersCtx)}
/>

<section
  data-testid="flow-view"
  data-flow-id={currentFlowId ?? ''}
  aria-label="Feature Flow"
  class="relative h-full w-full overflow-hidden"
>
  {#if loading || loadError}
    <FlowLoadState
      {loading}
      {loadError}
      canRetry={Boolean(tab.flowId)}
      onRetry={() => {
        if (tab.flowId) void loadSavedFlow(tab.flowId);
      }}
    />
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
              updateSelectedText((t) => ({ ...t, fontSize: nextSize }))}
            onToggleTextBold={() =>
              updateSelectedText((t) => ({ ...t, fontWeight: t.fontWeight >= 700 ? 400 : 700 }))}
            onSetTextColor={(color) => updateSelectedText((t) => ({ ...t, color }))}
            onDeleteText={deleteCanvasText}
          />
        {/snippet}

        {#snippet dockExtra()}
          <FlowDockActions
            {canPlay}
            {collapseClean}
            {addTextMode}
            canUndoTidy={tidyUndoSnapshot !== null}
            onToggleStepPlay={() => void waterfallRef?.toggleStepPlay()}
            onToggleWaterfall={() => void waterfallRef?.toggleWaterfall()}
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
        onSelectStep={(key) => (selectedNodeId = key)}
        onPlayStepChange={(key) => (playStepKey = key)}
      />
    </div>
  {/if}
</section>
