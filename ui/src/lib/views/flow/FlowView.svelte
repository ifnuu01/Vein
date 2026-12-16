<script lang="ts">
  import { tick, untrack } from 'svelte';
  import type { NodeTypes } from '@xyflow/svelte';
  import { apiClient } from '../../api/client';
  import type {
    CanvasTextAnnotation, CaptureListItem, EndpointMapNode,
    FeOrigin, Finding, FlowCaptureStatus, FlowStep, RequestListItem, UiRequestDetail, WorkspaceMap
  } from '../../api/types';
  import type { CanvasApi } from '../../canvas/CanvasControls.svelte';
  import FlowCanvas from '../../canvas/FlowCanvas.svelte';
  import type { CanvasEdge } from '../../canvas/types';
  import type { FlowTab, NavActions } from '../../state/nav';
  import CanvasTextLayer from './CanvasTextLayer.svelte';
  import FlowDbNode from './FlowDbNode.svelte';
  import FlowDockActions from './FlowDockActions.svelte';
  import FlowFeOriginNode from './FlowFeOriginNode.svelte';
  import FlowFindingNode from './FlowFindingNode.svelte';
  import FlowInspector from './FlowInspector.svelte';
  import FlowLoadState from './FlowLoadState.svelte';
  import FlowOutlineRail from './FlowOutlineRail.svelte';
  import FlowStepNode from './FlowStepNode.svelte';
  import FlowSubbar from './FlowSubbar.svelte';
  import FlowTimelineView from './FlowTimelineView.svelte';
  import FlowWaterfall from './FlowWaterfall.svelte';
  import {
    commitCanvasTextEdit, createCanvasTextAnnotation, handleFlowKeyDown,
    handleFlowPointerDown, moveCanvasText, removeCanvasText,
    updateCanvasTextStyle, type FlowWindowHandlersContext
  } from './canvasTextController';
  import { focusIdsForPlayTarget, initialFocusIdsForFlow, rowNodeIdsForStep } from './flowCamera';
  import {
    buildFlatRequestSteps, collectExpandableTableIds, createEmptyDetailsMap, createEmptyStringSet,
    dropStringSetPrefix, fetchCaptureFlatRequests, fetchFlowRequestDetails,
    indexRequestsById, mergeRequestTraceIds, toggleAllStringSet, toggleStringSet
  } from './flowDetails';
  import { createFeOriginsController, fetchFeOriginsWithTraces, type FeOriginsNotice } from './flowFeOrigins';
  import {
    buildFlowGraph, computeColumnLayout, matchFeOriginsToSteps,
    removeStepAndRenumber, snapshotNodePositions, upgradeLegacyColumnLayout,
    type FlowPlayHop
  } from './flowGraph';
  import { createFlowSaver, fetchFlowBundle } from './flowPersistence';
  import { computeFlowHopDurationMs, type FlowActivePlayTarget } from './flowReplay';
  import {
    createDefaultHeaders,
    normalizeCanvasTexts,
    resetDefaultHeaderPositions,
    resolveFlowSelection,
    stepNodeKey,
    type FlowCanvasNode,
    type TidySnapshot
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
    flowFinding: FlowFindingNode,
    fe_origin: FlowFeOriginNode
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
  let viewMode = $state<'canvas' | 'timeline'>('canvas');
  let groupingMode = $state<'grouped' | 'flat'>('grouped');
  let groupingLoading = $state(false);
  let flatRequests = $state<RequestListItem[]>([]);
  let flatLoadedCaptureId = $state<string | null>(null);
  let expandedStepKeys = $state.raw<Set<string>>(createEmptyStringSet());
  let expandedSubIds = $state.raw<Set<string>>(createEmptyStringSet());
  let ephemeralPositions = $state<Record<string, { x: number; y: number }>>({});
  let detailsLoading = $state(false);
  let requestDetails = $state.raw<Map<string, UiRequestDetail>>(createEmptyDetailsMap());
  let showFeOrigins = $state(false);
  let feOrigins = $state<FeOrigin[]>([]);
  let feOriginsNotice = $state<FeOriginsNotice | null>(null);
  let requestTraceIds = $state<Map<string, string | null>>(new Map());
  let selectedNodeId = $state<string | null>(null);
  let selectedTextId = $state<string | null>(null);
  let editingTextId = $state<string | null>(null);
  let addTextMode = $state(false);
  let tidyUndoSnapshot = $state<TidySnapshot | null>(null);

  let availableEndpoints = $state<EndpointMapNode[]>([]);
  let endpointsLoading = $state(false);
  let endpointsError = $state<string | null>(null);

  let layoutVersion = $state(0);
  let canvasApi = $state<CanvasApi | null>(null);
  let flowNodes = $state.raw<FlowCanvasNode[]>([]);
  let flowEdges = $state.raw<CanvasEdge[]>([]);
  let textLayerRef = $state<{ flushActiveEdit: () => void } | null>(null);
  let waterfallRef = $state<FlowWaterfall | null>(null);
  let waterfallOpen = $state(false);
  let stepPlayActive = $state(false);
  let playStepKey = $state<string | null>(null);
  let playPlaying = $state(false);
  let playSpeed = $state<1 | 2>(1);
  let playPulseSeq = $state(0);
  let playHop = $state<FlowPlayHop>(0);
  let playTarget = $state.raw<FlowActivePlayTarget | null>(null);
  let followPlay = $state(true);
  let outlineOpen = $state(false);
  const flatRequestsById = $derived(indexRequestsById(flatRequests));
  const displaySteps = $derived(groupingMode === 'flat' && flatRequests.length > 0 ? buildFlatRequestSteps(flatRequests) : steps);
  const allStepsExpanded = $derived(displaySteps.length > 0 && displaySteps.every((s) => expandedStepKeys.has(stepNodeKey(s.order))));
  const anyStepExpanded = $derived(expandedStepKeys.size > 0);
  const expandableTableIds = $derived(collectExpandableTableIds(flowNodes));
  const allSqlExpanded = $derived(expandableTableIds.length > 0 && expandableTableIds.every((id) => expandedSubIds.has(id)));
  const initialFocusIds = $derived(initialFocusIdsForFlow(displaySteps, flowNodes));

  const canPlay = $derived(captureId !== null && captureStatus !== 'expired' && displaySteps.some((s) => typeof s.start_ts_ms === 'number'));
  const selectedText = $derived(selectedTextId ? (canvasTexts.find((t) => t.id === selectedTextId) ?? null) : null);
  const feOriginMatches = $derived(showFeOrigins ? matchFeOriginsToSteps(feOrigins, displaySteps, requestTraceIds).byNodeId : undefined);
  const activePlayHasFe = $derived(
    Boolean(playStepKey && showFeOrigins && matchFeOriginsToSteps(feOrigins, displaySteps, requestTraceIds).byStepOrder.has(Number(playStepKey.replace('step-', ''))))
  );
  const selectedTarget = $derived(resolveFlowSelection(selectedNodeId, displaySteps, feOriginMatches));

  let fetchSeq = 0;
  let endpointsSeq = 0;
  let detailsSeq = 0;

  const feOriginsCtrl = createFeOriginsController({
    getShow: () => showFeOrigins,
    setShow: (next) => (showFeOrigins = next),
    getCaptureId: () => captureId,
    getSteps: () => displaySteps,
    getTraceMap: () => requestTraceIds,
    setTraceMap: (next) => (requestTraceIds = next),
    setOrigins: (next) => (feOrigins = next),
    setNotice: (next) => (feOriginsNotice = next),
    onClearSelectedFeOrigin: () => { if (selectedNodeId?.startsWith('fe-origin:')) selectedNodeId = null; },
    onOriginsLoaded: () => { layoutVersion += 1; }
  });

  const saver = createFlowSaver({
    getFlowId: () => currentFlowId,
    onAssignFlowId: (nextId) => {
      currentFlowId = nextId;
      loadedFlowId = nextId;
      nav.updateFlowTab(tab.key, { flowId: nextId });
    },
    buildPayload: () => ({ title, capture_id: captureId, steps, layout: { nodes: layoutNodes, canvas_texts: canvasTexts } }),
    onError: (msg) => { saveError = msg; }
  });

  function resetViewModes(): void {
    tidyUndoSnapshot = null; selectedNodeId = null; selectedTextId = null; editingTextId = null; addTextMode = false;
    groupingMode = 'grouped'; groupingLoading = false; flatRequests = []; flatLoadedCaptureId = null;
    expandedStepKeys = createEmptyStringSet(); expandedSubIds = createEmptyStringSet(); ephemeralPositions = {};
    detailsLoading = false; requestDetails = createEmptyDetailsMap();
    feOriginsCtrl.reset();
  }

  async function loadSavedFlow(flowId: string): Promise<void> {
    const seq = ++fetchSeq;
    loadingFlowId = flowId; loading = true; loadError = null;
    try {
      const { flow, findings: loadedFindings, captureMap: loadedMap } = await fetchFlowBundle(flowId);
      if (seq !== fetchSeq) return;
      currentFlowId = flow.id; loadedFlowId = flow.id; loadingFlowId = null;
      title = flow.title; captureId = flow.capture_id; captureStatus = flow.capture_status;
      steps = flow.steps; findings = loadedFindings; captureMap = loadedMap;
      layoutNodes = flow.layout?.nodes ? upgradeLegacyColumnLayout(flow.layout.nodes) : {};
      canvasTexts = flow.layout?.canvas_texts ? normalizeCanvasTexts(flow.layout.canvas_texts) : createDefaultHeaders();
      resetViewModes();
      layoutVersion += 1;
    } catch (err: unknown) {
      if (seq !== fetchSeq) return;
      loadingFlowId = null;
      loadError = err instanceof Error ? err.message : 'Failed to load Feature Flow.';
    } finally {
      if (seq === fetchSeq) loading = false;
    }
  }

  $effect(() => {
    const incomingId = tab.flowId;
    if (incomingId !== null) {
      if (incomingId !== loadedFlowId && incomingId !== loadingFlowId) void loadSavedFlow(incomingId);
      return;
    }
    if (!draftInitialized) {
      draftInitialized = true; currentFlowId = null; loadedFlowId = null;
      title = tab.title || 'New flow'; captureId = null; captureStatus = 'none';
      steps = []; findings = []; captureMap = null; layoutNodes = {};
      canvasTexts = createDefaultHeaders(); loading = false; loadError = null;
      resetViewModes();
    }
  });

  $effect(() => () => saver.dispose());

  function removeManualStep(order: number): void {
    const next = removeStepAndRenumber(steps, layoutNodes, order);
    if (selectedNodeId === stepNodeKey(order)) selectedNodeId = null;
    steps = next.steps; layoutNodes = next.layoutNodes; saver.schedule(true);
  }

  $effect(() => {
    const isManual = captureId === null;
    const hopDur = computeFlowHopDurationMs(playSpeed, activePlayHasFe, playTarget, expandedSubIds);
    const graph = buildFlowGraph({
      steps: displaySteps, findings, captureMap,
      layoutNodes: groupingMode === 'flat' || anyStepExpanded ? ephemeralPositions : layoutNodes,
      collapseClean, selectedNodeId, playStepKey, playHop, playTarget, playPulseKey: `${playPulseSeq}`, playDurationMs: hopDur,
      isPlaying: playPlaying, isManual, interactive: !addTextMode,
      feOrigins: showFeOrigins ? feOrigins : [], requestTraceIds,
      expandedStepKeys, expandedSubIds, requestDetails, flatRequestsById,
      onRemoveStep: isManual && groupingMode === 'grouped' ? removeManualStep : undefined,
      onToggleStepExpand: !isManual && captureStatus !== 'expired' ? handleToggleStepExpand : undefined
    });
    flowNodes = graph.nodes;
    flowEdges = graph.edges;
  });

  function handleRenameTitle(nextTitle: string): void {
    title = nextTitle;
    nav.updateFlowTab(tab.key, { title: nextTitle });
    saver.schedule(true);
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
      endpointsError = err instanceof Error ? err.message : 'Failed to load endpoint list.';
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
    saver.schedule(true);
  }

  function handleNodeDragStop(nodeId: string, position: { x: number; y: number }): void {
    const pos = { x: Math.round(position.x), y: Math.round(position.y) };
    if (groupingMode === 'flat' || anyStepExpanded) {
      ephemeralPositions = { ...ephemeralPositions, [nodeId]: pos };
      return;
    }
    layoutNodes = { ...layoutNodes, [nodeId]: pos };
    saver.schedule(true);
  }

  function handleTidy(): void {
    const isEphemeral = groupingMode === 'flat' || anyStepExpanded;
    tidyUndoSnapshot = { nodes: snapshotNodePositions(flowNodes), canvasTexts: canvasTexts.map((t) => ({ ...t })), ephemeral: isEphemeral };
    canvasTexts = resetDefaultHeaderPositions(canvasTexts);
    if (isEphemeral) { ephemeralPositions = {}; return; }
    layoutNodes = computeColumnLayout(displaySteps, findings, captureMap, showFeOrigins ? feOrigins : [], requestTraceIds);
    saver.schedule(true);
  }

  function handleUndo(): void {
    if (!tidyUndoSnapshot) return;
    canvasTexts = tidyUndoSnapshot.canvasTexts;
    if (tidyUndoSnapshot.ephemeral) { ephemeralPositions = tidyUndoSnapshot.nodes; tidyUndoSnapshot = null; return; }
    layoutNodes = tidyUndoSnapshot.nodes;
    tidyUndoSnapshot = null;
    saver.schedule(true);
  }

  function toggleAddTextMode(): void {
    addTextMode = !addTextMode;
    if (addTextMode) selectedNodeId = null;
  }

  function handleNodeClick(nodeId: string): void {
    if (addTextMode) return;
    if (editingTextId) textLayerRef?.flushActiveEdit();
    selectedTextId = null; selectedNodeId = nodeId;
    if (canvasApi) void canvasApi.ensureNodeVisible(nodeId, true);
  }
  function handlePaneClick(event: MouseEvent): void {
    if (editingTextId) { textLayerRef?.flushActiveEdit(); selectedTextId = null; return; }
    if (addTextMode) {
      const pt = canvasApi ? canvasApi.screenToFlow(event.clientX, event.clientY) : { x: event.offsetX, y: event.offsetY };
      const nextItem = createCanvasTextAnnotation(pt);
      canvasTexts = [...canvasTexts, nextItem]; addTextMode = false; selectedNodeId = null;
      selectedTextId = nextItem.id; editingTextId = nextItem.id;
      return;
    }
    selectedNodeId = null; selectedTextId = null;
  }
  function handleSelectText(id: string): void {
    if (editingTextId && editingTextId !== id) textLayerRef?.flushActiveEdit();
    selectedNodeId = null; selectedTextId = id;
  }
  function handleStartTextEdit(id: string): void {
    if (editingTextId && editingTextId !== id) textLayerRef?.flushActiveEdit();
    selectedNodeId = null; selectedTextId = id; editingTextId = id;
  }
  function handleCommitTextEdit(id: string, rawText: string): void {
    const res = commitCanvasTextEdit(canvasTexts, id, rawText);
    editingTextId = null; canvasTexts = res.texts;
    if (!res.kept) {
      if (selectedTextId === id) selectedTextId = null;
      if (res.removedWithContent) saver.schedule(true);
      return;
    }
    selectedTextId = id; saver.schedule(true);
  }
  function handleMoveText(id: string, x: number, y: number, commit: boolean): void {
    canvasTexts = moveCanvasText(canvasTexts, id, x, y);
    if (commit) saver.schedule(true);
  }
  function updateSelectedText(updater: (item: CanvasTextAnnotation) => CanvasTextAnnotation): void {
    if (!selectedTextId) return;
    canvasTexts = updateCanvasTextStyle(canvasTexts, selectedTextId, updater);
    saver.schedule(false);
  }
  function deleteCanvasText(id: string): void {
    canvasTexts = removeCanvasText(canvasTexts, id);
    if (editingTextId === id) editingTextId = null;
    if (selectedTextId === id) selectedTextId = null;
    saver.schedule(true);
  }
  const windowHandlersCtx: FlowWindowHandlersContext = {
    getAddTextMode: () => addTextMode, setAddTextMode: (next) => (addTextMode = next),
    getEditingTextId: () => editingTextId, getSelectedTextId: () => selectedTextId,
    setSelectedTextId: (next) => (selectedTextId = next), getSelectedNodeId: () => selectedNodeId,
    setSelectedNodeId: (next) => (selectedNodeId = next), canUndoTidy: () => tidyUndoSnapshot !== null,
    flushActiveEdit: () => textLayerRef?.flushActiveEdit(), onUndo: handleUndo,
    onDeleteText: deleteCanvasText, onToggleAddTextMode: toggleAddTextMode
  };
  function handleChangeViewMode(nextMode: 'canvas' | 'timeline'): void {
    viewMode = nextMode;
    if (nextMode === 'timeline' && captureId && captureStatus !== 'expired' && feOrigins.length === 0) {
      void fetchFeOriginsWithTraces(captureId, displaySteps, requestTraceIds)
        .then((res) => { feOrigins = res.origins; requestTraceIds = res.traceMap; })
        .catch(() => {});
    }
  }
  async function ensureExpandedDetails(targetSteps: readonly FlowStep[]): Promise<void> {
    if (captureId === null || captureStatus === 'expired') return;
    const seq = ++detailsSeq;
    detailsLoading = true;
    try {
      const next = await fetchFlowRequestDetails(targetSteps, requestDetails);
      if (seq === detailsSeq) requestDetails = next;
    } finally {
      if (seq === detailsSeq) detailsLoading = false;
    }
  }
  async function handleChangeGroupingMode(nextMode: 'grouped' | 'flat'): Promise<void> {
    if (nextMode === groupingMode || !captureId || captureStatus === 'expired') return;
    if (stepPlayActive) await waterfallRef?.toggleStepPlay();
    if (nextMode === 'flat' && flatLoadedCaptureId !== captureId) {
      groupingLoading = true;
      try {
        const items = await fetchCaptureFlatRequests(captureId);
        flatRequests = items;
        flatLoadedCaptureId = captureId;
        requestTraceIds = mergeRequestTraceIds(requestTraceIds, items);
      } finally {
        groupingLoading = false;
      }
    }
    groupingMode = nextMode; selectedNodeId = null; layoutVersion += 1;
    expandedStepKeys = createEmptyStringSet(); expandedSubIds = createEmptyStringSet(); ephemeralPositions = {};
  }
  function handleToggleStepExpand(stepKey: string): void {
    const turningOn = !expandedStepKeys.has(stepKey);
    expandedStepKeys = toggleStringSet(expandedStepKeys, stepKey);
    if (!turningOn) { expandedSubIds = dropStringSetPrefix(expandedSubIds, `${stepKey}:`); return; }
    const target = displaySteps.find((s) => stepNodeKey(s.order) === stepKey);
    if (target) void ensureExpandedDetails([target]);
  }
  function handleToggleSubExpand(subNodeId: string): void { expandedSubIds = toggleStringSet(expandedSubIds, subNodeId); }
  function handleToggleExpandSql(): void { expandedSubIds = toggleAllStringSet(expandedSubIds, expandableTableIds, !allSqlExpanded); }
  function handleToggleExpandAll(): void {
    if (allStepsExpanded) { expandedStepKeys = createEmptyStringSet(); expandedSubIds = createEmptyStringSet(); return; }
    expandedStepKeys = createEmptyStringSet(displaySteps.map((s) => stepNodeKey(s.order)));
    void ensureExpandedDetails(displaySteps);
  }
  function focusStepRow(stepKey: string, duration = 460, target: FlowActivePlayTarget | null = null): void {
    const ids = target ? focusIdsForPlayTarget(stepKey, target, flowNodes) : rowNodeIdsForStep(stepKey, flowNodes);
    const isExp = Boolean(target && target.lanePrefix !== null);
    void canvasApi?.focusNodes(ids.length > 0 ? ids : [stepKey], {
      inspectorOpen: selectedTarget !== null, leftOffset: outlineOpen ? 276 : 24, topOffset: 176,
      bottomOffset: waterfallOpen ? 268 : 96, minZoom: isExp ? 0.78 : 0.68, maxZoom: isExp ? 1.05 : 0.96, duration
    });
  }
  $effect(() => {
    const key = playStepKey; void playTarget?.lanePrefix; void playTarget?.table;
    if (!key || !followPlay || !canvasApi || untrack(() => flowNodes.length) === 0) return;
    const target = untrack(() => playTarget);
    requestAnimationFrame(() => focusStepRow(key, 440, target));
  });
  async function handleToggleStepPlay(): Promise<void> {
    if (!stepPlayActive) {
      followPlay = true;
      if (captureId && captureStatus !== 'expired') { await feOriginsCtrl.ensureLoadedForPlay(); await tick(); }
    }
    await waterfallRef?.toggleStepPlay();
  }
</script>

<svelte:window
  onpointerdowncapture={(e) => handleFlowPointerDown(e, windowHandlersCtx)}
  onkeydown={(e) => handleFlowKeyDown(e, windowHandlersCtx)}
/>

{#snippet renderSubbar(floating = true)}
  <FlowSubbar {title} {captureId} {captureStatus} {captures} {nav} {addTextMode} {viewMode} {floating} {groupingMode} {groupingLoading} {selectedText} {availableEndpoints} {endpointsLoading} {endpointsError} onRenameTitle={handleRenameTitle} onChangeViewMode={handleChangeViewMode} onChangeGroupingMode={(m) => void handleChangeGroupingMode(m)} onOpenEndpointPicker={() => void loadManualEndpoints()} onAddManualStep={addManualStep} onChangeTextFontSize={(nextSize) => updateSelectedText((t) => ({ ...t, fontSize: nextSize }))} onToggleTextBold={() => updateSelectedText((t) => ({ ...t, fontWeight: t.fontWeight >= 700 ? 400 : 700 }))} onSetTextColor={(color) => updateSelectedText((t) => ({ ...t, color }))} onDeleteText={deleteCanvasText} />
{/snippet}

<section data-testid="flow-view" data-flow-id={currentFlowId ?? ''} aria-label="Feature Flow" class="relative h-full w-full overflow-hidden">
  {#if loading || loadError}
    <FlowLoadState {loading} {loadError} canRetry={Boolean(tab.flowId)} onRetry={() => { if (tab.flowId) void loadSavedFlow(tab.flowId); }} />
  {:else if viewMode === 'timeline'}
    <div class="flex h-full w-full flex-col overflow-hidden">
      <div class="shrink-0 px-3 pt-2 pb-1 sm:px-5">{@render renderSubbar(false)}</div>
      <FlowTimelineView steps={displaySteps} {findings} {captureMap} {captureId} {captureStatus} {feOrigins} {requestTraceIds} {collapseClean} {nav} onToggleCollapseClean={() => (collapseClean = !collapseClean)} onOpenStepPlay={() => { viewMode = 'canvas'; void tick().then(() => handleToggleStepPlay()); }} />
    </div>
  {:else}
    <div data-testid="flow-canvas" class="relative h-full w-full" style:cursor={addTextMode ? 'text' : undefined}>
      <FlowCanvas bind:nodes={flowNodes} bind:edges={flowEdges} {layoutVersion} {initialFocusIds} {extraNodeTypes} inspectorOpen={selectedTarget !== null} fitPadding={{ top: '170px', bottom: '90px', x: '12%' }} onNodeClick={handleNodeClick} onPaneClick={handlePaneClick} onNodeDragStop={handleNodeDragStop} onToggleExpand={handleToggleSubExpand} onUserViewportInteract={() => { if (stepPlayActive && followPlay) followPlay = false; }} onApiReady={(api) => { canvasApi = api; }}>
        {#snippet viewportLayer()}
          <CanvasTextLayer bind:this={textLayerRef} texts={canvasTexts} selectedId={selectedTextId} editingId={editingTextId} {addTextMode} getZoom={() => canvasApi?.zoom() ?? 1} onSelect={handleSelectText} onStartEdit={handleStartTextEdit} onCommitEdit={handleCommitTextEdit} onMove={handleMoveText} />
        {/snippet}
        {#snippet subbar()}{@render renderSubbar()}{/snippet}
        {#snippet dockExtra()}
          <FlowDockActions {canPlay} stepPlaying={stepPlayActive} {followPlay} {waterfallOpen} {collapseClean} expandedDetails={allStepsExpanded} {detailsLoading} hasExpandableSql={expandableTableIds.length > 0} {allSqlExpanded} {addTextMode} {showFeOrigins} {outlineOpen} stepCount={displaySteps.length} canUndoTidy={tidyUndoSnapshot !== null} onToggleStepPlay={() => void handleToggleStepPlay()} onToggleFollowPlay={() => { followPlay = !followPlay; if (followPlay && playStepKey) focusStepRow(playStepKey, 420, playTarget); }} onToggleWaterfall={() => void waterfallRef?.toggleWaterfall()} onToggleCollapseClean={() => (collapseClean = !collapseClean)} onToggleExpandDetails={captureId !== null && captureStatus !== 'expired' ? handleToggleExpandAll : undefined} onToggleExpandSql={handleToggleExpandSql} onToggleAddText={toggleAddTextMode} onToggleFeOrigins={() => void feOriginsCtrl.toggle()} onToggleOutline={() => (outlineOpen = !outlineOpen)} onTidy={handleTidy} onUndo={handleUndo} />
        {/snippet}
        {#snippet inspector()}
          {#if selectedTarget}
            <FlowInspector nodeId={selectedTarget.nodeId} selectedKind={selectedTarget.kind} step={selectedTarget.step} feOrigin={selectedTarget.feOrigin ?? null} {captureId} {captureStatus} {findings} {captureMap} {nav} onClose={() => (selectedNodeId = null)} />
          {/if}
        {/snippet}
      </FlowCanvas>

      {#if outlineOpen}
        <FlowOutlineRail steps={displaySteps} {findings} feOrigins={showFeOrigins ? feOrigins : []} {requestTraceIds} {selectedNodeId} {playStepKey} onJumpToStep={(key) => { followPlay = false; selectedNodeId = key; focusStepRow(key, 360); }} onClose={() => (outlineOpen = false)} />
      {/if}

      {#if saveError || feOriginsNotice}
        {@const isAlert = Boolean(saveError) || feOriginsNotice?.kind === 'error'}
        <div role={isAlert ? 'alert' : 'status'} data-testid={feOriginsNotice && !saveError ? 'fe-origins-toast' : undefined} class="fixed right-4 bottom-14 z-40 rounded-lg border px-3 py-2 text-xs shadow-md" style="background-color: var(--card); border-color: {isAlert ? 'var(--vein-critical)' : 'var(--border)'}; color: {isAlert ? 'var(--vein-critical)' : 'var(--muted-foreground)'};">
          {saveError ?? feOriginsNotice?.message}
        </div>
      {/if}

      <FlowWaterfall bind:this={waterfallRef} bind:open={waterfallOpen} bind:stepActive={stepPlayActive} bind:playing={playPlaying} bind:playHop bind:playSpeed bind:pulseSeq={playPulseSeq} steps={displaySteps} {findings} {captureMap} feOrigins={showFeOrigins ? feOrigins : []} {requestTraceIds} {expandedStepKeys} {expandedSubIds} {requestDetails} {flatRequestsById} captureAvailable={captureId !== null && captureStatus !== 'expired'} onDetailsLoaded={(merged) => { requestDetails = merged; }} onPlayTargetChange={(t) => { playTarget = t; }} onSelectStep={(key) => { selectedNodeId = key; focusStepRow(key, 360); }} onPlayStepChange={(key) => { playStepKey = key; }} />
    </div>
  {/if}
</section>
