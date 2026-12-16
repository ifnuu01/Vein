<script lang="ts">
  import { untrack } from 'svelte';
  import { Filter, HelpCircle, RefreshCw, Search, ShieldAlert, X } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import type { Capture, WorkspaceMap } from '../../api/types';
  import type { CanvasApi } from '../../canvas/CanvasControls.svelte';
  import FlowCanvas from '../../canvas/FlowCanvas.svelte';
  import { layoutGraphWithElk } from '../../canvas/elkLayout';
  import type { CanvasEdge, CanvasNode } from '../../canvas/types';
  import ScopePicker from '../../components/ScopePicker.svelte';
  import { computeConnectedSubgraph } from '../../graph/highlight';
  import {
    buildAppMapGraph,
    defaultFindingsOnlyForMap,
    type BuiltGraph
  } from '../../graph/mapBuilder';
  import { scopeCaptureId, type NavActions, type Scope } from '../../state/nav';
  import MapInspector from './MapInspector.svelte';

  // Props are the contract App.svelte uses; keep them.
  interface Props {
    scope: Scope;
    focus: string | null;
    nav: NavActions;
    captures?: Capture[];
    onScopeChange?: (next: Scope) => void;
  }

  let { scope, focus, nav, captures = [], onScopeChange }: Props = $props();

  let loading = $state(true);
  let loadError = $state<string | null>(null);
  let mapData = $state<WorkspaceMap | null>(null);

  let findingsOnly = $state(false);
  let search = $state('');
  let selectedId = $state<string | null>(null);

  let builtGraph = $state<BuiltGraph>({ nodes: [], edges: [] });
  let flowNodes = $state.raw<CanvasNode[]>([]);
  let flowEdges = $state.raw<CanvasEdge[]>([]);
  let layoutVersion = $state(0);
  let canvasApi = $state<CanvasApi | null>(null);

  let fetchSeq = 0;
  let layoutSeq = 0;
  let handledFocus: string | null = null;
  let pendingCenterId = $state<string | null>(null);

  async function fetchMap(targetScope: Scope): Promise<void> {
    const seq = ++fetchSeq;
    loading = true;
    loadError = null;
    try {
      const next = await apiClient.getMap(scopeCaptureId(targetScope));
      if (seq !== fetchSeq) return;
      mapData = next;
      findingsOnly = defaultFindingsOnlyForMap(next);
      selectedId = null;
      handledFocus = null;
    } catch (err: unknown) {
      if (seq !== fetchSeq) return;
      loadError = err instanceof Error ? err.message : 'Failed to load App Map.';
    } finally {
      if (seq === fetchSeq) loading = false;
    }
  }

  $effect(() => {
    void fetchMap(scope);
  });

  // Handle `focus` prop from Show on map: ensure target node is visible in filter and selected.
  $effect(() => {
    const map = mapData;
    const f = focus;
    if (!map || !f || f === handledFocus) return;
    const existsInMap =
      map.endpoints.some((e) => e.endpoint === f) ||
      (f === 'background' && map.background !== null) ||
      map.tables.some((t) => `table:${t.table}` === f) ||
      map.findings.some((fn) => fn.id === f);
    if (!existsInMap) return;

    handledFocus = f;
    if (search.trim() !== '') search = '';
    const testBuilt = buildAppMapGraph(map, { findingsOnly, search: '' });
    if (!testBuilt.nodes.some((n) => n.id === f)) {
      findingsOnly = false;
    }
    selectedId = f;
    pendingCenterId = f;
  });

  // Recompute graph & run ELK layered layout when map data or filter changes.
  $effect(() => {
    const map = mapData;
    if (!map) return;
    const nextBuilt = buildAppMapGraph(map, { findingsOnly, search });
    builtGraph = nextBuilt;

    const currentSel = untrack(() => selectedId);
    const selStillVisible =
      currentSel !== null && nextBuilt.nodes.some((n) => n.id === currentSel);
    if (currentSel !== null && !selStillVisible) {
      selectedId = null;
    }

    const seq = ++layoutSeq;
    void runLayout(nextBuilt, seq);
  });

  async function runLayout(graph: BuiltGraph, seq: number): Promise<void> {
    const positions = await layoutGraphWithElk(
      graph.nodes.map((n) => ({
        id: n.id,
        kind: n.data.kind,
        fallbackPosition: n.position
      })),
      graph.edges.map((e) => ({ id: e.id, source: e.source, target: e.target }))
    );
    if (seq !== layoutSeq) return;

    const sel = untrack(() => selectedId);
    const sub = computeConnectedSubgraph(sel, graph.nodes, graph.edges);
    const hasSel = sel !== null && sub.nodeIds.size > 0;
    const nodeSeverity = new Map(graph.nodes.map((n) => [n.id, n.data.severity ?? null]));

    flowNodes = graph.nodes.map((n) => ({
      id: n.id,
      type: 'veinNode',
      position: positions.get(n.id) ?? n.position,
      data: {
        ...n.data,
        selected: sel === n.id,
        highlighted: hasSel && sub.nodeIds.has(n.id),
        dimmed: hasSel && !sub.nodeIds.has(n.id)
      }
    }));

    flowEdges = graph.edges.map((e) => {
      const targetSev = nodeSeverity.get(e.target) ?? null;
      const isHighlighted = hasSel && sub.edgeIds.has(e.id);
      return {
        id: e.id,
        type: 'veinEdge',
        source: e.source,
        target: e.target,
        label: e.label,
        data: {
          kind: e.data.kind,
          sqlCount: e.data.sqlCount,
          hasAmbiguous: e.data.hasAmbiguous,
          severity: targetSev,
          dashed:
            e.data.kind === 'endpoint_finding' ||
            e.data.kind === 'table_finding' ||
            e.source === 'background',
          highlighted: isHighlighted,
          dimmed: hasSel && !isHighlighted
        }
      };
    });

    layoutVersion += 1;
  }

  // Update highlight / dimming without altering user-dragged node positions.
  $effect(() => {
    const sel = selectedId;
    const graph = builtGraph;
    const sub = computeConnectedSubgraph(sel, graph.nodes, graph.edges);
    const hasSel = sel !== null && sub.nodeIds.size > 0;

    flowNodes = untrack(() => flowNodes).map((n) => ({
      ...n,
      data: {
        ...n.data,
        selected: sel === n.id,
        highlighted: hasSel && sub.nodeIds.has(n.id),
        dimmed: hasSel && !sub.nodeIds.has(n.id)
      }
    }));

    flowEdges = untrack(() => flowEdges).map((e) => {
      const isHighlighted = hasSel && sub.edgeIds.has(e.id);
      return {
        ...e,
        data: {
          ...e.data!,
          highlighted: isHighlighted,
          dimmed: hasSel && !isHighlighted
        }
      };
    });
  });

  function selectNode(nodeId: string): void {
    selectedId = nodeId;
    if (canvasApi) {
      void canvasApi.ensureNodeVisible(nodeId, true);
    }
  }

  function clearSelection(): void {
    selectedId = null;
  }

  function handleWindowKeyDown(e: KeyboardEvent): void {
    if (e.key === 'Escape' && selectedId !== null) {
      selectedId = null;
    }
  }

  function stopCanvasEvent(e: Event): void {
    e.stopPropagation();
  }

  const isEmpty = $derived(
    mapData !== null &&
      mapData.endpoints.length === 0 &&
      mapData.background === null &&
      mapData.tables.length === 0
  );
</script>

<svelte:window onkeydown={handleWindowKeyDown} />

<section
  data-testid="map-view"
  class="relative h-full w-full overflow-hidden"
  aria-label="App Map"
>
  {#if loading && !mapData}
    <div class="flex h-full w-full items-center justify-center p-6">
      <div
        class="rounded-xl border px-4 py-3 text-xs"
        style="background-color: var(--card); border-color: var(--border); color: var(--muted-foreground);"
      >
        Loading App Map...
      </div>
    </div>
  {:else if loadError && !mapData}
    <div class="flex h-full w-full items-center justify-center p-6">
      <div
        class="w-full max-w-md rounded-xl border p-5"
        style="background-color: var(--card); border-color: var(--border);"
      >
        <div class="mb-2 flex items-center gap-2">
          <ShieldAlert class="h-4 w-4" style="color: var(--vein-critical);" />
          <h2 class="text-sm font-semibold">Failed to Load App Map</h2>
        </div>
        <p class="mb-4 text-xs" style="color: var(--muted-foreground);">{loadError}</p>
        <button
          type="button"
          onclick={() => void fetchMap(scope)}
          class="inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-xs font-medium text-white"
          style="background-color: var(--vein-primary);"
        >
          <RefreshCw class="h-3.5 w-3.5" />
          <span>Retry</span>
        </button>
      </div>
    </div>
  {:else if isEmpty}
    <div class="flex h-full w-full items-center justify-center p-6">
      <div
        class="max-w-md rounded-xl border p-5 text-center text-xs"
        style="background-color: var(--card); border-color: var(--border);"
      >
        <p class="font-medium">No HTTP or SQL traffic in this scope yet.</p>
        <p class="mt-1" style="color: var(--muted-foreground);">
          Send requests through the Vein HTTP proxy or start a capture to build the endpoint-to-table map.
        </p>
        {#if captures.length > 0 && onScopeChange}
          <div class="mt-3 flex justify-center">
            <ScopePicker {scope} {captures} onSelect={onScopeChange} />
          </div>
        {/if}
      </div>
    </div>
  {:else if mapData}
    <FlowCanvas
      bind:nodes={flowNodes}
      bind:edges={flowEdges}
      {layoutVersion}
      focusNodeId={pendingCenterId}
      inspectorOpen={selectedId !== null}
      onNodeClick={selectNode}
      onPaneClick={clearSelection}
      onApiReady={(api) => {
        canvasApi = api;
      }}
    >
      {#snippet subbar()}
        <div
          id="canvas-subbar"
          role="region"
          aria-label="Filter App Map"
          class="hud-overlay nowheel nopan overscroll-contain fixed left-1/2 z-20 flex max-w-[calc(100vw-24px)] -translate-x-1/2 items-center"
          style="top: var(--hud-top, 60px);"
          onwheel={stopCanvasEvent}
          onpointerdown={stopCanvasEvent}
        >
          <div
            class="flex h-9 items-center gap-1.5 rounded-[10px] border px-2 text-xs shadow-sm"
            style="background-color: var(--card); border-color: var(--border);"
          >
            {#if onScopeChange}
              <ScopePicker {scope} {captures} onSelect={onScopeChange} />
              <div class="h-4 w-px" style="background-color: var(--border);"></div>
            {/if}
            <Search class="ml-0.5 h-3.5 w-3.5 shrink-0" style="color: var(--muted-foreground);" />
            <input
              id="map-search-input"
              type="text"
              bind:value={search}
              placeholder="Filter route, table, finding..."
              aria-label="Filter App Map"
              class="borderless-input h-7 w-44 bg-transparent px-1 text-xs caret-[#EA4B3E]"
              style="color: var(--foreground);"
            />
            {#if search}
              <button
                type="button"
                aria-label="Clear search"
                onclick={() => (search = '')}
                class="flex h-5 w-5 items-center justify-center rounded hover:bg-[var(--accent)]"
                style="color: var(--muted-foreground);"
              >
                <X class="h-3 w-3" />
              </button>
            {/if}

            <div class="h-4 w-px" style="background-color: var(--border);"></div>

            <button
              type="button"
              aria-pressed={findingsOnly}
              onclick={() => (findingsOnly = !findingsOnly)}
              class="inline-flex h-7 items-center gap-1.5 rounded-md px-2 font-medium whitespace-nowrap transition-colors"
              style:background-color={findingsOnly ? 'var(--accent)' : 'transparent'}
              style:color={findingsOnly ? 'var(--foreground)' : 'var(--muted-foreground)'}
            >
              <Filter class="h-3 w-3" />
              <span>Findings only</span>
            </button>

            <div class="group relative flex items-center">
              <button
                type="button"
                aria-label="30-endpoint threshold info"
                class="flex h-6 w-6 items-center justify-center rounded-md transition-colors hover:bg-[var(--accent)]"
                style="color: var(--muted-foreground);"
              >
                <HelpCircle class="h-3.5 w-3.5" />
              </button>
              <div
                role="tooltip"
                class="pointer-events-none invisible absolute top-full right-0 z-50 mt-2 w-64 rounded-[10px] border p-2.5 text-[11px] leading-relaxed opacity-0 shadow-lg transition-opacity group-focus-within:visible group-focus-within:opacity-100 group-hover:visible group-hover:opacity-100"
                style="background-color: var(--card); border-color: var(--border); color: var(--foreground);"
              >
                When a workspace has &gt;30 endpoints, Findings only is enabled automatically to keep the endpoint map readable.
              </div>
            </div>
          </div>
        </div>
      {/snippet}

      {#snippet inspector()}
        {#if mapData && selectedId && builtGraph.nodes.some((n) => n.id === selectedId)}
          <MapInspector
            map={mapData}
            {scope}
            {selectedId}
            {builtGraph}
            {nav}
            onClose={clearSelection}
            onSelectNode={selectNode}
          />
        {/if}
      {/snippet}
    </FlowCanvas>
  {/if}
</section>
