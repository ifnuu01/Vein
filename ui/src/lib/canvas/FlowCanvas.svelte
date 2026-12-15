<script lang="ts" generics="N extends Node = CanvasNode">
  import {
    SvelteFlow,
    SvelteFlowProvider,
    ViewportPortal,
    type Node,
    type NodeTypes
  } from '@xyflow/svelte';
  import '@xyflow/svelte/dist/style.css';
  import type { Snippet } from 'svelte';
  import CanvasControls, { type CanvasApi } from './CanvasControls.svelte';
  import VeinEdge from './VeinEdge.svelte';
  import VeinNode from './VeinNode.svelte';
  import { setCanvasCallbacks } from './context';
  import type { CanvasEdge, CanvasNode, FitPadding } from './types';

  interface Props {
    nodes: N[];
    edges: CanvasEdge[];
    layoutVersion: number;
    focusNodeId?: string | null;
    initialFocusIds?: readonly string[];
    inspectorOpen?: boolean;
    onNodeClick: (nodeId: string) => void;
    /** Receives the click, so a tool such as `Add Text` can place something at that point. */
    onPaneClick: (event: MouseEvent) => void;
    /** Node renderers besides `veinNode` (07b-2 step nodes). */
    extraNodeTypes?: NodeTypes;
    /** Called once a drag ends, with the node's new canvas position. */
    onNodeDragStop?: (nodeId: string, position: { x: number; y: number }) => void;
    onUserViewportInteract?: () => void;
    /** Rendered in canvas coordinates (pans and zooms with the nodes): Canvas Text layer. */
    viewportLayer?: Snippet;
    onToggleExpand?: (nodeId: string) => void;
    onApiReady?: (api: CanvasApi) => void;
    subbar?: Snippet;
    inspector?: Snippet;
    dockExtra?: Snippet;
    fitPadding?: FitPadding;
  }

  let {
    nodes = $bindable([]),
    edges = $bindable([]),
    layoutVersion,
    focusNodeId = null,
    initialFocusIds,
    inspectorOpen = false,
    onNodeClick,
    onPaneClick,
    extraNodeTypes,
    onNodeDragStop,
    onUserViewportInteract,
    viewportLayer,
    onToggleExpand,
    onApiReady,
    subbar,
    inspector,
    dockExtra,
    fitPadding
  }: Props = $props();

  let viewportEl = $state<HTMLDivElement | null>(null);
  let containerWidth = $state(0);
  let containerHeight = $state(0);

  setCanvasCallbacks(() => ({ onToggleExpand }));

  const nodeTypes = $derived<NodeTypes>({ veinNode: VeinNode, ...extraNodeTypes });
  const edgeTypes = { veinEdge: VeinEdge };

  $effect(() => {
    const el = viewportEl;
    if (!el) return;
    const pane = el.querySelector('.svelte-flow__pane');
    if (pane && pane.getAttribute('data-testid') !== 'canvas-pane') {
      pane.setAttribute('data-testid', 'canvas-pane');
    }
  });
</script>

<SvelteFlowProvider>
  <div
    id="canvas-viewport"
    bind:this={viewportEl}
    bind:clientWidth={containerWidth}
    bind:clientHeight={containerHeight}
    class="vein-flow-root relative h-full w-full overflow-hidden"
  >
    <SvelteFlow
      bind:nodes
      bind:edges
      {nodeTypes}
      {edgeTypes}
      defaultEdgeOptions={{ type: 'veinEdge' }}
      nodesDraggable={true}
      nodesConnectable={false}
      elementsSelectable={false}
      edgesFocusable={false}
      deleteKey={null}
      selectionKey={null}
      minZoom={0.25}
      maxZoom={2}
      nodeDragThreshold={2}
      nodeClickDistance={5}
      zoomOnScroll={true}
      panOnDrag={true}
      panOnScroll={false}
      proOptions={{ hideAttribution: true }}
      onnodeclick={({ node }) => onNodeClick(node.id)}
      onpaneclick={({ event }) => onPaneClick(event)}
      onnodedragstop={({ targetNode }) => {
        if (targetNode) onNodeDragStop?.(targetNode.id, { ...targetNode.position });
      }}
      onmovestart={(event) => {
        if (event !== null) onUserViewportInteract?.();
      }}
    >
      {#if viewportLayer}
        <ViewportPortal target="front">{@render viewportLayer()}</ViewportPortal>
      {/if}
    </SvelteFlow>

    <CanvasControls
      {layoutVersion}
      {containerWidth}
      {containerHeight}
      {focusNodeId}
      {initialFocusIds}
      {inspectorOpen}
      {dockExtra}
      {fitPadding}
      onReady={onApiReady}
    />

    {@render subbar?.()}
    {@render inspector?.()}
  </div>
</SvelteFlowProvider>

<style>
  .vein-flow-root :global(.svelte-flow) {
    --xy-background-color: transparent;
    --xy-background-color-default: transparent;
    background-color: transparent;
  }

  .vein-flow-root :global(.svelte-flow__node) {
    background: transparent;
    border: none;
    padding: 0;
  }
</style>
