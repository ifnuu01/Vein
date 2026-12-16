<script lang="ts">
  import { untrack } from 'svelte';
  import {
    useNodesInitialized,
    useSvelteFlow,
    useViewportInitialized
  } from '@xyflow/svelte';
  import { Maximize2, Minus, Plus } from 'lucide-svelte';
  import type { Snippet } from 'svelte';
  import { nodeDimensionsForKind, type CanvasEdge, type CanvasNode, type FitPadding } from './types';

  export interface CanvasFocusOpts {
    inspectorOpen?: boolean;
    leftOffset?: number;
    topOffset?: number;
    bottomOffset?: number;
    minZoom?: number;
    maxZoom?: number;
    duration?: number;
  }

  export interface CanvasApi {
    fit: () => Promise<boolean>;
    ensureNodeVisible: (nodeId: string, inspectorOpen: boolean) => Promise<void>;
    centerNode: (nodeId: string, inspectorOpen: boolean) => Promise<void>;
    focusNodes: (nodeIds: readonly string[], opts?: CanvasFocusOpts) => Promise<void>;
    /** Screen (client) point -> canvas coordinates, e.g. where `Add Text` was clicked. */
    screenToFlow: (clientX: number, clientY: number) => { x: number; y: number };
    /** Current zoom, to size canvas-space overlays. */
    zoom: () => number;
  }

  interface Props {
    layoutVersion: number;
    containerWidth: number;
    containerHeight: number;
    focusNodeId: string | null;
    initialFocusIds?: readonly string[];
    inspectorOpen: boolean;
    dockExtra?: Snippet;
    /** Fit padding; a view with a tall subbar passes per-side values so content clears it. */
    fitPadding?: FitPadding;
    onReady?: (api: CanvasApi) => void;
  }

  let {
    layoutVersion,
    containerWidth,
    containerHeight,
    focusNodeId,
    initialFocusIds,
    inspectorOpen,
    dockExtra,
    fitPadding = 0.18,
    onReady
  }: Props = $props();

  const {
    fitView,
    getInternalNode,
    getViewport,
    getZoom,
    screenToFlowPosition,
    setViewport,
    setZoom,
    zoomIn,
    zoomOut
  } = useSvelteFlow<CanvasNode, CanvasEdge>();
  const nodesInitialized = useNodesInitialized();
  const viewportInitialized = useViewportInitialized();

  let zoomFocused = $state(false);
  let zoomDraft = $state('100%');
  let fittedVersion = $state(-1);

  const zoomPercent = $derived(`${Math.round(getZoom() * 100)}%`);

  $effect(() => {
    if (!zoomFocused) {
      zoomDraft = zoomPercent;
    }
  });

  function safeBounds(hasInspector: boolean): {
    leftSafe: number;
    rightSafe: number;
    topSafe: number;
    bottomSafe: number;
  } {
    const w = containerWidth > 0 ? containerWidth : 1280;
    const h = containerHeight > 0 ? containerHeight : 720;
    const leftSafe = 24;
    const rightSafe = hasInspector ? Math.max(leftSafe + 260, w - 420) : w - 24;
    const topSafe = 68;
    const bottomSafe = Math.max(topSafe + 120, h - 72);
    return { leftSafe, rightSafe, topSafe, bottomSafe };
  }

  function nodeBox(nodeId: string): { x: number; y: number; w: number; h: number } | null {
    const internal = getInternalNode(nodeId);
    if (!internal) return null;
    const dims = nodeDimensionsForKind(internal.data.kind);
    const w = internal.measured?.width ?? dims.width;
    const baseH = internal.measured?.height ?? dims.height;
    const extraLabelH =
      internal.data.kind === 'table' ||
      internal.data.kind === 'finding' ||
      internal.data.kind === 'response'
        ? 36
        : 0;
    return {
      x: internal.internals.positionAbsolute.x,
      y: internal.internals.positionAbsolute.y,
      w,
      h: baseH + extraLabelH
    };
  }

  async function ensureNodeVisible(nodeId: string, hasInspector: boolean): Promise<void> {
    const box = nodeBox(nodeId);
    if (!box) return;
    const vp = getViewport();
    const s = vp.zoom;
    const { leftSafe, rightSafe, topSafe, bottomSafe } = safeBounds(hasInspector);

    const nLeft = vp.x + box.x * s;
    const nRight = nLeft + box.w * s;
    const nTop = vp.y + box.y * s;
    const nBottom = nTop + box.h * s;

    let dx = 0;
    let dy = 0;
    if (nRight > rightSafe) dx = rightSafe - nRight - 20;
    if (nLeft + dx < leftSafe) dx = leftSafe - nLeft + 20;
    if (nBottom > bottomSafe) dy = bottomSafe - nBottom - 20;
    if (nTop + dy < topSafe) dy = topSafe - nTop + 20;

    if (dx !== 0 || dy !== 0) {
      await setViewport({ x: vp.x + dx, y: vp.y + dy, zoom: s }, { duration: 220 });
    }
  }

  async function centerNode(nodeId: string, hasInspector: boolean): Promise<void> {
    const box = nodeBox(nodeId);
    if (!box) return;
    const vp = getViewport();
    const s = vp.zoom;
    const { leftSafe, rightSafe, topSafe, bottomSafe } = safeBounds(hasInspector);
    const cx = (leftSafe + rightSafe) / 2;
    const cy = (topSafe + bottomSafe) / 2;
    await setViewport(
      {
        x: cx - (box.x + box.w / 2) * s,
        y: cy - (box.y + box.h / 2) * s,
        zoom: s
      },
      { duration: 220 }
    );
  }

  async function focusNodes(nodeIds: readonly string[], opts?: CanvasFocusOpts): Promise<void> {
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    let found = 0;
    for (const id of nodeIds) {
      const box = nodeBox(id);
      if (!box) continue;
      found += 1;
      minX = Math.min(minX, box.x);
      minY = Math.min(minY, box.y);
      maxX = Math.max(maxX, box.x + box.w);
      maxY = Math.max(maxY, box.y + box.h);
    }
    if (found === 0) return;

    const w = containerWidth > 0 ? containerWidth : 1280;
    const h = containerHeight > 0 ? containerHeight : 720;
    const leftSafe = opts?.leftOffset ?? 24;
    const rightSafe = opts?.inspectorOpen ? Math.max(leftSafe + 280, w - 420) : w - 24;
    const topSafe = opts?.topOffset ?? 148;
    const bottomSafe = Math.max(topSafe + 160, h - (opts?.bottomOffset ?? 84));

    const boxW = Math.max(1, maxX - minX);
    const boxH = Math.max(1, maxY - minY);
    const availW = Math.max(200, rightSafe - leftSafe - 48);
    const availH = Math.max(140, bottomSafe - topSafe - 48);
    const fitZoom = Math.min(availW / boxW, availH / boxH);
    const zoom = Math.min(opts?.maxZoom ?? 0.92, Math.max(opts?.minZoom ?? 0.54, fitZoom));
    const cx = (leftSafe + rightSafe) / 2;
    const cy = (topSafe + bottomSafe) / 2;
    await setViewport(
      {
        x: cx - (minX + boxW / 2) * zoom,
        y: cy - (minY + boxH / 2) * zoom,
        zoom
      },
      { duration: opts?.duration ?? 420 }
    );
  }

  const api: CanvasApi = {
    fit: () => fitView({ padding: fitPadding, maxZoom: 1, duration: 200 }),
    ensureNodeVisible,
    centerNode,
    focusNodes,
    screenToFlow: (clientX, clientY) => screenToFlowPosition({ x: clientX, y: clientY }),
    zoom: () => getZoom()
  };

  $effect(() => {
    onReady?.(api);
  });

  $effect(() => {
    const ver = layoutVersion;
    const ready = nodesInitialized.current && viewportInitialized.current;
    if (!ready || ver <= 0 || ver === fittedVersion) return;
    fittedVersion = ver;
    const targetFocus = untrack(() => focusNodeId);
    const initIds = untrack(() => initialFocusIds);
    const hasInspector = untrack(() => inspectorOpen);
    requestAnimationFrame(() => {
      if (targetFocus && getInternalNode(targetFocus)) {
        void centerNode(targetFocus, hasInspector);
      } else if (initIds && initIds.length > 0 && initIds.some((id) => Boolean(getInternalNode(id)))) {
        void focusNodes(initIds, {
          inspectorOpen: hasInspector,
          minZoom: 0.62,
          maxZoom: 0.88,
          duration: 0
        });
      } else {
        void fitView({ padding: fitPadding, maxZoom: 1, duration: 0 });
      }
    });
  });

  function commitZoomInput(): void {
    const cleaned = zoomDraft.replace(/%/g, '').trim();
    const parsed = Number.parseFloat(cleaned);
    if (Number.isFinite(parsed) && parsed > 0) {
      const clamped = Math.min(200, Math.max(25, Math.round(parsed)));
      zoomDraft = `${clamped}%`;
      void setZoom(clamped / 100, { duration: 150 });
    } else {
      zoomDraft = zoomPercent;
    }
  }

  function stopCanvasEvent(e: Event): void {
    e.stopPropagation();
  }
</script>

<!-- Bottom-Center Dock -->
<nav
  id="bottom-dock"
  class="hud-overlay nowheel nopan canvas-noselect overscroll-contain pointer-events-auto fixed bottom-3 left-1/2 z-30 max-w-[calc(100vw-24px)] -translate-x-1/2"
  aria-label="Canvas controls"
  onwheel={stopCanvasEvent}
  onpointerdown={stopCanvasEvent}
>
  <div
    class="flex h-11 items-center gap-1 overflow-x-auto rounded-2xl border px-2 shadow-md"
    style="background-color: var(--card); border-color: var(--border);"
  >
    {@render dockExtra?.()}
    <button
      type="button"
      onclick={() => void api.fit()}
      class="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-xl px-3 text-[12.5px] font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)]"
      style="color: var(--muted-foreground);"
      title="Fit graph to view"
    >
      <Maximize2 class="h-4 w-4" />
      <span>Fit</span>
    </button>
  </div>
</nav>

<!-- Bottom-Right Zoom Pill -->
<div
  id="zoom-pill"
  role="group"
  aria-label="Zoom controls"
  class="hud-overlay nowheel nopan overscroll-contain fixed bottom-3 right-3 z-30 flex h-11 items-center gap-1 rounded-2xl border px-2 text-xs shadow-md num-tabular"
  style="background-color: var(--card); border-color: var(--border);"
  onwheel={stopCanvasEvent}
  onpointerdown={stopCanvasEvent}
>
  <button
    type="button"
    aria-label="Zoom out"
    onclick={() => void zoomOut({ duration: 150 })}
    class="canvas-noselect flex h-8 w-8 items-center justify-center rounded-xl transition-colors hover:bg-[var(--accent)]"
    style="color: var(--foreground);"
  >
    <Minus class="h-4 w-4" />
  </button>

  <input
    id="zoom-input"
    data-testid="zoom-input"
    type="text"
    inputmode="numeric"
    aria-label="Zoom percentage"
    title="Type a zoom percentage and press Enter"
    bind:value={zoomDraft}
    onfocus={(e) => {
      zoomFocused = true;
      e.currentTarget.select();
    }}
    onblur={() => {
      zoomFocused = false;
      commitZoomInput();
    }}
    onkeydown={(e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        commitZoomInput();
        e.currentTarget.blur();
      } else if (e.key === 'Escape') {
        e.stopPropagation();
        zoomDraft = zoomPercent;
        zoomFocused = false;
        e.currentTarget.blur();
      }
    }}
    class="borderless-input num-tabular h-7 w-12 rounded-md bg-transparent text-center text-xs font-medium hover:bg-[var(--accent)] focus:bg-[var(--background)]"
    style="color: var(--foreground);"
  />

  <button
    type="button"
    aria-label="Zoom in"
    onclick={() => void zoomIn({ duration: 150 })}
    class="canvas-noselect flex h-8 w-8 items-center justify-center rounded-xl transition-colors hover:bg-[var(--accent)]"
    style="color: var(--foreground);"
  >
    <Plus class="h-4 w-4" />
  </button>
</div>
