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

  export interface CanvasApi {
    fit: () => Promise<boolean>;
    ensureNodeVisible: (nodeId: string, inspectorOpen: boolean) => Promise<void>;
    centerNode: (nodeId: string, inspectorOpen: boolean) => Promise<void>;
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

  const api: CanvasApi = {
    fit: () => fitView({ padding: fitPadding, maxZoom: 1, duration: 200 }),
    ensureNodeVisible,
    centerNode,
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
    const hasInspector = untrack(() => inspectorOpen);
    requestAnimationFrame(() => {
      if (targetFocus && getInternalNode(targetFocus)) {
        void centerNode(targetFocus, hasInspector);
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
  class="hud-overlay nowheel nopan canvas-noselect overscroll-contain pointer-events-auto fixed bottom-3 left-1/2 z-30 -translate-x-1/2"
  aria-label="Kontrol kanvas"
  onwheel={stopCanvasEvent}
  onpointerdown={stopCanvasEvent}
>
  <div
    class="flex h-9 items-center gap-0.5 rounded-[10px] border px-1.5 shadow-sm"
    style="background-color: var(--card); border-color: var(--border);"
  >
    {@render dockExtra?.()}
    <button
      type="button"
      onclick={() => void api.fit()}
      class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium transition-colors hover:bg-[var(--accent)]"
      style="color: var(--muted-foreground);"
      title="Fit graph to view"
    >
      <Maximize2 class="h-3.5 w-3.5" />
      <span>Fit</span>
    </button>
  </div>
</nav>

<!-- Bottom-Right Zoom Pill -->
<div
  id="zoom-pill"
  role="group"
  aria-label="Kontrol zoom"
  class="hud-overlay nowheel nopan overscroll-contain fixed bottom-3 right-3 z-30 flex h-9 items-center gap-0.5 rounded-[10px] border px-1.5 text-xs shadow-sm num-tabular"
  style="background-color: var(--card); border-color: var(--border);"
  onwheel={stopCanvasEvent}
  onpointerdown={stopCanvasEvent}
>
  <button
    type="button"
    aria-label="Zoom out"
    onclick={() => void zoomOut({ duration: 150 })}
    class="canvas-noselect flex h-7 w-7 items-center justify-center rounded-md transition-colors hover:bg-[var(--accent)]"
    style="color: var(--foreground);"
  >
    <Minus class="h-3.5 w-3.5" />
  </button>

  <input
    id="zoom-input"
    data-testid="zoom-input"
    type="text"
    inputmode="numeric"
    aria-label="Zoom percentage"
    title="Ketik persentase zoom lalu tekan Enter"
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
    class="canvas-noselect flex h-7 w-7 items-center justify-center rounded-md transition-colors hover:bg-[var(--accent)]"
    style="color: var(--foreground);"
  >
    <Plus class="h-3.5 w-3.5" />
  </button>
</div>
