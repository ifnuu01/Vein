<script lang="ts">
  import { tick } from 'svelte';
  import { AlertTriangle, ChevronDown, Plus, RefreshCw, Trash2 } from 'lucide-svelte';
  import type {
    CanvasTextAnnotation,
    CaptureListItem,
    EndpointMapNode,
    FlowCaptureStatus
  } from '../../api/types';
  import { formatEndpoint, methodColor } from '../../domain/severity';
  import type { NavActions } from '../../state/nav';
  import FlowCompareCard from '../waterfall/FlowCompareCard.svelte';
  import { FONT_SIZE_STEPS, TEXT_COLOR_SWATCHES } from './flowTypes';

  interface Props {
    title: string;
    captureId: string | null;
    captureStatus: FlowCaptureStatus;
    captures: CaptureListItem[];
    nav: NavActions;
    addTextMode: boolean;
    viewMode: 'canvas' | 'timeline';
    groupingMode?: 'grouped' | 'flat';
    groupingLoading?: boolean;
    selectedText: CanvasTextAnnotation | null;
    availableEndpoints: EndpointMapNode[];
    endpointsLoading: boolean;
    endpointsError: string | null;
    onRenameTitle: (nextTitle: string) => void;
    onChangeViewMode: (nextMode: 'canvas' | 'timeline') => void;
    floating?: boolean;
    onChangeGroupingMode?: (nextMode: 'grouped' | 'flat') => void;
    onOpenEndpointPicker: () => void;
    onAddManualStep: (endpoint: EndpointMapNode) => void;
    onChangeTextFontSize: (nextSize: number) => void;
    onToggleTextBold: () => void;
    onSetTextColor: (color: string) => void;
    onDeleteText: (id: string) => void;
  }

  let {
    title,
    captureId,
    captureStatus,
    captures,
    nav,
    addTextMode,
    viewMode,
    groupingMode = 'grouped',
    groupingLoading = false,
    selectedText,
    availableEndpoints,
    endpointsLoading,
    endpointsError,
    onRenameTitle,
    onChangeViewMode,
    floating = true,
    onChangeGroupingMode,
    onOpenEndpointPicker,
    onAddManualStep,
    onChangeTextFontSize,
    onToggleTextBold,
    onSetTextColor,
    onDeleteText
  }: Props = $props();

  let editingTitle = $state(false);
  let titleDraft = $state('');
  let titleError = $state<string | null>(null);
  let titleInputEl = $state<HTMLInputElement | null>(null);

  let stepMenuOpen = $state(false);
  let stepMenuRoot = $state<HTMLDivElement | null>(null);

  const captureLabel = $derived(
    captureId ? (captures.find((c) => c.id === captureId)?.label ?? captureId) : null
  );

  async function beginTitleEdit(): Promise<void> {
    editingTitle = true;
    titleDraft = title;
    titleError = null;
    await tick();
    titleInputEl?.focus();
    titleInputEl?.select();
  }

  function cancelTitleEdit(): void {
    editingTitle = false;
    titleError = null;
  }

  function commitTitleEdit(): void {
    const trimmed = titleDraft.trim();
    if (trimmed.length < 1 || trimmed.length > 120) {
      titleError = 'Flow title must be 1–120 characters.';
      return;
    }
    editingTitle = false;
    titleError = null;
    if (trimmed !== title) {
      onRenameTitle(trimmed);
    }
  }

  function stepFontSize(currentSize: number, delta: -1 | 1): void {
    let idx = FONT_SIZE_STEPS.indexOf(currentSize as (typeof FONT_SIZE_STEPS)[number]);
    if (idx === -1) {
      idx = FONT_SIZE_STEPS.findIndex((s) => s >= currentSize);
      if (idx === -1) idx = FONT_SIZE_STEPS.length - 1;
    }
    const nextIdx = Math.max(0, Math.min(FONT_SIZE_STEPS.length - 1, idx + delta));
    onChangeTextFontSize(FONT_SIZE_STEPS[nextIdx]);
  }

  $effect(() => {
    if (!stepMenuOpen) return;
    const onPointerDown = (e: PointerEvent) => {
      if (stepMenuRoot && e.target instanceof Node && !stepMenuRoot.contains(e.target)) {
        stepMenuOpen = false;
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') stepMenuOpen = false;
    };
    window.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  });
</script>

<div
  id="canvas-subbar"
  role="region"
  aria-label="Feature Flow controls"
  class={floating
    ? 'hud-overlay nowheel nopan overscroll-contain fixed left-1/2 z-20 flex max-w-[calc(100vw-24px)] -translate-x-1/2 flex-col items-center gap-2'
    : 'hud-overlay nowheel nopan overscroll-contain relative z-20 mx-auto flex w-full max-w-[1120px] flex-col items-center gap-2'}
  style={floating ? 'top: var(--hud-top, 60px);' : undefined}
  onwheel={(e) => e.stopPropagation()}
  onpointerdown={(e) => e.stopPropagation()}
>
  <div class="flex flex-wrap items-center justify-center gap-2">
    <div
      class="flex h-9 items-center gap-2 rounded-[10px] border px-3 text-xs shadow-sm"
      style="background-color: var(--card); border-color: var(--border);"
    >
      {#if editingTitle}
        <div class="flex items-center gap-2">
          <input
            bind:this={titleInputEl}
            type="text"
            aria-label="Flow title"
            bind:value={titleDraft}
            onkeydown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                commitTitleEdit();
              } else if (e.key === 'Escape') {
                e.preventDefault();
                e.stopPropagation();
                cancelTitleEdit();
              }
            }}
            onblur={() => {
              if (editingTitle) commitTitleEdit();
            }}
            class="h-6 w-48 rounded border bg-[var(--background)] px-2 text-xs font-semibold text-[var(--foreground)]"
            style="border-color: var(--border);"
          />
          {#if titleError}
            <span class="text-[10px] text-[#EF4444]">{titleError}</span>
          {/if}
        </div>
      {:else}
        <span
          data-testid="flow-title"
          role="button"
          tabindex="0"
          title="Double-click to rename flow"
          ondblclick={() => void beginTitleEdit()}
          onkeydown={(e) => {
            if (e.key === 'F2') {
              e.preventDefault();
              void beginTitleEdit();
            }
          }}
          class="max-w-[260px] cursor-text truncate font-semibold"
          style="color: var(--foreground);"
        >
          {title}
        </span>
      {/if}

      <div class="h-4 w-px" style="background-color: var(--border);"></div>

      {#if captureId === null}
        <span class="text-[11px]" style="color: var(--muted-foreground);">Manual flow</span>
      {:else if captureStatus === 'expired'}
        <span
          class="inline-flex items-center gap-1 text-[11px] font-medium"
          style="color: var(--vein-high);"
        >
          <AlertTriangle class="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>Capture data has expired</span>
        </span>
      {:else}
        <span class="text-[11px]" style="color: var(--muted-foreground);">
          Capture: <strong class="font-medium text-[var(--foreground)]">{captureLabel}</strong>
        </span>
      {/if}
    </div>

    {#if captureId === null}
      <div bind:this={stepMenuRoot} class="relative">
        <button
          type="button"
          onclick={() => {
            stepMenuOpen = !stepMenuOpen;
            if (stepMenuOpen) onOpenEndpointPicker();
          }}
          class="inline-flex h-9 items-center gap-1.5 rounded-[10px] border px-3 text-xs font-medium shadow-sm transition-colors hover:bg-[var(--accent)]"
          style="background-color: var(--card); border-color: var(--border); color: var(--foreground);"
          aria-haspopup="listbox"
          aria-expanded={stepMenuOpen}
        >
          <Plus class="h-3.5 w-3.5" style="color: var(--vein-primary);" aria-hidden="true" />
          <span>Add step</span>
          <ChevronDown class="h-3 w-3" style="color: var(--muted-foreground);" aria-hidden="true" />
        </button>

        {#if stepMenuOpen}
          <div
            role="listbox"
            aria-label="Select endpoint"
            class="overscroll-contain absolute top-full left-0 z-40 mt-1.5 max-h-64 min-w-[260px] max-w-[360px] overflow-y-auto rounded-[10px] border p-1 shadow-xl"
            style="background-color: var(--card); border-color: var(--border);"
          >
            {#if endpointsLoading && availableEndpoints.length === 0}
              <div class="px-2.5 py-2 text-[11px]" style="color: var(--muted-foreground);">
                Loading endpoints&hellip;
              </div>
            {:else if endpointsError}
              <div class="space-y-1.5 px-2.5 py-2 text-[11px]">
                <div style="color: var(--vein-critical);">{endpointsError}</div>
                <button
                  type="button"
                  onclick={onOpenEndpointPicker}
                  class="inline-flex h-6 items-center gap-1 rounded px-2 text-[11px] font-medium hover:bg-[var(--accent)]"
                  style="background-color: var(--background); border: 1px solid var(--border);"
                >
                  <RefreshCw class="h-3 w-3" aria-hidden="true" />
                  <span>Retry</span>
                </button>
              </div>
            {:else if availableEndpoints.length === 0}
              <div class="px-2.5 py-2 text-[11px]" style="color: var(--muted-foreground);">
                No endpoints recorded in this workspace yet.
              </div>
            {:else}
              {#each availableEndpoints as ep (ep.endpoint)}
                {@const label = formatEndpoint(ep.method, ep.route)}
                <button
                  type="button"
                  role="option"
                  aria-selected={false}
                  aria-label={label}
                  onclick={() => {
                    stepMenuOpen = false;
                    onAddManualStep(ep);
                  }}
                  class="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-xs transition-colors hover:bg-[var(--accent)]"
                >
                  <span
                    class="code-font shrink-0 text-[11px] font-semibold uppercase leading-none"
                    style:color={methodColor(ep.method)}
                  >
                    {ep.method}
                  </span>
                  <span class="code-font truncate" style="color: var(--foreground);">
                    {ep.route}
                  </span>
                </button>
              {/each}
            {/if}
          </div>
        {/if}
      </div>
    {/if}

    <div
      class="inline-flex items-center rounded-md border p-0.5"
      style="background-color: var(--background); border-color: var(--border);"
    >
      <button
        type="button"
        data-testid="flow-mode-canvas"
        aria-pressed={viewMode === 'canvas'}
        onclick={() => onChangeViewMode('canvas')}
        class="h-6 rounded px-2 text-[11px] font-medium transition"
        style={viewMode === 'canvas'
          ? 'background-color: var(--accent); color: var(--foreground); font-weight: 600;'
          : 'color: var(--muted-foreground);'}
      >
        Canvas
      </button>
      <button
        type="button"
        data-testid="flow-mode-timeline"
        aria-pressed={viewMode === 'timeline'}
        onclick={() => onChangeViewMode('timeline')}
        class="h-6 rounded px-2 text-[11px] font-medium transition"
        style={viewMode === 'timeline'
          ? 'background-color: var(--accent); color: var(--foreground); font-weight: 600;'
          : 'color: var(--muted-foreground);'}
      >
        Timeline
      </button>
    </div>

    {#if captureId !== null && captureStatus !== 'expired' && onChangeGroupingMode}
      <div
        role="group"
        aria-label="Step grouping mode"
        class="inline-flex items-center rounded-md border p-0.5"
        style="background-color: var(--background); border-color: var(--border);"
      >
        <button
          type="button"
          data-testid="flow-grouping-grouped"
          aria-pressed={groupingMode === 'grouped'}
          onclick={() => onChangeGroupingMode('grouped')}
          class="h-6 rounded px-2 text-[11px] font-medium whitespace-nowrap transition"
          style={groupingMode === 'grouped'
            ? 'background-color: var(--accent); color: var(--foreground); font-weight: 600;'
            : 'color: var(--muted-foreground);'}
        >
          Grouped
        </button>
        <button
          type="button"
          data-testid="flow-grouping-flat"
          aria-pressed={groupingMode === 'flat'}
          disabled={groupingLoading}
          onclick={() => onChangeGroupingMode('flat')}
          class="h-6 rounded px-2 text-[11px] font-medium whitespace-nowrap transition disabled:opacity-50"
          style={groupingMode === 'flat'
            ? 'background-color: var(--accent); color: var(--foreground); font-weight: 600;'
            : 'color: var(--muted-foreground);'}
        >
          {groupingLoading ? 'Loading…' : 'All reqs'}
        </button>
      </div>
    {/if}

    <FlowCompareCard {captureId} {captures} {nav} />
  </div>

  {#if addTextMode}
    <div
      class="flex h-9 items-center gap-2 rounded-[10px] border px-3 text-xs shadow-sm"
      style="background-color: var(--card); border-color: rgba(234, 75, 62, 0.5);"
    >
      <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-[#EA4B3E]"></span>
      <span style="color: var(--foreground);">Click canvas to place text</span>
      <span style="color: var(--muted-foreground);">&middot; Esc to cancel</span>
    </div>
  {/if}

  {#if selectedText}
    {@const isBold = selectedText.fontWeight >= 700}
    <div
      data-testid="text-style-toolbar"
      role="toolbar"
      aria-label="Text style toolbar"
      class="flex h-9 items-center gap-1 rounded-[10px] border px-1.5 text-xs shadow-sm"
      style="background-color: var(--card); border-color: var(--border);"
    >
      <button
        type="button"
        aria-label="Decrease font size"
        title="Decrease font size"
        disabled={selectedText.fontSize <= 10}
        onclick={() => stepFontSize(selectedText.fontSize, -1)}
        class="flex h-6 w-6 items-center justify-center rounded font-medium transition-colors hover:bg-[var(--accent)]"
        style="color: var(--muted-foreground);"
      >
        &minus;
      </button>
      <span
        class="code-font num-tabular w-10 text-center text-[11px]"
        style="color: var(--foreground);"
      >
        {selectedText.fontSize}px
      </span>
      <button
        type="button"
        aria-label="Increase font size"
        title="Increase font size"
        disabled={selectedText.fontSize >= 48}
        onclick={() => stepFontSize(selectedText.fontSize, 1)}
        class="flex h-6 w-6 items-center justify-center rounded font-medium transition-colors hover:bg-[var(--accent)]"
        style="color: var(--muted-foreground);"
      >
        +
      </button>

      <div class="mx-0.5 h-4 w-px" style="background-color: var(--border);"></div>

      <button
        type="button"
        aria-label="Bold"
        aria-pressed={isBold}
        title="Bold"
        onclick={onToggleTextBold}
        class="flex h-6 w-6 items-center justify-center rounded text-xs font-bold transition-colors"
        style:background-color={isBold ? 'var(--accent)' : 'transparent'}
        style:color={isBold ? 'var(--foreground)' : 'var(--muted-foreground)'}
      >
        B
      </button>

      <div class="mx-0.5 h-4 w-px" style="background-color: var(--border);"></div>

      {#each TEXT_COLOR_SWATCHES as swatch (swatch.label)}
        {@const activeSwatch = (selectedText.color || '') === swatch.value}
        <button
          type="button"
          aria-label={swatch.label}
          title={swatch.label}
          onclick={() => onSetTextColor(swatch.value)}
          class="flex h-5 w-5 items-center justify-center rounded-full transition-opacity {activeSwatch
            ? 'ring-1 ring-[var(--foreground)] opacity-100'
            : 'opacity-70 hover:opacity-100'}"
        >
          <span class="h-3 w-3 rounded-full" style:background-color={swatch.bg}></span>
        </button>
      {/each}

      <div class="mx-0.5 h-4 w-px" style="background-color: var(--border);"></div>

      <button
        type="button"
        aria-label="Delete text"
        title="Delete text (Del)"
        onclick={() => onDeleteText(selectedText.id)}
        class="flex h-6 w-6 items-center justify-center rounded transition-colors hover:bg-[var(--accent)] hover:text-[#EF4444]"
        style="color: var(--muted-foreground);"
      >
        <Trash2 class="h-3.5 w-3.5" aria-hidden="true" />
      </button>
    </div>
  {/if}
</div>
