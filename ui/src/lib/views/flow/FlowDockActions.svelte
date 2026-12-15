<script lang="ts">
  import {
    AlignLeft,
    LayoutGrid,
    ListTree,
    LocateFixed,
    Minimize2,
    Network,
    Play,
    RotateCcw,
    Type
  } from 'lucide-svelte';

  interface Props {
    canPlay: boolean;
    stepPlaying?: boolean;
    followPlay?: boolean;
    waterfallOpen?: boolean;
    collapseClean: boolean;
    addTextMode: boolean;
    showFeOrigins?: boolean;
    outlineOpen?: boolean;
    stepCount?: number;
    canUndoTidy: boolean;
    onToggleStepPlay: () => void;
    onToggleFollowPlay?: () => void;
    onToggleWaterfall: () => void;
    onToggleCollapseClean: () => void;
    onToggleAddText: () => void;
    onToggleFeOrigins?: () => void;
    onToggleOutline?: () => void;
    onTidy: () => void;
    onUndo: () => void;
  }

  let {
    canPlay,
    stepPlaying = false,
    followPlay = true,
    waterfallOpen = false,
    collapseClean,
    addTextMode,
    showFeOrigins = false,
    outlineOpen = false,
    stepCount = 0,
    canUndoTidy,
    onToggleStepPlay,
    onToggleFollowPlay,
    onToggleWaterfall,
    onToggleCollapseClean,
    onToggleAddText,
    onToggleFeOrigins,
    onToggleOutline,
    onTidy,
    onUndo
  }: Props = $props();
</script>

<button
  type="button"
  aria-pressed={stepPlaying}
  disabled={!canPlay}
  onclick={onToggleStepPlay}
  title={canPlay ? 'Step Play' : 'Butuh flow hasil rekaman dengan capture yang masih ada'}
  class="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-xl px-3 text-[12.5px] font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-50"
  style:background-color={stepPlaying ? 'rgba(234, 75, 62, 0.12)' : 'transparent'}
  style:color={stepPlaying ? '#EA4B3E' : 'var(--foreground)'}
>
  <Play class="h-4 w-4 shrink-0" aria-hidden="true" />
  <span>Step Play</span>
</button>
{#if stepPlaying && onToggleFollowPlay}
  <button
    type="button"
    data-testid="flow-follow-btn"
    aria-pressed={followPlay}
    onclick={onToggleFollowPlay}
    title="Ikuti langkah aktif secara otomatis (geser manual akan menjeda Follow)"
    class="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-xl px-2.5 text-[12.5px] font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)]"
    style:background-color={followPlay ? 'rgba(234, 75, 62, 0.12)' : 'transparent'}
    style:color={followPlay ? '#EA4B3E' : 'var(--muted-foreground)'}
  >
    <LocateFixed class="h-4 w-4 shrink-0" aria-hidden="true" />
    <span>Follow</span>
  </button>
{/if}
<button
  type="button"
  aria-pressed={waterfallOpen}
  onclick={onToggleWaterfall}
  title="Connection Waterfall"
  class="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-xl px-3 text-[12.5px] font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)]"
  style:background-color={waterfallOpen ? 'var(--accent)' : 'transparent'}
  style:color={waterfallOpen ? 'var(--foreground)' : 'var(--muted-foreground)'}
>
  <AlignLeft class="h-4 w-4" aria-hidden="true" />
  <span>Waterfall</span>
</button>

<button
  type="button"
  aria-pressed={collapseClean}
  onclick={onToggleCollapseClean}
  class="inline-flex h-8 items-center gap-1.5 rounded-xl px-3 text-[12.5px] font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)]"
  style:background-color={collapseClean ? 'var(--accent)' : 'transparent'}
  style:color={collapseClean ? 'var(--foreground)' : 'var(--muted-foreground)'}
>
  <Minimize2 class="h-4 w-4 shrink-0" aria-hidden="true" />
  <span>Collapse clean</span>
</button>

{#if stepCount > 1 && onToggleOutline}
  <button
    type="button"
    data-testid="flow-outline-btn"
    aria-pressed={outlineOpen}
    onclick={onToggleOutline}
    title="Daftar langkah & grup halaman"
    class="inline-flex h-8 items-center gap-1.5 rounded-xl px-3 text-[12.5px] font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)]"
    style:background-color={outlineOpen ? 'var(--accent)' : 'transparent'}
    style:color={outlineOpen ? 'var(--foreground)' : 'var(--muted-foreground)'}
  >
    <ListTree class="h-4 w-4 shrink-0" aria-hidden="true" />
    <span>Outline</span>
  </button>
{/if}

<button
  type="button"
  aria-pressed={addTextMode}
  onclick={onToggleAddText}
  title="Tambah teks di kanvas (T)"
  class="inline-flex h-8 items-center gap-1.5 rounded-xl px-3 text-[12.5px] font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)]"
  style:background-color={addTextMode ? 'rgba(234, 75, 62, 0.12)' : 'transparent'}
  style:color={addTextMode ? '#EA4B3E' : 'var(--muted-foreground)'}
>
  <Type class="h-4 w-4 shrink-0" aria-hidden="true" />
  <span>Add Text</span>
</button>

<div class="mx-0.5 h-5 w-px" style="background-color: var(--border);"></div>

<button
  type="button"
  aria-pressed={showFeOrigins}
  onclick={onToggleFeOrigins}
  title="Tampilkan asal interaksi FE (Vein Bridge)"
  class="inline-flex h-8 items-center gap-1.5 rounded-xl px-3 text-[12.5px] font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)]"
  style:background-color={showFeOrigins ? 'var(--accent)' : 'transparent'}
  style:color={showFeOrigins ? 'var(--foreground)' : 'var(--muted-foreground)'}
>
  <Network class="h-4 w-4 shrink-0 {showFeOrigins ? 'text-[#60A5FA]' : ''}" aria-hidden="true" />
  <span>FE Origins</span>
</button>

<button
  type="button"
  onclick={onTidy}
  title="Rapikan langkah dalam satu kolom"
  class="inline-flex h-8 items-center gap-1.5 rounded-xl px-3 text-[12.5px] font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)]"
  style="color: var(--muted-foreground);"
>
  <LayoutGrid class="h-4 w-4 shrink-0" aria-hidden="true" />
  <span>Tidy</span>
</button>

<button
  type="button"
  disabled={!canUndoTidy}
  onclick={onUndo}
  title="Undo Tidy (Ctrl+Z)"
  class="inline-flex h-8 items-center gap-1.5 rounded-xl px-3 text-[12.5px] font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)]"
  style="color: var(--muted-foreground);"
>
  <RotateCcw class="h-4 w-4 shrink-0" aria-hidden="true" />
  <span>Undo</span>
</button>
