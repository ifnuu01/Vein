<script lang="ts">
  import { AlignLeft, LayoutGrid, Minimize2, Network, Play, RotateCcw, Type } from 'lucide-svelte';

  interface Props {
    canPlay: boolean;
    stepPlaying?: boolean;
    waterfallOpen?: boolean;
    collapseClean: boolean;
    addTextMode: boolean;
    showFeOrigins?: boolean;
    canUndoTidy: boolean;
    onToggleStepPlay: () => void;
    onToggleWaterfall: () => void;
    onToggleCollapseClean: () => void;
    onToggleAddText: () => void;
    onToggleFeOrigins?: () => void;
    onTidy: () => void;
    onUndo: () => void;
  }

  let {
    canPlay,
    stepPlaying = false,
    waterfallOpen = false,
    collapseClean,
    addTextMode,
    showFeOrigins = false,
    canUndoTidy,
    onToggleStepPlay,
    onToggleWaterfall,
    onToggleCollapseClean,
    onToggleAddText,
    onToggleFeOrigins,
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
  class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium transition-colors hover:bg-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-50"
  style:background-color={stepPlaying ? 'rgba(234, 75, 62, 0.12)' : 'transparent'}
  style:color={stepPlaying ? '#EA4B3E' : 'var(--foreground)'}
>
  <Play class="h-3.5 w-3.5" aria-hidden="true" />
  <span>Step Play</span>
</button>
<button
  type="button"
  aria-pressed={waterfallOpen}
  onclick={onToggleWaterfall}
  title="Connection Waterfall"
  class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium transition-colors hover:bg-[var(--accent)]"
  style:background-color={waterfallOpen ? 'var(--accent)' : 'transparent'}
  style:color={waterfallOpen ? 'var(--foreground)' : 'var(--muted-foreground)'}
>
  <AlignLeft class="h-3.5 w-3.5" aria-hidden="true" />
  <span>Waterfall</span>
</button>

<button
  type="button"
  aria-pressed={collapseClean}
  onclick={onToggleCollapseClean}
  class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)]"
  style:background-color={collapseClean ? 'var(--accent)' : 'transparent'}
  style:color={collapseClean ? 'var(--foreground)' : 'var(--muted-foreground)'}
>
  <Minimize2 class="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
  <span>Collapse clean</span>
</button>

<button
  type="button"
  aria-pressed={addTextMode}
  onclick={onToggleAddText}
  title="Tambah teks di kanvas (T)"
  class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)]"
  style:background-color={addTextMode ? 'rgba(234, 75, 62, 0.12)' : 'transparent'}
  style:color={addTextMode ? '#EA4B3E' : 'var(--muted-foreground)'}
>
  <Type class="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
  <span>Add Text</span>
</button>

<div class="mx-0.5 h-4 w-px" style="background-color: var(--border);"></div>

<button
  type="button"
  aria-pressed={showFeOrigins}
  onclick={onToggleFeOrigins}
  title="Tampilkan asal interaksi FE (Vein Bridge)"
  class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)]"
  style:background-color={showFeOrigins ? 'var(--accent)' : 'transparent'}
  style:color={showFeOrigins ? 'var(--foreground)' : 'var(--muted-foreground)'}
>
  <Network class="h-3.5 w-3.5 shrink-0 text-[#60A5FA]" aria-hidden="true" />
  <span>FE Origins</span>
</button>

<button
  type="button"
  onclick={onTidy}
  title="Rapikan langkah dalam satu kolom"
  class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)]"
  style="color: var(--muted-foreground);"
>
  <LayoutGrid class="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
  <span>Tidy</span>
</button>

<button
  type="button"
  disabled={!canUndoTidy}
  onclick={onUndo}
  title="Undo Tidy (Ctrl+Z)"
  class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium whitespace-nowrap transition-colors hover:bg-[var(--accent)]"
  style="color: var(--muted-foreground);"
>
  <RotateCcw class="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
  <span>Undo</span>
</button>
