<script lang="ts">
  import { Check, ChevronDown } from 'lucide-svelte';
  import type { Capture } from '../api/types';
  import type { Scope } from '../state/nav';

  interface Props {
    scope: Scope;
    captures: readonly Capture[];
    onSelect: (next: Scope) => void;
  }

  let { scope, captures, onSelect }: Props = $props();

  let open = $state(false);
  let menuRef = $state<HTMLDivElement | null>(null);

  const sortedCaptures = $derived(
    [...captures].sort((a, b) => b.started_ts_ms - a.started_ts_ms)
  );

  const scopeLabel = $derived.by(() => {
    if (scope.kind === 'rolling') return 'Rolling buffer';
    return captures.find((c) => c.id === scope.id)?.label ?? scope.id;
  });

  function choose(next: Scope): void {
    open = false;
    onSelect(next);
  }

  $effect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      if (menuRef && e.target instanceof Node && !menuRef.contains(e.target)) {
        open = false;
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') open = false;
    };
    window.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  });
</script>

<div class="relative" bind:this={menuRef}>
  <button
    type="button"
    data-testid="scope-picker"
    aria-haspopup="menu"
    aria-expanded={open}
    onclick={() => (open = !open)}
    class="flex h-7 items-center gap-1.5 rounded-md border px-2 text-xs font-medium transition hover:bg-[var(--accent)]"
    style="background-color: var(--background); border-color: var(--border);"
  >
    <span style="color: var(--muted-foreground);">Scope:</span>
    <span class="max-w-[160px] truncate">{scopeLabel}</span>
    <ChevronDown class="h-3 w-3 shrink-0" style="color: var(--muted-foreground);" />
  </button>

  {#if open}
    <div
      role="menu"
      aria-label="Select scope"
      class="overscroll-contain absolute left-0 z-50 mt-1 max-h-64 w-56 overflow-y-auto rounded-lg border py-1 shadow-lg"
      style="background-color: var(--card); border-color: var(--border);"
    >
      {#each sortedCaptures as cap (cap.id)}
        {@const isSelected = scope.kind === 'capture' && scope.id === cap.id}
        <button
          type="button"
          role="menuitem"
          onclick={() => choose({ kind: 'capture', id: cap.id })}
          class="flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left text-xs transition hover:bg-[var(--accent)]"
          style={isSelected ? 'font-weight: 600; color: var(--foreground);' : 'color: var(--muted-foreground);'}
        >
          <span class="truncate">{cap.label}</span>
          {#if isSelected}
            <Check class="h-3 w-3 shrink-0" style="color: var(--vein-primary);" />
          {/if}
        </button>
      {/each}

      {#if sortedCaptures.length > 0}
        <div class="my-1 border-t" style="border-color: var(--border);"></div>
      {/if}

      <button
        type="button"
        role="menuitem"
        onclick={() => choose({ kind: 'rolling' })}
        class="flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left text-xs transition hover:bg-[var(--accent)]"
        style={scope.kind === 'rolling'
          ? 'font-weight: 600; color: var(--foreground);'
          : 'color: var(--muted-foreground);'}
      >
        <span>Rolling buffer</span>
        {#if scope.kind === 'rolling'}
          <Check class="h-3 w-3 shrink-0" style="color: var(--vein-primary);" />
        {/if}
      </button>
    </div>
  {/if}
</div>
