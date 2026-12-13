<script lang="ts">
  import { Check, ChevronDown } from 'lucide-svelte';
  import type { Capture } from '../../api/types';

  interface Props {
    testId: string;
    roleLabel: string;
    captures: Capture[];
    selectedId: string;
    onSelect: (id: string) => void;
  }

  let { testId, roleLabel, captures, selectedId, onSelect }: Props = $props();

  let open = $state(false);
  let rootEl = $state<HTMLDivElement | null>(null);

  const selectedCapture = $derived(captures.find((c) => c.id === selectedId) ?? null);

  $effect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      if (rootEl && e.target instanceof Node && !rootEl.contains(e.target)) {
        open = false;
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        open = false;
      }
    };
    window.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  });
</script>

<div bind:this={rootEl} class="relative inline-block">
  <button
    type="button"
    data-testid={testId}
    aria-haspopup="menu"
    aria-expanded={open}
    onclick={() => (open = !open)}
    class="h-7 flex items-center gap-1.5 px-2.5 rounded-md bg-[var(--background)] border border-[var(--border)] hover:border-[var(--muted-foreground)] text-xs font-medium transition"
  >
    <span class="text-[var(--muted-foreground)]">{roleLabel}</span>
    <span class="max-w-[160px] truncate">{selectedCapture ? selectedCapture.label : selectedId}</span>
    <ChevronDown class="w-3 h-3 text-[var(--muted-foreground)] shrink-0" aria-hidden="true" />
  </button>

  {#if open}
    <div
      role="menu"
      class="absolute left-0 top-full mt-1 z-40 min-w-[200px] max-w-[280px] max-h-60 overflow-y-auto overscroll-contain rounded-lg bg-[var(--card)] border border-[var(--border)] shadow-lg py-1"
    >
      {#each captures as cap (cap.id)}
        <button
          type="button"
          role="menuitem"
          onclick={() => {
            onSelect(cap.id);
            open = false;
          }}
          class="w-full px-3 py-1.5 text-left text-xs flex items-center justify-between gap-2 hover:bg-[var(--accent)] transition {cap.id === selectedId
            ? 'font-semibold text-[var(--foreground)]'
            : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'}"
        >
          <span class="truncate">{cap.label}</span>
          {#if cap.id === selectedId}
            <Check class="w-3.5 h-3.5 shrink-0 text-[var(--vein-primary)]" aria-hidden="true" />
          {/if}
        </button>
      {/each}
    </div>
  {/if}
</div>
