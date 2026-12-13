<script lang="ts">
  import { GitBranch, Plus, RefreshCw } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import type { FeatureFlow } from '../../api/types';
  import type { NavActions } from '../../state/nav';

  interface Props {
    nav: NavActions;
  }

  let { nav }: Props = $props();

  let open = $state(false);
  let loading = $state(false);
  let loadError = $state<string | null>(null);
  let flows = $state<FeatureFlow[]>([]);
  let rootEl = $state<HTMLDivElement | null>(null);
  let fetchSeq = 0;

  async function loadFlows(): Promise<void> {
    const seq = ++fetchSeq;
    loading = true;
    loadError = null;
    try {
      const list = await apiClient.getFlows();
      if (seq !== fetchSeq) return;
      flows = list;
    } catch (err: unknown) {
      if (seq !== fetchSeq) return;
      loadError = err instanceof Error ? err.message : 'Gagal memuat daftar flow.';
    } finally {
      if (seq === fetchSeq) loading = false;
    }
  }

  function toggleMenu(): void {
    open = !open;
    if (open) {
      void loadFlows();
    }
  }

  function openManualFlow(): void {
    open = false;
    nav.openFlow({ flowId: null, captureId: null, title: 'Flow baru' });
  }

  function openSavedFlow(flow: FeatureFlow): void {
    open = false;
    nav.openFlow({ flowId: flow.id, captureId: flow.capture_id, title: flow.title });
  }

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

<div bind:this={rootEl} class="relative flex h-full items-center">
  <button
    type="button"
    data-testid="flow-menu-button"
    aria-label="Buka atau buat Feature Flow"
    aria-haspopup="menu"
    aria-expanded={open}
    title="Buka atau buat Feature Flow"
    onclick={toggleMenu}
    class="inline-flex h-6 w-6 items-center justify-center rounded transition-colors hover:bg-[var(--accent)]"
    style="color: {open ? 'var(--foreground)' : 'var(--muted-foreground)'}; background-color: {open
      ? 'var(--accent)'
      : 'transparent'};"
  >
    <Plus class="h-3.5 w-3.5" aria-hidden="true" />
  </button>

  {#if open}
    <div
      role="menu"
      tabindex="-1"
      aria-label="Feature Flows"
      onwheel={(e) => e.stopPropagation()}
      onpointerdown={(e) => e.stopPropagation()}
      class="overscroll-contain absolute top-full left-0 z-50 mt-1.5 max-h-72 min-w-[230px] max-w-[300px] overflow-y-auto rounded-[10px] border p-1 shadow-xl"
      style="background-color: var(--card); border-color: var(--border);"
    >
      <button
        type="button"
        role="menuitem"
        onclick={openManualFlow}
        class="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-xs font-medium transition-colors hover:bg-[var(--accent)]"
        style="color: var(--foreground);"
      >
        <Plus class="h-3.5 w-3.5 shrink-0" style="color: var(--vein-primary);" aria-hidden="true" />
        <span>Flow manual baru</span>
      </button>

      <div class="my-1 h-px" style="background-color: var(--border);"></div>

      {#if loading && flows.length === 0}
        <div class="px-2.5 py-2 text-[11px]" style="color: var(--muted-foreground);">
          Memuat flow tersimpan&hellip;
        </div>
      {:else if loadError}
        <div class="space-y-1.5 px-2.5 py-2 text-[11px]">
          <div style="color: var(--vein-critical);">{loadError}</div>
          <button
            type="button"
            onclick={() => void loadFlows()}
            class="inline-flex h-6 items-center gap-1 rounded px-2 text-[11px] font-medium transition-colors hover:bg-[var(--accent)]"
            style="background-color: var(--background); border: 1px solid var(--border); color: var(--foreground);"
          >
            <RefreshCw class="h-3 w-3" aria-hidden="true" />
            <span>Coba lagi</span>
          </button>
        </div>
      {:else if flows.length === 0}
        <div class="px-2.5 py-2 text-[11px]" style="color: var(--muted-foreground);">
          Belum ada flow tersimpan.
        </div>
      {:else}
        <div class="max-h-64 overflow-y-auto overscroll-contain">
          {#each flows as flow (flow.id)}
            <button
              type="button"
              role="menuitem"
              aria-label={flow.title}
              title={flow.title}
              onclick={() => openSavedFlow(flow)}
              class="flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-left text-xs transition-colors hover:bg-[var(--accent)]"
              style="color: var(--foreground);"
            >
              <span class="flex min-w-0 items-center gap-2">
                <GitBranch
                  class="h-3.5 w-3.5 shrink-0"
                  style="color: var(--muted-foreground);"
                  aria-hidden="true"
                />
                <span class="truncate">{flow.title}</span>
              </span>
              <span
                class="code-font num-tabular shrink-0 text-[10px]"
                style="color: var(--muted-foreground);"
              >
                {flow.steps.length}
              </span>
            </button>
          {/each}
        </div>
      {/if}
    </div>
  {/if}
</div>
