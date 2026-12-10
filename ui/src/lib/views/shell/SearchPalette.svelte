<script lang="ts">
  import { onMount } from 'svelte';
  import { RefreshCw, Search } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import type { RuleClass, WorkspaceMap } from '../../api/types';
  import { formatEndpoint, severityMeta } from '../../domain/severity';
  import { scopeCaptureId, type NavActions, type Scope } from '../../state/nav';

  interface Props {
    scope: Scope;
    nav: NavActions;
    onClose: () => void;
  }

  interface PaletteItem {
    id: string;
    kind: 'Endpoint' | 'Table' | 'Finding';
    title: string;
    subtitle: string;
    severity?: RuleClass | null;
    execute: () => void;
  }

  let { scope, nav, onClose }: Props = $props();

  let inputEl = $state<HTMLInputElement | null>(null);
  let query = $state('');
  let selectedIdx = $state(0);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let mapData = $state<WorkspaceMap | null>(null);

  async function loadMap(): Promise<void> {
    loading = true;
    error = null;
    try {
      mapData = await apiClient.getMap(scopeCaptureId(scope));
    } catch (err: unknown) {
      error = err instanceof Error ? err.message : 'Gagal memuat peta workspace.';
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    inputEl?.focus();
    void loadMap();
  });

  const allItems = $derived.by<PaletteItem[]>(() => {
    if (!mapData) return [];
    const capId = scopeCaptureId(scope);
    const items: PaletteItem[] = [];

    for (const ep of mapData.endpoints) {
      const label = formatEndpoint(ep.method, ep.route);
      items.push({
        id: `ep:${ep.endpoint}`,
        kind: 'Endpoint',
        title: label,
        subtitle: `${ep.request_count} reqs · ${ep.total_sql} SQL · ${ep.finding_count} findings`,
        severity: ep.highest_severity,
        execute: () => {
          nav.openTrace({
            endpoint: ep.endpoint || label,
            method: ep.method,
            route: ep.route,
            captureId: capId,
            requestId: null
          });
          onClose();
        }
      });
    }

    for (const tbl of mapData.tables) {
      items.push({
        id: `tbl:${tbl.table}`,
        kind: 'Table',
        title: tbl.table,
        subtitle: `${tbl.query_count} SQL · R ${tbl.rows_read} / W ${tbl.rows_written}`,
        execute: () => {
          nav.showOnMap(`table:${tbl.table}`);
          onClose();
        }
      });
    }

    for (const f of mapData.findings) {
      items.push({
        id: `f:${f.id}`,
        kind: 'Finding',
        title: `${f.rule_id} · ${f.endpoint}`,
        subtitle: f.summary,
        severity: f.class,
        execute: () => {
          nav.showOnMap(f.id);
          onClose();
        }
      });
    }

    return items;
  });

  const filteredItems = $derived.by<PaletteItem[]>(() => {
    const q = query.trim().toLowerCase();
    const matched = q
      ? allItems.filter((item) =>
          `${item.kind} ${item.title} ${item.subtitle}`.toLowerCase().includes(q)
        )
      : allItems;
    return matched.slice(0, 20);
  });

  $effect(() => {
    if (selectedIdx >= filteredItems.length) {
      selectedIdx = 0;
    }
  });

  function handleKeyDown(e: KeyboardEvent): void {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (filteredItems.length > 0) {
        selectedIdx = (selectedIdx + 1) % filteredItems.length;
      }
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (filteredItems.length > 0) {
        selectedIdx = (selectedIdx - 1 + filteredItems.length) % filteredItems.length;
      }
      return;
    }
    if (e.key === 'Enter') {
      const target = filteredItems[selectedIdx];
      if (target) {
        e.preventDefault();
        target.execute();
      }
    }
  }
</script>

<div
  class="fixed inset-0 z-50 flex items-start justify-center bg-black/50 p-4 pt-[12vh]"
  role="presentation"
  onpointerdown={(e) => {
    if (e.target === e.currentTarget) onClose();
  }}
  onwheel={(e) => e.stopPropagation()}
>
  <div
    data-testid="search-palette"
    class="selectable overscroll-contain w-full max-w-lg overflow-hidden rounded-xl border shadow-md"
    style="background-color: var(--card); border-color: var(--border);"
    role="dialog"
    tabindex="-1"
    aria-modal="true"
    aria-label="Pencarian cepat"
    onpointerdown={(e) => e.stopPropagation()}
    onwheel={(e) => e.stopPropagation()}
  >
    <div
      class="flex items-center gap-2 border-b px-3 py-2.5"
      style="border-color: var(--border);"
    >
      <Search class="h-4 w-4 shrink-0" style="color: var(--muted-foreground);" />
      <input
        bind:this={inputEl}
        id="cmd-palette-input"
        type="text"
        bind:value={query}
        onkeydown={handleKeyDown}
        placeholder="Cari endpoint, tabel, atau finding..."
        aria-label="Cari endpoint, tabel, atau finding"
        class="borderless-input h-7 flex-1 bg-transparent text-xs"
        style="color: var(--foreground); caret-color: var(--vein-primary);"
      />
      <span class="code-font text-[11px]" style="color: var(--muted-foreground);">Esc</span>
    </div>

    <div
      class="overscroll-contain max-h-80 space-y-0.5 overflow-y-auto p-1.5"
      role="listbox"
      aria-label="Hasil pencarian"
    >
      {#if loading}
        <div class="space-y-1.5 p-3">
          <div class="h-8 animate-pulse rounded-md" style="background-color: var(--accent);"></div>
          <div class="h-8 animate-pulse rounded-md" style="background-color: var(--accent);"></div>
          <div class="h-8 animate-pulse rounded-md" style="background-color: var(--accent);"></div>
        </div>
      {:else if error}
        <div class="flex flex-col items-center gap-2 p-4 text-center text-xs">
          <p style="color: var(--vein-critical);">{error}</p>
          <button
            type="button"
            onclick={() => void loadMap()}
            class="inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium"
            style="border-color: var(--border); color: var(--foreground);"
          >
            <RefreshCw class="h-3 w-3" />
            <span>Coba Lagi</span>
          </button>
        </div>
      {:else if filteredItems.length === 0}
        <div class="p-4 text-center text-xs" style="color: var(--muted-foreground);">
          Tidak ada hasil yang cocok.
        </div>
      {:else}
        {#each filteredItems as item, idx (item.id)}
          {@const selected = idx === selectedIdx}
          <button
            type="button"
            role="option"
            aria-selected={selected}
            onclick={() => item.execute()}
            onmouseenter={() => (selectedIdx = idx)}
            class="flex w-full items-center justify-between gap-2 rounded-md px-3 py-2 text-left text-xs transition-colors"
            style="background-color: {selected ? 'var(--accent)' : 'transparent'};"
          >
            <div class="min-w-0 flex-1">
              <div class="flex items-center gap-2">
                {#if item.severity}
                  <span
                    class="h-1.5 w-1.5 shrink-0 rounded-full"
                    style="background-color: {severityMeta(item.severity).color};"
                  ></span>
                {/if}
                <span class="code-font truncate {selected ? 'font-semibold' : ''}">
                  {item.title}
                </span>
              </div>
              <div class="truncate text-[11px]" style="color: var(--muted-foreground);">
                {item.subtitle}
              </div>
            </div>
            <span class="shrink-0 text-[11px]" style="color: var(--muted-foreground);">
              {item.kind}
            </span>
          </button>
        {/each}
      {/if}
    </div>
  </div>
</div>
