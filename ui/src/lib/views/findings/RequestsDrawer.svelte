<script lang="ts">
  import { AlertCircle, AlertTriangle, Gauge, RefreshCw, X } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import type { Finding, RequestListItem } from '../../api/types';
  import { findingEndpoint } from '../../domain/inbox';
  import { formatEndpoint, methodColor, severityMeta } from '../../domain/severity';
  import { scopeCaptureId, type NavActions, type Scope } from '../../state/nav';

  interface Props {
    open: boolean;
    scope: Scope;
    findings: Finding[];
    nav: NavActions;
    onClose: () => void;
  }

  let { open, scope, findings, nav, onClose }: Props = $props();

  type DrawerTab = 'findings' | 'requests';

  const PAGE_LIMIT = 100;
  const ROW_HEIGHT = 56;
  const OVERSCAN = 4;
  const MAX_DOM_ROWS = 48;

  let activeTab = $state<DrawerTab>('findings');
  let requests = $state<RequestListItem[]>([]);
  let nextCursor = $state<string | null>(null);
  let loading = $state(false);
  let loadingMore = $state(false);
  let error = $state<string | null>(null);
  let lastLoadedKey = $state<string | null>(null);

  let scrollEl = $state<HTMLDivElement | null>(null);
  let scrollTop = $state(0);
  let viewportHeight = $state(600);

  const scopeKey = $derived(scope.kind === 'capture' ? `capture:${scope.id}` : 'rolling');

  const activeItemsCount = $derived(activeTab === 'requests' ? requests.length : findings.length);

  const visibleRange = $derived.by(() => {
    const total = activeItemsCount;
    const effectiveViewport = Math.max(viewportHeight, 360);
    const start = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
    const count = Math.min(MAX_DOM_ROWS, Math.ceil(effectiveViewport / ROW_HEIGHT) + OVERSCAN * 2);
    const end = Math.min(total, start + count);
    return {
      start,
      end,
      topPad: start * ROW_HEIGHT,
      bottomPad: Math.max(0, (total - end) * ROW_HEIGHT)
    };
  });

  const visibleRequests = $derived(requests.slice(visibleRange.start, visibleRange.end));
  const visibleFindings = $derived(findings.slice(visibleRange.start, visibleRange.end));

  async function fetchRequests(reset: boolean): Promise<void> {
    const currentKey = scopeKey;
    if (reset) {
      loading = true;
      error = null;
    } else {
      loadingMore = true;
    }
    try {
      const page = await apiClient.getRequests({
        captureId: scopeCaptureId(scope),
        cursor: reset ? null : nextCursor,
        limit: PAGE_LIMIT
      });
      if (currentKey !== scopeKey) return;
      requests = reset ? page.items : [...requests, ...page.items];
      nextCursor = page.next_cursor;
      lastLoadedKey = currentKey;
      error = null;
    } catch (err: unknown) {
      if (currentKey !== scopeKey) return;
      error = err instanceof Error ? err.message : 'Gagal memuat daftar request.';
    } finally {
      if (currentKey === scopeKey) {
        loading = false;
        loadingMore = false;
      }
    }
  }

  $effect(() => {
    if (!open) return;
    if (lastLoadedKey !== scopeKey) {
      scrollTop = 0;
      if (scrollEl) scrollEl.scrollTop = 0;
      void fetchRequests(true);
    }
  });

  $effect(() => {
    if (!open) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
    };
  });

  function switchTab(tab: DrawerTab): void {
    activeTab = tab;
    scrollTop = 0;
    if (scrollEl) scrollEl.scrollTop = 0;
  }

  function handleScroll(): void {
    if (!scrollEl) return;
    scrollTop = scrollEl.scrollTop;
    if (scrollEl.clientHeight > 0) {
      viewportHeight = scrollEl.clientHeight;
    }
  }
</script>

{#if open}
  <aside
    data-testid="list-drawer"
    aria-label="Requests and Findings drawer"
    class="hud-overlay desktop-only-canvas selectable fixed left-3 z-30 flex w-96 max-w-[calc(100vw-24px)] flex-col overflow-hidden rounded-[10px] border shadow-md"
    style="top: var(--content-top); max-height: calc(100dvh - var(--content-top) - 64px); background-color: var(--card); border-color: var(--border);"
    onwheel={(e) => e.stopPropagation()}
    onpointerdown={(e) => e.stopPropagation()}
  >
    <!-- Pinned Tab Header -->
    <div
      class="canvas-noselect z-10 flex shrink-0 items-center justify-between gap-2 border-b px-3.5 pt-1.5"
      style="background-color: var(--card); border-color: var(--border);"
    >
      <div class="flex items-center gap-3" role="tablist" aria-label="List drawer tabs">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'findings'}
          onclick={() => switchTab('findings')}
          class="border-b-2 py-2 text-xs font-medium transition"
          style={activeTab === 'findings'
            ? 'border-color: var(--vein-primary); color: var(--foreground);'
            : 'border-color: transparent; color: var(--muted-foreground);'}
        >
          Findings ({findings.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'requests'}
          onclick={() => switchTab('requests')}
          class="border-b-2 py-2 text-xs font-medium transition"
          style={activeTab === 'requests'
            ? 'border-color: var(--vein-primary); color: var(--foreground);'
            : 'border-color: transparent; color: var(--muted-foreground);'}
        >
          Requests{lastLoadedKey === scopeKey ? ` (${requests.length})` : ''}
        </button>
      </div>

      <button
        type="button"
        aria-label="Close drawer"
        onclick={onClose}
        class="flex h-6 w-6 items-center justify-center rounded transition hover:bg-[var(--accent)]"
        style="color: var(--muted-foreground);"
      >
        <X class="h-3.5 w-3.5" />
      </button>
    </div>

    <!-- Scrollable Virtualized Body -->
    <div
      bind:this={scrollEl}
      bind:clientHeight={viewportHeight}
      onscroll={handleScroll}
      class="min-h-0 flex-1 overflow-y-auto overscroll-contain text-xs"
    >
      {#if activeTab === 'requests'}
        {#if error !== null}
          <div class="flex flex-col items-center justify-center gap-3 p-6 text-center">
            <p class="text-xs" style="color: var(--vein-critical);">{error}</p>
            <button
              type="button"
              onclick={() => void fetchRequests(true)}
              class="inline-flex h-7 items-center gap-1.5 rounded-md px-3 text-xs font-medium text-white transition hover:opacity-90"
              style="background-color: var(--vein-primary);"
            >
              <RefreshCw class="h-3.5 w-3.5" />
              <span>Retry</span>
            </button>
          </div>
        {:else if loading && requests.length === 0}
          <div class="space-y-2 p-3.5">
            {#each [1, 2, 3, 4] as idx (idx)}
              <div
                class="h-11 animate-pulse rounded-md border"
                style="background-color: var(--background); border-color: var(--border);"
              ></div>
            {/each}
          </div>
        {:else if requests.length === 0}
          <div class="p-6 text-center text-xs" style="color: var(--muted-foreground);">
            Belum ada request pada scope ini.
          </div>
        {:else}
          <div
            class="divide-y"
            style="border-color: var(--border); padding-top: {visibleRange.topPad}px; padding-bottom: {visibleRange.bottomPad}px;"
          >
            {#each visibleRequests as r (r.id)}
              {@const sevColor = r.highest_severity ? severityMeta(r.highest_severity).color : 'var(--vein-ok)'}
              <button
                type="button"
                data-testid="request-row"
                onclick={() =>
                  nav.openTrace({
                    endpoint: r.endpoint || formatEndpoint(r.method, r.normalized_route),
                    method: r.method,
                    route: r.normalized_route,
                    captureId: r.capture_id,
                    requestId: r.id
                  })}
                class="flex h-14 w-full flex-col justify-center gap-0.5 px-3.5 text-left transition hover:bg-[var(--accent)]/40"
              >
                <div class="flex items-center justify-between gap-2">
                  <span class="flex min-w-0 items-center gap-1.5">
                    <span
                      class="code-font shrink-0 text-[11px] font-semibold uppercase"
                      style="color: {methodColor(r.method)};"
                    >
                      {r.method}
                    </span>
                    <span class="code-font truncate font-semibold">{r.normalized_route}</span>
                  </span>
                  <span class="flex shrink-0 items-center gap-1.5">
                    <span
                      class="code-font num-tabular text-[11px]"
                      style="color: {r.status >= 400 ? 'var(--vein-critical)' : 'var(--vein-ok)'};"
                    >
                      {r.status}
                    </span>
                    <span
                      class="h-2 w-2 rounded-full"
                      style="background-color: {sevColor};"
                      title={r.highest_severity ? severityMeta(r.highest_severity).label : 'Clean'}
                    ></span>
                  </span>
                </div>
                <div
                  class="code-font num-tabular text-[11px]"
                  style="color: var(--muted-foreground);"
                >
                  {r.duration_ms}ms · {r.query_count} SQL
                </div>
              </button>
            {/each}
          </div>

          {#if nextCursor !== null}
            <div class="border-t p-3 text-center" style="border-color: var(--border);">
              <button
                type="button"
                disabled={loadingMore}
                onclick={() => void fetchRequests(false)}
                class="inline-flex h-7 items-center justify-center rounded-md border px-3 text-xs font-medium transition hover:bg-[var(--accent)]"
                style="border-color: var(--border);"
              >
                {loadingMore ? 'Loading...' : 'Load more'}
              </button>
            </div>
          {/if}
        {/if}
      {:else if findings.length === 0}
        <div class="p-6 text-center text-xs" style="color: var(--muted-foreground);">
          Belum ada finding pada scope ini.
        </div>
      {:else}
        <div
          class="divide-y"
          style="border-color: var(--border); padding-top: {visibleRange.topPad}px; padding-bottom: {visibleRange.bottomPad}px;"
        >
          {#each visibleFindings as f (f.id)}
            {@const sev = severityMeta(f.class)}
            <button
              type="button"
              onclick={() =>
                nav.openTrace({
                  endpoint: findingEndpoint(f),
                  method: f.method,
                  route: f.route,
                  captureId: f.capture_id,
                  requestId: null
                })}
              class="flex h-14 w-full flex-col justify-center gap-0.5 px-3.5 text-left transition hover:bg-[var(--accent)]/40"
            >
              <div class="flex items-center gap-1.5">
                <span style="color: {sev.color};">
                  {#if f.class === 'critical'}
                    <AlertTriangle class="h-3 w-3 shrink-0" />
                  {:else if f.class === 'high'}
                    <AlertCircle class="h-3 w-3 shrink-0" />
                  {:else}
                    <Gauge class="h-3 w-3 shrink-0" />
                  {/if}
                </span>
                <span class="code-font truncate font-semibold">{f.rule_id}</span>
              </div>
              <div
                class="code-font num-tabular truncate text-[11px]"
                style="color: var(--muted-foreground);"
              >
                {findingEndpoint(f)} · {f.occurrences}x
              </div>
            </button>
          {/each}
        </div>
      {/if}
    </div>
  </aside>
{/if}
