<script lang="ts">
  import {
    AlertTriangle,
    ArrowLeftRight,
    ArrowRight,
    Pencil,
    Pin,
    RefreshCw,
    RotateCcw,
    Trash2,
    X
  } from 'lucide-svelte';
  import { tick } from 'svelte';
  import { ApiError, apiClient } from '../../api/client';
  import type { Capture, CaptureListItem, CompareOutput, RouteComparison } from '../../api/types';
  import { compareKpis, resolveComparePair, shouldWarnLowOverlap } from '../../domain/compare';
  import type { NavActions } from '../../state/nav';
  import CapturePickerMenu from './CapturePickerMenu.svelte';
  import DiffRow from './DiffRow.svelte';
  import { fmtNum, fmtSignedNum, fmtTime } from './format';

  interface Props {
    captures: CaptureListItem[];
    diffPair: { before: string; after: string } | null;
    nav: NavActions;
    onCapturesChanged: () => Promise<void>;
  }

  let { captures, diffPair, nav, onCapturesChanged }: Props = $props();

  type DiffFilter = 'all' | 'regressions' | 'open' | 'resolved' | 'untested';

  interface PendingDelete {
    id: string;
    label: string;
    timer: ReturnType<typeof setTimeout>;
  }

  let pendingDeletes = $state<PendingDelete[]>([]);
  let actionError = $state<string | null>(null);

  let editingId = $state<string | null>(null);
  let renameDraft = $state('');
  let renameError = $state<string | null>(null);
  let renameSubmitting = $state(false);
  let renameInputEl = $state<HTMLInputElement | null>(null);

  let pinningId = $state<string | null>(null);

  let beforeId = $state('');
  let afterId = $state('');
  let lastAppliedDiffPairKey = $state<string | null>(null);

  let diffData = $state<CompareOutput | null>(null);
  let diffLoading = $state(false);
  let diffError = $state<string | null>(null);
  let diffSeq = 0;

  let diffFilter = $state<DiffFilter>('all');
  let expandedRoutes = $state<Record<string, boolean>>({});

  const visibleCaptures = $derived.by(() => {
    const hidden = new Set(pendingDeletes.map((d) => d.id));
    return [...captures]
      .filter((c) => !hidden.has(c.id))
      .sort((a, b) => b.started_ts_ms - a.started_ts_ms);
  });

  $effect(() => {
    const ids = new Set(visibleCaptures.map((c) => c.id));
    const pairKey = diffPair ? `${diffPair.before}__${diffPair.after}` : null;

    if (
      diffPair &&
      pairKey !== lastAppliedDiffPairKey &&
      diffPair.before !== diffPair.after &&
      ids.has(diffPair.before) &&
      ids.has(diffPair.after)
    ) {
      beforeId = diffPair.before;
      afterId = diffPair.after;
      lastAppliedDiffPairKey = pairKey;
      return;
    }

    if (visibleCaptures.length < 2) {
      beforeId = visibleCaptures[0]?.id ?? '';
      afterId = '';
      return;
    }

    const validBefore = ids.has(beforeId);
    const validAfter = ids.has(afterId);
    if (!validBefore || !validAfter || beforeId === afterId) {
      beforeId = visibleCaptures[1].id;
      afterId = visibleCaptures[0].id;
    }
  });

  async function fetchCompare(bId: string, aId: string): Promise<void> {
    const seq = ++diffSeq;
    diffLoading = true;
    diffError = null;
    try {
      const res = await apiClient.compareCaptures(bId, aId);
      if (seq !== diffSeq) return;
      diffData = res;
    } catch (err: unknown) {
      if (seq !== diffSeq) return;
      diffData = null;
      diffError = err instanceof Error ? err.message : 'Gagal memuat perbandingan capture.';
    } finally {
      if (seq === diffSeq) {
        diffLoading = false;
      }
    }
  }

  $effect(() => {
    if (visibleCaptures.length >= 2 && beforeId && afterId && beforeId !== afterId) {
      void fetchCompare(beforeId, afterId);
    } else {
      diffData = null;
      diffError = null;
      diffLoading = false;
    }
  });

  $effect(() => {
    return () => {
      for (const item of pendingDeletes) {
        clearTimeout(item.timer);
      }
    };
  });

  function pickCapture(role: 'before' | 'after', chosenId: string): void {
    if (!beforeId || !afterId) return;
    const next = resolveComparePair(beforeId, afterId, role, chosenId);
    beforeId = next.before;
    afterId = next.after;
  }

  function swapPair(): void {
    if (!beforeId || !afterId) return;
    const prevBefore = beforeId;
    beforeId = afterId;
    afterId = prevBefore;
  }

  async function startRename(cap: Capture): Promise<void> {
    actionError = null;
    renameError = null;
    editingId = cap.id;
    renameDraft = cap.label;
    await tick();
    renameInputEl?.focus();
    renameInputEl?.select();
  }

  function cancelRename(): void {
    editingId = null;
    renameError = null;
  }

  async function commitRename(cap: Capture): Promise<void> {
    const trimmed = renameDraft.trim();
    if (trimmed.length < 1 || trimmed.length > 80) {
      renameError = 'Label harus 1–80 karakter.';
      return;
    }
    if (trimmed === cap.label) {
      editingId = null;
      renameError = null;
      return;
    }
    renameSubmitting = true;
    renameError = null;
    try {
      await apiClient.renameCapture(cap.id, trimmed);
      editingId = null;
      await onCapturesChanged();
    } catch (err: unknown) {
      renameError = err instanceof Error ? err.message : 'Gagal mengganti nama capture.';
    } finally {
      renameSubmitting = false;
    }
  }

  async function togglePin(cap: Capture): Promise<void> {
    actionError = null;
    pinningId = cap.id;
    try {
      await apiClient.pinCapture(cap.id, !cap.pinned);
      await onCapturesChanged();
    } catch (err: unknown) {
      actionError = err instanceof Error ? err.message : 'Gagal mengubah status pin.';
    } finally {
      pinningId = null;
    }
  }

  async function commitDelete(id: string): Promise<void> {
    pendingDeletes = pendingDeletes.filter((d) => d.id !== id);
    try {
      await apiClient.deleteCapture(id);
      await onCapturesChanged();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.code === 'conflict') {
        actionError = 'Unpin first: lepaskan pin sebelum menghapus capture ini.';
      } else {
        actionError = err instanceof Error ? err.message : 'Gagal menghapus capture.';
      }
    }
  }

  function requestDelete(cap: Capture): void {
    actionError = null;
    if (pendingDeletes.some((d) => d.id === cap.id)) return;

    if (cap.pinned) {
      void commitDelete(cap.id);
      return;
    }

    const timer = setTimeout(() => {
      void commitDelete(cap.id);
    }, 5000);
    pendingDeletes = [...pendingDeletes, { id: cap.id, label: cap.label, timer }];
  }

  function undoDelete(id: string): void {
    const found = pendingDeletes.find((d) => d.id === id);
    if (found) {
      clearTimeout(found.timer);
    }
    pendingDeletes = pendingDeletes.filter((d) => d.id !== id);
  }

  function toggleRow(endpoint: string): void {
    expandedRoutes = { ...expandedRoutes, [endpoint]: !expandedRoutes[endpoint] };
  }

  function openRouteTrace(row: RouteComparison): void {
    nav.openTrace({
      endpoint: row.endpoint,
      method: row.method,
      route: row.route,
      captureId: afterId || null,
      requestId: null
    });
  }

  const kpis = $derived(diffData ? compareKpis(diffData) : null);

  const routes = $derived(diffData?.routes ?? []);

  const bucketCounts = $derived.by(() => {
    const counts = { all: routes.length, regressions: 0, open: 0, resolved: 0, untested: 0 };
    for (const r of routes) {
      if (r.findings_new.length > 0) counts.regressions++;
      if (r.findings_open.length > 0) counts.open++;
      if (r.findings_resolved.length > 0) counts.resolved++;
      if (r.presence === 'before_only' || r.findings_untested.length > 0) counts.untested++;
    }
    return counts;
  });

  const shownRoutes = $derived.by(() => {
    if (diffFilter === 'regressions') {
      return routes.filter((r) => r.findings_new.length > 0);
    }
    if (diffFilter === 'open') {
      return routes.filter((r) => r.findings_open.length > 0);
    }
    if (diffFilter === 'resolved') {
      return routes.filter((r) => r.findings_resolved.length > 0);
    }
    if (diffFilter === 'untested') {
      return routes.filter((r) => r.presence === 'before_only' || r.findings_untested.length > 0);
    }
    return routes;
  });

  const maxSqlScale = $derived(
    routes.reduce(
      (max, r) => Math.max(max, r.before_avg_queries_per_req || 0, r.after_avg_queries_per_req || 0),
      1
    )
  );
</script>

<section
  data-testid="captures-view"
  aria-label="Captures and Diff"
  onwheel={(e) => e.stopPropagation()}
  class="h-full w-full px-2.5 sm:px-4 pb-4 flex flex-col overflow-y-auto lg:overflow-hidden selectable overscroll-contain"
>
  <div class="flex-1 lg:min-h-0 w-full max-w-[1400px] mx-auto flex flex-col pb-4 lg:pb-0">
    {#if visibleCaptures.length === 0}
      <div
        class="w-full max-w-lg m-auto bg-[var(--card)] border border-[var(--border)] rounded-[10px] p-5 shadow-md space-y-3"
      >
        <div class="space-y-1">
          <div class="text-[11px] uppercase tracking-wider text-[var(--muted-foreground)] font-medium">
            Captures &amp; Before/After Diff
          </div>
          <h2 class="text-sm font-semibold tracking-tight">Belum ada capture tersimpan</h2>
          <p class="text-xs text-[var(--muted-foreground)]">
            Rekam baseline capture terlebih dahulu menggunakan tombol Capture di top bar untuk
            membandingkan perbaikan SQL dan temuan.
          </p>
        </div>
      </div>
    {:else}
      <div
        class="grid grid-cols-1 lg:grid-cols-[260px_minmax(0,1fr)] xl:grid-cols-[296px_minmax(0,1fr)] gap-3 lg:flex-1 lg:min-h-0"
      >
        <!-- Left Rail: Saved Captures -->
        <aside
          data-testid="capture-rail"
          class="order-2 lg:order-1 bg-[var(--card)] border border-[var(--border)] rounded-[10px] shadow-sm flex flex-col lg:min-h-0 overflow-hidden overscroll-contain"
        >
          <div
            class="h-10 px-3.5 border-b border-[var(--border)] flex items-center justify-between shrink-0"
          >
            <div class="flex items-center gap-2">
              <span class="text-xs font-semibold">Saved Captures</span>
              <span class="px-1.5 py-0.5 rounded bg-[var(--accent)] text-[10px] font-medium num-tabular">
                {visibleCaptures.length}
              </span>
            </div>
          </div>

          {#if actionError}
            <div
              role="alert"
              class="px-3 py-2 border-b border-[var(--border)] bg-[#EF4444]/10 text-[#EF4444] text-[11px] flex items-center justify-between gap-2 shrink-0"
            >
              <span>{actionError}</span>
              <button
                type="button"
                aria-label="Tutup pesan error"
                onclick={() => (actionError = null)}
                class="p-0.5 rounded hover:bg-[#EF4444]/15 shrink-0"
              >
                <X class="w-3 h-3" aria-hidden="true" />
              </button>
            </div>
          {/if}

          <div class="lg:flex-1 lg:overflow-y-auto overscroll-contain divide-y divide-[var(--border)]">
            {#each visibleCaptures as cap (cap.id)}
              <div data-testid="capture-item" class="p-3 space-y-2">
                <div class="flex items-center justify-between gap-2">
                  {#if editingId === cap.id}
                    <div class="flex-1 min-w-0 space-y-1">
                      <input
                        bind:this={renameInputEl}
                        type="text"
                        bind:value={renameDraft}
                        disabled={renameSubmitting}
                        aria-label="Rename capture"
                        onkeydown={(e) => {
                          if (e.key === 'Enter') {
                            e.preventDefault();
                            void commitRename(cap);
                          } else if (e.key === 'Escape') {
                            e.preventDefault();
                            cancelRename();
                          }
                        }}
                        class="h-6 w-full px-2 text-xs rounded bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
                      />
                      {#if renameError}
                        <div class="text-[10px] text-[#EF4444]">{renameError}</div>
                      {/if}
                    </div>
                  {:else}
                    <span
                      role="button"
                      tabindex="0"
                      ondblclick={() => void startRename(cap)}
                      onkeydown={(e) => {
                        if (e.key === 'F2') {
                          e.preventDefault();
                          void startRename(cap);
                        }
                      }}
                      class="text-xs font-semibold cursor-text truncate"
                      title="Double-click untuk rename"
                    >
                      {cap.label}
                    </span>
                  {/if}

                  <div class="flex items-center gap-0.5 shrink-0">
                    <button
                      type="button"
                      aria-label={cap.pinned ? 'Unpin' : 'Pin'}
                      title={cap.pinned ? 'Unpin capture' : 'Pin capture'}
                      disabled={pinningId === cap.id}
                      onclick={() => void togglePin(cap)}
                      class="h-6 w-6 rounded inline-flex items-center justify-center transition {cap.pinned
                        ? 'text-[#F59E0B] hover:bg-[var(--accent)]'
                        : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)] hover:bg-[var(--accent)]'}"
                    >
                      <Pin class="w-3 h-3 shrink-0" aria-hidden="true" />
                    </button>
                    <button
                      type="button"
                      aria-label="Rename"
                      title="Rename capture"
                      onclick={() => void startRename(cap)}
                      class="h-6 w-6 rounded inline-flex items-center justify-center text-[var(--muted-foreground)] hover:text-[var(--foreground)] hover:bg-[var(--accent)] transition"
                    >
                      <Pencil class="w-3 h-3 shrink-0" aria-hidden="true" />
                    </button>
                    <button
                      type="button"
                      aria-label="Delete"
                      title="Delete capture"
                      onclick={() => requestDelete(cap)}
                      class="h-6 w-6 rounded inline-flex items-center justify-center text-[var(--muted-foreground)] hover:text-[#EF4444] hover:bg-[var(--accent)] transition"
                    >
                      <Trash2 class="w-3 h-3 shrink-0" aria-hidden="true" />
                    </button>
                  </div>
                </div>

                <div class="text-[11px] text-[var(--muted-foreground)] code-font num-tabular">
                  {fmtTime(cap.started_ts_ms)} &middot; {cap.status}
                  {#if cap.pinned}
                    <span> &middot; Pinned</span>
                  {/if}
                </div>

                <div class="text-[11px] text-[var(--muted-foreground)] code-font num-tabular">
                  {cap.request_count} reqs &middot; {cap.findings_count} findings
                </div>

                <div class="flex items-center justify-between gap-2 pt-0.5">
                  {#if cap.id === beforeId}
                    <span
                      class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-[var(--accent)] text-[11px] font-medium text-[var(--foreground)]"
                    >
                      <span class="w-1.5 h-1.5 rounded-full bg-[var(--muted-foreground)]"></span>
                      Baseline
                    </span>
                    {#if visibleCaptures.length >= 2}
                      <button
                        type="button"
                        onclick={() => pickCapture('after', cap.id)}
                        class="h-6 px-2 rounded hover:bg-[var(--accent)] text-[11px] text-[var(--muted-foreground)] hover:text-[var(--foreground)] transition"
                      >
                        Set compare
                      </button>
                    {/if}
                  {:else if cap.id === afterId}
                    <span
                      class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-[#EA4B3E]/15 text-[11px] font-medium text-[#EA4B3E]"
                    >
                      <span class="w-1.5 h-1.5 rounded-full bg-[#EA4B3E]"></span>
                      Compare
                    </span>
                    {#if visibleCaptures.length >= 2}
                      <button
                        type="button"
                        onclick={() => pickCapture('before', cap.id)}
                        class="h-6 px-2 rounded hover:bg-[var(--accent)] text-[11px] text-[var(--muted-foreground)] hover:text-[var(--foreground)] transition"
                      >
                        Set baseline
                      </button>
                    {/if}
                  {:else if visibleCaptures.length >= 2}
                    <button
                      type="button"
                      onclick={() => pickCapture('before', cap.id)}
                      class="h-6 px-2 rounded hover:bg-[var(--accent)] text-[11px] text-[var(--muted-foreground)] hover:text-[var(--foreground)] transition"
                    >
                      Set baseline
                    </button>
                    <button
                      type="button"
                      onclick={() => pickCapture('after', cap.id)}
                      class="h-6 px-2 rounded hover:bg-[var(--accent)] text-[11px] text-[var(--muted-foreground)] hover:text-[var(--foreground)] transition"
                    >
                      Set compare
                    </button>
                  {/if}
                </div>
              </div>
            {/each}
          </div>
        </aside>

        <!-- Right Stage: Diff Workspace -->
        <section
          class="order-1 lg:order-2 bg-[var(--card)] border border-[var(--border)] rounded-[10px] shadow-sm flex flex-col lg:min-h-0 overflow-hidden overscroll-contain"
        >
          {#if visibleCaptures.length < 2}
            <div class="p-8 m-auto text-center space-y-2">
              <div class="text-sm font-semibold">Butuh minimal 2 capture untuk diff</div>
              <p class="text-xs text-[var(--muted-foreground)] max-w-md">
                Saat ini baru tersedia 1 baseline capture. Rekam capture kedua setelah perbaikan
                untuk membandingkan temuan dan metrik SQL.
              </p>
            </div>
          {:else}
            <!-- Toolbar: Pickers, Swap, Filter pills -->
            <div
              class="px-3 sm:px-4 py-2.5 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2 shrink-0"
            >
              <div class="flex flex-wrap items-center gap-1.5">
                <CapturePickerMenu
                  testId="before-picker"
                  roleLabel="Baseline:"
                  captures={visibleCaptures}
                  selectedId={beforeId}
                  onSelect={(id) => pickCapture('before', id)}
                />
                <ArrowRight class="w-3.5 h-3.5 text-[var(--muted-foreground)] shrink-0" aria-hidden="true" />
                <CapturePickerMenu
                  testId="after-picker"
                  roleLabel="Compare:"
                  captures={visibleCaptures}
                  selectedId={afterId}
                  onSelect={(id) => pickCapture('after', id)}
                />
                <button
                  type="button"
                  aria-label="Swap"
                  title="Swap Before and After"
                  onclick={swapPair}
                  class="w-7 h-7 rounded-md hover:bg-[var(--accent)] text-[var(--muted-foreground)] hover:text-[var(--foreground)] flex items-center justify-center transition"
                >
                  <ArrowLeftRight class="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>

              <div
                class="flex flex-wrap items-center gap-1 bg-[var(--background)] p-0.5 rounded-md border border-[var(--border)]"
              >
                {#each [
                  { id: 'all', label: `All (${bucketCounts.all})` },
                  { id: 'regressions', label: `New (${bucketCounts.regressions})` },
                  { id: 'open', label: `Open (${bucketCounts.open})` },
                  { id: 'resolved', label: `Resolved (${bucketCounts.resolved})` },
                  { id: 'untested', label: `Not tested (${bucketCounts.untested})` }
                ] as fp (fp.id)}
                  <button
                    type="button"
                    onclick={() => (diffFilter = fp.id as DiffFilter)}
                    class="h-6 px-2 rounded text-[11px] font-medium transition {diffFilter === fp.id
                      ? 'bg-[var(--accent)] text-[var(--foreground)] font-semibold'
                      : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'}"
                  >
                    {fp.label}
                  </button>
                {/each}
              </div>
            </div>

            {#if diffError}
              <div class="p-6 m-auto text-center space-y-3">
                <div class="text-xs text-[#EF4444]">{diffError}</div>
                <button
                  type="button"
                  onclick={() => void fetchCompare(beforeId, afterId)}
                  class="h-7 px-3 rounded-md bg-[var(--accent)] hover:opacity-90 text-xs font-medium inline-flex items-center gap-1.5"
                >
                  <RefreshCw class="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Retry</span>
                </button>
              </div>
            {:else if diffLoading || !diffData || !kpis}
              <div
                class="grid grid-cols-2 md:grid-cols-5 gap-px bg-[var(--border)] border-b border-[var(--border)] shrink-0"
              >
                <div class="bg-[var(--card)] px-3.5 sm:px-4 py-2.5">
                  <div class="text-[11px] text-[var(--muted-foreground)]">Resolved</div>
                  <div class="text-sm font-semibold num-tabular mt-0.5">&ndash;</div>
                </div>
                <div class="bg-[var(--card)] px-3.5 sm:px-4 py-2.5">
                  <div class="text-[11px] text-[var(--muted-foreground)]">Regressions</div>
                  <div class="text-sm font-semibold num-tabular mt-0.5">&ndash;</div>
                </div>
                <div class="bg-[var(--card)] px-3.5 sm:px-4 py-2.5">
                  <div class="text-[11px] text-[var(--muted-foreground)]">Open</div>
                  <div class="text-sm font-semibold num-tabular mt-0.5">&ndash;</div>
                </div>
                <div class="bg-[var(--card)] px-3.5 sm:px-4 py-2.5">
                  <div class="text-[11px] text-[var(--muted-foreground)]">Not tested</div>
                  <div class="text-sm font-semibold num-tabular mt-0.5">&ndash;</div>
                </div>
                <div class="bg-[var(--card)] col-span-2 md:col-span-1 px-3.5 sm:px-4 py-2.5">
                  <div class="text-[11px] text-[var(--muted-foreground)]">Avg SQL &amp; p95 DB</div>
                  <div class="text-sm font-semibold num-tabular mt-0.5">&ndash;</div>
                </div>
              </div>
              <div class="p-6 text-xs text-[var(--muted-foreground)]">Memuat perbandingan capture...</div>
            {:else}
              {#if diffData.status !== 'ok' && diffData.message}
                <div
                  class="px-4 py-2.5 border-b border-[var(--border)] bg-[var(--background)]/65 flex items-center gap-2 text-xs text-[var(--muted-foreground)] shrink-0"
                >
                  <AlertTriangle class="w-4 h-4 text-[#F59E0B] shrink-0" aria-hidden="true" />
                  <span>{diffData.message}</span>
                </div>
              {/if}

              {#if shouldWarnLowOverlap(diffData)}
                <div
                  class="px-4 py-2.5 border-b border-[var(--border)] bg-[var(--background)]/65 flex items-center justify-between gap-3 shrink-0"
                >
                  <div class="flex items-center gap-2">
                    <AlertTriangle class="w-4 h-4 text-[#F59E0B] shrink-0" aria-hidden="true" />
                    <div>
                      <div class="text-xs font-semibold text-[#F59E0B]">
                        Capture ini merekam alur yang berbeda
                      </div>
                      <div class="text-[11px] text-[var(--muted-foreground)]">
                        Overlap endpoint hanya {Math.round(diffData.endpoint_overlap_ratio * 100)}%
                        ({diffData.only_in_before.length} hanya di Before, {diffData.only_in_after.length}
                        hanya di After).
                      </div>
                    </div>
                  </div>
                  <span class="code-font text-[11px] text-[#F59E0B] font-semibold shrink-0">
                    overlap {diffData.endpoint_overlap_ratio}
                  </span>
                </div>
              {/if}

              <!-- 5-Column KPI Strip -->
              <div
                class="grid grid-cols-2 md:grid-cols-5 gap-px bg-[var(--border)] border-b border-[var(--border)] shrink-0"
              >
                <div data-testid="kpi-resolved" class="bg-[var(--card)] px-3.5 sm:px-4 py-2.5">
                  <div class="text-[11px] text-[var(--muted-foreground)]">Resolved</div>
                  <div class="text-sm font-semibold text-[#10B981] num-tabular mt-0.5">
                    {kpis.resolved.findings}
                  </div>
                  <div class="text-[11px] text-[var(--muted-foreground)] num-tabular">
                    {kpis.resolved.routes} {kpis.resolved.routes === 1 ? 'route' : 'routes'}
                  </div>
                </div>

                <div data-testid="kpi-regressions" class="bg-[var(--card)] px-3.5 sm:px-4 py-2.5">
                  <div class="text-[11px] text-[var(--muted-foreground)]">Regressions</div>
                  <div
                    class="text-sm font-semibold num-tabular mt-0.5 {kpis.regressions.findings > 0
                      ? 'text-[#EF4444]'
                      : ''}"
                  >
                    {kpis.regressions.findings}
                  </div>
                  <div class="text-[11px] text-[var(--muted-foreground)] num-tabular">
                    {kpis.regressions.routes} {kpis.regressions.routes === 1 ? 'route' : 'routes'}
                  </div>
                </div>

                <div data-testid="kpi-open" class="bg-[var(--card)] px-3.5 sm:px-4 py-2.5">
                  <div class="text-[11px] text-[var(--muted-foreground)]">Open</div>
                  <div
                    class="text-sm font-semibold num-tabular mt-0.5 {kpis.open.findings > 0
                      ? 'text-[#F59E0B]'
                      : ''}"
                  >
                    {kpis.open.findings}
                  </div>
                  <div class="text-[11px] text-[var(--muted-foreground)] num-tabular">
                    {kpis.open.routes} {kpis.open.routes === 1 ? 'route' : 'routes'}
                  </div>
                </div>

                <div data-testid="kpi-untested" class="bg-[var(--card)] px-3.5 sm:px-4 py-2.5">
                  <div class="text-[11px] text-[var(--muted-foreground)]">Not tested</div>
                  <div class="text-sm font-semibold text-[var(--muted-foreground)] num-tabular mt-0.5">
                    {kpis.untested.findings}
                  </div>
                  <div class="text-[11px] text-[var(--muted-foreground)] num-tabular">
                    {kpis.untested.routes} {kpis.untested.routes === 1 ? 'route' : 'routes'}
                  </div>
                </div>

                <div
                  data-testid="kpi-p95"
                  class="bg-[var(--card)] col-span-2 md:col-span-1 px-3.5 sm:px-4 py-2.5"
                >
                  <div class="text-[11px] text-[var(--muted-foreground)]">Avg SQL &amp; p95 DB</div>
                  <div class="text-sm font-semibold num-tabular mt-0.5">
                    {fmtNum(kpis.avgSql.before)} &rarr; {fmtNum(kpis.avgSql.after)}
                    <span class="text-xs text-[var(--muted-foreground)]">({fmtSignedNum(kpis.avgSql.delta)})</span>
                  </div>
                  <div class="text-[11px] text-[var(--muted-foreground)] num-tabular">
                    p95 DB {fmtNum(kpis.p95Db.before)}ms &rarr; {fmtNum(kpis.p95Db.after)}ms
                  </div>
                </div>
              </div>

              <!-- Table Header -->
              <div
                class="hidden md:grid grid-cols-[minmax(0,1.25fr)_minmax(0,1.15fr)_minmax(0,1.2fr)] gap-3 px-4 py-2 border-b border-[var(--border)] text-[11px] font-medium text-[var(--muted-foreground)] shrink-0"
              >
                <span>1. Endpoint</span>
                <span>2. SQL &amp; DB Delta</span>
                <span class="text-right">3. Verdict &amp; Inspect</span>
              </div>

              <!-- Routes List -->
              <div class="lg:flex-1 lg:overflow-y-auto overscroll-contain divide-y divide-[var(--border)]">
                {#if shownRoutes.length === 0}
                  <div class="p-6 text-xs text-[var(--muted-foreground)]">
                    Tidak ada endpoint pada filter ini.
                  </div>
                {:else}
                  {#each shownRoutes as row (row.endpoint)}
                    <DiffRow
                      {row}
                      {maxSqlScale}
                      expanded={!!expandedRoutes[row.endpoint]}
                      onToggle={() => toggleRow(row.endpoint)}
                      onOpenTrace={openRouteTrace}
                    />
                  {/each}
                {/if}
              </div>
            {/if}
          {/if}
        </section>
      </div>
    {/if}
  </div>

  <!-- 5-second Undo Toast Stack -->
  {#if pendingDeletes.length > 0}
    <div
      class="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm"
      role="status"
      aria-live="polite"
    >
      {#each pendingDeletes as item (item.id)}
        <div
          class="px-3.5 py-2.5 rounded-[10px] bg-[var(--card)] border border-[var(--border)] shadow-lg flex items-center justify-between gap-3 text-xs"
        >
          <span class="truncate">
            Menghapus <strong class="font-semibold">{item.label}</strong>&hellip;
          </span>
          <button
            type="button"
            onclick={() => undoDelete(item.id)}
            class="h-6 px-2.5 rounded bg-[var(--accent)] hover:opacity-90 text-[var(--foreground)] font-semibold inline-flex items-center gap-1 shrink-0 transition"
          >
            <RotateCcw class="w-3 h-3" aria-hidden="true" />
            <span>Undo</span>
          </button>
        </div>
      {/each}
    </div>
  {/if}
</section>
