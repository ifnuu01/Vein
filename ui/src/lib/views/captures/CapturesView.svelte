<script lang="ts">
  import { ArrowLeftRight, ArrowRight, Info, RefreshCw, RotateCcw } from 'lucide-svelte';
  import { ApiError, apiClient } from '../../api/client';
  import type {
    Capture,
    CaptureListItem,
    CompareOutput,
    FeatureFlow,
    Finding,
    RequestListItem
  } from '../../api/types';
  import { resolveComparePair } from '../../domain/compare';
  import type { NavActions } from '../../state/nav';
  import CapturePickerMenu from './CapturePickerMenu.svelte';
  import CaptureRail from './CaptureRail.svelte';
  import CaptureSideColumn from './CaptureSideColumn.svelte';
  import { fmtNum, fmtSignedMs, fmtSignedNum } from './format';
  import { buildSideCompareModel, filterSideCards, type SideCompareFilter } from './sideCompare';

  interface Props {
    captures: CaptureListItem[];
    diffPair: { before: string; after: string } | null;
    nav: NavActions;
    onCapturesChanged: () => Promise<void>;
  }

  let { captures, diffPair, nav, onCapturesChanged }: Props = $props();

  interface PendingDelete {
    id: string;
    label: string;
    timer: ReturnType<typeof setTimeout>;
  }

  let pendingDeletes = $state<PendingDelete[]>([]);
  let actionError = $state<string | null>(null);
  let beforeId = $state('');
  let afterId = $state('');
  let lastAppliedDiffPairKey = $state<string | null>(null);

  let compareData = $state<CompareOutput | null>(null);
  let beforeRequests = $state<RequestListItem[]>([]);
  let afterRequests = $state<RequestListItem[]>([]);
  let beforeFindings = $state<Finding[]>([]);
  let afterFindings = $state<Finding[]>([]);
  let flows = $state<FeatureFlow[]>([]);
  let loading = $state(false);
  let loadError = $state<string | null>(null);
  let loadSeq = 0;

  let sideFilter = $state<SideCompareFilter>('all');
  let expandedKeys = $state<Record<string, boolean>>({});
  let hoveredEndpoint = $state<string | null>(null);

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
    if (!ids.has(beforeId) || !ids.has(afterId) || beforeId === afterId) {
      beforeId = visibleCaptures[1].id;
      afterId = visibleCaptures[0].id;
    }
  });

  async function fetchSideCompare(bId: string, aId: string): Promise<void> {
    const seq = ++loadSeq;
    loading = true;
    loadError = null;
    try {
      const [cmp, bPage, aPage, bFind, aFind, allFlows] = await Promise.all([
        apiClient.compareCaptures(bId, aId),
        apiClient.getRequests({ captureId: bId, limit: 200 }),
        apiClient.getRequests({ captureId: aId, limit: 200 }),
        apiClient.getFindings(bId),
        apiClient.getFindings(aId),
        apiClient.getFlows().catch(() => [] as FeatureFlow[])
      ]);
      if (seq !== loadSeq) return;
      compareData = cmp;
      beforeRequests = bPage.items;
      afterRequests = aPage.items;
      beforeFindings = bFind;
      afterFindings = aFind;
      flows = allFlows;
    } catch (err: unknown) {
      if (seq !== loadSeq) return;
      compareData = null;
      loadError = err instanceof Error ? err.message : 'Gagal memuat perbandingan capture.';
    } finally {
      if (seq === loadSeq) loading = false;
    }
  }

  $effect(() => {
    if (visibleCaptures.length >= 2 && beforeId && afterId && beforeId !== afterId) {
      void fetchSideCompare(beforeId, afterId);
    } else {
      compareData = null;
      beforeRequests = [];
      afterRequests = [];
      beforeFindings = [];
      afterFindings = [];
      loadError = null;
      loading = false;
    }
  });

  $effect(() => () => {
    for (const item of pendingDeletes) clearTimeout(item.timer);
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

  async function commitDelete(id: string): Promise<void> {
    pendingDeletes = pendingDeletes.filter((d) => d.id !== id);
    try {
      await apiClient.deleteCapture(id);
      await onCapturesChanged();
    } catch (err: unknown) {
      actionError =
        err instanceof ApiError && err.code === 'conflict'
          ? 'Unpin first: lepaskan pin sebelum menghapus capture ini.'
          : err instanceof Error
            ? err.message
            : 'Gagal menghapus capture.';
    }
  }

  function requestDelete(cap: Capture): void {
    actionError = null;
    if (pendingDeletes.some((d) => d.id === cap.id)) return;
    if (cap.pinned) {
      void commitDelete(cap.id);
      return;
    }
    const timer = setTimeout(() => void commitDelete(cap.id), 5000);
    pendingDeletes = [...pendingDeletes, { id: cap.id, label: cap.label, timer }];
  }

  function undoDelete(id: string): void {
    const found = pendingDeletes.find((d) => d.id === id);
    if (found) clearTimeout(found.timer);
    pendingDeletes = pendingDeletes.filter((d) => d.id !== id);
  }

  function toggleExpand(key: string): void {
    expandedKeys = { ...expandedKeys, [key]: !expandedKeys[key] };
  }

  const beforeCap = $derived(visibleCaptures.find((c) => c.id === beforeId) ?? null);
  const afterCap = $derived(visibleCaptures.find((c) => c.id === afterId) ?? null);
  const beforeFlowId = $derived(beforeId ? (flows.find((f) => f.capture_id === beforeId)?.id ?? null) : null);
  const afterFlowId = $derived(afterId ? (flows.find((f) => f.capture_id === afterId)?.id ?? null) : null);

  const model = $derived(
    buildSideCompareModel({ beforeRequests, afterRequests, beforeFindings, afterFindings, compareData })
  );
  const shownBefore = $derived(filterSideCards(model.beforeCards, sideFilter));
  const shownAfter = $derived(filterSideCards(model.afterCards, sideFilter));
  const deltaTone = (delta: number): string =>
    delta < 0 ? 'text-[#10B981]' : delta > 0 ? 'text-[#EF4444]' : 'text-[var(--muted-foreground)]';
</script>

<section
  data-testid="captures-view"
  aria-label="Captures and Diff"
  onwheel={(e) => e.stopPropagation()}
  class="h-full w-full px-2.5 sm:px-4 pb-4 flex flex-col overflow-y-auto lg:overflow-hidden selectable overscroll-contain"
>
  <div class="flex-1 lg:min-h-0 w-full max-w-[1440px] mx-auto flex flex-col pb-4 lg:pb-0">
    {#if visibleCaptures.length === 0}
      <div class="w-full max-w-lg m-auto bg-[var(--card)] border border-[var(--border)] rounded-[10px] p-5 shadow-md space-y-2">
        <div class="text-[11px] uppercase tracking-wider text-[var(--muted-foreground)] font-medium">
          Captures &amp; Workflow Compare
        </div>
        <h2 class="text-sm font-semibold tracking-tight">Belum ada capture tersimpan</h2>
        <p class="text-xs text-[var(--muted-foreground)]">
          Rekam capture terlebih dahulu menggunakan tombol Capture di top bar untuk membandingkan dua alur kerja.
        </p>
      </div>
    {:else}
      <div class="grid grid-cols-1 lg:grid-cols-[260px_minmax(0,1fr)] xl:grid-cols-[288px_minmax(0,1fr)] gap-3 lg:flex-1 lg:min-h-0">
        <CaptureRail
          captures={visibleCaptures}
          {beforeId}
          {afterId}
          {actionError}
          onPickCapture={pickCapture}
          onRequestDelete={requestDelete}
          {onCapturesChanged}
          onClearError={() => (actionError = null)}
        />

        <section class="order-1 lg:order-2 bg-[var(--card)] border border-[var(--border)] rounded-[10px] shadow-sm flex flex-col lg:min-h-0 overflow-hidden overscroll-contain">
          {#if visibleCaptures.length < 2}
            <div class="p-8 m-auto text-center space-y-2">
              <div class="text-sm font-semibold">Butuh minimal 2 capture untuk membandingkan</div>
              <p class="text-xs text-[var(--muted-foreground)] max-w-md">
                Saat ini baru tersedia 1 capture. Rekam capture kedua untuk melihat perbandingan side-by-side (ms, SQL, requests, dan findings).
              </p>
            </div>
          {:else}
            <div class="px-3 sm:px-4 py-2.5 border-b border-[var(--border)] flex flex-wrap items-center justify-between gap-2 shrink-0">
              <div class="flex flex-wrap items-center gap-1.5">
                <CapturePickerMenu testId="before-picker" roleLabel="Before:" captures={visibleCaptures} selectedId={beforeId} onSelect={(id) => pickCapture('before', id)} />
                <ArrowRight class="w-3.5 h-3.5 text-[var(--muted-foreground)] shrink-0" aria-hidden="true" />
                <CapturePickerMenu testId="after-picker" roleLabel="After:" captures={visibleCaptures} selectedId={afterId} onSelect={(id) => pickCapture('after', id)} />
                <button type="button" aria-label="Swap" title="Tukar Before dan After" onclick={swapPair} class="w-7 h-7 rounded-md hover:bg-[var(--accent)] text-[var(--muted-foreground)] hover:text-[var(--foreground)] flex items-center justify-center transition">
                  <ArrowLeftRight class="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>

              <div class="flex flex-wrap items-center gap-1 bg-[var(--background)] p-0.5 rounded-md border border-[var(--border)]">
                {#each [
                  { id: 'all', label: 'Semua' },
                  { id: 'shared', label: `Endpoint sama (${model.totals.endpoints.shared})` },
                  { id: 'changed_shape', label: `Dipangkas / Baru (${model.totals.endpoints.onlyBefore + model.totals.endpoints.onlyAfter})` },
                  { id: 'with_findings', label: 'Ada temuan' }
                ] as fp (fp.id)}
                  <button
                    type="button"
                    onclick={() => (sideFilter = fp.id as SideCompareFilter)}
                    class="h-6 px-2 rounded text-[11px] font-medium transition {sideFilter === fp.id
                      ? 'bg-[var(--accent)] text-[var(--foreground)] font-semibold'
                      : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'}"
                  >
                    {fp.label}
                  </button>
                {/each}
              </div>
            </div>

            {#if loadError}
              <div class="p-6 m-auto text-center space-y-3">
                <div class="text-xs text-[#EF4444]">{loadError}</div>
                <button type="button" onclick={() => void fetchSideCompare(beforeId, afterId)} class="h-7 px-3 rounded-md bg-[var(--accent)] hover:opacity-90 text-xs font-medium inline-flex items-center gap-1.5">
                  <RefreshCw class="w-3.5 h-3.5" aria-hidden="true" /><span>Retry</span>
                </button>
              </div>
            {:else if loading && beforeRequests.length === 0 && afterRequests.length === 0}
              <div class="p-6 text-xs text-[var(--muted-foreground)]">Memuat perbandingan capture side-by-side&hellip;</div>
            {:else}
              {#if model.totals.endpoints.onlyBefore > 0 || model.totals.endpoints.onlyAfter > 0}
                <div class="px-4 py-2 border-b border-[var(--border)] bg-[var(--background)]/65 flex items-center gap-2 text-[11px] text-[var(--muted-foreground)] shrink-0">
                  <Info class="w-3.5 h-3.5 text-[#3B82F6] shrink-0" aria-hidden="true" />
                  <span>
                    Bentuk alur berubah ({model.totals.endpoints.onlyBefore} endpoint dipangkas di Before, {model.totals.endpoints.onlyAfter} endpoint baru di After) &mdash; bandingkan total workflow &amp; trace tiap sisi secara langsung.
                  </span>
                </div>
              {/if}

              <div class="grid grid-cols-2 md:grid-cols-4 gap-px bg-[var(--border)] border-b border-[var(--border)] shrink-0">
                <div data-testid="kpi-requests" class="bg-[var(--card)] px-3.5 sm:px-4 py-2.5">
                  <div class="text-[11px] text-[var(--muted-foreground)]">Total Requests</div>
                  <div class="text-sm font-semibold num-tabular mt-0.5">
                    {model.totals.requests.before} &rarr; {model.totals.requests.after}
                    <span class="text-xs {deltaTone(model.totals.requests.delta)}">({fmtSignedNum(model.totals.requests.delta)})</span>
                  </div>
                  <div class="text-[11px] text-[var(--muted-foreground)] num-tabular">
                    {model.totals.endpoints.before} &rarr; {model.totals.endpoints.after} endpoints
                  </div>
                </div>

                <div data-testid="kpi-sql" class="bg-[var(--card)] px-3.5 sm:px-4 py-2.5">
                  <div class="text-[11px] text-[var(--muted-foreground)]">Total SQL</div>
                  <div class="text-sm font-semibold num-tabular mt-0.5">
                    {model.totals.totalSql.before} &rarr; {model.totals.totalSql.after}
                    <span class="text-xs {deltaTone(model.totals.totalSql.delta)}">({fmtSignedNum(model.totals.totalSql.delta)})</span>
                  </div>
                  <div class="text-[11px] text-[var(--muted-foreground)] num-tabular">
                    avg {fmtNum(model.totals.avgSqlPerReq.before)} &rarr; {fmtNum(model.totals.avgSqlPerReq.after)} / req
                  </div>
                </div>

                <div data-testid="kpi-db-ms" class="bg-[var(--card)] px-3.5 sm:px-4 py-2.5">
                  <div class="text-[11px] text-[var(--muted-foreground)]">Latensi (p95 DB &amp; Req)</div>
                  <div class="text-sm font-semibold num-tabular mt-0.5">
                    {fmtNum(model.totals.p95DbMs.before)}ms &rarr; {fmtNum(model.totals.p95DbMs.after)}ms
                    <span class="text-xs {deltaTone(model.totals.p95DbMs.delta)}">({fmtSignedMs(model.totals.p95DbMs.delta)})</span>
                  </div>
                  <div class="text-[11px] text-[var(--muted-foreground)] num-tabular">
                    total req {fmtNum(model.totals.totalReqMs.before)}ms &rarr; {fmtNum(model.totals.totalReqMs.after)}ms
                  </div>
                </div>

                <div data-testid="kpi-findings" class="bg-[var(--card)] px-3.5 sm:px-4 py-2.5">
                  <div class="text-[11px] text-[var(--muted-foreground)]">Total Findings</div>
                  <div class="text-sm font-semibold num-tabular mt-0.5">
                    {model.totals.findings.before} &rarr; {model.totals.findings.after}
                    <span class="text-xs {deltaTone(model.totals.findings.delta)}">({fmtSignedNum(model.totals.findings.delta)})</span>
                  </div>
                  <div class="text-[11px] text-[var(--muted-foreground)] num-tabular">
                    Crit {model.totals.findings.beforeByClass.critical}&rarr;{model.totals.findings.afterByClass.critical}
                    &middot; High {model.totals.findings.beforeByClass.high}&rarr;{model.totals.findings.afterByClass.high}
                    &middot; Perf {model.totals.findings.beforeByClass.performance}&rarr;{model.totals.findings.afterByClass.performance}
                  </div>
                </div>
              </div>

              <div class="grid grid-cols-1 xl:grid-cols-2 gap-3 p-3 lg:flex-1 lg:min-h-0 overflow-y-auto xl:overflow-hidden">
                <CaptureSideColumn
                  side="before"
                  captureId={beforeId}
                  captureLabel={beforeCap?.label ?? 'Before'}
                  requestCount={model.totals.requests.before}
                  totalSql={model.totals.totalSql.before}
                  p95DbMs={model.totals.p95DbMs.before}
                  findingsCount={model.totals.findings.before}
                  cards={shownBefore}
                  maxSql={model.maxSql}
                  maxMs={model.maxMs}
                  flowId={beforeFlowId}
                  {hoveredEndpoint}
                  {expandedKeys}
                  onHoverEndpoint={(ep) => (hoveredEndpoint = ep)}
                  onToggleExpand={toggleExpand}
                  onOpenTrace={(card) => nav.openTrace({ endpoint: card.endpoint, method: card.method, route: card.route, captureId: beforeId, requestId: card.firstRequestId })}
                  onOpenFlow={(flowId, captureId, label) => nav.openFlow({ flowId, captureId, title: label })}
                />

                <CaptureSideColumn
                  side="after"
                  captureId={afterId}
                  captureLabel={afterCap?.label ?? 'After'}
                  requestCount={model.totals.requests.after}
                  totalSql={model.totals.totalSql.after}
                  p95DbMs={model.totals.p95DbMs.after}
                  findingsCount={model.totals.findings.after}
                  cards={shownAfter}
                  maxSql={model.maxSql}
                  maxMs={model.maxMs}
                  flowId={afterFlowId}
                  {hoveredEndpoint}
                  {expandedKeys}
                  onHoverEndpoint={(ep) => (hoveredEndpoint = ep)}
                  onToggleExpand={toggleExpand}
                  onOpenTrace={(card) => nav.openTrace({ endpoint: card.endpoint, method: card.method, route: card.route, captureId: afterId, requestId: card.firstRequestId })}
                  onOpenFlow={(flowId, captureId, label) => nav.openFlow({ flowId, captureId, title: label })}
                />
              </div>
            {/if}
          {/if}
        </section>
      </div>
    {/if}
  </div>

  {#if pendingDeletes.length > 0}
    <div class="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm" role="status" aria-live="polite">
      {#each pendingDeletes as item (item.id)}
        <div class="px-3.5 py-2.5 rounded-[10px] bg-[var(--card)] border border-[var(--border)] shadow-lg flex items-center justify-between gap-3 text-xs">
          <span class="truncate">Menghapus <strong class="font-semibold">{item.label}</strong>&hellip;</span>
          <button type="button" onclick={() => undoDelete(item.id)} class="h-6 px-2.5 rounded bg-[var(--accent)] hover:opacity-90 text-[var(--foreground)] font-semibold inline-flex items-center gap-1 shrink-0 transition">
            <RotateCcw class="w-3 h-3" aria-hidden="true" /><span>Undo</span>
          </button>
        </div>
      {/each}
    </div>
  {/if}
</section>
