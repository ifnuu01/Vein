<script lang="ts">
  /**
   * Per-tab compare card for a flow tab: the flow's capture against its pair from
   * `resolveComparePair` (`domain/compare.ts`), numbers from `GET /api/compare` only.
   */
  import { GitCompare, RefreshCw } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import type { CaptureListItem, CompareOutput } from '../../api/types';
  import { compareKpis, resolveComparePair } from '../../domain/compare';
  import type { NavActions } from '../../state/nav';

  interface Props {
    captureId: string | null;
    captures: CaptureListItem[];
    nav: NavActions;
    /** Recording in progress (U10): Compare disabled. */
    disabled?: boolean;
  }

  let { captureId, captures, nav, disabled = false }: Props = $props();

  let loading = $state(false);
  let errorMsg = $state<string | null>(null);
  let compareOutput = $state<CompareOutput | null>(null);
  let fetchSeq = 0;

  const pair = $derived.by<{ before: CaptureListItem; after: CaptureListItem } | null>(() => {
    if (!captureId || captures.length < 2) return null;
    const sorted = [...captures].sort((a, b) => a.started_ts_ms - b.started_ts_ms);
    const current = sorted.find((c) => c.id === captureId) ?? null;
    if (!current) return null;

    const newest = sorted[sorted.length - 1];
    const prev = sorted[sorted.length - 2];
    if (!newest || !prev) return null;

    const resolved = resolveComparePair(
      prev.id,
      newest.id,
      current.id === newest.id ? 'after' : 'before',
      current.id
    );
    if (resolved.before === resolved.after) return null;

    const before = sorted.find((c) => c.id === resolved.before) ?? null;
    const after = sorted.find((c) => c.id === resolved.after) ?? null;
    if (!before || !after) return null;
    return { before, after };
  });

  async function loadCompare(beforeId: string, afterId: string): Promise<void> {
    const seq = ++fetchSeq;
    loading = true;
    errorMsg = null;
    try {
      const res = await apiClient.compareCaptures(beforeId, afterId);
      if (seq !== fetchSeq) return;
      compareOutput = res;
    } catch (err: unknown) {
      if (seq !== fetchSeq) return;
      errorMsg = err instanceof Error ? err.message : 'Gagal memuat perbandingan.';
      compareOutput = null;
    } finally {
      if (seq === fetchSeq) loading = false;
    }
  }

  $effect(() => {
    const currentPair = pair;
    if (!currentPair) {
      fetchSeq++;
      compareOutput = null;
      errorMsg = null;
      loading = false;
      return;
    }
    void loadCompare(currentPair.before.id, currentPair.after.id);
  });

  function disambiguateLabel(target: CaptureListItem, other: CaptureListItem): string {
    if (target.label !== other.label) return target.label;
    const d = new Date(target.started_ts_ms);
    const hh = String(d.getHours()).padStart(2, '0');
    const mm = String(d.getMinutes()).padStart(2, '0');
    const ss = String(d.getSeconds()).padStart(2, '0');
    return `${target.label} (${hh}:${mm}:${ss})`;
  }

  const kpis = $derived(compareOutput ? compareKpis(compareOutput) : null);
  const beforeTitle = $derived(pair ? disambiguateLabel(pair.before, pair.after) : '');
  const afterTitle = $derived(pair ? disambiguateLabel(pair.after, pair.before) : '');
  const findingsDelta = $derived(pair ? pair.after.findings_count - pair.before.findings_count : 0);

  function stopCanvasEvent(e: Event): void {
    e.stopPropagation();
  }
</script>

<div
  data-testid="flow-compare-card"
  role="region"
  aria-label="Compare flow"
  title={disabled ? 'Selesaikan rekaman dulu' : undefined}
  onwheel={stopCanvasEvent}
  onpointerdown={stopCanvasEvent}
  class="hud-overlay nowheel nopan overscroll-contain selectable flex flex-wrap items-center justify-between gap-3 rounded-[10px] border px-3 py-1.5 text-xs shadow-sm"
  class:opacity-50={disabled}
  style="background-color: var(--card); border-color: var(--border);"
>
  {#if !pair}
    <div class="flex items-center gap-2" style="color: var(--muted-foreground);">
      <GitCompare class="h-3.5 w-3.5 shrink-0" />
      <span>Belum ada capture pembanding</span>
    </div>
  {:else}
    <div class="flex min-w-0 items-center gap-2">
      <GitCompare class="h-3.5 w-3.5 shrink-0" style="color: var(--muted-foreground);" />
      <span class="truncate font-medium">
        {beforeTitle} → {afterTitle}
      </span>
    </div>

    {#if loading && !kpis}
      <div class="code-font num-tabular flex items-center gap-3 text-[11px]" style="color: var(--muted-foreground);">
        <span>Reqs – → –</span>
        <span>SQL – → –</span>
        <span>p95 DB – → –</span>
      </div>
    {:else if errorMsg}
      <div class="flex items-center gap-2 text-[11px]">
        <span style="color: var(--vein-critical);">{errorMsg}</span>
        <button
          type="button"
          {disabled}
          title={disabled ? 'Selesaikan rekaman dulu' : 'Coba lagi'}
          onclick={() => {
            if (pair) void loadCompare(pair.before.id, pair.after.id);
          }}
          class="inline-flex h-6 items-center gap-1 rounded border px-2 text-[11px] font-medium transition-colors hover:bg-[var(--accent)]"
          style="border-color: var(--border);"
        >
          <RefreshCw class="h-3 w-3" />
          <span>Coba Lagi</span>
        </button>
      </div>
    {:else if kpis}
      <div class="flex flex-wrap items-center gap-3 text-[11px]">
        <span class="code-font num-tabular" style="color: var(--muted-foreground);">
          Reqs {pair.before.request_count} → {pair.after.request_count}
        </span>
        <span class="code-font num-tabular" style="color: var(--muted-foreground);">
          SQL {kpis.avgSql.before} → {kpis.avgSql.after}
        </span>
        <span class="code-font num-tabular" style="color: var(--muted-foreground);">
          p95 DB {kpis.p95Db.before} ms → {kpis.p95Db.after} ms
        </span>
        <span
          class="code-font num-tabular font-medium"
          style:color={findingsDelta < 0
            ? 'var(--vein-ok)'
            : findingsDelta > 0
              ? 'var(--vein-critical)'
              : 'var(--muted-foreground)'}
        >
          Findings {pair.before.findings_count} → {pair.after.findings_count}
        </span>
      </div>
    {/if}

    <button
      type="button"
      {disabled}
      title={disabled ? 'Selesaikan rekaman dulu' : 'Buka perbandingan lengkap'}
      onclick={() => {
        if (!pair || disabled) return;
        nav.openDiff(pair.before.id, pair.after.id);
      }}
      class="h-6 rounded border px-2 text-[11px] font-medium transition-colors hover:bg-[var(--accent)]"
      style="background-color: var(--background); border-color: var(--border);"
    >
      Full diff
    </button>
  {/if}
</div>
