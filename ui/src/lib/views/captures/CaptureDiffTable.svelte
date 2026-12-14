<script lang="ts">
  import {
    Activity,
    AlertCircle,
    AlertTriangle,
    CheckCircle2,
    ChevronDown,
    ChevronRight,
    Gauge,
    Workflow
  } from 'lucide-svelte';
  import { methodColor, severityMeta } from '../../domain/severity';
  import { fmtNum, fmtSignedMs, fmtSignedNum } from './format';
  import type { AlignedDiffRow, SideCompareTotals, SideEndpointCard } from './sideCompare';

  interface Props {
    rows: readonly AlignedDiffRow[];
    beforeId: string;
    afterId: string;
    beforeLabel: string;
    afterLabel: string;
    totals: SideCompareTotals;
    beforeFlowId: string | null;
    afterFlowId: string | null;
    showSectionDividers: boolean;
    expandedKeys: Readonly<Record<string, boolean>>;
    onToggleExpand: (key: string) => void;
    onOpenTrace: (captureId: string, card: SideEndpointCard) => void;
    onOpenFlow: (flowId: string, captureId: string, label: string) => void;
  }

  let {
    rows,
    beforeId,
    afterId,
    beforeLabel,
    afterLabel,
    totals,
    beforeFlowId,
    afterFlowId,
    showSectionDividers,
    expandedKeys,
    onToggleExpand,
    onOpenTrace,
    onOpenFlow
  }: Props = $props();

  const sharedRows = $derived(rows.filter((r) => r.presence === 'shared'));
  const onlyBeforeRows = $derived(rows.filter((r) => r.presence === 'only_before'));
  const onlyAfterRows = $derived(rows.filter((r) => r.presence === 'only_after'));

  const sections = $derived.by(() => {
    if (!showSectionDividers) {
      return [{ id: 'all', title: null, items: rows }];
    }
    const list: { id: string; title: string | null; items: readonly AlignedDiffRow[] }[] = [];
    if (sharedRows.length > 0) {
      list.push({ id: 'shared', title: `Endpoint sama (${sharedRows.length})`, items: sharedRows });
    }
    if (onlyBeforeRows.length > 0) {
      list.push({ id: 'only_before', title: `Dipangkas di After (${onlyBeforeRows.length})`, items: onlyBeforeRows });
    }
    if (onlyAfterRows.length > 0) {
      list.push({ id: 'only_after', title: `Baru di After (${onlyAfterRows.length})`, items: onlyAfterRows });
    }
    return list;
  });

  function deltaColor(delta: number): string {
    if (delta < 0) return '#10B981';
    if (delta > 0) return '#EF4444';
    return 'var(--muted-foreground)';
  }

  function rowFindingsCount(row: AlignedDiffRow): number {
    return (row.before?.findings.length ?? 0) + (row.after?.findings.length ?? 0);
  }
</script>

<div class="flex flex-1 min-h-0 flex-col p-3 overflow-hidden">
  <div
    data-testid="compare-diff-table"
    class="flex flex-1 min-h-0 flex-col rounded-[10px] border overflow-hidden"
    style="border-color: var(--border); background-color: var(--background);"
  >
    <!-- Compact Paired Capture Summary Strip -->
    <div
      class="flex flex-wrap items-center justify-between gap-2 border-b px-3.5 py-2 shrink-0 text-[11px]"
      style="background-color: var(--card); border-color: var(--border);"
    >
      <div class="flex flex-wrap items-center gap-3 min-w-0">
        <span class="inline-flex items-center gap-1.5 min-w-0">
          <span class="rounded px-1.5 py-0.5 text-[10px] font-semibold bg-[var(--accent)] text-[var(--foreground)]">Before</span>
          <span class="font-semibold truncate max-w-[160px]" title={beforeLabel}>{beforeLabel}</span>
          <span class="code-font num-tabular text-[var(--muted-foreground)]">
            {totals.requests.before} req · {totals.totalSql.before} SQL · {totals.findings.before} findings
          </span>
          {#if beforeFlowId}
            <button
              type="button"
              onclick={() => onOpenFlow(beforeFlowId, beforeId, beforeLabel)}
              class="inline-flex h-5 items-center gap-1 rounded border px-1.5 text-[10.5px] font-medium hover:bg-[var(--accent)] transition"
              style="border-color: var(--border); color: var(--foreground);"
            >
              <Workflow class="h-2.5 w-2.5" style="color: var(--muted-foreground);" />
              <span>Flow</span>
            </button>
          {/if}
        </span>

        <span class="text-[var(--muted-foreground)]">&rarr;</span>

        <span class="inline-flex items-center gap-1.5 min-w-0">
          <span
            class="rounded px-1.5 py-0.5 text-[10px] font-semibold"
            style="background-color: rgba(234, 75, 62, 0.14); color: #EA4B3E;"
          >
            After
          </span>
          <span class="font-semibold truncate max-w-[160px]" title={afterLabel}>{afterLabel}</span>
          <span class="code-font num-tabular text-[var(--muted-foreground)]">
            {totals.requests.after} req · {totals.totalSql.after} SQL · {totals.findings.after} findings
          </span>
          {#if afterFlowId}
            <button
              type="button"
              onclick={() => onOpenFlow(afterFlowId, afterId, afterLabel)}
              class="inline-flex h-5 items-center gap-1 rounded border px-1.5 text-[10.5px] font-medium hover:bg-[var(--accent)] transition"
              style="border-color: var(--border); color: var(--foreground);"
            >
              <Workflow class="h-2.5 w-2.5" style="color: var(--muted-foreground);" />
              <span>Flow</span>
            </button>
          {/if}
        </span>
      </div>
    </div>

    <!-- Column Header -->
    <div
      class="hidden md:grid grid-cols-[minmax(240px,1.5fr)_minmax(190px,1fr)_minmax(150px,0.8fr)_minmax(190px,1fr)] gap-3 border-b px-3.5 py-2 text-[10.5px] font-semibold uppercase tracking-wide shrink-0"
      style="background-color: color-mix(in srgb, var(--card) 75%, var(--background)); border-color: var(--border); color: var(--muted-foreground);"
    >
      <div>Endpoint</div>
      <div>Before</div>
      <div>Delta</div>
      <div>After</div>
    </div>

    <!-- Aligned Rows -->
    <div class="flex-1 overflow-y-auto overscroll-contain divide-y" style="border-color: var(--border);">
      {#if rows.length === 0}
        <div class="p-8 text-center text-xs" style="color: var(--muted-foreground);">
          Tidak ada endpoint pada filter ini.
        </div>
      {:else}
        {#each sections as sec (sec.id)}
          {#if sec.title}
            <div
              class="px-3.5 py-1.5 text-[10.5px] font-semibold uppercase tracking-wide"
              style="background-color: color-mix(in srgb, var(--card) 60%, var(--background)); color: var(--muted-foreground);"
            >
              {sec.title}
            </div>
          {/if}

          {#each sec.items as row (row.endpoint)}
            {@const isExp = !!expandedKeys[row.endpoint]}
            {@const fCount = rowFindingsCount(row)}
            {@const bFindings = row.before?.findings ?? []}
            {@const aFindings = row.after?.findings ?? []}
            <div
              data-testid="compare-diff-row"
              data-endpoint={row.endpoint}
              data-presence={row.presence}
              class="transition-colors hover:bg-[var(--accent)]/25"
            >
              <div
                role="button"
                tabindex={0}
                aria-expanded={isExp}
                onclick={() => onToggleExpand(row.endpoint)}
                onkeydown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onToggleExpand(row.endpoint);
                  }
                }}
                class="grid grid-cols-1 md:grid-cols-[minmax(240px,1.5fr)_minmax(190px,1fr)_minmax(150px,0.8fr)_minmax(190px,1fr)] items-center gap-2 md:gap-3 px-3.5 py-2 cursor-pointer"
              >
                <!-- Endpoint Cell -->
                <div class="flex items-center gap-1.5 min-w-0">
                  {#if isExp}
                    <ChevronDown class="h-3.5 w-3.5 shrink-0" style="color: var(--muted-foreground);" />
                  {:else}
                    <ChevronRight class="h-3.5 w-3.5 shrink-0" style="color: var(--muted-foreground);" />
                  {/if}
                  <span
                    class="code-font shrink-0 rounded px-1 py-0.5 text-[10px] font-semibold uppercase"
                    style:color={methodColor(row.method)}
                    style:background-color="color-mix(in srgb, {methodColor(row.method)} 14%, transparent)"
                  >
                    {row.method}
                  </span>
                  <span class="code-font truncate text-xs font-semibold" title={row.route}>
                    {row.route}
                  </span>
                  {#if row.presence === 'only_before'}
                    <span class="rounded px-1.5 py-0.5 text-[10px] font-medium shrink-0 bg-[var(--accent)] text-[var(--muted-foreground)]">
                      Tidak ada di After
                    </span>
                  {:else if row.presence === 'only_after'}
                    <span
                      class="rounded px-1.5 py-0.5 text-[10px] font-medium shrink-0"
                      style="background-color: rgba(59, 130, 246, 0.14); color: #3B82F6;"
                    >
                      Baru di After
                    </span>
                  {/if}
                  {#if bFindings.length > 0 || aFindings.length > 0}
                    <span
                      class="code-font num-tabular shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold"
                      style={aFindings.length === 0 && bFindings.length > 0
                        ? 'background-color: rgba(16, 185, 129, 0.14); color: #10B981;'
                        : 'background-color: rgba(239, 68, 68, 0.14); color: #EF4444;'}
                      title={fCount > 0 ? `${bFindings.length} Before → ${aFindings.length} After` : 'Clean'}
                    >
                      {bFindings.length}&rarr;{aFindings.length}
                    </span>
                  {:else}
                    <CheckCircle2 class="h-3.5 w-3.5 shrink-0 text-[#10B981]" aria-label="Clean" />
                  {/if}
                </div>

                <!-- Before Cell -->
                <div data-testid="before-cell" class="flex items-center justify-between gap-2 text-[11px] min-w-0">
                  {#if row.before}
                    <div class="code-font num-tabular truncate" style="color: var(--muted-foreground);">
                      <strong style="color: var(--foreground);">{row.before.totalSql} SQL</strong>
                      &middot; {row.before.avgDurationMs}ms
                      <span class="opacity-75">(DB {fmtNum(row.before.p95DbMs)}ms)</span>
                    </div>
                    <button
                      type="button"
                      data-testid="trace-before-btn"
                      onclick={(e) => {
                        e.stopPropagation();
                        if (row.before) onOpenTrace(beforeId, row.before);
                      }}
                      class="inline-flex h-6 shrink-0 items-center gap-1 rounded border px-1.5 text-[10.5px] font-medium transition-colors hover:bg-[var(--accent)]"
                      style="background-color: var(--card); border-color: var(--border); color: var(--foreground);"
                    >
                      <Activity class="h-2.5 w-2.5 shrink-0" />
                      <span>Trace</span>
                    </button>
                  {:else}
                    <span class="text-[var(--muted-foreground)] opacity-50">&mdash;</span>
                  {/if}
                </div>

                <!-- Delta Cell -->
                <div data-testid="delta-cell" class="flex flex-wrap items-center gap-1 text-[10.5px]">
                  {#if row.presence === 'shared'}
                    {#if row.deltaSql !== null && row.deltaSql !== 0}
                      <span
                        class="code-font num-tabular rounded px-1.5 py-0.5 font-semibold bg-[var(--accent)]"
                        style:color={deltaColor(row.deltaSql)}
                      >
                        SQL {fmtSignedNum(row.deltaSql)}
                      </span>
                    {/if}
                    {#if row.deltaDurationMs !== null && row.deltaDurationMs !== 0}
                      <span
                        class="code-font num-tabular rounded px-1.5 py-0.5 font-semibold bg-[var(--accent)]"
                        style:color={deltaColor(row.deltaDurationMs)}
                      >
                        {fmtSignedMs(row.deltaDurationMs)}
                      </span>
                    {/if}
                    {#if row.deltaFindings !== null && row.deltaFindings !== 0}
                      <span
                        class="code-font num-tabular rounded px-1.5 py-0.5 font-semibold bg-[var(--accent)]"
                        style:color={deltaColor(row.deltaFindings)}
                      >
                        {fmtSignedNum(row.deltaFindings)} issue
                      </span>
                    {/if}
                    {#if (row.deltaSql ?? 0) === 0 && (row.deltaDurationMs ?? 0) === 0 && (row.deltaFindings ?? 0) === 0}
                      <span class="code-font num-tabular text-[var(--muted-foreground)]">= sama</span>
                    {/if}
                  {:else}
                    <span class="text-[var(--muted-foreground)] opacity-50">&mdash;</span>
                  {/if}
                </div>

                <!-- After Cell -->
                <div data-testid="after-cell" class="flex items-center justify-between gap-2 text-[11px] min-w-0">
                  {#if row.after}
                    <div class="code-font num-tabular truncate" style="color: var(--muted-foreground);">
                      <strong style="color: var(--foreground);">{row.after.totalSql} SQL</strong>
                      &middot; {row.after.avgDurationMs}ms
                      <span class="opacity-75">(DB {fmtNum(row.after.p95DbMs)}ms)</span>
                    </div>
                    <button
                      type="button"
                      data-testid="trace-after-btn"
                      onclick={(e) => {
                        e.stopPropagation();
                        if (row.after) onOpenTrace(afterId, row.after);
                      }}
                      class="inline-flex h-6 shrink-0 items-center gap-1 rounded border px-1.5 text-[10.5px] font-medium transition-colors hover:bg-[var(--accent)]"
                      style="background-color: var(--card); border-color: var(--border); color: #EA4B3E;"
                    >
                      <Activity class="h-2.5 w-2.5 shrink-0" />
                      <span>Trace</span>
                    </button>
                  {:else}
                    <span class="text-[var(--muted-foreground)] opacity-50">&mdash;</span>
                  {/if}
                </div>
              </div>

              {#if isExp}
                <div
                  data-testid="compare-card-detail"
                  class="grid grid-cols-1 md:grid-cols-2 gap-3 border-t px-4 py-2.5 text-[11px]"
                  style="background-color: var(--card); border-color: var(--border);"
                >
                  <div class="space-y-1">
                    <div class="font-semibold text-[10.5px] uppercase" style="color: var(--muted-foreground);">
                      Before ({bFindings.length} findings)
                    </div>
                    {#if bFindings.length === 0}
                      <p style="color: var(--muted-foreground);">Tidak ada finding di Before.</p>
                    {:else}
                      {#each bFindings as f (f.id)}
                        {@const meta = severityMeta(f.class)}
                        <div class="flex items-start gap-1.5">
                          <span class="mt-0.5 shrink-0" style:color={meta.color}>
                            {#if f.class === 'critical'}
                              <AlertTriangle class="h-3 w-3" />
                            {:else if f.class === 'high'}
                              <AlertCircle class="h-3 w-3" />
                            {:else}
                              <Gauge class="h-3 w-3" />
                            {/if}
                          </span>
                          <span class="code-font font-semibold" style:color={meta.color}>{f.rule_id}</span>
                          <span class="text-[var(--muted-foreground)]">{f.summary}</span>
                        </div>
                      {/each}
                    {/if}
                  </div>

                  <div class="space-y-1">
                    <div class="font-semibold text-[10.5px] uppercase" style="color: var(--muted-foreground);">
                      After ({aFindings.length} findings)
                    </div>
                    {#if aFindings.length === 0}
                      <p style="color: #10B981;">Bersih (0 findings).</p>
                    {:else}
                      {#each aFindings as f (f.id)}
                        {@const meta = severityMeta(f.class)}
                        <div class="flex items-start gap-1.5">
                          <span class="mt-0.5 shrink-0" style:color={meta.color}>
                            {#if f.class === 'critical'}
                              <AlertTriangle class="h-3 w-3" />
                            {:else if f.class === 'high'}
                              <AlertCircle class="h-3 w-3" />
                            {:else}
                              <Gauge class="h-3 w-3" />
                            {/if}
                          </span>
                          <span class="code-font font-semibold" style:color={meta.color}>{f.rule_id}</span>
                          <span class="text-[var(--muted-foreground)]">{f.summary}</span>
                        </div>
                      {/each}
                    {/if}
                  </div>
                </div>
              {/if}
            </div>
          {/each}
        {/each}
      {/if}
    </div>
  </div>
</div>
