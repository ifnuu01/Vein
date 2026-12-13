<script lang="ts">
  import { Activity, AlertCircle, AlertTriangle, ChevronDown, ChevronRight, Gauge, Workflow } from 'lucide-svelte';
  import { methodColor, severityMeta } from '../../domain/severity';
  import { fmtNum, fmtSignedMs, fmtSignedNum } from './format';
  import type { SideEndpointCard } from './sideCompare';

  interface Props {
    side: 'before' | 'after';
    captureId: string;
    captureLabel: string;
    requestCount: number;
    totalSql: number;
    p95DbMs: number;
    findingsCount: number;
    cards: readonly SideEndpointCard[];
    maxSql: number;
    maxMs: number;
    flowId: string | null;
    hoveredEndpoint: string | null;
    expandedKeys: Readonly<Record<string, boolean>>;
    onHoverEndpoint: (endpoint: string | null) => void;
    onToggleExpand: (key: string) => void;
    onOpenTrace: (card: SideEndpointCard) => void;
    onOpenFlow: (flowId: string, captureId: string, label: string) => void;
  }

  let {
    side,
    captureId,
    captureLabel,
    requestCount,
    totalSql,
    p95DbMs,
    findingsCount,
    cards,
    maxSql,
    maxMs,
    flowId,
    hoveredEndpoint,
    expandedKeys,
    onHoverEndpoint,
    onToggleExpand,
    onOpenTrace,
    onOpenFlow
  }: Props = $props();

  const isBefore = $derived(side === 'before');

  function deltaBadgeColor(delta: number): string {
    if (delta < 0) return '#10B981';
    if (delta > 0) return '#EF4444';
    return 'var(--muted-foreground)';
  }
</script>

<div
  data-testid={isBefore ? 'before-column' : 'after-column'}
  class="flex flex-col rounded-[10px] border bg-[var(--background)]/45 lg:min-h-0 overflow-hidden"
  style="border-color: var(--border);"
>
  <header
    class="flex flex-wrap items-center justify-between gap-2 border-b px-3.5 py-2.5 shrink-0"
    style="background-color: var(--card); border-color: var(--border);"
  >
    <div class="min-w-0 space-y-0.5">
      <div class="flex items-center gap-2 min-w-0">
        <span
          class="inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 text-[10.5px] font-semibold"
          style={isBefore
            ? 'background-color: var(--accent); color: var(--foreground);'
            : 'background-color: rgba(234, 75, 62, 0.14); color: #EA4B3E;'}
        >
          <span
            class="h-1.5 w-1.5 rounded-full"
            style="background-color: {isBefore ? 'var(--muted-foreground)' : '#EA4B3E'};"
          ></span>
          {isBefore ? 'Before' : 'After'}
        </span>
        <span class="truncate text-xs font-semibold" title={captureLabel}>{captureLabel}</span>
      </div>
      <div class="code-font num-tabular text-[11px]" style="color: var(--muted-foreground);">
        {requestCount} reqs &middot; {totalSql} SQL &middot; p95 DB {fmtNum(p95DbMs)}ms &middot; {findingsCount} findings
      </div>
    </div>

    {#if flowId}
      <button
        type="button"
        onclick={() => onOpenFlow(flowId, captureId, captureLabel)}
        class="inline-flex h-6 items-center gap-1 rounded border px-2 text-[11px] font-medium transition-colors hover:bg-[var(--accent)]"
        style="background-color: var(--background); border-color: var(--border); color: var(--foreground);"
      >
        <Workflow class="h-3 w-3" style="color: var(--muted-foreground);" />
        <span>Buka Flow</span>
      </button>
    {/if}
  </header>

  <div class="flex-1 divide-y overflow-y-auto overscroll-contain" style="border-color: var(--border);">
    {#if cards.length === 0}
      <div class="p-6 text-center text-xs" style="color: var(--muted-foreground);">
        Tidak ada endpoint pada filter ini.
      </div>
    {:else}
      {#each cards as card (card.endpoint)}
        {@const key = `${side}:${card.endpoint}`}
        {@const isExp = !!expandedKeys[key]}
        {@const isMatchedHover = hoveredEndpoint === card.endpoint}
        {@const sqlPct = Math.min(100, Math.round((card.totalSql / Math.max(1, maxSql)) * 100))}
        {@const msPct = Math.min(100, Math.round((Math.max(card.avgDurationMs, card.p95DbMs) / Math.max(1, maxMs)) * 100))}
        <article
          data-testid="compare-endpoint-card"
          data-side={side}
          data-endpoint={card.endpoint}
          class="transition-colors"
          style={isMatchedHover
            ? 'background-color: rgba(234, 75, 62, 0.06); box-shadow: inset 2px 0 0 #EA4B3E;'
            : 'background-color: transparent;'}
          onmouseenter={() => onHoverEndpoint(card.endpoint)}
          onmouseleave={() => onHoverEndpoint(null)}
        >
          <div class="space-y-2 px-3.5 py-2.5">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <button
                type="button"
                onclick={() => onToggleExpand(key)}
                class="flex min-w-0 flex-1 items-center gap-1.5 text-left"
              >
                {#if isExp}
                  <ChevronDown class="h-3.5 w-3.5 shrink-0" style="color: var(--muted-foreground);" />
                {:else}
                  <ChevronRight class="h-3.5 w-3.5 shrink-0" style="color: var(--muted-foreground);" />
                {/if}
                <span
                  class="code-font shrink-0 rounded px-1 py-0.5 text-[10px] font-semibold uppercase"
                  style:color={methodColor(card.method)}
                  style:background-color="color-mix(in srgb, {methodColor(card.method)} 14%, transparent)"
                >
                  {card.method}
                </span>
                <span class="code-font truncate text-xs font-semibold" title={card.route}>
                  {card.route}
                </span>
                {#if card.requestCount > 1}
                  <span
                    class="code-font num-tabular shrink-0 rounded px-1 py-0.5 text-[10px]"
                    style="background-color: var(--accent); color: var(--muted-foreground);"
                  >
                    {card.requestCount}x
                  </span>
                {/if}
              </button>

              <div class="flex shrink-0 items-center gap-1.5">
                {#if card.presence === 'only_here'}
                  <span
                    class="rounded px-1.5 py-0.5 text-[10px] font-medium"
                    style={isBefore
                      ? 'background-color: var(--accent); color: var(--muted-foreground);'
                      : 'background-color: rgba(59, 130, 246, 0.14); color: #3B82F6;'}
                  >
                    {isBefore ? 'Tidak ada di After' : 'Baru di After'}
                  </span>
                {:else if !isBefore}
                  {#if card.deltaSql !== undefined && card.deltaSql !== 0}
                    <span
                      class="code-font num-tabular rounded px-1.5 py-0.5 text-[10px] font-semibold"
                      style:color={deltaBadgeColor(card.deltaSql)}
                      style="background-color: var(--accent);"
                    >
                      SQL {fmtSignedNum(card.deltaSql)}
                    </span>
                  {/if}
                  {#if card.deltaDurationMs !== undefined && card.deltaDurationMs !== 0}
                    <span
                      class="code-font num-tabular rounded px-1.5 py-0.5 text-[10px] font-semibold"
                      style:color={deltaBadgeColor(card.deltaDurationMs)}
                      style="background-color: var(--accent);"
                    >
                      {fmtSignedMs(card.deltaDurationMs)}
                    </span>
                  {/if}
                {/if}

                <button
                  type="button"
                  data-testid={isBefore ? 'trace-before-btn' : 'trace-after-btn'}
                  onclick={(e) => {
                    e.stopPropagation();
                    onOpenTrace(card);
                  }}
                  class="inline-flex h-6 items-center gap-1 rounded border px-2 text-[11px] font-medium transition-colors hover:bg-[var(--accent)]"
                  style="background-color: var(--card); border-color: var(--border); color: {isBefore ? 'var(--foreground)' : '#EA4B3E'};"
                >
                  <Activity class="h-3 w-3 shrink-0" />
                  <span>{isBefore ? 'Trace Before' : 'Trace After'}</span>
                </button>
              </div>
            </div>

            <div class="flex flex-wrap items-center justify-between gap-2 text-[11px]">
              <div class="code-font num-tabular flex flex-wrap items-center gap-2.5" style="color: var(--muted-foreground);">
                <span>
                  <strong style="color: var(--foreground);">{card.totalSql} SQL</strong>
                  {#if card.requestCount > 1}(avg {fmtNum(card.avgSql)}){/if}
                </span>
                <span>Req <strong style="color: var(--foreground);">{card.avgDurationMs} ms</strong></span>
                <span>DB p95 <strong style="color: var(--foreground);">{fmtNum(card.p95DbMs)} ms</strong></span>
                <span>HTTP {card.statuses.join(',')}</span>
              </div>

              {#if card.findings.length > 0}
                <div class="flex flex-wrap items-center gap-1">
                  {#each card.findings as f (f.id)}
                    {@const meta = severityMeta(f.class)}
                    <span
                      class="inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium"
                      style:color={meta.color}
                      style:border-color="color-mix(in srgb, {meta.color} 45%, transparent)"
                      title={f.summary}
                    >
                      {#if f.class === 'critical'}
                        <AlertTriangle class="h-2.5 w-2.5 shrink-0" />
                      {:else if f.class === 'high'}
                        <AlertCircle class="h-2.5 w-2.5 shrink-0" />
                      {:else}
                        <Gauge class="h-2.5 w-2.5 shrink-0" />
                      {/if}
                      <span class="code-font">{f.rule_id}</span>
                    </span>
                  {/each}
                </div>
              {/if}
            </div>

            <div class="grid grid-cols-2 gap-2">
              <div class="h-1 overflow-hidden rounded-full" style="background-color: var(--accent);" title="Skala SQL">
                <div class="h-full rounded-full" style:width="{sqlPct}%" style="background-color: #3B82F6;"></div>
              </div>
              <div class="h-1 overflow-hidden rounded-full" style="background-color: var(--accent);" title="Skala Latensi ms">
                <div
                  class="h-full rounded-full"
                  style:width="{msPct}%"
                  style="background-color: {card.highestSeverity === 'critical' ? '#EF4444' : card.highestSeverity === 'high' ? '#F59E0B' : '#EA4B3E'};"
                ></div>
              </div>
            </div>
          </div>

          {#if isExp}
            <div
              data-testid="compare-card-detail"
              class="space-y-1.5 border-t px-4 py-2.5 text-[11px]"
              style="background-color: var(--card); border-color: var(--border);"
            >
              {#if card.findings.length === 0}
                <p style="color: var(--muted-foreground);">Tidak ada finding pada endpoint ini.</p>
              {:else}
                {#each card.findings as f (f.id)}
                  {@const meta = severityMeta(f.class)}
                  <div class="space-y-0.5 rounded border p-2" style="background-color: var(--background); border-color: var(--border);">
                    <div class="flex items-center justify-between gap-2">
                      <span class="code-font font-semibold" style:color={meta.color}>
                        {meta.label} · {f.rule_id}
                      </span>
                      <span class="code-font num-tabular" style="color: var(--muted-foreground);">{f.occurrences}x</span>
                    </div>
                    <div style="color: var(--foreground);">{f.summary}</div>
                    {#if f.fix_direction}
                      <div style="color: #10B981;">{f.fix_direction}</div>
                    {/if}
                  </div>
                {/each}
              {/if}
            </div>
          {/if}
        </article>
      {/each}
    {/if}
  </div>
</div>
