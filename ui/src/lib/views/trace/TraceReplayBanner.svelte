<script lang="ts">
  import { AlertCircle, AlertTriangle, ArrowRight, Gauge } from 'lucide-svelte';
  import type { EnrichedQueryEvent, Finding, UiRequestDetail } from '../../api/types';
  import { formatAttributionLabel } from '../../domain/attribution';
  import { severityMeta } from '../../domain/severity';
  import { UNPARSED_TABLE } from '../../graph/traceBuilder';
  import type { WaterfallTick } from '../../waterfall/model';

  interface Props {
    detail: UiRequestDetail;
    tick: WaterfallTick;
    query: EnrichedQueryEvent | null;
    repeatIndex: number;
    repeatTotal: number;
    stepIndex: number;
    totalSteps: number;
    playHop: 0 | 1 | 2;
    hasExpandedPattern: boolean;
    findings: Finding[];
  }

  let {
    detail,
    tick,
    query,
    repeatIndex,
    repeatTotal,
    stepIndex,
    totalSteps,
    playHop,
    hasExpandedPattern,
    findings
  }: Props = $props();

  const tableName = $derived(tick.tables[0] ?? UNPARSED_TABLE);
  const sqlText = $derived(query?.sql_normalized || tick.sqlNormalized || tick.fingerprint);
  const reqPct = $derived(
    detail.request.duration_ms > 0
      ? Math.min(100, Math.round((tick.durationMs / detail.request.duration_ms) * 100))
      : 0
  );
  const matchedFinding = $derived(
    findings.find((f) => f.sql_fingerprint !== '' && f.sql_fingerprint === tick.fingerprint) ?? null
  );
  const isFinalStep = $derived(stepIndex === totalSteps - 1);
  const txLabel = $derived(tick.tx === 'E' ? 'Tx Failed' : tick.tx === 'T' ? 'Tx Open' : 'Tx Idle');
  const txColor = $derived(
    tick.tx === 'E' ? '#EF4444' : tick.tx === 'T' ? '#F59E0B' : 'var(--muted-foreground)'
  );
  const findingColor = $derived(
    matchedFinding ? severityMeta(matchedFinding.class).color : 'var(--muted-foreground)'
  );
  const finalHopIndex = $derived(hasExpandedPattern ? 2 : 1);
</script>

<div data-testid="replay-banner" class="space-y-1.5 text-xs">
  <div class="flex flex-wrap items-center justify-between gap-2">
    <div class="flex min-w-0 flex-wrap items-center gap-1.5 text-[11px]">
      <span class="code-font font-semibold" style="color: var(--foreground);">
        {detail.request.method} {detail.request.normalized_route}
      </span>
      <ArrowRight class="h-3 w-3 shrink-0" style="color: {playHop === 0 ? '#EA4B3E' : 'var(--muted-foreground)'};" />
      <span
        class="code-font rounded px-1.5 py-0.5 font-medium"
        style:color={playHop >= 0 ? '#EA4B3E' : 'var(--muted-foreground)'}
        style:background-color={playHop === 0 ? 'rgba(234, 75, 62, 0.14)' : 'var(--accent)'}
      >
        {tableName}
      </span>
      {#if hasExpandedPattern}
        <ArrowRight class="h-3 w-3 shrink-0" style="color: {playHop === 1 ? '#EA4B3E' : 'var(--muted-foreground)'};" />
        <span
          class="code-font rounded px-1.5 py-0.5 font-medium"
          style:color={playHop >= 1 ? '#EA4B3E' : 'var(--muted-foreground)'}
          style:background-color={playHop === 1 ? 'rgba(234, 75, 62, 0.14)' : 'var(--accent)'}
        >
          SQL pattern
        </span>
      {/if}
      {#if matchedFinding || isFinalStep}
        <ArrowRight class="h-3 w-3 shrink-0" style="color: {playHop >= finalHopIndex ? '#EA4B3E' : 'var(--muted-foreground)'};" />
        <span
          class="code-font rounded px-1.5 py-0.5 font-medium"
          style:color={playHop >= finalHopIndex
            ? matchedFinding
              ? findingColor
              : '#10B981'
            : 'var(--muted-foreground)'}
          style:background-color={playHop >= finalHopIndex
            ? matchedFinding
              ? `color-mix(in srgb, ${findingColor} 14%, transparent)`
              : 'rgba(16, 185, 129, 0.14)'
            : 'var(--accent)'}
        >
          {#if matchedFinding && isFinalStep}
            {matchedFinding.rule_id} · HTTP {detail.request.status}
          {:else if matchedFinding}
            {matchedFinding.rule_id}
          {:else}
            HTTP {detail.request.status}
          {/if}
        </span>
      {/if}
    </div>

    <div class="flex flex-wrap items-center gap-1.5">
      <span
        class="code-font num-tabular rounded px-1.5 py-0.5 text-[10.5px] font-medium"
        style="background-color: var(--accent); color: var(--foreground);"
      >
        {tick.durationMs} ms ({reqPct}% req)
      </span>
      {#if repeatTotal > 1}
        <span
          class="code-font num-tabular rounded px-1.5 py-0.5 text-[10.5px] font-semibold"
          style="background-color: rgba(245, 158, 11, 0.14); color: #F59E0B;"
        >
          #{repeatIndex} dari {repeatTotal}x
        </span>
      {/if}
      {#if query && query.rows_affected !== null}
        <span
          class="code-font num-tabular rounded px-1.5 py-0.5 text-[10.5px]"
          style="background-color: var(--accent); color: var(--muted-foreground);"
        >
          {query.rows_affected} rows
        </span>
      {/if}
      <span
        class="code-font rounded px-1.5 py-0.5 text-[10.5px] font-medium"
        style="background-color: var(--accent);"
        style:color={txColor}
      >
        {txLabel}
      </span>
      {#if query}
        <span
          class="code-font rounded px-1.5 py-0.5 text-[10.5px]"
          style="background-color: var(--accent); color: var(--muted-foreground);"
        >
          {formatAttributionLabel(query.attribution)}
        </span>
      {/if}
    </div>
  </div>

  <div class="flex flex-wrap items-center justify-between gap-2">
    <code
      class="code-font line-clamp-2 min-w-0 flex-1 text-[11px] leading-snug"
      style="color: var(--foreground);"
      title={sqlText}
    >
      {sqlText}
    </code>

    {#if query?.error_message}
      <span class="code-font shrink-0 text-[10.5px] font-medium" style="color: #EF4444;">
        {query.error_message}
      </span>
    {:else if matchedFinding}
      <span
        class="inline-flex max-w-[380px] items-center gap-1 rounded border px-2 py-0.5 text-[10.5px]"
        style="border-color: color-mix(in srgb, {findingColor} 45%, transparent); color: var(--foreground);"
        title={matchedFinding.summary}
      >
        {#if matchedFinding.class === 'critical'}
          <AlertTriangle class="h-3 w-3 shrink-0" style="color: {findingColor};" />
        {:else if matchedFinding.class === 'high'}
          <AlertCircle class="h-3 w-3 shrink-0" style="color: {findingColor};" />
        {:else}
          <Gauge class="h-3 w-3 shrink-0" style="color: {findingColor};" />
        {/if}
        <span class="truncate">{matchedFinding.summary}</span>
      </span>
    {/if}
  </div>
</div>
