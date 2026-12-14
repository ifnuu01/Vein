<script lang="ts">
  import { AlertCircle, AlertTriangle, ArrowRight, Gauge, Network } from 'lucide-svelte';
  import type { EnrichedQueryEvent, FeOrigin, Finding, UiRequestDetail } from '../../api/types';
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
    playHop: 0 | 1 | 2 | 3;
    hasExpandedPattern: boolean;
    findings: Finding[];
    feOrigins?: FeOrigin[];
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
    findings,
    feOrigins = []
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
  const findingColor = $derived(
    matchedFinding ? severityMeta(matchedFinding.class).color : 'var(--muted-foreground)'
  );
  const primaryOrigin = $derived(feOrigins[0] ?? null);
  const hasFeIntro = $derived(stepIndex === 0 && feOrigins.length > 0);
  const feShift = $derived(hasFeIntro ? 1 : 0);
  const dbHop = $derived(feShift);
  const finalHopIndex = $derived(hasExpandedPattern ? feShift + 2 : feShift + 1);
</script>

<div data-testid="replay-banner" class="space-y-1 text-xs">
  <div class="flex items-center justify-between gap-3">
    <div class="flex min-w-0 items-center gap-1.5 text-[11px]">
      {#if primaryOrigin}
        <span
          data-testid="trace-replay-fe-origin"
          class="code-font inline-flex max-w-[220px] shrink items-center gap-1 truncate rounded px-1.5 py-0.5 font-medium"
          style:color="#60A5FA"
          style:background-color={hasFeIntro && playHop === 0
            ? 'rgba(96, 165, 250, 0.22)'
            : 'rgba(96, 165, 250, 0.1)'}
          title="{primaryOrigin.page} · {primaryOrigin.action} · {primaryOrigin.element}"
        >
          <Network class="h-3 w-3 shrink-0" />
          <span class="truncate">{primaryOrigin.action} · {primaryOrigin.component || primaryOrigin.element}</span>
        </span>
        <ArrowRight class="h-3 w-3 shrink-0" style="color: {hasFeIntro && playHop === 0 ? '#60A5FA' : 'var(--muted-foreground)'};" />
      {/if}

      <span
        class="code-font truncate rounded px-1.5 py-0.5 font-medium"
        style:color={playHop >= dbHop ? '#EA4B3E' : 'var(--muted-foreground)'}
        style:background-color={playHop === dbHop ? 'rgba(234, 75, 62, 0.14)' : 'var(--accent)'}
      >
        {tableName}
      </span>

      {#if matchedFinding || isFinalStep}
        <ArrowRight class="h-3 w-3 shrink-0" style="color: {playHop >= finalHopIndex ? '#EA4B3E' : 'var(--muted-foreground)'};" />
        <span
          class="code-font shrink-0 rounded px-1.5 py-0.5 font-medium"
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
          {#if matchedFinding}
            {matchedFinding.rule_id}
          {:else}
            HTTP {detail.request.status}
          {/if}
        </span>
      {/if}

      {#if repeatTotal > 1}
        <span
          class="code-font num-tabular shrink-0 rounded px-1.5 py-0.5 text-[10.5px] font-semibold"
          style="background-color: rgba(245, 158, 11, 0.14); color: #F59E0B;"
        >
          #{repeatIndex}/{repeatTotal}x
        </span>
      {/if}
    </div>

    <div class="code-font num-tabular flex shrink-0 items-center gap-2 text-[11px]" style="color: var(--muted-foreground);">
      <span style="color: var(--foreground);">{tick.durationMs} ms <span style="color: var(--muted-foreground);">({reqPct}%)</span></span>
      {#if query && query.rows_affected !== null}
        <span>· {query.rows_affected} rows</span>
      {/if}
    </div>
  </div>

  <div class="flex items-center justify-between gap-3">
    <code
      class="code-font min-w-0 flex-1 truncate text-[11px]"
      style="color: var(--foreground);"
      title={sqlText}
    >
      {sqlText}
    </code>

    {#if query?.error_message}
      <span class="code-font max-w-[380px] shrink-0 truncate text-[10.5px] font-medium" style="color: #EF4444;" title={query.error_message}>
        {query.error_message}
      </span>
    {:else if matchedFinding}
      <span
        class="inline-flex max-w-[420px] shrink-0 items-center gap-1 text-[10.5px]"
        style="color: var(--muted-foreground);"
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
