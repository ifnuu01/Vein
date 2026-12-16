<script lang="ts">
  import { AlertCircle, AlertTriangle, ArrowRight, Gauge, Network } from 'lucide-svelte';
  import type { FeOrigin, Finding, FlowStep, WorkspaceMap } from '../../api/types';
  import { stepLanes } from '../../flow/steps';
  import { stepFindingsFor, stepTablesFor, type FlowActivePlayTarget, type FlowPlayHop } from './flowGraph';

  interface Props {
    step: FlowStep;
    totalSteps?: number;
    findings: Finding[];
    captureMap: WorkspaceMap | null;
    feOrigins?: FeOrigin[];
    playHop: FlowPlayHop;
    playTarget?: FlowActivePlayTarget | null;
  }

  let { step, findings, captureMap, feOrigins = [], playHop, playTarget = null }: Props = $props();

  const lanes = $derived(stepLanes(step));
  const tables = $derived(stepTablesFor(step, captureMap));
  const stepFindings = $derived(stepFindingsFor(step, findings));
  const totalSql = $derived(tables.reduce((sum, t) => sum + t.sqlCount, 0));
  const matchedFinding = $derived.by(() => {
    if (!playTarget?.fingerprint) return stepFindings[0] ?? null;
    const raw = findings.find(
      (f) => f.sql_fingerprint === playTarget.fingerprint && stepFindings.some((sf) => sf.id === f.id)
    );
    return raw ? (stepFindings.find((sf) => sf.id === raw.id) ?? stepFindings[0] ?? null) : (stepFindings[0] ?? null);
  });
  const primaryFinding = $derived(matchedFinding);
  const primaryOrigin = $derived(feOrigins[0] ?? null);
  const hasFe = $derived(feOrigins.length > 0 && (!playTarget || playTarget.isFirstInStep));
  const dbHopTarget = $derived(hasFe ? 1 : 0);
  const findingHopTarget = $derived((hasFe ? 1 : 0) + (tables.length > 0 ? 1 : 0));
</script>

<div data-testid="flow-replay-banner" class="flex flex-wrap items-center justify-between gap-2 text-xs">
  <div class="flex min-w-0 items-center gap-1.5 text-[11px]">
    {#if primaryOrigin}
      <span
        data-testid="flow-replay-fe-origin"
        class="code-font inline-flex max-w-[260px] shrink items-center gap-1 truncate rounded px-1.5 py-0.5 font-medium"
        style:color="#60A5FA"
        style:background-color={playHop === 0 ? 'rgba(96, 165, 250, 0.22)' : 'rgba(96, 165, 250, 0.1)'}
        title="{primaryOrigin.page} · {primaryOrigin.action} · {primaryOrigin.element}"
      >
        <Network class="h-3 w-3 shrink-0" />
        <span class="truncate">
          {primaryOrigin.action} · {primaryOrigin.component || primaryOrigin.element}{feOrigins.length > 1 ? ` +${feOrigins.length - 1}` : ''}
        </span>
      </span>
      <ArrowRight class="h-3 w-3 shrink-0" style="color: {playHop === 0 ? '#60A5FA' : 'var(--muted-foreground)'};" />
    {/if}

    {#if playTarget && playTarget.lanePrefix !== null}
      <span
        class="code-font truncate rounded px-1.5 py-0.5 font-medium"
        style:color={playHop >= dbHopTarget ? '#EA4B3E' : 'var(--muted-foreground)'}
        style:background-color={playHop >= dbHopTarget ? 'rgba(234, 75, 62, 0.14)' : 'var(--accent)'}
      >
        {playTarget.table ?? 'No SQL'}{playTarget.repeatTotal > 1 ? ` (${playTarget.repeatIndex}/${playTarget.repeatTotal})` : ''} · {playTarget.durationMs} ms · query {playTarget.queryIndexInStep}/{playTarget.queryCountInStep}
      </span>
    {:else if tables.length > 0}
      <span
        class="code-font truncate rounded px-1.5 py-0.5 font-medium"
        style:color={playHop >= dbHopTarget ? '#EA4B3E' : 'var(--muted-foreground)'}
        style:background-color={playHop === dbHopTarget ? 'rgba(234, 75, 62, 0.14)' : 'var(--accent)'}
      >
        {tables.map((t) => t.table).join(', ')} · {totalSql} SQL
      </span>
    {:else}
      <span class="code-font text-[11px]" style="color: var(--muted-foreground);">No SQL</span>
    {/if}

    {#if primaryFinding}
      <ArrowRight class="h-3 w-3 shrink-0" style="color: {playHop >= findingHopTarget ? '#EA4B3E' : 'var(--muted-foreground)'};" />
      <span
        class="inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 font-medium"
        style:background-color={playHop >= findingHopTarget ? 'rgba(234, 75, 62, 0.14)' : 'var(--accent)'}
        style:color={primaryFinding.severity === 'critical'
          ? '#EF4444'
          : primaryFinding.severity === 'high'
            ? '#F59E0B'
            : 'var(--foreground)'}
      >
        {#if primaryFinding.severity === 'critical'}
          <AlertTriangle class="h-3 w-3 shrink-0" />
        {:else if primaryFinding.severity === 'high'}
          <AlertCircle class="h-3 w-3 shrink-0" />
        {:else}
          <Gauge class="h-3 w-3 shrink-0" />
        {/if}
        <span>{primaryFinding.ruleId}{stepFindings.length > 1 ? ` +${stepFindings.length - 1}` : ''}</span>
      </span>
      <span class="min-w-0 truncate text-[11px]" style="color: var(--muted-foreground);" title={primaryFinding.summary}>
        {primaryFinding.summary}
      </span>
    {/if}
  </div>

  {#if lanes.length > 1}
    <span class="code-font num-tabular shrink-0 text-[10.5px]" style="color: var(--muted-foreground);">
      {lanes.length} parallel
    </span>
  {/if}
</div>
