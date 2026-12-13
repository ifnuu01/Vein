<script lang="ts">
  import { AlertCircle, AlertTriangle, ArrowRight, Gauge } from 'lucide-svelte';
  import type { Finding, FlowStep, WorkspaceMap } from '../../api/types';
  import { stepLanes } from '../../flow/steps';
  import { stepFindingsFor, stepTablesFor } from './flowGraph';

  interface Props {
    step: FlowStep;
    totalSteps: number;
    findings: Finding[];
    captureMap: WorkspaceMap | null;
    playHop: 0 | 1;
  }

  let { step, totalSteps, findings, captureMap, playHop }: Props = $props();

  const lanes = $derived(stepLanes(step));
  const tables = $derived(stepTablesFor(step, captureMap));
  const stepFindings = $derived(stepFindingsFor(step, findings));
  const totalSql = $derived(tables.reduce((sum, t) => sum + t.sqlCount, 0));
  const primaryFinding = $derived(stepFindings[0] ?? null);
  const endpointSummary = $derived(lanes.map((l) => l.endpoint).join(' · '));
</script>

<div data-testid="flow-replay-banner" class="space-y-1.5 text-xs">
  <div class="flex flex-wrap items-center justify-between gap-2">
    <div class="flex min-w-0 flex-wrap items-center gap-1.5 text-[11px]">
      <span
        class="code-font rounded px-1.5 py-0.5 font-semibold"
        style:color={playHop === 0 ? '#EA4B3E' : 'var(--foreground)'}
        style:background-color={playHop === 0 ? 'rgba(234, 75, 62, 0.14)' : 'var(--accent)'}
      >
        Step {step.order}/{totalSteps}
      </span>
      <span class="code-font truncate font-medium" style="color: var(--foreground);" title={endpointSummary}>
        {endpointSummary}
      </span>
      {#if tables.length > 0}
        <ArrowRight class="h-3 w-3 shrink-0" style="color: {playHop === 0 ? '#EA4B3E' : 'var(--muted-foreground)'};" />
        <span
          class="code-font rounded px-1.5 py-0.5 font-medium"
          style:color={playHop >= 0 ? '#EA4B3E' : 'var(--muted-foreground)'}
          style:background-color={playHop === 0 ? 'rgba(234, 75, 62, 0.14)' : 'var(--accent)'}
        >
          {tables.map((t) => t.table).join(', ')} ({totalSql} SQL)
        </span>
      {/if}
      {#if primaryFinding}
        <ArrowRight class="h-3 w-3 shrink-0" style="color: {playHop === 1 ? '#EA4B3E' : 'var(--muted-foreground)'};" />
        <span
          class="inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-medium"
          style:background-color={playHop === 1 ? 'rgba(234, 75, 62, 0.14)' : 'var(--accent)'}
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
          <span>{stepFindings.length} finding</span>
        </span>
      {/if}
    </div>

    {#if lanes.length > 1}
      <span
        class="code-font num-tabular rounded px-1.5 py-0.5 text-[10.5px]"
        style="background-color: var(--accent); color: var(--muted-foreground);"
      >
        {lanes.length} parallel lanes
      </span>
    {/if}
  </div>

  {#if primaryFinding}
    <p class="truncate text-[11px]" style="color: var(--muted-foreground);" title={primaryFinding.summary}>
      {primaryFinding.ruleId}: {primaryFinding.summary}
    </p>
  {/if}
</div>
