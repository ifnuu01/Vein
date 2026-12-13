<script lang="ts">
  import { Handle, Position, type NodeProps } from '@xyflow/svelte';
  import { CheckCircle2, Loader2 } from 'lucide-svelte';
  import type { RuleClass } from '../../api/types';
  import { methodColor, severityMeta } from '../../domain/severity';
  import type { LiveLane } from '../../recording/reducer';
  import { STEP_NODE_WIDTH, type LiveStepNode } from './layout';

  let { data }: NodeProps<LiveStepNode> = $props();

  const step = $derived(data.step);
  const firstEndpoint = $derived(step.lanes[0]?.endpoint ?? '');
  const stepLabel = $derived(`Step ${step.order} · ${firstEndpoint}`);

  function displayRoute(lane: LiveLane): string {
    const prefix = `${lane.method.toUpperCase()} `;
    if (lane.route.toUpperCase().startsWith(prefix)) {
      return lane.route.slice(prefix.length);
    }
    return lane.route;
  }

  function laneSeverityColor(sev: RuleClass | null): string {
    if (!sev) return 'var(--vein-ok)';
    return severityMeta(sev).color;
  }

  function laneBorderColor(lane: LiveLane): string {
    if (lane.phase === 'settling') return 'var(--border)';
    if (lane.highestSeverity === 'critical') return 'rgba(239, 68, 68, 0.55)';
    if (lane.highestSeverity === 'high') return 'rgba(245, 158, 11, 0.55)';
    return 'var(--border)';
  }
</script>

<div
  data-testid="live-step"
  class="select-none rounded-xl border shadow-sm"
  style="width: {STEP_NODE_WIDTH}px; background-color: var(--card); border-color: var(--border);"
>
  <Handle
    type="target"
    position={Position.Top}
    isConnectable={false}
    style="width:8px;height:8px;background:var(--card);border:1px solid var(--muted-foreground);pointer-events:none;opacity:0;"
  />
  <Handle
    type="source"
    position={Position.Bottom}
    isConnectable={false}
    style="width:8px;height:8px;background:var(--card);border:1px solid var(--muted-foreground);pointer-events:none;opacity:0;"
  />

  <div
    class="flex items-center justify-between gap-2 border-b px-3.5 py-2"
    style="border-color: var(--border);"
  >
    <div
      data-testid="step-label"
      class="code-font min-w-0 flex-1 truncate text-xs font-semibold"
      style="color: var(--foreground);"
      title={stepLabel}
    >
      {stepLabel}
    </div>
    {#if step.lanes.length > 1}
      <span
        class="code-font num-tabular shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium"
        style="background-color: var(--accent); color: var(--muted-foreground);"
      >
        {step.lanes.length} paralel
      </span>
    {/if}
  </div>

  <div class="space-y-1.5 p-2">
    {#each step.lanes as lane (lane.key)}
      {@const sevAttr = lane.highestSeverity ?? 'none'}
      {@const sevColor = laneSeverityColor(lane.highestSeverity)}
      <div
        data-testid="live-lane"
        data-phase={lane.phase}
        data-severity={sevAttr}
        class="flex items-center justify-between gap-2.5 rounded-lg border px-2.5 py-2 text-xs"
        style="background-color: var(--background); border-color: {laneBorderColor(lane)};"
      >
        <div class="flex min-w-0 flex-1 items-center gap-1.5">
          <span
            class="code-font shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase leading-none"
            style:color={methodColor(lane.method)}
            style:background-color="color-mix(in srgb, {methodColor(lane.method)} 14%, transparent)"
          >{lane.method}</span> <span
            class="code-font min-w-0 flex-1 truncate text-[12px] font-medium"
            style="color: var(--foreground);"
            title={lane.endpoint}
          >{displayRoute(lane)}</span>
          {#if lane.hitCount > 1}
            <span
              class="code-font num-tabular shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold"
              style="background-color: var(--accent); color: var(--foreground);"
            >
              {lane.hitCount}x
            </span>
          {/if}
        </div>

        <div class="flex shrink-0 items-center gap-2 text-[11px]">
          {#if lane.phase === 'settling'}
            <span
              class="inline-flex items-center gap-1"
              style="color: var(--muted-foreground);"
            >
              <Loader2 class="h-3 w-3 animate-spin" />
              <span>Analyzing…</span>
            </span>
          {:else}
            {#if lane.queryCount > 0}
              <span
                class="code-font num-tabular"
                style="color: var(--muted-foreground);"
              >
                {lane.queryCount} SQL
              </span>
            {/if}
            <span
              class="code-font num-tabular inline-flex items-center gap-1 font-semibold"
              style:color={sevColor}
            >
              {#if lane.findingsCount === 0}
                <CheckCircle2 class="h-3 w-3 shrink-0" />
              {/if}
              <span>{lane.findingsCount} findings</span>
            </span>
          {/if}
        </div>
      </div>
    {/each}
  </div>
</div>
