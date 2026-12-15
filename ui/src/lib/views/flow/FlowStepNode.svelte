<script lang="ts">
  import { Handle, Position, type NodeProps } from '@xyflow/svelte';
  import { Activity, AlertCircle, AlertTriangle, Gauge, Trash2 } from 'lucide-svelte';
  import { methodColor, severityMeta } from '../../domain/severity';
  import type { FlowStepCanvasNode } from './flowTypes';

  let { data }: NodeProps<FlowStepCanvasNode> = $props();

  const borderColor = $derived.by(() => {
    if (data.selected || data.playActive) return '#EA4B3E';
    if (data.highestSeverity === 'critical') return 'rgba(239, 68, 68, 0.65)';
    if (data.highestSeverity === 'high') return 'rgba(245, 158, 11, 0.65)';
    return 'var(--border)';
  });

  const shadowStyle = $derived(
    data.playActive
      ? '0 0 0 3px rgba(234, 75, 62, 0.34)'
      : data.selected
        ? '0 0 0 2px rgba(234, 75, 62, 0.24)'
        : 'inset 0 1px 0 color-mix(in srgb, var(--foreground) 5%, transparent)'
  );

  const headerIconColor = $derived.by(() => {
    if (data.highestSeverity === 'critical') return '#EF4444';
    if (data.highestSeverity === 'high') return '#F59E0B';
    return '#EA4B3E';
  });
</script>

<div
  data-testid="flow-step"
  data-step-order={data.order}
  data-play-active={data.playActive ? 'true' : undefined}
  data-dimmed={data.dimmed ? 'true' : 'false'}
  class="relative w-[340px] select-none rounded-xl border shadow-sm transition-all duration-150 {data.interactive
    ? 'cursor-grab'
    : 'pointer-events-none'}"
  style:opacity={data.dimmed ? 0.3 : 1}
  style:background-color="var(--card)"
  style:border-color={borderColor}
  style:box-shadow={shadowStyle}
>
  <Handle
    id="left"
    type="target"
    position={Position.Left}
    isConnectable={false}
    style="width:8px;height:8px;background:var(--card);border:1px solid var(--muted-foreground);pointer-events:none;"
  />
  <Handle
    id="top"
    type="target"
    position={Position.Top}
    isConnectable={false}
    style="width:8px;height:8px;background:var(--card);border:1px solid var(--muted-foreground);pointer-events:none;"
  />
  <Handle
    id="bottom"
    type="source"
    position={Position.Bottom}
    isConnectable={false}
    style="width:8px;height:8px;background:var(--card);border:1px solid var(--muted-foreground);pointer-events:none;"
  />
  <Handle
    id="right"
    type="source"
    position={Position.Right}
    isConnectable={false}
    style="width:8px;height:8px;background:var(--card);border:1px solid var(--muted-foreground);pointer-events:none;"
  />

  <div
    class="flex items-center justify-between gap-2 border-b px-3 py-2"
    style="border-color: var(--border);"
  >
    <div class="flex min-w-0 flex-1 items-center gap-1.5">
      <Activity class="h-3.5 w-3.5 shrink-0" style="color: {headerIconColor};" aria-hidden="true" />
      <span
        data-testid="step-label"
        class="code-font truncate text-[11px] font-semibold"
        style="color: var(--foreground);"
      >
        Step {data.order} &middot; {data.firstLaneEndpoint}
      </span>
      {#if data.lanes.length > 1}
        <span
          class="shrink-0 rounded px-1 py-0.5 text-[10px] font-medium"
          style="background-color: var(--accent); color: var(--muted-foreground);"
        >
          {data.lanes.length} parallel
        </span>
      {/if}
    </div>

    <div class="flex shrink-0 items-center gap-1">
      {#if data.totalSql > 0}
        <span
          class="code-font num-tabular rounded px-1.5 py-0.5 text-[10px] font-medium"
          style="background-color: var(--accent); color: var(--muted-foreground);"
        >
          {data.totalSql} SQL{#if data.avgDbMs > 0} &middot; {Math.round(data.avgDbMs)} ms{/if}
        </span>
      {:else if data.hasCaptureMetrics && !data.hasFindings}
        <span
          class="code-font rounded px-1.5 py-0.5 text-[10px] font-medium"
          style="background-color: color-mix(in srgb, var(--vein-ok) 12%, transparent); color: var(--vein-ok);"
        >
          0 SQL
        </span>
      {/if}

      {#if data.isManual}
        <button
          type="button"
          aria-label="Remove step"
          title="Remove step"
          class="nodrag nopan inline-flex h-5 w-5 shrink-0 items-center justify-center rounded transition-colors hover:bg-[var(--accent)] hover:text-[#EF4444]"
          style="color: var(--muted-foreground);"
          onpointerdown={(e) => e.stopPropagation()}
          onclick={(e) => {
            e.stopPropagation();
            data.onRemoveStep?.(data.order);
          }}
        >
          <Trash2 class="h-3 w-3" aria-hidden="true" />
        </button>
      {/if}
    </div>
  </div>

  <div class="divide-y" style="border-color: var(--border);">
    {#each data.lanes as lane (`${lane.method}:${lane.normalized_route}`)}
      {@const sevMeta = lane.highestSeverity ? severityMeta(lane.highestSeverity) : null}
      <div data-testid="flow-lane" class="px-3 py-2">
        <div class="flex items-center justify-between gap-2">
          <div class="flex min-w-0 flex-1 items-center gap-1.5">
            <span
              class="code-font shrink-0 text-[11px] font-semibold uppercase leading-none"
              style:color={methodColor(lane.method)}
            >
              {lane.method}
            </span>
            <span
              class="code-font truncate text-xs font-medium"
              style="color: var(--foreground);"
            >
              {lane.normalized_route}
            </span>
          </div>

          <div class="flex shrink-0 items-center gap-1.5">
            {#if (lane.sqlCount ?? 0) > 0 && data.lanes.length > 1}
              <span
                class="code-font num-tabular rounded px-1.5 py-0.5 text-[10px] font-medium"
                style="background-color: var(--accent); color: var(--muted-foreground);"
              >
                {lane.sqlCount} SQL
              </span>
            {/if}

            {#if lane.hit_count > 1}
              <span
                class="code-font num-tabular rounded px-1.5 py-0.5 text-[10px] font-semibold"
                style="background-color: var(--accent); color: var(--foreground);"
              >
                {lane.hit_count}x
              </span>
            {/if}

            {#if lane.findingCount > 0 && sevMeta}
              <span
                class="code-font num-tabular inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-semibold"
                style:color={sevMeta.color}
                style:border-color={sevMeta.color}
                style:background-color="var(--background)"
              >
                {#if lane.highestSeverity === 'critical'}
                  <AlertTriangle class="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                {:else if lane.highestSeverity === 'high'}
                  <AlertCircle class="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                {:else}
                  <Gauge class="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                {/if}
                <span>{lane.findingCount}</span>
              </span>
            {/if}
          </div>
        </div>

        {#if data.expanded}
          {#if lane.requests && lane.requests.length > 0}
            <div
              data-testid="flow-step-requests"
              class="mt-1.5 space-y-1 border-t pt-1.5"
              style="border-color: var(--border);"
            >
              {#each lane.requests.slice(0, 5) as req, reqIdx (req.id)}
                <div class="flex items-center justify-between gap-2 text-[10.5px] leading-tight">
                  <div class="flex min-w-0 flex-1 items-center gap-1.5">
                    <span class="num-tabular shrink-0" style="color: var(--muted-foreground);">
                      #{reqIdx + 1}
                    </span>
                    <span class="code-font truncate" style="color: var(--foreground);" title={req.path}>
                      {req.path}
                    </span>
                  </div>
                  <div class="code-font num-tabular flex shrink-0 items-center gap-1.5">
                    <span style:color={req.status >= 400 ? '#EF4444' : 'var(--muted-foreground)'}>
                      {req.status}
                    </span>
                    <span style="color: var(--muted-foreground);">
                      {Math.round(req.durationMs)}ms
                    </span>
                    <span style="color: var(--muted-foreground);">
                      {req.queryCount} SQL
                    </span>
                  </div>
                </div>
              {/each}
              {#if lane.requests.length > 5}
                <div class="text-[10px]" style="color: var(--muted-foreground);">
                  +{lane.requests.length - 5} more
                </div>
              {/if}
            </div>
          {:else if data.detailsLoading}
            <div class="mt-1.5 border-t pt-1 text-[10px]" style="border-color: var(--border); color: var(--muted-foreground);">
              Loading request details&hellip;
            </div>
          {/if}
        {/if}
      </div>
    {/each}
  </div>
</div>
