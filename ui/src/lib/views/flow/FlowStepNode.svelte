<script lang="ts">
  import { Handle, Position, type NodeProps } from '@xyflow/svelte';
  import { Trash2, Zap } from 'lucide-svelte';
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
      ? '0 0 0 3px rgba(234, 75, 62, 0.32)'
      : data.selected
        ? '0 0 0 2px rgba(234, 75, 62, 0.24)'
        : 'inset 0 1px 0 color-mix(in srgb, var(--foreground) 5%, transparent)'
  );
</script>

<div
  data-testid="flow-step"
  data-step-order={data.order}
  data-play-active={data.playActive ? 'true' : undefined}
  class="relative w-[332px] select-none rounded-xl border shadow-sm transition-colors {data.interactive
    ? 'cursor-grab'
    : 'pointer-events-none'}"
  style:background-color="var(--card)"
  style:border-color={borderColor}
  style:box-shadow={shadowStyle}
>
  {#if data.order === 1}
    <span
      class="pointer-events-none absolute -left-5 top-5 text-[#EA4B3E]"
      title="Entry step"
      aria-hidden="true"
    >
      <Zap class="h-3.5 w-3.5 fill-current" />
    </span>
  {/if}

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

    {#if data.isManual}
      <button
        type="button"
        aria-label="Hapus langkah"
        title="Hapus langkah"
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

  <div class="divide-y" style="border-color: var(--border);">
    {#each data.lanes as lane (`${lane.method}:${lane.normalized_route}`)}
      {@const sevMeta = lane.highestSeverity ? severityMeta(lane.highestSeverity) : null}
      <div
        data-testid="flow-lane"
        class="flex items-center justify-between gap-2 px-3 py-2"
      >
        <div class="flex min-w-0 flex-1 items-center gap-1.5">
          <span
            class="code-font shrink-0 rounded px-1 py-0.5 text-[10px] font-semibold uppercase leading-none"
            style:color={methodColor(lane.method)}
            style:background-color="color-mix(in srgb, {methodColor(lane.method)} 14%, transparent)"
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
              <span
                class="h-1.5 w-1.5 rounded-full"
                style:background-color={sevMeta.color}
              ></span>
              <span>{lane.findingCount}</span>
            </span>
          {/if}
        </div>
      </div>
    {/each}
  </div>
</div>
