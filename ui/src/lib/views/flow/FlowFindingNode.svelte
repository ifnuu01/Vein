<script lang="ts">
  import { Handle, Position, type NodeProps } from '@xyflow/svelte';
  import { AlertCircle, AlertTriangle, Gauge } from 'lucide-svelte';
  import { severityMeta } from '../../domain/severity';
  import type { FlowFindingCanvasNode } from './flowTypes';

  let { data }: NodeProps<FlowFindingCanvasNode> = $props();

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

  const headerMeta = $derived(severityMeta(data.highestSeverity));
</script>

<div
  data-testid="flow-finding-node"
  data-step-order={data.order}
  data-play-active={data.playActive ? 'true' : undefined}
  data-dimmed={data.dimmed ? 'true' : 'false'}
  class="relative w-[296px] select-none rounded-xl border shadow-sm transition-all duration-150 {data.interactive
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

  <div
    class="flex items-center justify-between gap-2 border-b px-3 py-2"
    style="border-color: var(--border);"
  >
    <div class="flex min-w-0 items-center gap-1.5">
      {#if data.highestSeverity === 'critical'}
        <AlertTriangle class="h-3.5 w-3.5 shrink-0" style="color: #EF4444;" aria-hidden="true" />
      {:else if data.highestSeverity === 'high'}
        <AlertCircle class="h-3.5 w-3.5 shrink-0" style="color: #F59E0B;" aria-hidden="true" />
      {:else}
        <Gauge class="h-3.5 w-3.5 shrink-0" style="color: var(--muted-foreground);" aria-hidden="true" />
      {/if}
      <span class="num-tabular text-[11px] font-semibold" style="color: var(--foreground);">
        {data.findings.length} {data.findings.length === 1 ? 'finding' : 'findings'}
      </span>
    </div>
    <span class="code-font text-[10px] font-semibold" style:color={headerMeta.color}>
      {headerMeta.label}
    </span>
  </div>

  <div class="divide-y" style="border-color: var(--border);">
    {#each data.findings as item (item.id)}
      {@const meta = severityMeta(item.severity)}
      <div class="space-y-1 px-3 py-2">
        <div class="flex items-center justify-between gap-2">
          <div class="flex min-w-0 items-center gap-1.5">
            <span
              class="shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-semibold leading-none"
              style:color={meta.color}
              style:border-color={meta.color}
              style:background-color="var(--background)"
            >
              {meta.label}
            </span>
            <span class="code-font truncate text-[11px] font-semibold" style="color: var(--foreground);">
              {item.ruleId}
            </span>
          </div>
          {#if item.occurrences > 1}
            <span
              class="code-font num-tabular shrink-0 rounded px-1 py-0.5 text-[10px] font-medium"
              style="background-color: var(--accent); color: var(--muted-foreground);"
            >
              {item.occurrences}x
            </span>
          {/if}
        </div>
        <p
          class="line-clamp-2 text-[11px] leading-snug"
          style="color: var(--muted-foreground);"
          title={item.summary}
        >
          {item.summary}
        </p>
      </div>
    {/each}
  </div>
</div>
