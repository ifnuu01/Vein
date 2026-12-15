<script lang="ts">
  import { Handle, Position, type NodeProps } from '@xyflow/svelte';
  import { Database } from 'lucide-svelte';
  import type { FlowDbCanvasNode } from './flowTypes';

  let { data }: NodeProps<FlowDbCanvasNode> = $props();

  const borderColor = $derived.by(() => {
    if (data.selected || data.playActive) return '#EA4B3E';
    if (data.hasFindings || data.hasAmbiguous) return 'rgba(245, 158, 11, 0.65)';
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
  data-testid="flow-db-node"
  data-step-order={data.order}
  data-play-active={data.playActive ? 'true' : undefined}
  data-dimmed={data.dimmed ? 'true' : 'false'}
  class="relative w-[276px] select-none rounded-xl border shadow-sm transition-all duration-150 {data.interactive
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
    <div class="flex min-w-0 items-center gap-1.5">
      <Database
        class="h-3.5 w-3.5 shrink-0"
        style="color: {data.hasAmbiguous ? '#F59E0B' : 'var(--muted-foreground)'};"
        aria-hidden="true"
      />
      <span class="code-font num-tabular text-[11px] font-semibold" style="color: var(--foreground);">
        {data.totalSql} SQL
      </span>
    </div>
    <span class="num-tabular text-[10.5px]" style="color: var(--muted-foreground);">
      {data.tables.length} {data.tables.length === 1 ? 'table' : 'tables'}
    </span>
  </div>

  <div class="divide-y" style="border-color: var(--border);">
    {#each data.tables as tbl (tbl.table)}
      <div class="flex items-center justify-between gap-2 px-3 py-1.5">
        <div class="flex min-w-0 flex-1 items-center gap-1.5">
          <span class="code-font truncate text-xs font-medium" style="color: var(--foreground);">
            {tbl.table}
          </span>
          {#if tbl.hasAmbiguous}
            <span
              class="h-1.5 w-1.5 shrink-0 rounded-full"
              style="background-color: #F59E0B;"
              title="Ambiguous attribution"
              aria-label="Ambiguous attribution"
            ></span>
          {/if}
        </div>
        <span
          class="code-font num-tabular shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium"
          style="background-color: var(--accent); color: var(--muted-foreground);"
        >
          {tbl.sqlCount} SQL
        </span>
      </div>
    {/each}
  </div>

  {#if data.expanded}
    <div
      data-testid="flow-db-patterns"
      class="space-y-1.5 border-t px-3 py-2"
      style="border-color: var(--border);"
    >
      {#if data.sqlPatterns && data.sqlPatterns.length > 0}
        <div class="text-[10px] font-medium uppercase tracking-wide" style="color: var(--muted-foreground);">
          SQL Patterns
        </div>
        {#each data.sqlPatterns.slice(0, 5) as pattern (pattern.fingerprint)}
          <div class="space-y-0.5">
            <div
              class="code-font truncate text-[10.5px]"
              style:color={pattern.failed ? '#EF4444' : 'var(--foreground)'}
              title={pattern.sql}
            >
              {pattern.sql}
            </div>
            <div class="code-font num-tabular flex items-center justify-between text-[10px]" style="color: var(--muted-foreground);">
              <span>{pattern.table ?? 'sql'}</span>
              <span>
                {#if pattern.count > 1}{pattern.count}x &middot; {/if}{Math.round(pattern.totalMs)} ms
              </span>
            </div>
          </div>
        {/each}
        {#if data.sqlPatterns.length > 5}
          <div class="text-[10px]" style="color: var(--muted-foreground);">
            +{data.sqlPatterns.length - 5} more patterns
          </div>
        {/if}
      {:else if data.detailsLoading}
        <div class="text-[10px]" style="color: var(--muted-foreground);">
          Loading SQL queries&hellip;
        </div>
      {:else}
        <div class="text-[10px]" style="color: var(--muted-foreground);">
          No SQL details for this step
        </div>
      {/if}
    </div>
  {/if}
</div>
