<script lang="ts">
  import { Handle, Position, type NodeProps } from '@xyflow/svelte';
  import { Network } from 'lucide-svelte';
  import type { FlowFeOriginCanvasNode } from './flowTypes';

  let { data }: NodeProps<FlowFeOriginCanvasNode> = $props();

  const borderColor = $derived(
    data.selected || data.playActive ? '#60A5FA' : 'rgba(96, 165, 250, 0.55)'
  );

  const shadowStyle = $derived(
    data.playActive
      ? '0 0 0 3px rgba(96, 165, 250, 0.34)'
      : data.selected
        ? '0 0 0 2px rgba(96, 165, 250, 0.28)'
        : 'inset 0 1px 0 color-mix(in srgb, var(--foreground) 5%, transparent)'
  );
</script>

<div
  data-testid="flow-fe-origin"
  data-origin-id={data.origin.id}
  data-step-order={data.stepOrder}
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
    id="right"
    type="source"
    position={Position.Right}
    isConnectable={false}
    style="width:8px;height:8px;background:var(--card);border:1px solid #60A5FA;pointer-events:none;"
  />

  <div
    class="flex items-center justify-between gap-2 border-b px-3 py-2"
    style="border-color: var(--border);"
  >
    <div class="flex min-w-0 flex-1 items-center gap-1.5">
      <Network class="h-3.5 w-3.5 shrink-0 text-[#60A5FA]" aria-hidden="true" />
      <span
        class="code-font truncate text-[11px] font-semibold"
        style="color: var(--foreground);"
        title={data.origin.page}
      >
        {data.origin.page}
      </span>
    </div>
    <span
      class="code-font shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold"
      style="background-color: rgba(96, 165, 250, 0.14); color: #60A5FA;"
    >
      FE
    </span>
  </div>

  <div class="space-y-1 px-3 py-2">
    <div
      class="code-font truncate text-xs font-medium"
      style="color: var(--foreground);"
      title="{data.origin.action} · {data.origin.element}"
    >
      {data.origin.action} · {data.origin.element}
    </div>

    {#if data.origin.component || data.origin.call_site}
      <div
        class="code-font truncate text-[10.5px]"
        style="color: var(--muted-foreground);"
        title={data.origin.call_site ?? data.origin.component ?? ''}
      >
        {#if data.origin.component}{data.origin.component}{/if}{#if data.origin.component && data.origin.call_site} · {/if}{#if data.origin.call_site}{data.origin.call_site}{/if}
      </div>
    {/if}

    {#if data.origin.dom_effect}
      <div
        class="truncate text-[10.5px]"
        style="color: #60A5FA;"
        title={data.origin.dom_effect}
      >
        {data.origin.dom_effect}
      </div>
    {/if}
  </div>
</div>
