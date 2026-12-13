<script lang="ts">
  import { Handle, Position, type NodeProps } from '@xyflow/svelte';
  import {
    AlertTriangle,
    CheckCircle2,
    Code2,
    Database,
    Gauge,
    Layers,
    Route,
    ShieldAlert,
    Zap
  } from 'lucide-svelte';
  import { methodColor, severityMeta } from '../domain/severity';
  import { getCanvasCallbacks } from './context';
  import {
    HUB_HEIGHT,
    HUB_WIDTH,
    ICON_BOX_SIZE,
    PATTERN_HEIGHT,
    PATTERN_WIDTH,
    type CanvasNode
  } from './types';

  let { id, data }: NodeProps<CanvasNode> = $props();

  const callbacks = getCanvasCallbacks();

  const toneBorder = $derived.by(() => {
    if (data.selected || data.playActive) return '#EA4B3E';
    if (data.highlighted) return 'var(--foreground)';
    if (data.severity === 'critical') return 'rgba(239, 68, 68, 0.65)';
    if (data.severity === 'high') return 'rgba(245, 158, 11, 0.65)';
    if (data.kind === 'table' && (data.findingCount ?? 0) > 0) return 'rgba(245, 158, 11, 0.65)';
    if (data.kind === 'pattern' && data.hasAmbiguous) return 'rgba(245, 158, 11, 0.65)';
    if (data.kind === 'response' && !data.severity) return 'rgba(16, 185, 129, 0.65)';
    return 'var(--border)';
  });

  const surfaceShadow = $derived(
    data.playActive
      ? '0 0 0 3px rgba(234, 75, 62, 0.34)'
      : data.selected
        ? '0 0 0 2px rgba(234, 75, 62, 0.24)'
        : 'inset 0 1px 0 color-mix(in srgb, var(--foreground) 5%, transparent)'
  );

  const sevColor = $derived(data.severity ? severityMeta(data.severity).color : 'var(--muted-foreground)');

  const displayTitle = $derived(
    data.kind === 'endpoint' && data.route ? data.route : data.label
  );
</script>

<div
  data-node-id={id}
  data-node-kind={data.kind}
  data-dimmed={data.dimmed ? 'true' : 'false'}
  data-play-active={data.playActive ? 'true' : undefined}
  class="vein-node-wrap relative select-none transition-opacity duration-150"
  style:opacity={data.dimmed ? 0.22 : 1}
>
  {#if data.kind === 'endpoint' || data.kind === 'background'}
    <div
      class="node-surface relative flex items-center gap-3 rounded-xl border px-3.5 py-2.5"
      style:width="{HUB_WIDTH}px"
      style:height="{HUB_HEIGHT}px"
      style:background-color="var(--card)"
      style:border-color={toneBorder}
      style:box-shadow={surfaceShadow}
    >
      {#if data.isTraceEntry}
        <span
          class="pointer-events-none absolute -left-5 top-1/2 -translate-y-1/2 text-[#EA4B3E]"
          title="Entry request"
          aria-hidden="true"
        >
          <Zap class="h-3.5 w-3.5 fill-current" />
        </span>
      {/if}

      <Handle
        type="source"
        position={Position.Right}
        isConnectable={false}
        style="width:8px;height:8px;background:var(--card);border:1px solid var(--muted-foreground);pointer-events:none;"
      />

      <div class="flex shrink-0 items-center justify-center" style:color={sevColor}>
        {#if data.kind === 'background'}
          <Layers class="h-5 w-5" />
        {:else}
          <Route class="h-5 w-5" />
        {/if}
      </div>

      <div class="min-w-0 flex-1">
        <div class="flex items-center gap-1.5 min-w-0">
          {#if data.method}
            <span
              class="code-font shrink-0 rounded px-1 py-0.5 text-[10px] font-semibold uppercase leading-none"
              style:color={methodColor(data.method)}
              style:background-color="color-mix(in srgb, {methodColor(data.method)} 14%, transparent)"
            >
              {data.method}
            </span>
          {/if}
          <span class="code-font truncate text-[12.5px] font-semibold tracking-tight" style:color="var(--foreground)">
            {displayTitle}
          </span>
        </div>
        <div
          class="code-font num-tabular mt-0.5 truncate text-[11px]"
          style:color="var(--muted-foreground)"
        >
          {data.subtitle}
        </div>
      </div>

      {#if (data.findingCount ?? 0) > 0}
        <span
          class="code-font num-tabular shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold"
          style:color={sevColor}
          style:background-color="var(--background)"
          style:border="1px solid {toneBorder}"
        >
          {data.findingCount}
        </span>
      {/if}
    </div>
  {:else if data.kind === 'pattern'}
    <div
      class="node-surface relative flex items-center gap-2.5 rounded-xl border px-3 py-2"
      style:width="{PATTERN_WIDTH}px"
      style:height="{PATTERN_HEIGHT}px"
      style:background-color="var(--card)"
      style:border-color={toneBorder}
      style:box-shadow={surfaceShadow}
    >
      <Handle
        type="target"
        position={Position.Left}
        isConnectable={false}
        style="width:8px;height:8px;background:var(--card);border:1px solid var(--muted-foreground);pointer-events:none;"
      />
      <Handle
        type="source"
        position={Position.Right}
        isConnectable={false}
        style="width:8px;height:8px;background:var(--card);border:1px solid var(--muted-foreground);pointer-events:none;"
      />
      <Code2
        class="h-4 w-4 shrink-0"
        style="color: {data.hasAmbiguous ? '#F59E0B' : 'var(--muted-foreground)'};"
      />
      <div class="min-w-0 flex-1">
        <div class="code-font truncate text-[11px] font-medium" style:color="var(--foreground)">
          {data.label}
        </div>
        <div class="code-font num-tabular mt-0.5 truncate text-[10.5px]" style:color="var(--muted-foreground)">
          {data.subtitle}
        </div>
      </div>
    </div>
  {:else if data.kind === 'table'}
    <div
      class="node-surface relative flex items-center justify-center rounded-xl border"
      style:width="{ICON_BOX_SIZE}px"
      style:height="{ICON_BOX_SIZE}px"
      style:background-color="var(--card)"
      style:border-color={toneBorder}
      style:box-shadow={surfaceShadow}
    >
      <Handle
        type="target"
        position={Position.Left}
        isConnectable={false}
        style="width:8px;height:8px;background:var(--card);border:1px solid var(--muted-foreground);pointer-events:none;"
      />
      <Handle
        type="source"
        position={Position.Right}
        isConnectable={false}
        style="width:8px;height:8px;background:var(--card);border:1px solid var(--muted-foreground);pointer-events:none;"
      />

      {#if data.canExpand && (data.patternCount ?? 0) > 0}
        <button
          type="button"
          class="nopan nodrag code-font absolute -top-2 -right-2 z-10 rounded border px-1.5 py-0.5 text-[10px] font-medium transition-colors"
          style="background-color: var(--background); border-color: var(--border); color: var(--foreground);"
          title="Klik untuk expand pola SQL"
          onpointerdown={(e) => e.stopPropagation()}
          onclick={(e) => {
            e.stopPropagation();
            callbacks.onToggleExpand?.(id);
          }}
        >
          {data.patternCount} {data.expanded ? '▾' : '▸'}
        </button>
      {:else if (data.findingCount ?? 0) > 0}
        <span
          class="code-font num-tabular absolute -top-2 -right-2 rounded border px-1.5 py-0.5 text-[10px] font-semibold"
          style="background-color: var(--background); border-color: rgba(245, 158, 11, 0.55); color: #F59E0B;"
        >
          {data.findingCount}
        </span>
      {/if}

      <Database
        class="h-5 w-5"
        style="color: {(data.findingCount ?? 0) > 0 ? '#F59E0B' : 'var(--muted-foreground)'};"
      />

      <div class="pointer-events-none absolute top-full left-1/2 mt-1.5 w-max max-w-[160px] -translate-x-1/2 text-center">
        <div class="code-font truncate text-[12px] font-medium leading-tight" style:color="var(--foreground)">
          {data.label}
        </div>
        <div class="num-tabular mt-0.5 truncate text-[11px]" style:color="var(--muted-foreground)">
          {data.subtitle}
        </div>
      </div>
    </div>
  {:else}
    <div
      class="node-surface relative flex items-center justify-center rounded-full border"
      style:width="{ICON_BOX_SIZE}px"
      style:height="{ICON_BOX_SIZE}px"
      style:background-color="var(--card)"
      style:border-color={toneBorder}
      style:box-shadow={surfaceShadow}
    >
      <Handle
        type="target"
        position={Position.Left}
        isConnectable={false}
        style="width:8px;height:8px;background:var(--card);border:1px solid var(--muted-foreground);pointer-events:none;"
      />

      {#if data.kind === 'response'}
        <CheckCircle2
          class="h-5 w-5"
          style="color: {data.severity ? sevColor : '#10B981'};"
        />
      {:else if data.severity === 'critical'}
        <ShieldAlert class="h-5 w-5" style="color: #EF4444;" />
      {:else if data.severity === 'high'}
        <AlertTriangle class="h-5 w-5" style="color: #F59E0B;" />
      {:else}
        <Gauge class="h-5 w-5" style="color: var(--muted-foreground);" />
      {/if}

      <div class="pointer-events-none absolute top-full left-1/2 mt-1.5 w-max max-w-[164px] -translate-x-1/2 text-center">
        <div class="code-font truncate text-[12px] font-medium leading-tight" style:color="var(--foreground)">
          {data.label}
        </div>
        <div class="num-tabular mt-0.5 truncate text-[11px]" style:color="var(--muted-foreground)">
          {data.subtitle}
        </div>
      </div>
    </div>
  {/if}
</div>
