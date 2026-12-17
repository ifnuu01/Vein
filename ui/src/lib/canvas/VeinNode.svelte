<script lang="ts">
  import { Handle, Position, type NodeProps } from '@xyflow/svelte';
  import {
    Activity,
    AlertCircle,
    AlertTriangle,
    CheckCircle2,
    Code2,
    Database,
    Gauge,
    Layers,
    MousePointerClick,
    XCircle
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

  const responseStatus = $derived.by(() => {
    if (data.kind !== 'response') return null;
    const m = /\b(\d{3})\b/.exec(data.label);
    return m ? Number(m[1]) : 200;
  });

  const responseColor = $derived.by(() => {
    if (responseStatus !== null && responseStatus >= 500) return '#EF4444';
    if (responseStatus !== null && responseStatus >= 400) return '#F59E0B';
    return '#10B981';
  });

  const toneBorder = $derived.by(() => {
    if (data.selected || data.playActive) return '#EA4B3E';
    if (data.highlighted) return 'var(--foreground)';
    if (data.kind === 'fe_origin') return 'rgba(96, 165, 250, 0.7)';
    if (data.kind === 'response') {
      if (responseStatus !== null && responseStatus >= 500) return 'rgba(239, 68, 68, 0.65)';
      if (responseStatus !== null && responseStatus >= 400) return 'rgba(245, 158, 11, 0.65)';
      return 'rgba(16, 185, 129, 0.65)';
    }
    if (data.severity === 'critical') return 'rgba(239, 68, 68, 0.65)';
    if (data.severity === 'high') return 'rgba(245, 158, 11, 0.65)';
    if (data.kind === 'table' && (data.findingCount ?? 0) > 0) return 'rgba(245, 158, 11, 0.65)';
    if (data.kind === 'pattern' && data.hasAmbiguous) return 'rgba(245, 158, 11, 0.65)';
    return 'var(--border)';
  });

  const surfaceShadow = $derived(
    data.playActive
      ? '0 0 0 3px rgba(234, 75, 62, 0.34)'
      : data.selected
        ? '0 0 0 2px rgba(234, 75, 62, 0.24)'
        : 'inset 0 1px 0 color-mix(in srgb, var(--foreground) 5%, transparent)'
  );

  const surfaceAnim = $derived(data.playArrived ? 'vein-node-arrive 650ms ease-out' : undefined);

  const sevColor = $derived(data.severity ? severityMeta(data.severity).color : 'var(--muted-foreground)');
  const endpointIconColor = $derived(
    data.severity === 'critical' || data.severity === 'high' ? sevColor : '#EA4B3E'
  );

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
  {#if data.kind === 'fe_origin'}
    <div
      data-testid="trace-fe-origin-node"
      class="node-surface relative flex items-center gap-3 rounded-xl border px-3.5 py-2.5"
      style:width="{HUB_WIDTH}px"
      style:height="{HUB_HEIGHT}px"
      style:background-color="var(--card)"
      style:border-color={toneBorder}
      style:box-shadow={surfaceShadow}
      style:animation={surfaceAnim}
    >
      <Handle
        type="source"
        position={Position.Right}
        isConnectable={false}
        style="width:8px;height:8px;background:#60A5FA;border:1px solid var(--card);pointer-events:none;"
      />
      <div class="flex shrink-0 items-center justify-center" style="color: #60A5FA;">
        <MousePointerClick class="h-5 w-5" />
      </div>
      <div class="min-w-0 flex-1">
        <div class="flex items-center gap-1.5 min-w-0">
          <span
            class="code-font shrink-0 rounded px-1 py-0.5 text-[10px] font-semibold uppercase leading-none"
            style="background-color: rgba(96, 165, 250, 0.16); color: #60A5FA;"
          >
            FE
          </span>
          <span
            class="code-font truncate text-[12px] font-semibold tracking-tight"
            style:color="var(--foreground)"
            title={data.label}
          >
            {data.label}
          </span>
        </div>
        <div
          class="code-font mt-0.5 truncate text-[10.5px]"
          style:color="var(--muted-foreground)"
          title={data.subtitle}
        >
          {data.subtitle}
        </div>
      </div>
    </div>
  {:else if data.kind === 'redis'}
    <div
      data-testid="trace-redis-node"
      class="node-surface relative flex items-center gap-3 rounded-xl border px-3.5 py-2.5"
      style:width="{HUB_WIDTH}px"
      style:height="{HUB_HEIGHT}px"
      style:background-color="var(--card)"
      style:border-color={data.selected || data.playActive ? '#EA4B3E' : toneBorder}
      style:box-shadow={surfaceShadow}
      style:animation={surfaceAnim}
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
      <div class="flex shrink-0 items-center justify-center" style="color: #EA4B3E;">
        <Layers class="h-5 w-5" />
      </div>
      <div class="min-w-0 flex-1">
        <div class="flex items-center gap-1.5 min-w-0">
          <span
            class="code-font shrink-0 rounded px-1 py-0.5 text-[10px] font-semibold uppercase leading-none"
            style="background-color: rgba(234, 75, 62, 0.14); color: #EA4B3E;"
          >
            REDIS
          </span>
          <span
            class="code-font truncate text-[12.5px] font-semibold tracking-tight"
            style:color="var(--foreground)"
            title={data.label}
          >
            {data.label}
          </span>
        </div>
        <div
          class="code-font num-tabular mt-0.5 truncate text-[11px]"
          style:color="var(--muted-foreground)"
          title={data.subtitle}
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
  {:else if data.kind === 'endpoint' || data.kind === 'background'}
    <div
      class="node-surface relative flex items-center gap-3 rounded-xl border px-3.5 py-2.5"
      style:width="{HUB_WIDTH}px"
      style:height="{HUB_HEIGHT}px"
      style:background-color="var(--card)"
      style:border-color={toneBorder}
      style:box-shadow={surfaceShadow}
      style:animation={surfaceAnim}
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

      <div
        class="flex shrink-0 items-center justify-center"
        style:color={data.kind === 'background' ? sevColor : endpointIconColor}
      >
        {#if data.kind === 'background'}
          <Layers class="h-5 w-5" />
        {:else}
          <Activity class="h-5 w-5" />
        {/if}
      </div>

      <div class="min-w-0 flex-1">
        <div class="flex items-center gap-1.5 min-w-0">
          {#if data.method}
            <span
              class="code-font shrink-0 text-[11px] font-semibold uppercase leading-none"
              style:color={methodColor(data.method)}
            >
              {data.method}
            </span>
          {/if}
          <span
            class="code-font truncate text-[12.5px] font-semibold tracking-tight"
            style:color="var(--foreground)"
            title={displayTitle}
          >
            {displayTitle}
          </span>
        </div>
        <div
          class="code-font num-tabular mt-0.5 truncate text-[11px]"
          style:color="var(--muted-foreground)"
          title={data.subtitle}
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
    {@const runs = data.queryRuns ?? []}
    <div
      class="node-surface relative rounded-xl border px-3 py-2"
      style:width="{data.expanded ? 276 : PATTERN_WIDTH}px"
      style:min-height="{PATTERN_HEIGHT}px"
      style:background-color="var(--card)"
      style:border-color={toneBorder}
      style:box-shadow={surfaceShadow}
      style:animation={surfaceAnim}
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

      {#if data.canExpand && runs.length > 0}
        <button
          type="button"
          data-testid="pattern-expand-btn"
          class="nopan nodrag code-font absolute -top-2 -right-2 z-10 rounded border px-1.5 py-0.5 text-[10px] font-medium transition-colors"
          style="background-color: var(--background); border-color: var(--border); color: var(--foreground);"
          title={data.expanded ? 'Collapse query executions' : 'Expand query executions'}
          onpointerdown={(e) => e.stopPropagation()}
          onclick={(e) => {
            e.stopPropagation();
            callbacks.onToggleExpand?.(id);
          }}
        >
          {runs.length} {data.expanded ? '▾' : '▸'}
        </button>
      {/if}

      <div class="flex items-start gap-2.5">
        <Code2
          class="mt-0.5 h-4 w-4 shrink-0"
          style="color: {data.hasAmbiguous ? '#F59E0B' : 'var(--muted-foreground)'};"
        />
        <div class="min-w-0 flex-1">
          <div
            class="code-font text-[11px] font-medium {data.expanded
              ? 'whitespace-pre-wrap break-words line-clamp-3'
              : 'truncate'}"
            style:color="var(--foreground)"
            title={data.label}
          >
            {data.label}
          </div>
          <div
            class="code-font num-tabular mt-0.5 truncate text-[10.5px]"
            style:color="var(--muted-foreground)"
            title={data.subtitle}
          >
            {data.subtitle}
          </div>
        </div>
      </div>

      {#if data.expanded && runs.length > 0}
        <div
          data-testid="pattern-runs-list"
          class="mt-2 space-y-1 border-t pt-1.5"
          style="border-color: var(--border);"
        >
          {#each runs.slice(0, 5) as run, runIdx (run.id)}
            <div class="space-y-0.5 text-[10px] leading-tight">
              <div class="code-font num-tabular flex items-center justify-between gap-2">
                <span style="color: var(--foreground);">
                  #{runIdx + 1} &middot; {Math.round(run.durationMs)} ms{#if run.rowsAffected !== null} &middot; {run.rowsAffected} rows{/if}
                </span>
                <span class="truncate" style="color: var(--muted-foreground);">
                  {run.attribution} &middot; {run.connectionId.slice(0, 8)}
                </span>
              </div>
              {#if run.paramsSummary}
                <div class="code-font truncate text-[9.5px]" style="color: var(--muted-foreground);" title={run.paramsSummary}>
                  params: {run.paramsSummary}
                </div>
              {/if}
              {#if run.errorMessage}
                <div class="truncate text-[9.5px]" style="color: #EF4444;" title={run.errorMessage}>
                  {run.errorMessage}
                </div>
              {/if}
            </div>
          {/each}
          {#if runs.length > 5}
            <div class="text-[9.5px]" style="color: var(--muted-foreground);">
              +{runs.length - 5} more runs
            </div>
          {/if}
        </div>
      {/if}
    </div>
  {:else if data.kind === 'table'}
    <div
      class="node-surface relative flex items-center justify-center rounded-xl border"
      style:width="{ICON_BOX_SIZE}px"
      style:height="{ICON_BOX_SIZE}px"
      style:background-color="var(--card)"
      style:border-color={toneBorder}
      style:box-shadow={surfaceShadow}
      style:animation={surfaceAnim}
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
          title="Click to expand SQL patterns"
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
      style:animation={surfaceAnim}
    >
      <Handle
        type="target"
        position={Position.Left}
        isConnectable={false}
        style="width:8px;height:8px;background:var(--card);border:1px solid var(--muted-foreground);pointer-events:none;"
      />

      {#if data.kind === 'response'}
        {#if responseStatus !== null && responseStatus >= 500}
          <XCircle class="h-5 w-5" style="color: {responseColor};" />
        {:else if responseStatus !== null && responseStatus >= 400}
          <AlertCircle class="h-5 w-5" style="color: {responseColor};" />
        {:else}
          <CheckCircle2 class="h-5 w-5" style="color: {responseColor};" />
        {/if}
      {:else if data.severity === 'critical'}
        <AlertTriangle class="h-5 w-5" style="color: #EF4444;" />
      {:else if data.severity === 'high'}
        <AlertCircle class="h-5 w-5" style="color: #F59E0B;" />
      {:else}
        <Gauge class="h-5 w-5" style="color: var(--muted-foreground);" />
      {/if}

      <div class="pointer-events-none absolute top-full left-1/2 mt-1.5 w-max max-w-[164px] -translate-x-1/2 text-center">
        <div
          class="code-font truncate text-[12px] font-medium leading-tight"
          style:color="var(--foreground)"
          title={data.label}
        >
          {data.label}
        </div>
        <div
          class="num-tabular mt-0.5 truncate text-[11px]"
          style:color="var(--muted-foreground)"
          title={data.subtitle}
        >
          {data.subtitle}
        </div>
      </div>
    </div>
  {/if}
</div>
