<script lang="ts">
  import { EdgeLabel, getBezierPath, type EdgeProps } from '@xyflow/svelte';
  import type { CanvasEdge } from './types';

  let {
    id,
    sourceX,
    sourceY,
    targetX,
    targetY,
    sourcePosition,
    targetPosition,
    label,
    data
  }: EdgeProps<CanvasEdge> = $props();

  const [path, labelX, labelY] = $derived(
    getBezierPath({
      sourceX,
      sourceY,
      targetX,
      targetY,
      sourcePosition,
      targetPosition
    })
  );

  const safeId = $derived(id.replace(/[^a-zA-Z0-9_-]/g, '_'));
  const pathId = $derived(`vein-path-${safeId}`);
  const markerId = $derived(`vein-arrow-${safeId}`);
  const flowMarkerId = $derived(`vein-flow-arrow-${safeId}`);

  const playFlow = $derived(data?.playFlow);
  const flowColor = $derived(data?.playColor || '#EA4B3E');
  const flowDurationMs = $derived(Math.max(180, data?.playDurationMs ?? 600));
  const flowPulseKey = $derived(data?.playPulseKey ?? id);

  const strokeColor = $derived.by(() => {
    if (playFlow) return flowColor;
    if (data?.kind === 'fe_origin') return '#60A5FA';
    if (data?.highlighted) return '#EA4B3E';
    if (data?.severity === 'critical') return '#EF4444';
    if (data?.severity === 'high' || data?.hasAmbiguous) return '#F59E0B';
    if (data?.kind === 'trace_flow' && !data?.dimmed) return 'var(--muted-foreground)';
    return 'var(--muted-foreground)';
  });

  const baseStrokeColor = $derived.by(() => {
    if (data?.kind === 'fe_origin') return '#60A5FA';
    if (data?.severity === 'critical') return '#EF4444';
    if (data?.severity === 'high' || data?.hasAmbiguous) return '#F59E0B';
    return 'var(--muted-foreground)';
  });

  const strokeOpacity = $derived(
    data?.dimmed ? 0.16 : playFlow ? 0.28 : data?.highlighted ? 1 : data?.kind === 'fe_origin' ? 0.85 : 0.65
  );

  const strokeWidth = $derived(data?.highlighted && !playFlow ? 2.2 : 1.5);

  const labelColor = $derived.by(() => {
    if (playFlow) return flowColor;
    if (data?.kind === 'fe_origin') return '#60A5FA';
    if (data?.highlighted) return '#EA4B3E';
    if (data?.hasAmbiguous || data?.severity === 'high') return '#F59E0B';
    if (data?.severity === 'critical') return '#EF4444';
    return 'var(--foreground)';
  });
</script>

<defs>
  <marker
    id={markerId}
    viewBox="0 0 10 10"
    refX="8.5"
    refY="5"
    markerWidth="7"
    markerHeight="7"
    orient="auto-start-reverse"
  >
    <path d="M 0 1.2 L 9.5 5 L 0 8.8 z" fill={baseStrokeColor} opacity={strokeOpacity} />
  </marker>
  {#if playFlow}
    <marker
      id={flowMarkerId}
      viewBox="0 0 10 10"
      refX="8.5"
      refY="5"
      markerWidth="7.5"
      markerHeight="7.5"
      orient="auto-start-reverse"
    >
      <path d="M 0 1.2 L 9.5 5 L 0 8.8 z" fill={flowColor} />
    </marker>
  {/if}
</defs>

<path
  id={pathId}
  d={path}
  fill="none"
  stroke={playFlow ? baseStrokeColor : strokeColor}
  stroke-width={strokeWidth}
  stroke-opacity={strokeOpacity}
  stroke-dasharray={data?.dashed ? '5 4' : data?.kind === 'fe_origin' ? '6 4' : undefined}
  marker-end="url(#{markerId})"
  class="svelte-flow__edge-path transition-opacity duration-150"
  style={data?.kind === 'fe_origin' && !playFlow ? 'animation: vein-fe-dash 1.2s linear infinite;' : undefined}
/>

{#if playFlow === 'done'}
  <path
    d={path}
    fill="none"
    stroke={flowColor}
    stroke-width="2.4"
    stroke-dasharray={data?.dashed ? '5 4' : undefined}
    marker-end="url(#{flowMarkerId})"
    class="pointer-events-none"
  />
{:else if playFlow === 'active'}
  {#key flowPulseKey}
    <path
      d={path}
      pathLength="100"
      fill="none"
      stroke={flowColor}
      stroke-width="2.8"
      stroke-linecap="round"
      marker-end="url(#{flowMarkerId})"
      class="pointer-events-none"
      style="stroke-dasharray: 100; stroke-dashoffset: 100; animation: vein-edge-draw {flowDurationMs}ms cubic-bezier(0.22, 0.61, 0.36, 1) forwards;"
    />
    <g data-testid="replay-packet" class="pointer-events-none">
      <circle r="8.5" fill={flowColor} fill-opacity="0.28" />
      <circle r="4" fill={flowColor} stroke="#FFFFFF" stroke-width="1.5" />
      <animateMotion
        dur="{flowDurationMs}ms"
        fill="freeze"
        calcMode="spline"
        keyPoints="0;1"
        keyTimes="0;1"
        keySplines="0.22 0.61 0.36, 1"
      >
        <mpath href="#{pathId}" />
      </animateMotion>
    </g>
  {/key}
{/if}

{#if label}
  <EdgeLabel transparent x={labelX} y={labelY}>
    <span
      class="code-font pointer-events-none inline-block rounded border px-1.5 py-0.5 text-[10.5px] font-medium leading-none whitespace-nowrap shadow-xs transition-opacity duration-150"
      style:background-color="var(--card)"
      style:border-color={playFlow ? flowColor : data?.highlighted ? '#EA4B3E' : 'var(--border)'}
      style:color={labelColor}
      style:opacity={data?.dimmed ? 0.22 : 1}
    >
      {label}{#if data?.playBadge} · {data.playBadge}{/if}
    </span>
  </EdgeLabel>
{/if}
