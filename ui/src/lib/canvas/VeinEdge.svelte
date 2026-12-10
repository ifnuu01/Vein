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

  const markerId = $derived(`vein-arrow-${id.replace(/[^a-zA-Z0-9_-]/g, '_')}`);

  const strokeColor = $derived.by(() => {
    if (data?.highlighted) return '#EA4B3E';
    if (data?.severity === 'critical') return '#EF4444';
    if (data?.severity === 'high' || data?.hasAmbiguous) return '#F59E0B';
    if (data?.kind === 'trace_flow' && !data?.dimmed) return 'var(--muted-foreground)';
    return 'var(--muted-foreground)';
  });

  const strokeOpacity = $derived(
    data?.dimmed ? 0.16 : data?.highlighted ? 1 : 0.65
  );

  const strokeWidth = $derived(data?.highlighted ? 2.2 : 1.5);

  const labelColor = $derived.by(() => {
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
    refX="8"
    refY="5"
    markerWidth="5"
    markerHeight="5"
    orient="auto-start-reverse"
  >
    <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill={strokeColor} opacity={strokeOpacity} />
  </marker>
</defs>

<path
  {id}
  d={path}
  fill="none"
  stroke={strokeColor}
  stroke-width={strokeWidth}
  stroke-opacity={strokeOpacity}
  stroke-dasharray={data?.dashed ? '5 4' : undefined}
  marker-end="url(#{markerId})"
  class="svelte-flow__edge-path transition-opacity duration-150"
/>

{#if label}
  <EdgeLabel transparent x={labelX} y={labelY}>
    <span
      class="code-font pointer-events-none inline-block rounded border px-1.5 py-0.5 text-[10.5px] font-medium leading-none whitespace-nowrap shadow-xs transition-opacity duration-150"
      style:background-color="var(--card)"
      style:border-color={data?.highlighted ? '#EA4B3E' : 'var(--border)'}
      style:color={labelColor}
      style:opacity={data?.dimmed ? 0.22 : 1}
    >
      {label}
    </span>
  </EdgeLabel>
{/if}
