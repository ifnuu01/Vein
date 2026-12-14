<script lang="ts">
  import { SvelteMap, SvelteSet } from 'svelte/reactivity';
  import {
    Activity,
    AlertCircle,
    AlertTriangle,
    CheckCircle2,
    Database,
    Gauge,
    MousePointerClick
  } from 'lucide-svelte';
  import type { FeOrigin, Finding, FlowCaptureStatus, FlowStep, WorkspaceMap } from '../../api/types';
  import { methodColor, severityMeta } from '../../domain/severity';
  import { stepLanes } from '../../flow/steps';
  import type { NavActions } from '../../state/nav';
  import { stepFindingsFor, stepTablesFor } from './flowGraph';
  import { buildLaneViews, isStepClean, stepNodeKey } from './flowTypes';

  interface Props {
    steps: FlowStep[];
    findings: Finding[];
    captureMap: WorkspaceMap | null;
    captureId: string | null;
    captureStatus: FlowCaptureStatus;
    feOrigins: FeOrigin[];
    requestTraceIds: ReadonlyMap<string, string | null>;
    collapseClean: boolean;
    nav: NavActions;
    onToggleCollapseClean: () => void;
    onOpenStepPlay: () => void;
  }

  let {
    steps,
    findings,
    captureMap,
    captureId,
    captureStatus,
    feOrigins,
    requestTraceIds,
    collapseClean,
    nav,
    onToggleCollapseClean,
    onOpenStepPlay
  }: Props = $props();

  const visibleSteps = $derived(
    collapseClean ? steps.filter((s) => !isStepClean(buildLaneViews(s, findings))) : steps
  );

  function firstRequestId(step: FlowStep, method: string, route: string): string | null {
    const rawLane = stepLanes(step).find((l) => l.method === method && l.normalized_route === route);
    return rawLane?.request_ids?.[0] ?? null;
  }

  const originsByStepKey = $derived.by(() => {
    const map = new SvelteMap<string, FeOrigin[]>();
    if (feOrigins.length === 0) return map;
    const byTrace = new SvelteMap<string, FeOrigin>();
    for (const o of feOrigins) {
      if (o.trace_id && !byTrace.has(o.trace_id)) byTrace.set(o.trace_id, o);
    }
    for (const step of steps) {
      const matched: FeOrigin[] = [];
      const seen = new SvelteSet<string>();
      for (const lane of stepLanes(step)) {
        for (const reqId of lane.request_ids ?? []) {
          const tid = requestTraceIds.get(reqId);
          if (!tid) continue;
          const origin = byTrace.get(tid);
          if (origin && !seen.has(origin.id)) {
            seen.add(origin.id);
            matched.push(origin);
          }
        }
      }
      if (matched.length > 0) map.set(stepNodeKey(step.order), matched);
    }
    return map;
  });

  function formatGapMs(prev: FlowStep | undefined, curr: FlowStep): string | null {
    if (!prev || typeof prev.end_ts_ms !== 'number' || typeof curr.start_ts_ms !== 'number') {
      return null;
    }
    const delta = Math.max(0, curr.start_ts_ms - prev.end_ts_ms);
    return delta >= 1000 ? `+${(delta / 1000).toFixed(1)}s` : `+${Math.round(delta)}ms`;
  }
</script>

<div
  data-testid="flow-timeline-view"
  class="flex flex-1 min-h-0 flex-col overflow-hidden px-3 pb-4 pt-2 sm:px-5 selectable overscroll-contain"
  onwheel={(e) => e.stopPropagation()}
>
  <div
    class="mx-auto flex w-full max-w-[1120px] flex-1 min-h-0 flex-col rounded-[10px] border overflow-hidden shadow-sm"
    style="background-color: var(--card); border-color: var(--border);"
  >
    <div
      class="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5 text-xs shrink-0"
      style="border-color: var(--border);"
    >
      <div class="flex items-center gap-2">
        <span class="font-semibold">Sequence Timeline</span>
        <span class="code-font num-tabular text-[11px]" style="color: var(--muted-foreground);">
          {visibleSteps.length} / {steps.length} langkah
        </span>
      </div>
      <div class="flex items-center gap-1.5">
        <button
          type="button"
          onclick={onToggleCollapseClean}
          class="h-6 rounded border px-2 text-[11px] font-medium transition hover:bg-[var(--accent)]"
          style="border-color: var(--border); color: {collapseClean ? 'var(--foreground)' : 'var(--muted-foreground)'}; background-color: {collapseClean ? 'var(--accent)' : 'var(--background)'};"
        >
          {collapseClean ? 'Tampilkan semua' : 'Collapse clean'}
        </button>
        {#if captureId && captureStatus !== 'expired'}
          <button
            type="button"
            onclick={onOpenStepPlay}
            class="h-6 rounded border px-2 text-[11px] font-medium transition hover:bg-[var(--accent)]"
            style="border-color: var(--border); background-color: var(--background); color: #EA4B3E;"
          >
            Step Play
          </button>
        {/if}
      </div>
    </div>

    <div class="flex-1 overflow-y-auto overscroll-contain p-4 space-y-3">
      {#if visibleSteps.length === 0}
        <div class="p-8 text-center text-xs" style="color: var(--muted-foreground);">
          {steps.length === 0 ? 'Belum ada langkah dalam flow ini.' : 'Semua langkah bersih dari findings.'}
        </div>
      {:else}
        {#each visibleSteps as step, idx (stepNodeKey(step.order))}
          {@const lanes = buildLaneViews(step, findings)}
          {@const tables = stepTablesFor(step, captureMap)}
          {@const stepFindings = stepFindingsFor(step, findings)}
          {@const origins = originsByStepKey.get(stepNodeKey(step.order)) ?? []}
          {@const gap = formatGapMs(visibleSteps[idx - 1], step)}
          {@const primaryLane = lanes[0]}
          {@const durationMs = typeof step.start_ts_ms === 'number' && typeof step.end_ts_ms === 'number' ? Math.max(0, step.end_ts_ms - step.start_ts_ms) : null}

          {#if gap}
            <div class="pl-4 text-[10.5px] code-font num-tabular" style="color: var(--muted-foreground);">
              &darr; {gap}
            </div>
          {/if}

          <div
            data-testid="flow-timeline-step"
            class="rounded-lg border p-3 transition-colors"
            style="background-color: var(--background); border-color: {stepFindings.some((f) => f.severity === 'critical') ? 'rgba(239, 68, 68, 0.55)' : stepFindings.length > 0 ? 'rgba(245, 158, 11, 0.45)' : 'var(--border)'};"
          >
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex flex-wrap items-center gap-2 min-w-0">
                <span
                  class="code-font num-tabular rounded px-1.5 py-0.5 text-[10.5px] font-semibold"
                  style="background-color: var(--accent); color: var(--foreground);"
                >
                  Step {step.order}
                </span>

                {#each origins as origin (origin.id)}
                  <span
                    class="inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10.5px]"
                    style="border-color: rgba(96, 165, 250, 0.45); background-color: rgba(96, 165, 250, 0.1); color: #60A5FA;"
                    title={origin.call_site ?? origin.page}
                  >
                    <MousePointerClick class="h-3 w-3 shrink-0" />
                    <span class="font-medium truncate max-w-[180px]">
                      {origin.component ? `${origin.component}` : origin.action}
                    </span>
                    <span class="opacity-75 truncate max-w-[180px]">{origin.element}</span>
                  </span>
                {/each}

                {#if primaryLane}
                  <span
                    class="code-font rounded px-1 py-0.5 text-[10px] font-semibold uppercase"
                    style:color={methodColor(primaryLane.method)}
                    style:background-color="color-mix(in srgb, {methodColor(primaryLane.method)} 14%, transparent)"
                  >
                    {primaryLane.method}
                  </span>
                  <span class="code-font text-xs font-semibold truncate" title={primaryLane.normalized_route}>
                    {primaryLane.normalized_route}
                  </span>
                {/if}
              </div>

              <div class="flex items-center gap-2 shrink-0">
                {#if durationMs !== null}
                  <span class="code-font num-tabular text-[11px]" style="color: var(--muted-foreground);">
                    {durationMs}ms
                  </span>
                {/if}
                {#if primaryLane && captureId && captureStatus !== 'expired'}
                  <button
                    type="button"
                    onclick={() =>
                      nav.openTrace({
                        endpoint: primaryLane.endpoint,
                        method: primaryLane.method,
                        route: primaryLane.normalized_route,
                        captureId,
                        requestId: firstRequestId(step, primaryLane.method, primaryLane.normalized_route)
                      })}
                    class="inline-flex h-6 items-center gap-1 rounded border px-2 text-[11px] font-medium transition hover:bg-[var(--accent)]"
                    style="background-color: var(--card); border-color: var(--border); color: var(--foreground);"
                  >
                    <Activity class="h-3 w-3" />
                    <span>Trace</span>
                  </button>
                {/if}
              </div>
            </div>

            {#if lanes.length > 1 || tables.length > 0 || stepFindings.length > 0}
              <div class="mt-2.5 flex flex-wrap items-center gap-2 text-[11px]">
                {#if lanes.length > 1}
                  {#each lanes.slice(1) as extraLane (`${extraLane.method}-${extraLane.normalized_route}`)}
                    <button
                      type="button"
                      onclick={() => {
                        if (captureId && captureStatus !== 'expired') {
                          nav.openTrace({
                            endpoint: extraLane.endpoint,
                            method: extraLane.method,
                            route: extraLane.normalized_route,
                            captureId,
                            requestId: firstRequestId(step, extraLane.method, extraLane.normalized_route)
                          });
                        }
                      }}
                      class="code-font inline-flex items-center gap-1 rounded border px-1.5 py-0.5 hover:bg-[var(--accent)]"
                      style="border-color: var(--border); color: var(--muted-foreground);"
                    >
                      <span style:color={methodColor(extraLane.method)}>{extraLane.method}</span>
                      <span>{extraLane.normalized_route}</span>
                    </button>
                  {/each}
                {/if}

                {#each tables as tbl (tbl.table)}
                  <span
                    class="code-font num-tabular inline-flex items-center gap-1 rounded border px-1.5 py-0.5"
                    style="border-color: var(--border); background-color: var(--card); color: var(--muted-foreground);"
                  >
                    <Database class="h-2.5 w-2.5 shrink-0" />
                    <span style="color: var(--foreground);">{tbl.table}</span>
                    <span>{tbl.sqlCount} SQL</span>
                  </span>
                {/each}

                {#if stepFindings.length === 0}
                  <span class="inline-flex items-center gap-1 text-[#10B981]">
                    <CheckCircle2 class="h-3 w-3" />
                    <span>Clean</span>
                  </span>
                {:else}
                  {#each stepFindings as f (f.id)}
                    {@const meta = severityMeta(f.severity)}
                    <span
                      class="inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10.5px] font-medium"
                      style:color={meta.color}
                      style:border-color="color-mix(in srgb, {meta.color} 45%, transparent)"
                      title={f.summary}
                    >
                      {#if f.severity === 'critical'}
                        <AlertTriangle class="h-2.5 w-2.5 shrink-0" />
                      {:else if f.severity === 'high'}
                        <AlertCircle class="h-2.5 w-2.5 shrink-0" />
                      {:else}
                        <Gauge class="h-2.5 w-2.5 shrink-0" />
                      {/if}
                      <span class="code-font">{f.ruleId}</span>
                    </span>
                  {/each}
                {/if}
              </div>
            {/if}
          </div>
        {/each}
      {/if}
    </div>
  </div>
</div>
