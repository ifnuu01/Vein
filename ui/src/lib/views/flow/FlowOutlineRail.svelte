<script lang="ts">
  import { ChevronDown, ChevronRight, X } from 'lucide-svelte';
  import { SvelteSet } from 'svelte/reactivity';
  import type { FeOrigin, Finding, FlowStep } from '../../api/types';
  import { methodColor } from '../../domain/severity';
  import { stepLanes } from '../../flow/steps';
  import { groupStepsByPage } from './flowCamera';
  import { stepFindingsFor } from './flowGraph';
  import { stepNodeKey } from './flowTypes';

  interface Props {
    steps: FlowStep[];
    findings: Finding[];
    feOrigins: FeOrigin[];
    requestTraceIds: ReadonlyMap<string, string | null>;
    selectedNodeId: string | null;
    playStepKey: string | null;
    onJumpToStep: (stepKey: string) => void;
    onClose: () => void;
  }

  let {
    steps,
    findings,
    feOrigins,
    requestTraceIds,
    selectedNodeId,
    playStepKey,
    onJumpToStep,
    onClose
  }: Props = $props();

  const collapsedPages = new SvelteSet<string>();
  const pageGroups = $derived(groupStepsByPage(steps, feOrigins, requestTraceIds));
  const showPageHeaders = $derived(pageGroups.length > 1);

  function togglePage(key: string): void {
    if (collapsedPages.has(key)) collapsedPages.delete(key);
    else collapsedPages.add(key);
  }

  function stopCanvasEvent(e: Event): void {
    e.stopPropagation();
  }
</script>

<aside
  data-testid="flow-outline"
  aria-label="Navigasi langkah flow"
  class="hud-overlay nowheel nopan overscroll-contain fixed left-3 z-20 flex w-[248px] flex-col rounded-xl border shadow-md"
  style="top: var(--hud-top, 68px); max-height: calc(100vh - 168px); background-color: var(--card); border-color: var(--border);"
  onwheel={stopCanvasEvent}
  onpointerdown={stopCanvasEvent}
>
  <div
    class="flex h-9 shrink-0 items-center justify-between border-b px-3 text-xs"
    style="border-color: var(--border);"
  >
    <div class="flex items-center gap-1.5">
      <span class="font-semibold" style="color: var(--foreground);">Steps</span>
      <span
        class="code-font num-tabular rounded px-1.5 py-0.5 text-[10px]"
        style="background-color: var(--background); color: var(--muted-foreground);"
      >
        {steps.length}
      </span>
    </div>
    <button
      type="button"
      aria-label="Tutup outline"
      onclick={onClose}
      class="inline-flex h-6 w-6 items-center justify-center rounded-md transition-colors hover:bg-[var(--accent)]"
      style="color: var(--muted-foreground);"
    >
      <X class="h-3.5 w-3.5" aria-hidden="true" />
    </button>
  </div>

  <div class="min-h-0 flex-1 overflow-y-auto overscroll-contain p-1.5 space-y-1">
    {#each pageGroups as grp (grp.key)}
      {@const isCollapsed = showPageHeaders && collapsedPages.has(grp.key)}
      <div>
        {#if showPageHeaders}
          <button
            type="button"
            onclick={() => togglePage(grp.key)}
            class="flex w-full items-center justify-between gap-1 rounded-lg px-2 py-1 text-left text-[11px] font-medium transition-colors hover:bg-[var(--accent)]/60"
            style="color: var(--muted-foreground);"
          >
            <span class="flex min-w-0 items-center gap-1">
              {#if isCollapsed}
                <ChevronRight class="h-3 w-3 shrink-0" />
              {:else}
                <ChevronDown class="h-3 w-3 shrink-0" />
              {/if}
              <span class="code-font truncate">{grp.page}</span>
            </span>
            <span class="code-font num-tabular text-[10px]">{grp.steps.length}</span>
          </button>
        {/if}

        {#if !isCollapsed}
          <div class="space-y-0.5">
            {#each grp.steps as step (step.order)}
              {@const key = stepNodeKey(step.order)}
              {@const lanes = stepLanes(step)}
              {@const primary = lanes[0]}
              {@const stepFindings = stepFindingsFor(step, findings)}
              {@const topSev = stepFindings[0]?.severity ?? null}
              {@const active = key === playStepKey || key === selectedNodeId}
              <button
                type="button"
                data-testid="flow-outline-step"
                data-step-key={key}
                onclick={() => onJumpToStep(key)}
                class="flex w-full items-center justify-between gap-1.5 rounded-lg px-2 py-1.5 text-left text-xs transition-colors hover:bg-[var(--accent)]/70"
                style:background-color={active ? 'var(--accent)' : 'transparent'}
              >
                <span class="flex min-w-0 flex-1 items-center gap-1.5">
                  <span
                    class="code-font num-tabular w-4 shrink-0 text-[10.5px]"
                    style="color: {active ? '#EA4B3E' : 'var(--muted-foreground)'};"
                  >
                    {step.order}
                  </span>
                  {#if primary}
                    <span
                      class="code-font shrink-0 text-[10.5px] font-semibold uppercase"
                      style:color={methodColor(primary.method)}
                    >
                      {primary.method}
                    </span>
                    <span
                      class="code-font truncate text-[11px]"
                      style:color={active ? 'var(--foreground)' : 'var(--muted-foreground)'}
                      title={primary.normalized_route}
                    >
                      {primary.normalized_route}
                    </span>
                  {/if}
                </span>
                {#if topSev}
                  <span
                    class="h-1.5 w-1.5 shrink-0 rounded-full"
                    style:background-color={topSev === 'critical'
                      ? '#EF4444'
                      : topSev === 'high'
                        ? '#F59E0B'
                        : 'var(--muted-foreground)'}
                    title="{stepFindings.length} finding(s)"
                  ></span>
                {/if}
              </button>
            {/each}
          </div>
        {/if}
      </div>
    {/each}
  </div>
</aside>
