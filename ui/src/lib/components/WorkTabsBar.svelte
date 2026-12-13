<script lang="ts">
  import { ChevronDown, ChevronLeft, ChevronRight, GitBranch, Layers, X } from 'lucide-svelte';
  import type { CaptureListItem } from '../api/types';
  import { methodColor } from '../domain/severity';
  import type { FlowTab, NavActions, TraceTab } from '../state/nav';
  import FlowMenu from '../views/flow/FlowMenu.svelte';

  interface Props {
    traces: TraceTab[];
    flows: FlowTab[];
    captures: CaptureListItem[];
    activeTabKey: string;
    nav: NavActions;
  }

  let { traces, flows, captures, activeTabKey, nav }: Props = $props();

  let scrollerEl = $state<HTMLDivElement | null>(null);
  let menuRootEl = $state<HTMLDivElement | null>(null);
  let canScrollLeft = $state(false);
  let canScrollRight = $state(false);
  let switcherOpen = $state(false);

  const totalOpenTabs = $derived(traces.length + flows.length);

  const duplicateEndpoints = $derived.by(() => {
    const counts: Record<string, number> = {};
    for (const t of traces) {
      counts[t.endpoint] = (counts[t.endpoint] ?? 0) + 1;
    }
    return counts;
  });

  function captureBadgeFor(captureId: string | null): string {
    if (!captureId) return 'rolling';
    const found = captures.find((c) => c.id === captureId);
    return found ? found.label : captureId.slice(0, 10);
  }

  function updateScrollFlags(): void {
    const el = scrollerEl;
    if (!el) {
      canScrollLeft = false;
      canScrollRight = false;
      return;
    }
    canScrollLeft = el.scrollLeft > 4;
    canScrollRight = el.scrollLeft + el.clientWidth < el.scrollWidth - 4;
  }

  function scrollByDelta(dx: number): void {
    scrollerEl?.scrollBy({ left: dx, behavior: 'smooth' });
  }

  function closeAllWorkTabs(): void {
    for (const t of [...traces]) nav.closeTrace(t.key);
    for (const f of [...flows]) {
      if (!f.recording) nav.closeFlow(f.key);
    }
    switcherOpen = false;
  }

  $effect(() => {
    const el = scrollerEl;
    if (!el) return;
    updateScrollFlags();
    const ro = new ResizeObserver(() => updateScrollFlags());
    ro.observe(el);
    return () => ro.disconnect();
  });

  $effect(() => {
    void traces.length;
    void flows.length;
    const el = scrollerEl;
    if (!el) return;
    const id = requestAnimationFrame(() => updateScrollFlags());
    return () => cancelAnimationFrame(id);
  });

  $effect(() => {
    const key = activeTabKey;
    const el = scrollerEl;
    if (!el) return;
    const activeBtn = el.querySelector<HTMLElement>('[aria-current="page"]');
    const chip = activeBtn?.closest<HTMLElement>('[data-work-tab-key]');
    if (chip && chip.dataset.workTabKey === key) {
      chip.scrollIntoView({ block: 'nearest', inline: 'nearest', behavior: 'smooth' });
    }
  });

  $effect(() => {
    if (!switcherOpen) return;
    const onPointerDown = (e: PointerEvent) => {
      if (menuRootEl && e.target instanceof Node && !menuRootEl.contains(e.target)) {
        switcherOpen = false;
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') switcherOpen = false;
    };
    window.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  });
</script>

<div class="flex h-full min-w-0 flex-1 items-center gap-1">
  {#if canScrollLeft}
    <button
      type="button"
      aria-label="Geser tab ke kiri"
      onclick={() => scrollByDelta(-180)}
      class="inline-flex h-6 w-5 shrink-0 items-center justify-center rounded border transition-colors hover:bg-[var(--accent)]"
      style="background-color: var(--background); border-color: var(--border); color: var(--muted-foreground);"
    >
      <ChevronLeft class="h-3.5 w-3.5" aria-hidden="true" />
    </button>
  {/if}

  <div
    bind:this={scrollerEl}
    onscroll={updateScrollFlags}
    class="no-scrollbar flex h-full min-w-0 flex-1 items-center gap-1 overflow-x-auto scroll-smooth"
  >
    {#each traces as t (t.key)}
      {@const active = t.key === activeTabKey}
      {@const isDuplicate = (duplicateEndpoints[t.endpoint] ?? 0) > 1}
      {@const capLabel = captureBadgeFor(t.captureId)}
      <div
        data-testid="trace-tab"
        data-work-tab-key={t.key}
        class="relative flex h-7 max-w-[232px] shrink-0 items-center gap-1.5 rounded-md border px-2 text-xs transition-colors"
        style:background-color={active ? 'var(--accent)' : 'var(--background)'}
        style:border-color={active ? 'rgba(234, 75, 62, 0.55)' : 'var(--border)'}
        style:color={active ? 'var(--foreground)' : 'var(--muted-foreground)'}
      >
        <button
          type="button"
          class="flex min-w-0 items-center gap-1.5 text-left"
          aria-current={active ? 'page' : undefined}
          title="{t.endpoint} ({capLabel})"
          onclick={() => nav.select(t.key)}
        >
          <span
            class="code-font shrink-0 rounded px-1 py-0.5 text-[9.5px] font-semibold uppercase leading-none"
            style:color={methodColor(t.method)}
            style:background-color="color-mix(in srgb, {methodColor(t.method)} 15%, transparent)"
          >
            {t.method}
          </span>
          <span class="code-font truncate text-[11.5px] font-medium">
            {t.route}
          </span>
          {#if isDuplicate}
            <span
              class="shrink-0 max-w-[66px] truncate rounded px-1 py-0.5 text-[9.5px] font-medium"
              style="background-color: var(--card); color: var(--muted-foreground);"
            >
              {capLabel}
            </span>
          {/if}
        </button>

        <button
          type="button"
          aria-label="Close trace tab"
          onclick={() => nav.closeTrace(t.key)}
          class="inline-flex h-4 w-4 shrink-0 items-center justify-center rounded transition-colors hover:bg-[var(--card)] hover:text-[var(--foreground)]"
          style="color: var(--muted-foreground);"
        >
          <X class="h-3 w-3" aria-hidden="true" />
        </button>

        {#if active}
          <span
            class="pointer-events-none absolute right-1.5 bottom-0 left-1.5 h-0.5 rounded-full"
            style="background-color: var(--vein-primary);"
          ></span>
        {/if}
      </div>
    {/each}

    {#each flows as f (f.key)}
      {@const active = f.key === activeTabKey}
      <div
        data-testid="flow-tab"
        data-work-tab-key={f.key}
        data-recording={f.recording ? 'true' : 'false'}
        class="relative flex h-7 max-w-[196px] shrink-0 items-center gap-1.5 rounded-md border px-2 text-xs transition-colors"
        style:background-color={active ? 'var(--accent)' : 'var(--background)'}
        style:border-color={f.recording
          ? 'rgba(239, 68, 68, 0.6)'
          : active
            ? 'rgba(234, 75, 62, 0.55)'
            : 'var(--border)'}
        style:color={active ? 'var(--foreground)' : 'var(--muted-foreground)'}
      >
        <button
          type="button"
          class="flex min-w-0 items-center gap-1.5 text-left"
          aria-current={active ? 'page' : undefined}
          title={f.title}
          onclick={() => nav.select(f.key)}
        >
          {#if f.recording}
            <span
              class="h-1.5 w-1.5 shrink-0 animate-pulse rounded-full"
              style="background-color: var(--vein-critical);"
            ></span>
          {:else}
            <GitBranch
              class="h-3 w-3 shrink-0"
              style="color: {active ? '#EA4B3E' : 'var(--muted-foreground)'};"
              aria-hidden="true"
            />
          {/if}
          <span class="truncate text-[11.5px] font-medium">{f.title}</span>
        </button>

        {#if !f.recording}
          <button
            type="button"
            aria-label="Close flow tab"
            onclick={() => nav.closeFlow(f.key)}
            class="inline-flex h-4 w-4 shrink-0 items-center justify-center rounded transition-colors hover:bg-[var(--card)] hover:text-[var(--foreground)]"
            style="color: var(--muted-foreground);"
          >
            <X class="h-3 w-3" aria-hidden="true" />
          </button>
        {/if}

        {#if active}
          <span
            class="pointer-events-none absolute right-1.5 bottom-0 left-1.5 h-0.5 rounded-full"
            style="background-color: var(--vein-primary);"
          ></span>
        {/if}
      </div>
    {/each}
  </div>

  {#if canScrollRight}
    <button
      type="button"
      aria-label="Geser tab ke kanan"
      onclick={() => scrollByDelta(180)}
      class="inline-flex h-6 w-5 shrink-0 items-center justify-center rounded border transition-colors hover:bg-[var(--accent)]"
      style="background-color: var(--background); border-color: var(--border); color: var(--muted-foreground);"
    >
      <ChevronRight class="h-3.5 w-3.5" aria-hidden="true" />
    </button>
  {/if}

  <div class="flex h-full shrink-0 items-center gap-1">
    <FlowMenu {nav} />

    {#if totalOpenTabs >= 2}
      <div bind:this={menuRootEl} class="relative flex h-full items-center">
        <button
          type="button"
          data-testid="tabs-overflow-button"
          aria-haspopup="menu"
          aria-expanded={switcherOpen}
          aria-label="Semua tab terbuka ({totalOpenTabs})"
          title="Daftar tab terbuka ({totalOpenTabs})"
          onclick={() => (switcherOpen = !switcherOpen)}
          class="inline-flex h-6 items-center gap-1 rounded border px-1.5 text-[11px] font-medium transition-colors hover:bg-[var(--accent)]"
          style="background-color: {switcherOpen
            ? 'var(--accent)'
            : 'var(--background)'}; border-color: var(--border); color: var(--foreground);"
        >
          <Layers class="h-3 w-3 shrink-0" style="color: var(--muted-foreground);" aria-hidden="true" />
          <span class="code-font num-tabular">{totalOpenTabs}</span>
          <ChevronDown class="h-3 w-3 shrink-0" style="color: var(--muted-foreground);" aria-hidden="true" />
        </button>

        {#if switcherOpen}
          <div
            role="menu"
            tabindex="-1"
            aria-label="Tab terbuka"
            onwheel={(e) => e.stopPropagation()}
            onpointerdown={(e) => e.stopPropagation()}
            class="overscroll-contain absolute top-full right-0 z-50 mt-1.5 flex max-h-72 w-72 flex-col rounded-[10px] border p-1 shadow-xl"
            style="background-color: var(--card); border-color: var(--border);"
          >
            <div class="overflow-y-auto overscroll-contain">
              {#if traces.length > 0}
                <div
                  class="px-2 py-1 text-[10px] font-semibold uppercase tracking-wide"
                  style="color: var(--muted-foreground);"
                >
                  Endpoint Traces ({traces.length})
                </div>
                {#each traces as t (t.key)}
                  {@const active = t.key === activeTabKey}
                  {@const capLabel = captureBadgeFor(t.captureId)}
                  <div
                    class="flex items-center gap-1 rounded-md px-1.5 py-1 transition-colors hover:bg-[var(--accent)]"
                    style:background-color={active ? 'var(--accent)' : 'transparent'}
                  >
                    <button
                      type="button"
                      role="menuitem"
                      onclick={() => {
                        nav.select(t.key);
                        switcherOpen = false;
                      }}
                      class="flex min-w-0 flex-1 items-center gap-1.5 text-left text-xs"
                      style="color: var(--foreground);"
                    >
                      <span
                        class="code-font shrink-0 rounded px-1 py-0.5 text-[9.5px] font-semibold uppercase"
                        style:color={methodColor(t.method)}
                        style:background-color="color-mix(in srgb, {methodColor(t.method)} 15%, transparent)"
                      >
                        {t.method}
                      </span>
                      <span class="code-font truncate text-[11.5px]">{t.route}</span>
                      <span class="shrink-0 truncate text-[10px]" style="color: var(--muted-foreground);">
                        {capLabel}
                      </span>
                    </button>
                    <button
                      type="button"
                      aria-label="Tutup {t.endpoint}"
                      onclick={() => nav.closeTrace(t.key)}
                      class="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded hover:bg-[var(--card)]"
                      style="color: var(--muted-foreground);"
                    >
                      <X class="h-3 w-3" aria-hidden="true" />
                    </button>
                  </div>
                {/each}
              {/if}

              {#if flows.length > 0}
                <div
                  class="mt-1 px-2 py-1 text-[10px] font-semibold uppercase tracking-wide"
                  style="color: var(--muted-foreground);"
                >
                  Feature Flows ({flows.length})
                </div>
                {#each flows as f (f.key)}
                  {@const active = f.key === activeTabKey}
                  <div
                    class="flex items-center gap-1 rounded-md px-1.5 py-1 transition-colors hover:bg-[var(--accent)]"
                    style:background-color={active ? 'var(--accent)' : 'transparent'}
                  >
                    <button
                      type="button"
                      role="menuitem"
                      onclick={() => {
                        nav.select(f.key);
                        switcherOpen = false;
                      }}
                      class="flex min-w-0 flex-1 items-center gap-1.5 text-left text-xs"
                      style="color: var(--foreground);"
                    >
                      <GitBranch
                        class="h-3 w-3 shrink-0"
                        style="color: {f.recording ? 'var(--vein-critical)' : 'var(--muted-foreground)'};"
                        aria-hidden="true"
                      />
                      <span class="truncate text-[11.5px]">{f.title}</span>
                    </button>
                    {#if !f.recording}
                      <button
                        type="button"
                        aria-label="Tutup {f.title}"
                        onclick={() => nav.closeFlow(f.key)}
                        class="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded hover:bg-[var(--card)]"
                        style="color: var(--muted-foreground);"
                      >
                        <X class="h-3 w-3" aria-hidden="true" />
                      </button>
                    {/if}
                  </div>
                {/each}
              {/if}
            </div>

            <div class="mt-1 border-t pt-1" style="border-color: var(--border);">
              <button
                type="button"
                role="menuitem"
                onclick={closeAllWorkTabs}
                class="w-full rounded-md px-2 py-1.5 text-left text-[11px] font-medium transition-colors hover:bg-[var(--accent)]"
                style="color: var(--muted-foreground);"
              >
                Tutup semua tab
              </button>
            </div>
          </div>
        {/if}
      </div>
    {/if}
  </div>
</div>
