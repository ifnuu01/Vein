<script lang="ts">
  /**
   * Docked Connection Waterfall (`model` from C2) with the Step Play transport in its
   * header (Prev, Play/Pause, Next, 1x/2x, Stop, `Step X/N` caption).
   *
   * Smart auto-close (AC#7): the panel remembers whether Step Play opened it. Stop, Esc or toggling
   * Step Play again close it only in that case; a panel the user opened stays open.
   */
  import { untrack, type Snippet } from 'svelte';
  import {
    AlignLeft,
    Database,
    Pause,
    Play,
    Repeat,
    SkipBack,
    SkipForward,
    Square,
    X
  } from 'lucide-svelte';
  import type { PlayFrame, WaterfallModel, WaterfallTick } from '../../waterfall/model';

  interface Props {
    model: WaterfallModel | null;
    frames: PlayFrame[];
    /** Recording in progress (U10): Step Play disabled. */
    disabled?: boolean;
    /** Tick clicked: the view selects the related SQL/table node. */
    onSelectTick: (tick: WaterfallTick) => void;
    /** Active frame changed (`null` = playback stopped). */
    onFrame: (frame: PlayFrame | null) => void;
    open?: boolean;
    stepActive?: boolean;
    playing?: boolean;
    playSpeed?: 1 | 2;
    pulseSeq?: number;
    telemetry?: Snippet;
  }

  let {
    model,
    frames,
    disabled = false,
    onSelectTick,
    onFrame,
    open = $bindable(false),
    stepActive = $bindable(false),
    playing = $bindable(false),
    playSpeed = $bindable<1 | 2>(1),
    pulseSeq = $bindable(0),
    telemetry
  }: Props = $props();

  let openedByPlay = $state(false);
  let activeIndex = $state<number | null>(null);
  let isPlaying = $state(false);
  let speed = $state<1 | 2>(1);
  let singleFrameProgress = $state<number | null>(null);

  const hasFrames = $derived(frames.length > 0);
  const activeFrame = $derived<PlayFrame | null>(
    activeIndex !== null && activeIndex >= 0 && activeIndex < frames.length
      ? (frames[activeIndex] ?? null)
      : null
  );
  const activeTickIds = $derived(new Set(activeFrame?.tickIds ?? []));

  const spanMs = $derived(
    model ? Math.max(1, model.windowEnd - model.windowStart) : 1
  );

  const playheadPct = $derived.by(() => {
    if (!model || !activeFrame) return null;
    const ts =
      frames.length === 1 && singleFrameProgress !== null
        ? activeFrame.start +
          (Math.max(activeFrame.end, activeFrame.start + 1) - activeFrame.start) *
            singleFrameProgress
        : activeFrame.start;
    return Math.max(0, Math.min(100, ((ts - model.windowStart) / spanMs) * 100));
  });

  $effect(() => {
    stepActive = activeIndex !== null;
    playing = isPlaying;
    playSpeed = speed;
  });

  function emitFrame(idx: number | null): void {
    if (idx === null || idx < 0 || idx >= frames.length) {
      onFrame(null);
      return;
    }
    const frame = frames[idx];
    onFrame(frame ?? null);
  }

  export function toggleUser(): void {
    if (open) {
      open = false;
      openedByPlay = false;
      if (activeIndex !== null) {
        activeIndex = null;
        isPlaying = false;
        singleFrameProgress = null;
        onFrame(null);
      }
      return;
    }
    open = true;
    openedByPlay = false;
  }

  export function toggleStepPlay(): void {
    if (disabled || frames.length === 0) return;
    if (activeIndex !== null) {
      stop();
      return;
    }
    if (!open) {
      open = true;
      openedByPlay = true;
    } else {
      openedByPlay = false;
    }
    activeIndex = 0;
    isPlaying = true;
    pulseSeq += 1;
    emitFrame(0);
  }

  export function stop(): void {
    activeIndex = null;
    isPlaying = false;
    singleFrameProgress = null;
    onFrame(null);
    if (openedByPlay) {
      open = false;
      openedByPlay = false;
    }
  }

  export function close(): void {
    open = false;
    openedByPlay = false;
    if (activeIndex !== null) {
      activeIndex = null;
      isPlaying = false;
      singleFrameProgress = null;
      onFrame(null);
    }
  }

  export function isStepPlaying(): boolean {
    return activeIndex !== null;
  }

  function handlePlayPause(): void {
    if (disabled || frames.length === 0) return;
    if (activeIndex === null) {
      activeIndex = 0;
      isPlaying = true;
      pulseSeq += 1;
      emitFrame(0);
      return;
    }
    if (isPlaying) {
      isPlaying = false;
      singleFrameProgress = null;
      return;
    }
    if (activeIndex >= frames.length - 1) {
      activeIndex = 0;
      emitFrame(0);
    }
    pulseSeq += 1;
    isPlaying = true;
  }

  function handlePrev(): void {
    if (disabled || frames.length === 0) return;
    const next = activeIndex === null ? 0 : Math.max(0, activeIndex - 1);
    activeIndex = next;
    pulseSeq += 1;
    emitFrame(next);
  }

  function handleNext(): void {
    if (disabled || frames.length === 0) return;
    const next = activeIndex === null ? 0 : Math.min(frames.length - 1, activeIndex + 1);
    activeIndex = next;
    pulseSeq += 1;
    emitFrame(next);
  }

  function toggleSpeed(): void {
    speed = speed === 1 ? 2 : 1;
  }

  function handleWindowKeyDown(e: KeyboardEvent): void {
    if (e.key !== 'Escape') return;
    if (open && openedByPlay) {
      e.preventDefault();
      stop();
    }
  }

  $effect(() => {
    const running = isPlaying;
    const currentSpeed = speed;
    const total = frames.length;
    if (!running || total === 0) return;

    const intervalMs = currentSpeed === 2 ? 900 : 1800;

    if (total === 1) {
      const startedAt = performance.now();
      let lastCycle = 0;
      let rafId = 0;
      const tick = (now: number) => {
        const elapsed = Math.max(0, now - startedAt);
        const cycle = Math.floor(elapsed / intervalMs);
        if (cycle > lastCycle) {
          lastCycle = cycle;
          pulseSeq += 1;
          emitFrame(0);
        }
        singleFrameProgress = (elapsed % intervalMs) / intervalMs;
        rafId = window.requestAnimationFrame(tick);
      };
      singleFrameProgress = 0;
      rafId = window.requestAnimationFrame(tick);
      return () => {
        window.cancelAnimationFrame(rafId);
        singleFrameProgress = null;
      };
    }

    const id = window.setInterval(() => {
      const current = untrack(() => activeIndex);
      if (current === null) {
        isPlaying = false;
        return;
      }
      const next = (current + 1) % total;
      activeIndex = next;
      pulseSeq += 1;
      emitFrame(next);
    }, intervalMs);

    return () => {
      window.clearInterval(id);
    };
  });

  $effect(() => {
    // Reset playback if frames disappear or model changes out from under an active index
    const total = frames.length;
    const current = untrack(() => activeIndex);
    if (current !== null && (total === 0 || current >= total)) {
      activeIndex = null;
      isPlaying = false;
      onFrame(null);
    }
  });

  function txColor(tx: WaterfallTick['tx']): string {
    if (tx === 'T') return '#F59E0B';
    if (tx === 'E') return '#EF4444';
    return 'var(--muted-foreground)';
  }

  function stopCanvasEvent(e: Event): void {
    e.stopPropagation();
  }
</script>

<svelte:window onkeydown={handleWindowKeyDown} />

<section
  data-testid="waterfall-dock"
  aria-label="Connection waterfall"
  class="hud-overlay nowheel nopan overscroll-contain selectable fixed bottom-16 left-3 right-3 z-20 mx-auto max-w-5xl overflow-hidden rounded-[10px] border shadow-md"
  class:hidden={!open}
  style="background-color: var(--card); border-color: var(--border);"
  onwheel={stopCanvasEvent}
  onpointerdown={stopCanvasEvent}
>
  <header
    class="flex flex-wrap items-center justify-between gap-2 border-b px-3.5 py-2 text-xs"
    style="border-color: var(--border);"
  >
    <div class="flex min-w-0 flex-wrap items-center gap-2">
      <AlignLeft class="h-3.5 w-3.5 shrink-0" style="color: var(--muted-foreground);" />
      <span class="shrink-0 font-semibold">Waterfall</span>

      {#if model && model.lanes.length > 0}
        <span class="code-font num-tabular text-[11px]" style="color: var(--muted-foreground);">
          {spanMs} ms · DB {model.dbTimeMs} ms · App {model.appTimeMs} ms
        </span>
      {/if}

      <div class="h-4 w-px shrink-0" style="background-color: var(--border);"></div>

      <div class="inline-flex items-center gap-0.5" role="group" aria-label="Step Play transport">
        <button
          type="button"
          aria-label="Prev"
          title={disabled ? 'Selesaikan rekaman dulu' : 'Prev'}
          disabled={disabled || !hasFrames || (activeIndex !== null && activeIndex <= 0)}
          onclick={handlePrev}
          class="flex h-6 w-6 items-center justify-center rounded transition-colors hover:bg-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-35 disabled:hover:bg-transparent"
          style="color: var(--muted-foreground);"
        >
          <SkipBack class="h-3 w-3" />
        </button>

        <button
          type="button"
          aria-label={isPlaying ? 'Pause' : 'Play'}
          title={disabled ? 'Selesaikan rekaman dulu' : isPlaying ? 'Pause' : 'Play'}
          disabled={disabled || !hasFrames}
          onclick={handlePlayPause}
          class="flex h-6 items-center gap-1 rounded px-2 text-[11px] font-medium transition-colors hover:bg-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-35 disabled:hover:bg-transparent"
          style:color={isPlaying ? 'var(--vein-primary)' : 'var(--foreground)'}
          style:background-color={isPlaying
            ? 'color-mix(in srgb, var(--vein-primary) 12%, transparent)'
            : 'transparent'}
        >
          {#if isPlaying}
            <Pause class="h-3 w-3" />
            <span>Pause</span>
          {:else}
            <Play class="h-3 w-3" />
            <span>Play</span>
          {/if}
        </button>

        <button
          type="button"
          aria-label="Next"
          title={disabled ? 'Selesaikan rekaman dulu' : 'Next'}
          disabled={disabled || !hasFrames || (activeIndex !== null && activeIndex >= frames.length - 1)}
          onclick={handleNext}
          class="flex h-6 w-6 items-center justify-center rounded transition-colors hover:bg-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-35 disabled:hover:bg-transparent"
          style="color: var(--muted-foreground);"
        >
          <SkipForward class="h-3 w-3" />
        </button>

        <button
          type="button"
          aria-label={speed === 2 ? '2x' : '1x'}
          title="Playback speed"
          disabled={disabled || !hasFrames}
          onclick={toggleSpeed}
          class="code-font num-tabular flex h-6 items-center justify-center rounded px-1.5 text-[10px] font-medium transition-colors hover:bg-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-35 disabled:hover:bg-transparent"
          style="color: var(--muted-foreground);"
        >
          {speed === 2 ? '2x' : '1x'}
        </button>

        <button
          type="button"
          aria-label="Stop"
          title={disabled ? 'Selesaikan rekaman dulu' : 'Stop'}
          disabled={disabled}
          onclick={stop}
          class="flex h-6 w-6 items-center justify-center rounded transition-colors hover:bg-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-35 disabled:hover:bg-transparent"
          style="color: var(--muted-foreground);"
        >
          <Square class="h-3 w-3" />
        </button>

        {#if isPlaying}
          <span
            class="ml-1 inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-medium"
            style="background-color: rgba(234, 75, 62, 0.12); color: var(--vein-primary);"
            title="Berulang otomatis sampai Stop atau Pause"
          >
            <Repeat class="h-2.5 w-2.5" aria-hidden="true" />
            <span>Loop</span>
          </span>
        {/if}
      </div>

      {#if activeFrame}
        <span
          data-testid="step-caption"
          class="code-font num-tabular max-w-[380px] truncate text-[11px] font-medium"
          style="color: var(--vein-primary);"
          title={activeFrame.caption}
        >
          {activeFrame.caption}
        </span>
      {/if}
    </div>

    <div class="flex shrink-0 items-center gap-3 text-[11px]" style="color: var(--muted-foreground);">
      <span class="inline-flex items-center gap-1" title="Tx Idle (I)">
        <span class="h-2 w-2 rounded-sm" style="background-color: var(--muted-foreground);"></span>
        I
      </span>
      <span class="inline-flex items-center gap-1" title="In Transaction (T)">
        <span class="h-2 w-2 rounded-sm" style="background-color: #F59E0B;"></span>
        T
      </span>
      <span class="inline-flex items-center gap-1" title="Failed (E)">
        <span class="h-2 w-2 rounded-sm" style="background-color: #EF4444;"></span>
        E
      </span>
      <button
        type="button"
        aria-label="Close waterfall"
        onclick={close}
        class="flex h-6 w-6 items-center justify-center rounded transition-colors hover:bg-[var(--accent)] hover:text-[var(--foreground)]"
      >
        <X class="h-3.5 w-3.5" />
      </button>
    </div>
  </header>

  {#if activeFrame && telemetry}
    <div class="border-b px-3.5 py-2 text-xs" style="border-color: var(--border); background-color: var(--background);">
      {@render telemetry()}
    </div>
  {/if}

  <div class="overscroll-contain max-h-52 space-y-2 overflow-x-auto overflow-y-auto p-3.5 text-xs">
    {#if !model || model.lanes.length === 0}
      <div class="py-2 text-center text-xs" style="color: var(--muted-foreground);">
        Tidak ada query SQL pada tampilan ini.
      </div>
    {:else}
      {#each model.lanes as lane (lane.connectionId)}
        <div data-testid="waterfall-lane" class="flex items-center gap-3">
          <div
            data-testid="waterfall-lane-label"
            title={lane.tooltip}
            class="code-font num-tabular flex w-44 shrink-0 items-center gap-1.5 truncate text-[11px]"
            style="color: var(--muted-foreground);"
          >
            <Database class="h-3 w-3 shrink-0" />
            <span class="truncate" style="color: var(--foreground);">{lane.label}</span>
          </div>

          <div
            class="relative h-7 flex-1 overflow-hidden rounded border"
            style="background-color: var(--background); border-color: var(--border);"
          >
            {#each model.appGaps as gap, idx (idx)}
              {@const gapLeft = Math.max(0, Math.min(100, ((gap.start - model.windowStart) / spanMs) * 100))}
              {@const gapWidth = Math.max(0, Math.min(100 - gapLeft, ((gap.end - gap.start) / spanMs) * 100))}
              <div
                aria-hidden="true"
                class="pointer-events-none absolute top-0 bottom-0 opacity-30"
                style:left="{gapLeft}%"
                style:width="{gapWidth}%"
                style="background-image: repeating-linear-gradient(135deg, transparent, transparent 4px, var(--border) 4px, var(--border) 5px);"
              ></div>
            {/each}

            {#if playheadPct !== null}
              <div
                aria-hidden="true"
                class="pointer-events-none absolute top-0 bottom-0 z-20 w-0.5"
                style:left="{playheadPct}%"
                style="background-color: var(--vein-primary);"
              ></div>
            {/if}

            {#each lane.ticks as tick (tick.queryId)}
              {@const isActive = activeTickIds.has(tick.queryId)}
              {@const leftPct = Math.max(0, Math.min(99.4, (tick.offsetMs / spanMs) * 100))}
              {@const widthPct = Math.max(0.4, (tick.durationMs / spanMs) * 100)}
              {@const isRepeated = tick.repeat > 1}
              <button
                type="button"
                data-testid="waterfall-tick"
                data-tx={tick.tx}
                data-repeat={tick.repeat}
                data-active={isActive ? 'true' : 'false'}
                title="{tick.sqlNormalized || tick.fingerprint} · {tick.durationMs} ms · Tx {tick.tx}{isRepeated ? ` · ${tick.repeat}x` : ''}"
                onclick={() => onSelectTick(tick)}
                class="absolute rounded-sm transition-opacity hover:opacity-90"
                class:z-10={isActive}
                style:top={isRepeated ? '3px' : '5px'}
                style:bottom={isRepeated ? '3px' : '5px'}
                style:left="{leftPct}%"
                style:width="{widthPct}%"
                style:min-width="3px"
                style:background-color={txColor(tick.tx)}
                style:outline={isActive
                  ? '2px solid var(--vein-primary)'
                  : isRepeated
                    ? '1px solid rgba(245, 158, 11, 0.55)'
                    : 'none'}
                style:outline-offset={isActive ? '1px' : '0px'}
              ></button>
            {/each}
          </div>
        </div>
      {/each}
    {/if}
  </div>
</section>
