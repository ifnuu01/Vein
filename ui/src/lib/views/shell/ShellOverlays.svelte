<script lang="ts">
  import { onMount } from 'svelte';
  import { Monitor, WifiOff } from 'lucide-svelte';
  import type { Capture, DaemonStatusResponse, UiEvent } from '../../api/types';
  import { connectLive, type LiveState } from '../../api/ws';
  import type { NavActions, Scope } from '../../state/nav';
  import ExportModal from './ExportModal.svelte';
  import SearchPalette from './SearchPalette.svelte';
  import SetupModal from './SetupModal.svelte';

  export type Overlay = 'search' | 'export' | 'setup' | null;

  interface Props {
    overlay: Overlay;
    status: DaemonStatusResponse | null;
    captures: Capture[];
    scope: Scope;
    nav: NavActions;
    /** True below 1024px (K10): show the reading-mode banner; App already hides the canvases. */
    narrow: boolean;
    onClose: () => void;
    /** Called when the live WS says data changed (`request_settled`, `finding_detected`, `capture_*`, `resync_needed`). */
    onLiveChange: () => void;
    /** Every WS event, plus a synthetic `resync_needed` after a reconnect (events were lost). */
    onUiEvent?: (event: UiEvent) => void;
  }

  let { overlay, status, captures, scope, nav, narrow, onClose, onLiveChange, onUiEvent }: Props = $props();

  let internalSearchOpen = $state(false);
  let liveState = $state<LiveState>('live');

  const searchOpen = $derived(overlay === 'search' || internalSearchOpen);
  const activeCapture = $derived(status?.active_capture ?? null);

  let liveTimer: ReturnType<typeof setTimeout> | null = null;

  /** Throttle, not debounce: steady traffic must still refresh at most every 300 ms. */
  function scheduleLiveChange(): void {
    if (liveTimer !== null) return;
    liveTimer = setTimeout(() => {
      liveTimer = null;
      onLiveChange();
    }, 300);
  }

  function handleWsEvent(event: UiEvent): void {
    onUiEvent?.(event);
    if (
      event.type === 'request_settled' ||
      event.type === 'finding_detected' ||
      event.type === 'capture_started' ||
      event.type === 'capture_stopped' ||
      event.type === 'resync_needed'
    ) {
      scheduleLiveChange();
    }
  }

  onMount(() => {
    let prevState: LiveState = 'live';
    const disconnect = connectLive(handleWsEvent, (nextState) => {
      if (prevState === 'reconnecting' && nextState === 'live') {
        onUiEvent?.({ type: 'resync_needed', dropped: 0 });
        scheduleLiveChange();
      }
      prevState = nextState;
      liveState = nextState;
    });

    return () => {
      disconnect();
      if (liveTimer !== null) {
        clearTimeout(liveTimer);
        liveTimer = null;
      }
    };
  });

  function isEditableTarget(target: EventTarget | null): boolean {
    if (!(target instanceof HTMLElement)) return false;
    const tag = target.tagName;
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
    return target.isContentEditable;
  }

  function closeSearch(): void {
    if (internalSearchOpen) {
      internalSearchOpen = false;
    } else if (overlay === 'search') {
      onClose();
    }
  }

  function handleGlobalKeyDown(e: KeyboardEvent): void {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      if (isEditableTarget(e.target)) return;
      e.preventDefault();
      internalSearchOpen = true;
      return;
    }

    if (e.key === 'Escape') {
      if (internalSearchOpen) {
        e.preventDefault();
        internalSearchOpen = false;
        return;
      }
      if (overlay !== null) {
        e.preventDefault();
        onClose();
      }
    }
  }
</script>

<svelte:window onkeydown={handleGlobalKeyDown} />

{#if narrow}
  <div
    data-testid="reading-mode-banner"
    role="status"
    class="hud-overlay fixed top-14 left-4 right-4 z-30 flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs shadow-sm"
    style="background-color: var(--card); border-color: var(--border); color: var(--muted-foreground);"
  >
    <Monitor class="h-3.5 w-3.5 shrink-0" style="color: var(--vein-high);" />
    <span class="truncate">Open on a wider screen for canvas views</span>
  </div>
{/if}

{#if activeCapture}
  <div
    data-testid="live-capture"
    role="status"
    class="hud-overlay overscroll-contain fixed left-1/2 z-20 flex max-w-[calc(100vw-24px)] -translate-x-1/2 items-center gap-2 rounded-[10px] border px-3 py-1.5 text-xs shadow-sm"
    style="top: {narrow ? '98px' : 'var(--hud-top, 60px)'}; background-color: var(--card); border-color: color-mix(in srgb, var(--vein-primary) 60%, transparent);"
    onpointerdown={(e) => e.stopPropagation()}
    onwheel={(e) => e.stopPropagation()}
  >
    <span
      class="h-2 w-2 shrink-0 rounded-full"
      style="background-color: var(--vein-primary);"
      aria-hidden="true"
    ></span>
    <span class="truncate font-semibold">{activeCapture.label}</span>
  </div>
{/if}

{#if liveState === 'reconnecting'}
  <div
    role="status"
    aria-live="polite"
    class="hud-overlay fixed right-3 bottom-3 z-30 flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] shadow-sm"
    style="background-color: var(--card); border-color: var(--border); color: var(--muted-foreground);"
  >
    <WifiOff class="h-3 w-3 shrink-0" style="color: var(--vein-high);" />
    <span>Reconnecting...</span>
  </div>
{/if}

{#if overlay === 'export'}
  <ExportModal {captures} {scope} {onClose} />
{:else if overlay === 'setup'}
  <SetupModal {status} {onClose} onCaptureChanged={onLiveChange} />
{/if}

{#if searchOpen}
  <SearchPalette {scope} {nav} onClose={closeSearch} />
{/if}
