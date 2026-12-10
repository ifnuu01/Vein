<script lang="ts">
  // H5 (Hydrogen) replaces this stub: Ctrl+K search, Setup modal, Export modal, live WS indicator.
  // Props are the contract; keep them.
  import type { Capture, DaemonStatusResponse } from '../../api/types';
  import type { NavActions, Scope } from '../../state/nav';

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
  }
  let { overlay }: Props = $props();
</script>

{#if overlay}<div data-testid="overlay-{overlay}"></div>{/if}
