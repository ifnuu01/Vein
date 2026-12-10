<script lang="ts">
  /**
   * H1 stub. Popover under the HUD `Capture` button: label input -> `apiClient.startCapture(label)`
   * -> `onStarted(captureId, label)`. Also links to the Setup overlay (`onOpenSetup`).
   * When a capture is already running it does not start another: it offers to open that recording.
   */
  import type { Capture } from '../../api/types';

  interface Props {
    open: boolean;
    activeCapture: Capture | null;
    onStarted: (captureId: string, label: string) => void;
    onOpenSetup: () => void;
    onClose: () => void;
  }

  const props: Props = $props();
</script>

{#if props.open}
  <div data-testid="capture-popover"></div>
{/if}
