<script lang="ts">
  /**
   * H1 stub. Live recording canvas of `tab.captureId`, fed by `bus` through the C1 reducer
   * (`lib/recording/reducer.ts`). Banner with the only `Stop & Save` button:
   * `apiClient.stopCapture(true)` -> `nav.finishRecording(captureId, flowId)`.
   */
  import type { LiveBus } from '../../recording/bus';
  import type { FlowTab, NavActions } from '../../state/nav';

  interface Props {
    tab: FlowTab;
    bus: LiveBus;
    nav: NavActions;
    /** Reload status + captures after the capture stopped. */
    onCapturesChanged: () => Promise<void>;
  }

  const props: Props = $props();
</script>

<div data-testid="recording-view" data-capture-id={props.tab.captureId}></div>
