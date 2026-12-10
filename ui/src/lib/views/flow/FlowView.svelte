<script lang="ts">
  /**
   * H2 stub. A stored (or manual draft) Feature Flow: `GET/PUT/DELETE /api/flows/{id}`, Canvas
   * Text, Tidy + Undo, Collapse clean, rename. Mounts `WaterfallPanel` and `FlowCompareCard` (H3)
   * through their props only.
   */
  import type { CaptureListItem } from '../../api/types';
  import type { FlowTab, NavActions } from '../../state/nav';

  interface Props {
    tab: FlowTab;
    captures: CaptureListItem[];
    nav: NavActions;
    onCapturesChanged: () => Promise<void>;
  }

  const props: Props = $props();
</script>

<div data-testid="flow-view" data-flow-id={props.tab.flowId ?? ''}></div>
