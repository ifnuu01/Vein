<script lang="ts">
  /**
   * H3 stub. Per-tab compare card for a flow tab: the flow's capture against its pair from
   * `resolveComparePair` (`domain/compare.ts`), numbers from `GET /api/compare` only.
   */
  import type { CaptureListItem } from '../../api/types';
  import type { NavActions } from '../../state/nav';

  interface Props {
    captureId: string | null;
    captures: CaptureListItem[];
    nav: NavActions;
    /** Recording in progress (U10): Compare disabled. */
    disabled?: boolean;
  }

  const props: Props = $props();
  /** Stub: the package fills this in. */
  export const contract = (): Props => props;
</script>

<div data-testid="flow-compare-card"></div>
