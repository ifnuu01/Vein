<script lang="ts">
  // H3 (Hydrogen) replaces this stub. Props are the contract; keep them.
  import type { Capture } from '../../api/types';
  import type { NavActions, TraceTab } from '../../state/nav';

  interface Props {
    tab: TraceTab;
    captures: Capture[];
    nav: NavActions;
  }
  let { tab }: Props = $props();
</script>

<section data-testid="trace-view" class="text-xs">{tab.endpoint}</section>
