<script lang="ts">
  /**
   * H2 stub. Menu behind the `+` at the end of the HUD tabs: saved flows (`GET /api/flows`) and
   * `Flow manual baru`. Picks call `nav.openFlow(...)`.
   */
  import type { NavActions } from '../../state/nav';

  interface Props {
    nav: NavActions;
  }

  const props: Props = $props();
  /** Stub: the package fills this in. */
  export const contract = (): Props => props;
</script>

<button type="button" data-testid="flow-menu-button" aria-label="Buka atau buat Feature Flow">+</button>
