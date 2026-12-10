<script lang="ts">
  // H2 (Hydrogen) replaces this stub: List drawer with Findings / Requests tabs, virtualized.
  // Props are the contract; keep them.
  import type { Finding } from '../../api/types';
  import type { NavActions, Scope } from '../../state/nav';

  interface Props {
    open: boolean;
    scope: Scope;
    findings: Finding[];
    nav: NavActions;
    onClose: () => void;
  }
  let { open }: Props = $props();
</script>

{#if open}<aside data-testid="list-drawer"></aside>{/if}
