<script lang="ts">
  // H3 (Hydrogen) replaces this stub. Props are the contract; keep them.
  import type { NavActions, Scope } from '../../state/nav';

  interface Props {
    scope: Scope;
    focus: string | null;
    nav: NavActions;
  }
  let { scope }: Props = $props();
</script>

<section data-testid="map-view" class="text-xs">App Map ({scope.kind})</section>
