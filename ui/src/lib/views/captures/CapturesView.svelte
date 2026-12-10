<script lang="ts">
  // H4 (Hydrogen) replaces this stub. Props are the contract; keep them.
  import type { Capture } from '../../api/types';
  import type { NavActions } from '../../state/nav';

  interface Props {
    captures: Capture[];
    diffPair: { before: string; after: string } | null;
    nav: NavActions;
    onCapturesChanged: () => Promise<void>;
  }
  let { captures }: Props = $props();
</script>

<section data-testid="captures-view" class="text-xs">{captures.length} captures</section>
