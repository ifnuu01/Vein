<script lang="ts">
  // H2 (Hydrogen) replaces this stub. Props are the contract; keep them.
  import type { Capture, Finding } from '../../api/types';
  import type { NavActions, Scope } from '../../state/nav';

  interface Props {
    /** Findings of `scope`, loaded by App (`GET /api/findings`), already ordered by the daemon. */
    findings: Finding[];
    /** Load error; when set, show it with a retry, never an empty inbox. */
    findingsError: string | null;
    loaded: boolean;
    onRetry: () => Promise<void>;
    scope: Scope;
    captures: Capture[];
    nav: NavActions;
    onScopeChange: (s: Scope) => void;
  }
  let { scope }: Props = $props();
</script>

<section data-testid="findings-view" class="text-xs">Findings ({scope.kind})</section>
