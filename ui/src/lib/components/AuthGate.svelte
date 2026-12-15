<script lang="ts">
  import { Check, Copy, KeyRound, Terminal } from 'lucide-svelte';

  interface Props {
    errorMessage?: string | null;
    submitting?: boolean;
    onSubmitToken: (token: string) => void;
  }

  let { errorMessage = null, submitting = false, onSubmitToken }: Props = $props();

  let tokenInput = $state('');
  let copied = $state(false);

  async function copyStatusCommand(): Promise<void> {
    if (typeof navigator === 'undefined' || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText('vein status');
      copied = true;
      window.setTimeout(() => {
        copied = false;
      }, 1600);
    } catch {
      copied = false;
    }
  }

  function handleSubmit(event: SubmitEvent): void {
    event.preventDefault();
    const raw = tokenInput.trim();
    if (!raw) return;
    const match = raw.match(/[?&]token=([^&#\s]+)/);
    const extracted = match && match[1] ? decodeURIComponent(match[1]) : raw;
    onSubmitToken(extracted.trim());
  }
</script>

<main
  class="flex min-h-screen w-full items-center justify-center p-6 canvas-dot-grid"
  aria-labelledby="vein-auth-title"
>
  <section
    class="w-full max-w-md rounded-xl border p-6"
    style="background-color: var(--card); border-color: var(--border);"
  >
    <div class="mb-5 flex items-center gap-3">
      <svg
        width="26"
        height="26"
        viewBox="0 0 32 32"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
        class="shrink-0"
      >
        <path
          d="M6.5 6.5L15 24.5"
          stroke="currentColor"
          stroke-width="2.7"
          stroke-linecap="round"
        />
        <path
          d="M15 24.5L23 6.5"
          stroke="#EA4B3E"
          stroke-width="2.5"
          stroke-linecap="round"
        />
        <path
          d="M17.5 18.8C19.5 15.6 22.8 13.8 27 10.5"
          stroke="#EA4B3E"
          stroke-width="2.1"
          stroke-linecap="round"
        />
        <circle cx="15" cy="24.5" r="2.1" fill="#EA4B3E" />
        <circle cx="23" cy="6.5" r="1.8" fill="#EA4B3E" />
        <circle cx="27" cy="10.5" r="1.8" fill="#EA4B3E" />
      </svg>
      <div>
        <h1 id="vein-auth-title" class="text-base font-semibold tracking-tight">
          Local UI Authentication Required
        </h1>
        <p class="text-xs" style="color: var(--muted-foreground);">
          UI session is protected by a workspace cookie. Open a tokenized URL or paste a token from the CLI.
        </p>
      </div>
    </div>

    <div
      class="mb-4 flex items-center justify-between gap-2 rounded-lg border px-3 py-2"
      style="background-color: var(--background); border-color: var(--border);"
    >
      <div class="flex min-w-0 items-center gap-2">
        <Terminal class="h-3.5 w-3.5 shrink-0" style="color: var(--muted-foreground);" />
        <code class="code-font truncate text-xs">vein status</code>
      </div>
      <button
        type="button"
        onclick={copyStatusCommand}
        class="inline-flex h-7 items-center gap-1.5 rounded border px-2 text-xs font-medium transition-colors"
        style="background-color: var(--card); border-color: var(--border); color: var(--foreground);"
      >
        {#if copied}
          <Check class="h-3.5 w-3.5" style="color: var(--vein-ok);" />
          <span>Copied</span>
        {:else}
          <Copy class="h-3.5 w-3.5" style="color: var(--muted-foreground);" />
          <span>Copy</span>
        {/if}
      </button>
    </div>

    <form onsubmit={handleSubmit} class="space-y-3">
      <label class="block text-xs font-medium" for="vein-token-input">
        Token or UI URL from <span class="code-font">vein status</span>
      </label>
      <div class="flex gap-2">
        <div
          class="flex flex-1 items-center gap-2 rounded-lg border px-2.5"
          style="background-color: var(--background); border-color: var(--border);"
        >
          <KeyRound class="h-3.5 w-3.5 shrink-0" style="color: var(--muted-foreground);" />
          <input
            id="vein-token-input"
            type="password"
            autocomplete="off"
            spellcheck="false"
            placeholder="Paste token or ?token=..."
            bind:value={tokenInput}
            class="borderless-input code-font h-8 w-full bg-transparent text-xs"
            style="color: var(--foreground);"
          />
        </div>
        <button
          type="submit"
          disabled={submitting || tokenInput.trim().length === 0}
          class="inline-flex h-8 shrink-0 items-center rounded-lg px-3.5 text-xs font-medium text-white transition-opacity"
          style="background-color: var(--vein-primary);"
        >
          {submitting ? 'Verifying...' : 'Sign in'}
        </button>
      </div>
      {#if errorMessage}
        <p class="text-xs" style="color: var(--vein-critical);" role="alert">
          {errorMessage}
        </p>
      {/if}
    </form>
  </section>
</main>
