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
          d="M16 4V11.5M16 11.5L9.5 18.5V27.5M16 11.5L22.5 18.5V27.5M9.5 18.5L5.5 23.5"
          stroke="currentColor"
          stroke-width="2.1"
          stroke-linecap="round"
          stroke-linejoin="round"
        />
        <path
          d="M16 11.5L22.5 18.5L26.5 23.5"
          stroke="#EA4B3E"
          stroke-width="2.1"
          stroke-linecap="round"
          stroke-linejoin="round"
        />
        <circle cx="16" cy="4.5" r="2.2" fill="currentColor" />
        <circle cx="16" cy="11.5" r="2.5" fill="#EA4B3E" />
        <circle cx="9.5" cy="27.5" r="2" fill="currentColor" />
        <circle cx="22.5" cy="27.5" r="2" fill="#EA4B3E" />
      </svg>
      <div>
        <h1 id="vein-auth-title" class="text-base font-semibold tracking-tight">
          Otentikasi UI Lokal Diperlukan
        </h1>
        <p class="text-xs" style="color: var(--muted-foreground);">
          Sesi UI terlindungi cookie workspace. Buka URL bertoken atau tempel token dari CLI.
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
          <span>Disalin</span>
        {:else}
          <Copy class="h-3.5 w-3.5" style="color: var(--muted-foreground);" />
          <span>Copy</span>
        {/if}
      </button>
    </div>

    <form onsubmit={handleSubmit} class="space-y-3">
      <label class="block text-xs font-medium" for="vein-token-input">
        Token atau URL UI dari <span class="code-font">vein status</span>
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
            placeholder="Tempel token atau ?token=..."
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
          {submitting ? 'Memeriksa...' : 'Masuk'}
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
