<script lang="ts">
  import { RefreshCw, ShieldAlert } from 'lucide-svelte';

  interface Props {
    loading: boolean;
    loadError: string | null;
    canRetry: boolean;
    onRetry: () => void;
  }

  let { loading, loadError, canRetry, onRetry }: Props = $props();
</script>

{#if loading}
  <div class="flex h-full w-full items-center justify-center p-6">
    <div
      class="rounded-xl border px-4 py-3 text-xs"
      style="background-color: var(--card); border-color: var(--border); color: var(--muted-foreground);"
    >
      Memuat Feature Flow&hellip;
    </div>
  </div>
{:else if loadError}
  <div class="flex h-full w-full items-center justify-center p-6">
    <div
      class="w-full max-w-md rounded-xl border p-5"
      style="background-color: var(--card); border-color: var(--border);"
    >
      <div class="mb-2 flex items-center gap-2">
        <ShieldAlert class="h-4 w-4" style="color: var(--vein-critical);" />
        <h2 class="text-sm font-semibold">Gagal Memuat Feature Flow</h2>
      </div>
      <p class="mb-4 text-xs" style="color: var(--muted-foreground);">{loadError}</p>
      {#if canRetry}
        <button
          type="button"
          onclick={onRetry}
          class="inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-xs font-medium text-white"
          style="background-color: var(--vein-primary);"
        >
          <RefreshCw class="h-3.5 w-3.5" />
          <span>Coba Lagi</span>
        </button>
      {/if}
    </div>
  </div>
{/if}
