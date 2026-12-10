<script lang="ts">
  import { Check, Copy, Radio, Square, X } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import type { DaemonStatusResponse } from '../../api/types';

  interface Props {
    status: DaemonStatusResponse | null;
    onClose: () => void;
    onCaptureChanged: () => void;
  }

  let { status, onClose, onCaptureChanged }: Props = $props();

  let tab = $state<'connect' | 'daemon'>('connect');
  let captureLabel = $state('');
  let busy = $state(false);
  let captureError = $state<string | null>(null);
  let copiedKey = $state<string | null>(null);

  const httpUrl = $derived(status ? `http://127.0.0.1:${status.ports.http}` : null);
  const databaseUrl = $derived(
    status
      ? `postgres://<user>:<password>@127.0.0.1:${status.ports.pg}/<database>`
      : null
  );
  const uiUrl = $derived(status ? `http://127.0.0.1:${status.ports.ui}` : null);
  const activeCapture = $derived(status?.active_capture ?? null);

  async function copyValue(key: string, value: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(value);
      copiedKey = key;
      setTimeout(() => {
        if (copiedKey === key) copiedKey = null;
      }, 2000);
    } catch {
      // Clipboard unavailable
    }
  }

  async function handleStartCapture(): Promise<void> {
    const label = captureLabel.trim();
    if (!label) {
      captureError = 'Masukkan nama capture terlebih dahulu.';
      return;
    }
    busy = true;
    captureError = null;
    try {
      await apiClient.startCapture(label);
      captureLabel = '';
      onCaptureChanged();
    } catch (err: unknown) {
      captureError = err instanceof Error ? err.message : 'Gagal memulai capture.';
    } finally {
      busy = false;
    }
  }

  async function handleStopCapture(): Promise<void> {
    busy = true;
    captureError = null;
    try {
      await apiClient.stopCapture(true);
      onCaptureChanged();
    } catch (err: unknown) {
      captureError = err instanceof Error ? err.message : 'Gagal menghentikan capture.';
    } finally {
      busy = false;
    }
  }
</script>

<div
  class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
  role="presentation"
  onpointerdown={(e) => {
    if (e.target === e.currentTarget) onClose();
  }}
  onwheel={(e) => e.stopPropagation()}
>
  <div
    data-testid="setup-modal"
    class="selectable overscroll-contain flex max-h-[90dvh] w-full max-w-lg flex-col overflow-hidden rounded-xl border shadow-md"
    style="background-color: var(--card); border-color: var(--border);"
    role="dialog"
    tabindex="-1"
    aria-modal="true"
    aria-label="Workspace setup"
    onpointerdown={(e) => e.stopPropagation()}
    onwheel={(e) => e.stopPropagation()}
  >
    <div class="shrink-0 border-b px-5 pt-4 pb-0" style="border-color: var(--border);">
      <div class="flex items-center justify-between gap-3">
        <div class="flex min-w-0 items-baseline gap-2.5">
          <span class="text-sm font-semibold tracking-tight">Workspace setup</span>
          {#if status}
            <span class="code-font truncate text-[11px]" style="color: var(--muted-foreground);">
              127.0.0.1:{status.ports.http} · :{status.ports.pg}
            </span>
          {/if}
        </div>
        <button
          type="button"
          onclick={onClose}
          aria-label="Close setup modal"
          class="flex h-7 w-7 items-center justify-center rounded-md transition-colors hover:bg-[var(--accent)]"
          style="color: var(--muted-foreground);"
        >
          <X class="h-4 w-4" />
        </button>
      </div>

      <div class="canvas-noselect mt-3 flex items-center gap-5 text-xs">
        <button
          type="button"
          onclick={() => (tab = 'connect')}
          class="border-b-2 pb-2.5 transition-colors"
          style="border-color: {tab === 'connect' ? 'var(--vein-primary)' : 'transparent'}; color: {tab === 'connect' ? 'var(--foreground)' : 'var(--muted-foreground)'}; font-weight: {tab === 'connect' ? 500 : 400};"
        >
          Connect
        </button>
        <button
          type="button"
          onclick={() => (tab = 'daemon')}
          class="border-b-2 pb-2.5 transition-colors"
          style="border-color: {tab === 'daemon' ? 'var(--vein-primary)' : 'transparent'}; color: {tab === 'daemon' ? 'var(--foreground)' : 'var(--muted-foreground)'}; font-weight: {tab === 'daemon' ? 500 : 400};"
        >
          Daemon &amp; Ports
        </button>
      </div>
    </div>

    <div class="overscroll-contain flex-1 space-y-4 overflow-y-auto p-5 text-xs">
      {#if !status}
        <p style="color: var(--muted-foreground);">Status daemon belum tersedia.</p>
      {:else if tab === 'connect'}
        <div
          class="divide-y rounded-lg border"
          style="background-color: var(--background); border-color: var(--border);"
        >
          <div
            class="flex items-center justify-between gap-3 px-3.5 py-2.5"
            style="border-color: var(--border);"
          >
            <div class="min-w-0">
              <div class="text-[11px]" style="color: var(--muted-foreground);">
                HTTP proxy URL (port {status.ports.http})
              </div>
              <div class="code-font mt-0.5 truncate">{httpUrl}</div>
            </div>
            {#if httpUrl}
              <button
                type="button"
                onclick={() => void copyValue('http', httpUrl)}
                class="inline-flex h-7 shrink-0 items-center gap-1 rounded-md px-2.5 font-medium transition-colors hover:bg-[var(--accent)]"
              >
                {#if copiedKey === 'http'}
                  <Check class="h-3.5 w-3.5" style="color: var(--vein-ok);" />
                  <span>Copied</span>
                {:else}
                  <Copy class="h-3.5 w-3.5" />
                  <span>Copy</span>
                {/if}
              </button>
            {/if}
          </div>

          <div
            class="flex items-center justify-between gap-3 px-3.5 py-2.5"
            style="border-color: var(--border);"
          >
            <div class="min-w-0">
              <div class="text-[11px]" style="color: var(--muted-foreground);">
                DATABASE_URL (PG port {status.ports.pg})
              </div>
              <div class="code-font mt-0.5 truncate">{databaseUrl}</div>
            </div>
            {#if databaseUrl}
              <button
                type="button"
                onclick={() => void copyValue('pg', databaseUrl)}
                class="inline-flex h-7 shrink-0 items-center gap-1 rounded-md px-2.5 font-medium transition-colors hover:bg-[var(--accent)]"
              >
                {#if copiedKey === 'pg'}
                  <Check class="h-3.5 w-3.5" style="color: var(--vein-ok);" />
                  <span>Copied</span>
                {:else}
                  <Copy class="h-3.5 w-3.5" />
                  <span>Copy</span>
                {/if}
              </button>
            {/if}
          </div>

          <div
            class="flex items-center justify-between gap-3 px-3.5 py-2.5"
            style="border-color: var(--border);"
          >
            <div class="min-w-0">
              <div class="text-[11px]" style="color: var(--muted-foreground);">
                UI Server (port {status.ports.ui})
              </div>
              <div class="code-font mt-0.5 truncate">{uiUrl}</div>
            </div>
            {#if uiUrl}
              <button
                type="button"
                onclick={() => void copyValue('ui', uiUrl)}
                class="inline-flex h-7 shrink-0 items-center gap-1 rounded-md px-2.5 font-medium transition-colors hover:bg-[var(--accent)]"
              >
                {#if copiedKey === 'ui'}
                  <Check class="h-3.5 w-3.5" style="color: var(--vein-ok);" />
                  <span>Copied</span>
                {:else}
                  <Copy class="h-3.5 w-3.5" />
                  <span>Copy</span>
                {/if}
              </button>
            {/if}
          </div>
        </div>
      {:else}
        <div
          class="divide-y rounded-lg border"
          style="background-color: var(--background); border-color: var(--border);"
        >
          <div class="flex justify-between px-3.5 py-2.5" style="border-color: var(--border);">
            <span style="color: var(--muted-foreground);">Workspace</span>
            <span class="code-font font-semibold">{status.workspace_id}</span>
          </div>
          <div class="flex justify-between px-3.5 py-2.5" style="border-color: var(--border);">
            <span style="color: var(--muted-foreground);">Daemon</span>
            <span class="code-font">v{status.version} · PID {status.pid}</span>
          </div>
          <div class="flex justify-between px-3.5 py-2.5" style="border-color: var(--border);">
            <span style="color: var(--muted-foreground);">HTTP / PG / UI</span>
            <span class="code-font">
              :{status.ports.http} / :{status.ports.pg} / :{status.ports.ui}
            </span>
          </div>
          <div class="flex justify-between px-3.5 py-2.5" style="border-color: var(--border);">
            <span style="color: var(--muted-foreground);">Buffer events</span>
            <span class="code-font num-tabular">{status.rolling_buffer_events}</span>
          </div>
        </div>
      {/if}

      <div
        class="rounded-lg border p-3.5"
        style="background-color: var(--background); border-color: var(--border);"
      >
        <div class="mb-2 flex items-center justify-between">
          <span class="font-medium">Capture window</span>
          {#if activeCapture}
            <span class="inline-flex items-center gap-1.5 text-[11px]">
              <span
                class="h-1.5 w-1.5 rounded-full"
                style="background-color: var(--vein-primary);"
              ></span>
              <span class="code-font">{activeCapture.label}</span>
            </span>
          {/if}
        </div>

        {#if activeCapture}
          <button
            type="button"
            disabled={busy}
            onclick={() => void handleStopCapture()}
            class="inline-flex h-8 items-center gap-1.5 rounded-md border px-3 text-xs font-medium transition-colors hover:bg-[var(--accent)]"
            style="border-color: var(--vein-primary); color: var(--foreground);"
          >
            <Square class="h-3.5 w-3.5" style="color: var(--vein-primary);" />
            <span>{busy ? 'Menghentikan...' : 'Stop Capture'}</span>
          </button>
        {:else}
          <form
            class="flex items-center gap-2"
            onsubmit={(e) => {
              e.preventDefault();
              void handleStartCapture();
            }}
          >
            <input
              type="text"
              bind:value={captureLabel}
              placeholder="Nama capture (mis. after-fix)"
              aria-label="Nama capture"
              class="h-8 flex-1 rounded-md border px-2.5 text-xs"
              style="background-color: var(--card); border-color: var(--border); color: var(--foreground);"
            />
            <button
              type="submit"
              disabled={busy}
              class="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-md px-3 text-xs font-medium text-white transition-opacity"
              style="background-color: var(--vein-primary);"
            >
              <Radio class="h-3.5 w-3.5" />
              <span>{busy ? 'Memulai...' : 'Start Capture'}</span>
            </button>
          </form>
        {/if}

        {#if captureError}
          <p class="mt-2 text-[11px]" style="color: var(--vein-critical);">{captureError}</p>
        {/if}
      </div>
    </div>
  </div>
</div>
