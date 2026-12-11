<script lang="ts">
  import { Radio, Settings2 } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import type { Capture } from '../../api/types';

  interface Props {
    open: boolean;
    activeCapture: Capture | null;
    onStarted: (captureId: string, label: string) => void;
    onOpenSetup: () => void;
    onClose: () => void;
  }

  const props: Props = $props();

  let label = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);
  let popoverEl = $state<HTMLDivElement | null>(null);
  let inputEl = $state<HTMLInputElement | null>(null);

  $effect(() => {
    if (!props.open) {
      error = null;
      return;
    }
    if (!props.activeCapture) {
      requestAnimationFrame(() => {
        inputEl?.focus();
      });
    }
  });

  async function handleStart(): Promise<void> {
    if (busy || props.activeCapture) return;
    const trimmed = label.trim();
    if (!trimmed) {
      error = 'Masukkan nama capture terlebih dahulu.';
      inputEl?.focus();
      return;
    }
    busy = true;
    error = null;
    try {
      const res = await apiClient.startCapture(trimmed);
      label = '';
      props.onStarted(res.capture.id, res.capture.label);
    } catch (err: unknown) {
      error = err instanceof Error ? err.message : 'Gagal memulai capture.';
    } finally {
      busy = false;
    }
  }

  function handleWindowKeyDown(e: KeyboardEvent): void {
    if (!props.open) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      props.onClose();
    }
  }

  function handleWindowPointerDown(e: PointerEvent): void {
    if (!props.open) return;
    const target = e.target;
    if (target instanceof Node && popoverEl?.contains(target)) return;
    if (target instanceof Element && target.closest('[data-testid="hud-capture-button"]')) return;
    props.onClose();
  }
</script>

<svelte:window onkeydown={handleWindowKeyDown} onpointerdown={handleWindowPointerDown} />

{#if props.open}
  <div
    bind:this={popoverEl}
    data-testid="capture-popover"
    role="dialog"
    tabindex="-1"
    aria-label="Capture"
    class="hud-overlay overscroll-contain selectable fixed top-14 right-4 z-50 w-72 max-w-[calc(100vw-32px)] rounded-[10px] border p-3.5 text-xs shadow-xl"
    style="background-color: var(--card); border-color: var(--border);"
    onpointerdown={(e) => e.stopPropagation()}
    onwheel={(e) => e.stopPropagation()}
  >
    {#if props.activeCapture}
      {@const active = props.activeCapture}
      <div class="space-y-3">
        <div class="flex items-center gap-2">
          <span
            class="h-2 w-2 shrink-0 rounded-full animate-pulse"
            style="background-color: var(--vein-critical);"
            aria-hidden="true"
          ></span>
          <span class="text-[11px] font-medium" style="color: var(--muted-foreground);">
            Sedang merekam
          </span>
        </div>

        <div
          class="code-font truncate rounded-md border px-2.5 py-1.5 font-medium"
          style="background-color: var(--background); border-color: var(--border); color: var(--foreground);"
          title={active.label}
        >
          {active.label}
        </div>

        <button
          type="button"
          onclick={() => props.onStarted(active.id, active.label)}
          class="inline-flex h-8 w-full items-center justify-center gap-1.5 rounded-md px-3 text-xs font-medium text-white transition-opacity hover:opacity-90"
          style="background-color: var(--vein-primary);"
        >
          <Radio class="h-3.5 w-3.5" />
          <span>Buka rekaman</span>
        </button>
      </div>
    {:else}
      <form
        class="space-y-2.5"
        onsubmit={(e) => {
          e.preventDefault();
          void handleStart();
        }}
      >
        <div class="space-y-1.5">
          <label
            for="capture-label-input"
            class="block text-[11px] font-medium"
            style="color: var(--muted-foreground);"
          >
            Rekam traffic langsung
          </label>
          <input
            id="capture-label-input"
            bind:this={inputEl}
            type="text"
            bind:value={label}
            aria-label="Nama capture"
            placeholder="Nama capture (mis. checkout)"
            maxlength={80}
            oninput={() => {
              if (error) error = null;
            }}
            class="h-8 w-full rounded-md border px-2.5 text-xs caret-[#EA4B3E]"
            style="background-color: var(--background); border-color: var(--border); color: var(--foreground);"
          />
        </div>

        {#if error}
          <p role="alert" class="text-[11px]" style="color: var(--vein-critical);">
            {error}
          </p>
        {/if}

        <button
          type="submit"
          disabled={busy}
          class="inline-flex h-8 w-full items-center justify-center gap-1.5 rounded-md px-3 text-xs font-medium text-white transition-opacity hover:opacity-90"
          style="background-color: var(--vein-primary);"
        >
          <Radio class="h-3.5 w-3.5" />
          <span>{busy ? 'Memulai…' : 'Mulai rekam'}</span>
        </button>
      </form>
    {/if}

    <div class="mt-3 flex items-center justify-between border-t pt-2.5" style="border-color: var(--border);">
      <button
        type="button"
        onclick={() => props.onOpenSetup()}
        class="inline-flex items-center gap-1.5 text-[11px] transition-colors hover:underline"
        style="color: var(--muted-foreground);"
      >
        <Settings2 class="h-3 w-3" />
        <span>Setup proxy</span>
      </button>
    </div>
  </div>
{/if}
