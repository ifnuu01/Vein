<script lang="ts">
  import { Pencil, Pin, Trash2, X } from 'lucide-svelte';
  import { tick } from 'svelte';
  import { ApiError, apiClient } from '../../api/client';
  import type { Capture, CaptureListItem } from '../../api/types';
  import { fmtTime } from './format';

  interface Props {
    captures: CaptureListItem[];
    beforeId: string;
    afterId: string;
    onPickCapture: (role: 'before' | 'after', id: string) => void;
    onRequestDelete: (cap: Capture) => void;
    onCapturesChanged: () => Promise<void>;
    actionError: string | null;
    onClearError: () => void;
  }

  let {
    captures,
    beforeId,
    afterId,
    onPickCapture,
    onRequestDelete,
    onCapturesChanged,
    actionError,
    onClearError
  }: Props = $props();

  let editingId = $state<string | null>(null);
  let renameDraft = $state('');
  let renameError = $state<string | null>(null);
  let renameSubmitting = $state(false);
  let renameInputEl = $state<HTMLInputElement | null>(null);
  let pinningId = $state<string | null>(null);
  let localError = $state<string | null>(null);

  async function startRename(cap: Capture): Promise<void> {
    localError = null;
    renameError = null;
    editingId = cap.id;
    renameDraft = cap.label;
    await tick();
    renameInputEl?.focus();
    renameInputEl?.select();
  }

  function cancelRename(): void {
    editingId = null;
    renameError = null;
  }

  async function commitRename(cap: Capture): Promise<void> {
    const trimmed = renameDraft.trim();
    if (trimmed.length < 1 || trimmed.length > 80) {
      renameError = 'Label harus 1–80 karakter.';
      return;
    }
    if (trimmed === cap.label) {
      editingId = null;
      renameError = null;
      return;
    }
    renameSubmitting = true;
    renameError = null;
    try {
      await apiClient.renameCapture(cap.id, trimmed);
      editingId = null;
      await onCapturesChanged();
    } catch (err: unknown) {
      renameError = err instanceof Error ? err.message : 'Gagal mengganti nama capture.';
    } finally {
      renameSubmitting = false;
    }
  }

  async function togglePin(cap: Capture): Promise<void> {
    localError = null;
    pinningId = cap.id;
    try {
      await apiClient.pinCapture(cap.id, !cap.pinned);
      await onCapturesChanged();
    } catch (err: unknown) {
      localError =
        err instanceof ApiError && err.code === 'conflict'
          ? 'Unpin first: lepaskan pin sebelum menghapus capture ini.'
          : err instanceof Error
            ? err.message
            : 'Gagal mengubah status pin.';
    } finally {
      pinningId = null;
    }
  }

  const shownError = $derived(actionError ?? localError);
</script>

<aside
  data-testid="capture-rail"
  class="order-2 lg:order-1 bg-[var(--card)] border border-[var(--border)] rounded-[10px] shadow-sm flex flex-col lg:min-h-0 overflow-hidden overscroll-contain"
>
  <div class="h-10 px-3.5 border-b border-[var(--border)] flex items-center justify-between shrink-0">
    <div class="flex items-center gap-2">
      <span class="text-xs font-semibold">Saved Captures</span>
      <span class="px-1.5 py-0.5 rounded bg-[var(--accent)] text-[10px] font-medium num-tabular">
        {captures.length}
      </span>
    </div>
  </div>

  {#if shownError}
    <div
      role="alert"
      class="px-3 py-2 border-b border-[var(--border)] bg-[#EF4444]/10 text-[#EF4444] text-[11px] flex items-center justify-between gap-2 shrink-0"
    >
      <span>{shownError}</span>
      <button
        type="button"
        aria-label="Tutup pesan error"
        onclick={() => {
          localError = null;
          onClearError();
        }}
        class="p-0.5 rounded hover:bg-[#EF4444]/15 shrink-0"
      >
        <X class="w-3 h-3" aria-hidden="true" />
      </button>
    </div>
  {/if}

  <div class="lg:flex-1 lg:overflow-y-auto overscroll-contain divide-y divide-[var(--border)]">
    {#each captures as cap (cap.id)}
      <div data-testid="capture-item" class="p-3 space-y-2">
        <div class="flex items-center justify-between gap-2">
          {#if editingId === cap.id}
            <div class="flex-1 min-w-0 space-y-1">
              <input
                bind:this={renameInputEl}
                type="text"
                bind:value={renameDraft}
                disabled={renameSubmitting}
                aria-label="Rename capture"
                onkeydown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    void commitRename(cap);
                  } else if (e.key === 'Escape') {
                    e.preventDefault();
                    cancelRename();
                  }
                }}
                class="h-6 w-full px-2 text-xs rounded bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
              />
              {#if renameError}
                <div class="text-[10px] text-[#EF4444]">{renameError}</div>
              {/if}
            </div>
          {:else}
            <span
              role="button"
              tabindex="0"
              ondblclick={() => void startRename(cap)}
              onkeydown={(e) => {
                if (e.key === 'F2') {
                  e.preventDefault();
                  void startRename(cap);
                }
              }}
              class="text-xs font-semibold cursor-text truncate"
              title="Double-click untuk rename"
            >
              {cap.label}
            </span>
          {/if}

          <div class="flex items-center gap-0.5 shrink-0">
            <button
              type="button"
              aria-label={cap.pinned ? 'Unpin' : 'Pin'}
              title={cap.pinned ? 'Unpin capture' : 'Pin capture'}
              disabled={pinningId === cap.id}
              onclick={() => void togglePin(cap)}
              class="h-6 w-6 rounded inline-flex items-center justify-center transition {cap.pinned
                ? 'text-[#F59E0B] hover:bg-[var(--accent)]'
                : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)] hover:bg-[var(--accent)]'}"
            >
              <Pin class="w-3 h-3 shrink-0" aria-hidden="true" />
            </button>
            <button
              type="button"
              aria-label="Rename"
              title="Rename capture"
              onclick={() => void startRename(cap)}
              class="h-6 w-6 rounded inline-flex items-center justify-center text-[var(--muted-foreground)] hover:text-[var(--foreground)] hover:bg-[var(--accent)] transition"
            >
              <Pencil class="w-3 h-3 shrink-0" aria-hidden="true" />
            </button>
            <button
              type="button"
              aria-label="Delete"
              title="Delete capture"
              onclick={() => onRequestDelete(cap)}
              class="h-6 w-6 rounded inline-flex items-center justify-center text-[var(--muted-foreground)] hover:text-[#EF4444] hover:bg-[var(--accent)] transition"
            >
              <Trash2 class="w-3 h-3 shrink-0" aria-hidden="true" />
            </button>
          </div>
        </div>

        <div class="text-[11px] text-[var(--muted-foreground)] code-font num-tabular">
          {fmtTime(cap.started_ts_ms)} &middot; {cap.status}{#if cap.pinned} &middot; Pinned{/if}
        </div>
        <div class="text-[11px] text-[var(--muted-foreground)] code-font num-tabular">
          {cap.request_count} reqs &middot; {cap.findings_count} findings
        </div>

        <div class="flex items-center justify-between gap-2 pt-0.5">
          {#if cap.id === beforeId}
            <span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-[var(--accent)] text-[11px] font-medium text-[var(--foreground)]">
              <span class="w-1.5 h-1.5 rounded-full bg-[var(--muted-foreground)]"></span>
              Before
            </span>
            {#if captures.length >= 2}
              <button type="button" onclick={() => onPickCapture('after', cap.id)} class="h-6 px-2 rounded hover:bg-[var(--accent)] text-[11px] text-[var(--muted-foreground)] hover:text-[var(--foreground)] transition">
                Set After
              </button>
            {/if}
          {:else if cap.id === afterId}
            <span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-[#EA4B3E]/15 text-[11px] font-medium text-[#EA4B3E]">
              <span class="w-1.5 h-1.5 rounded-full bg-[#EA4B3E]"></span>
              After
            </span>
            {#if captures.length >= 2}
              <button type="button" onclick={() => onPickCapture('before', cap.id)} class="h-6 px-2 rounded hover:bg-[var(--accent)] text-[11px] text-[var(--muted-foreground)] hover:text-[var(--foreground)] transition">
                Set Before
              </button>
            {/if}
          {:else if captures.length >= 2}
            <button type="button" onclick={() => onPickCapture('before', cap.id)} class="h-6 px-2 rounded hover:bg-[var(--accent)] text-[11px] text-[var(--muted-foreground)] hover:text-[var(--foreground)] transition">
              Set Before
            </button>
            <button type="button" onclick={() => onPickCapture('after', cap.id)} class="h-6 px-2 rounded hover:bg-[var(--accent)] text-[11px] text-[var(--muted-foreground)] hover:text-[var(--foreground)] transition">
              Set After
            </button>
          {/if}
        </div>
      </div>
    {/each}
  </div>
</aside>
