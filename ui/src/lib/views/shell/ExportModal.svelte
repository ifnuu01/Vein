<script lang="ts">
  import { Check, ChevronDown, Copy, Download, RefreshCw, X } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import type { Capture } from '../../api/types';
  import { scopeCaptureId, type Scope } from '../../state/nav';

  interface Props {
    captures: Capture[];
    scope: Scope;
    onClose: () => void;
  }

  let { captures, scope, onClose }: Props = $props();

  const sortedCaptures = $derived(
    [...captures].sort((a, b) => b.started_ts_ms - a.started_ts_ms)
  );

  function computeInitialCaptureId(): string | null {
    const scoped = scopeCaptureId(scope);
    if (scoped && sortedCaptures.some((c) => c.id === scoped)) return scoped;
    return sortedCaptures[0]?.id ?? null;
  }

  function computeDefaultVsId(targetId: string | null): string | null {
    if (!targetId || sortedCaptures.length < 2) return null;
    const idx = sortedCaptures.findIndex((c) => c.id === targetId);
    if (idx === -1) return sortedCaptures[1]?.id ?? null;
    const prev = sortedCaptures[idx + 1] ?? sortedCaptures[idx - 1] ?? null;
    return prev && prev.id !== targetId ? prev.id : null;
  }

  let selectedCaptureId = $state<string | null>(computeInitialCaptureId());
  let selectedVsId = $state<string | null>(computeDefaultVsId(computeInitialCaptureId()));

  let captureMenuOpen = $state(false);
  let vsMenuOpen = $state(false);

  let loading = $state(false);
  let error = $state<string | null>(null);
  let markdown = $state<string | null>(null);
  let copied = $state(false);
  let exportingKind = $state<'html' | 'otlp' | null>(null);
  let exportFeedback = $state<{ ok: boolean; message: string } | null>(null);
  let fetchSeq = 0;

  const selectedCapture = $derived(
    sortedCaptures.find((c) => c.id === selectedCaptureId) ?? null
  );
  const selectedVs = $derived(
    sortedCaptures.find((c) => c.id === selectedVsId) ?? null
  );

  function startedAt(id: string): number {
    return sortedCaptures.find((c) => c.id === id)?.started_ts_ms ?? 0;
  }

  function orderedReportPair(capId: string, vsId: string | null): [string, string | null] {
    if (!vsId) return [capId, null];
    return startedAt(capId) <= startedAt(vsId) ? [capId, vsId] : [vsId, capId];
  }

  async function loadOrderedReport(capId: string, vsId: string | null): Promise<string> {
    const [before, after] = orderedReportPair(capId, vsId);
    return apiClient.getReportMarkdown(before, after);
  }

  async function loadReport(capId: string, vsId: string | null): Promise<void> {
    const seq = ++fetchSeq;
    loading = true;
    error = null;
    exportFeedback = null;
    try {
      // API: `capture` is Before and `vs` is After. Whichever picker holds which capture, the older
      // one is Before; the reverse order reports fixed findings as new regressions.
      const text = await loadOrderedReport(capId, vsId);
      if (seq !== fetchSeq) return;
      markdown = text;
    } catch (err: unknown) {
      if (seq !== fetchSeq) return;
      markdown = null;
      error = err instanceof Error ? err.message : 'Gagal memuat laporan markdown.';
    } finally {
      if (seq === fetchSeq) {
        loading = false;
      }
    }
  }

  $effect(() => {
    if (!selectedCaptureId) {
      markdown = null;
      loading = false;
      exportFeedback = null;
      return;
    }
    void loadReport(selectedCaptureId, selectedVsId);
  });

  async function handleCopy(): Promise<void> {
    if (!markdown) return;
    try {
      await navigator.clipboard.writeText(markdown);
      copied = true;
      setTimeout(() => {
        copied = false;
      }, 2000);
    } catch {
      // Clipboard unavailable
    }
  }

  function triggerDownload(content: string, mimeType: string, filename: string): void {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function handleDownload(): void {
    if (!markdown || !selectedCaptureId) return;
    triggerDownload(markdown, 'text/markdown;charset=utf-8', `vein-report-${selectedCaptureId}.md`);
  }

  async function runExport(
    kind: 'html' | 'otlp',
    task: (captureId: string) => Promise<void>,
    successMessage: string,
    fallbackError: string
  ): Promise<void> {
    const captureId = selectedCaptureId;
    if (!captureId || exportingKind !== null) return;
    exportingKind = kind;
    exportFeedback = null;
    try {
      await task(captureId);
      exportFeedback = { ok: true, message: successMessage };
    } catch (err: unknown) {
      exportFeedback = {
        ok: false,
        message: err instanceof Error ? err.message : fallbackError
      };
    } finally {
      exportingKind = null;
    }
  }

  function handleDownloadHtml(): Promise<void> {
    return runExport(
      'html',
      async (captureId) => {
        const [before, after] = orderedReportPair(captureId, selectedVsId);
        const html = await apiClient.getReportHtml(before, after);
        triggerDownload(html, 'text/html;charset=utf-8', `vein-report-${captureId}.html`);
      },
      'HTML report downloaded.',
      'Gagal mengekspor laporan HTML.'
    );
  }

  function handleDownloadOtlp(): Promise<void> {
    return runExport(
      'otlp',
      async (captureId) => {
        const otlpJson = await apiClient.getExportOtlp(captureId);
        triggerDownload(otlpJson, 'application/json;charset=utf-8', `vein-traces-${captureId}.otlp.json`);
      },
      'OTLP JSON exported.',
      'Gagal mengekspor OTLP JSON.'
    );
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
    data-testid="export-modal"
    class="selectable overscroll-contain flex max-h-[85vh] w-full max-w-2xl flex-col overflow-hidden rounded-xl border shadow-md"
    style="background-color: var(--card); border-color: var(--border);"
    role="dialog"
    tabindex="-1"
    aria-modal="true"
    aria-label="Export report"
    onpointerdown={(e) => {
      e.stopPropagation();
      captureMenuOpen = false;
      vsMenuOpen = false;
    }}
    onwheel={(e) => e.stopPropagation()}
  >
    <div
      class="flex items-center justify-between gap-3 border-b px-4 py-3"
      style="border-color: var(--border);"
    >
      <span class="text-sm font-semibold">Verification report (report.md)</span>
      <button
        type="button"
        onclick={onClose}
        aria-label="Close report modal"
        class="flex h-6 w-6 items-center justify-center rounded transition-colors hover:bg-[var(--accent)]"
        style="color: var(--muted-foreground);"
      >
        <X class="h-4 w-4" />
      </button>
    </div>

    {#if sortedCaptures.length > 0}
      <div
        class="flex flex-wrap items-center gap-3 border-b px-4 py-2.5 text-xs"
        style="border-color: var(--border);"
      >
        <div class="relative flex items-center gap-1.5">
          <span style="color: var(--muted-foreground);">Capture:</span>
          <button
            type="button"
            aria-haspopup="menu"
            aria-expanded={captureMenuOpen}
            onclick={(e) => {
              e.stopPropagation();
              captureMenuOpen = !captureMenuOpen;
              vsMenuOpen = false;
            }}
            class="inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium"
            style="background-color: var(--background); border-color: var(--border); color: var(--foreground);"
          >
            <span class="max-w-[160px] truncate">{selectedCapture?.label ?? 'Pilih capture'}</span>
            <ChevronDown class="h-3.5 w-3.5" style="color: var(--muted-foreground);" />
          </button>

          {#if captureMenuOpen}
            <div
              role="menu"
              tabindex="-1"
              aria-label="Pilih capture"
              class="overscroll-contain absolute top-8 left-0 z-50 max-h-60 min-w-[220px] overflow-y-auto rounded-lg border p-1 shadow-lg"
              style="background-color: var(--card); border-color: var(--border);"
              onpointerdown={(e) => e.stopPropagation()}
            >
              {#each sortedCaptures as cap (cap.id)}
                {@const active = cap.id === selectedCaptureId}
                <button
                  type="button"
                  role="menuitem"
                  onclick={() => {
                    selectedCaptureId = cap.id;
                    if (selectedVsId === cap.id) {
                      selectedVsId = computeDefaultVsId(cap.id);
                    }
                    captureMenuOpen = false;
                  }}
                  class="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-xs transition-colors hover:bg-[var(--accent)]"
                  style="color: {active ? 'var(--foreground)' : 'var(--muted-foreground)'}; font-weight: {active ? 600 : 400};"
                >
                  <span class="w-3.5 shrink-0">
                    {#if active}
                      <Check class="h-3.5 w-3.5" style="color: var(--vein-primary);" />
                    {/if}
                  </span>
                  <span class="truncate">{cap.label}</span>
                </button>
              {/each}
            </div>
          {/if}
        </div>

        <div class="relative flex items-center gap-1.5">
          <span style="color: var(--muted-foreground);">Bandingkan dengan:</span>
          <button
            type="button"
            aria-haspopup="menu"
            aria-expanded={vsMenuOpen}
            onclick={(e) => {
              e.stopPropagation();
              vsMenuOpen = !vsMenuOpen;
              captureMenuOpen = false;
            }}
            class="inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium"
            style="background-color: var(--background); border-color: var(--border); color: var(--foreground);"
          >
            <span class="max-w-[160px] truncate">{selectedVs?.label ?? 'Tanpa pembanding'}</span>
            <ChevronDown class="h-3.5 w-3.5" style="color: var(--muted-foreground);" />
          </button>

          {#if vsMenuOpen}
            <div
              role="menu"
              tabindex="-1"
              aria-label="Pilih capture pembanding"
              class="overscroll-contain absolute top-8 left-0 z-50 max-h-60 min-w-[220px] overflow-y-auto rounded-lg border p-1 shadow-lg"
              style="background-color: var(--card); border-color: var(--border);"
              onpointerdown={(e) => e.stopPropagation()}
            >
              <button
                type="button"
                role="menuitem"
                onclick={() => {
                  selectedVsId = null;
                  vsMenuOpen = false;
                }}
                class="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-xs transition-colors hover:bg-[var(--accent)]"
                style="color: {selectedVsId === null ? 'var(--foreground)' : 'var(--muted-foreground)'}; font-weight: {selectedVsId === null ? 600 : 400};"
              >
                <span class="w-3.5 shrink-0">
                  {#if selectedVsId === null}
                    <Check class="h-3.5 w-3.5" style="color: var(--vein-primary);" />
                  {/if}
                </span>
                <span>Tanpa pembanding</span>
              </button>
              {#each sortedCaptures as cap (cap.id)}
                {#if cap.id !== selectedCaptureId}
                  {@const active = cap.id === selectedVsId}
                  <button
                    type="button"
                    role="menuitem"
                    onclick={() => {
                      selectedVsId = cap.id;
                      vsMenuOpen = false;
                    }}
                    class="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-xs transition-colors hover:bg-[var(--accent)]"
                    style="color: {active ? 'var(--foreground)' : 'var(--muted-foreground)'}; font-weight: {active ? 600 : 400};"
                  >
                    <span class="w-3.5 shrink-0">
                      {#if active}
                        <Check class="h-3.5 w-3.5" style="color: var(--vein-primary);" />
                      {/if}
                    </span>
                    <span class="truncate">{cap.label}</span>
                  </button>
                {/if}
              {/each}
            </div>
          {/if}
        </div>
      </div>
    {/if}

    <div
      class="overscroll-contain flex-1 overflow-y-auto p-4"
      style="background-color: var(--background);"
    >
      {#if sortedCaptures.length === 0}
        <p class="text-xs" style="color: var(--muted-foreground);">
          Belum ada capture untuk diekspor.
        </p>
      {:else if loading}
        <div class="space-y-2">
          <div class="h-4 w-1/3 animate-pulse rounded" style="background-color: var(--accent);"></div>
          <div class="h-3 w-full animate-pulse rounded" style="background-color: var(--accent);"></div>
          <div class="h-3 w-5/6 animate-pulse rounded" style="background-color: var(--accent);"></div>
          <div class="h-3 w-4/6 animate-pulse rounded" style="background-color: var(--accent);"></div>
        </div>
      {:else if error}
        <div class="flex flex-col items-start gap-2 text-xs">
          <p style="color: var(--vein-critical);">{error}</p>
          {#if selectedCaptureId}
            <button
              type="button"
              onclick={() => selectedCaptureId && void loadReport(selectedCaptureId, selectedVsId)}
              class="inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 font-medium"
              style="border-color: var(--border); color: var(--foreground);"
            >
              <RefreshCw class="h-3 w-3" />
              <span>Coba Lagi</span>
            </button>
          {/if}
        </div>
      {:else if markdown !== null}
        <pre class="code-font selectable whitespace-pre-wrap text-xs leading-relaxed">{markdown}</pre>
      {/if}
    </div>

    <div
      class="flex flex-wrap items-center justify-end gap-2 border-t px-4 py-3"
      style="border-color: var(--border);"
    >
      {#if exportFeedback}
        <span
          data-testid="export-feedback"
          class="mr-auto text-xs"
          style="color: {exportFeedback.ok ? 'var(--vein-ok)' : 'var(--vein-critical)'};"
        >
          {exportFeedback.message}
        </span>
      {/if}
      <button
        type="button"
        disabled={!markdown || loading}
        onclick={() => void handleCopy()}
        class="inline-flex h-7 items-center gap-1.5 rounded-md border px-3 text-xs font-medium transition-colors hover:bg-[var(--accent)]"
        style="border-color: var(--border); color: var(--foreground);"
      >
        {#if copied}
          <Check class="h-3.5 w-3.5" style="color: var(--vein-ok);" />
          <span>Copied</span>
        {:else}
          <Copy class="h-3.5 w-3.5" />
          <span>Copy</span>
        {/if}
      </button>
      <button
        type="button"
        disabled={!markdown || loading}
        onclick={handleDownload}
        class="inline-flex h-7 items-center gap-1.5 rounded-md border px-3 text-xs font-medium transition-colors hover:bg-[var(--accent)]"
        style="border-color: var(--border); color: var(--foreground);"
      >
        <Download class="h-3.5 w-3.5" />
        <span>Download .md</span>
      </button>
      <button
        type="button"
        data-testid="download-html-btn"
        disabled={!selectedCaptureId || exportingKind !== null}
        onclick={() => void handleDownloadHtml()}
        class="inline-flex h-7 items-center gap-1.5 rounded-md border px-3 text-xs font-medium transition-colors hover:bg-[var(--accent)] disabled:opacity-50"
        style="border-color: var(--border); color: var(--foreground);"
      >
        <Download class="h-3.5 w-3.5" />
        <span>{exportingKind === 'html' ? 'Downloading HTML...' : 'Download HTML'}</span>
      </button>
      <button
        type="button"
        data-testid="download-otlp-btn"
        disabled={!selectedCaptureId || exportingKind !== null}
        onclick={() => void handleDownloadOtlp()}
        class="inline-flex h-7 items-center gap-1.5 rounded-md border px-3 text-xs font-medium transition-colors hover:bg-[var(--accent)] disabled:opacity-50"
        style="border-color: var(--border); color: var(--foreground);"
      >
        <Download class="h-3.5 w-3.5" />
        <span>{exportingKind === 'otlp' ? 'Exporting OTLP...' : 'Export OTLP JSON'}</span>
      </button>
      <button
        type="button"
        onclick={onClose}
        class="h-7 rounded-md px-3 text-xs font-medium"
        style="background-color: var(--accent); color: var(--foreground);"
      >
        Tutup
      </button>
    </div>
  </div>
</div>
