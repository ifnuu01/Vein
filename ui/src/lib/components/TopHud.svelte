<script lang="ts">
  import type { Snippet } from 'svelte';
  import {
    Activity,
    AlertTriangle,
    Download,
    GitCompare,
    ListFilter,
    Moon,
    Network,
    Radio,
    Search,
    Sun
  } from 'lucide-svelte';
  import type { DaemonStatusResponse } from '../api/types';

  export type WorkspaceTab = 'findings' | 'map' | 'captures';
  export type UiTheme = 'dark' | 'light';

  interface Props {
    status: DaemonStatusResponse | null;
    /** `null` while a trace tab is active. */
    activeTab: WorkspaceTab | null;
    /** Open trace tabs, rendered inside the HUD tab group (K11). */
    extraTabs?: Snippet;
    theme: UiTheme;
    /** `null` while unknown (loading or failed): the badge shows `–`, never a made-up number. */
    findingsCount: number | null;
    capturesCount: number;
    listOpen: boolean;
    captureBusy?: boolean;
    onSelectTab: (tab: WorkspaceTab) => void;
    onToggleTheme: () => void;
    onToggleList: () => void;
    onOpenSearch: () => void;
    onOpenExport: () => void;
    onToggleCapture: () => void;
  }

  let {
    status,
    activeTab,
    extraTabs,
    theme,
    findingsCount,
    capturesCount,
    listOpen,
    captureBusy = false,
    onSelectTab,
    onToggleTheme,
    onToggleList,
    onOpenSearch,
    onOpenExport,
    onToggleCapture
  }: Props = $props();

  let showPortsPopover = $state(false);

  const isCaptureActive = $derived(status?.active_capture !== null && status?.active_capture !== undefined);
  const workspaceLabel = $derived(status?.workspace_id ?? 'Vein');
</script>

<header
  class="hud-overlay pointer-events-none fixed top-3 left-3 right-3 z-40 flex h-11 items-center justify-between gap-2.5"
>
  <!-- Island 1: Brand + Workspace + List + Status -->
  <div
    class="pointer-events-auto flex h-11 shrink-0 items-center gap-1.5 rounded-xl border px-2 shadow-md"
    style="background-color: var(--card); border-color: var(--border);"
  >
    <div class="flex items-center gap-1.5 px-1">
      <svg
        width="20"
        height="20"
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
      <span class="hidden sm:inline max-w-[104px] xl:max-w-[132px] truncate text-xs font-semibold tracking-tight">
        {workspaceLabel}
      </span>
    </div>

    <div class="h-4 w-px" style="background-color: var(--border);"></div>

    <button
      type="button"
      onclick={onToggleList}
      aria-pressed={listOpen}
      class="inline-flex h-8 items-center gap-1.5 rounded-lg px-2.5 text-[12.5px] font-medium transition-colors hover:bg-[var(--accent)]"
      style="background-color: {listOpen ? 'var(--accent)' : 'transparent'}; color: {listOpen ? 'var(--foreground)' : 'var(--muted-foreground)'};"
    >
      <ListFilter class="h-4 w-4" />
      <span class="hidden sm:inline">List</span>
    </button>

    <div class="relative hidden xl:flex items-center">
      <div class="mr-1 h-4 w-px" style="background-color: var(--border);"></div>
      <button
        type="button"
        onclick={() => {
          showPortsPopover = !showPortsPopover;
        }}
        class="inline-flex h-8 items-center gap-1.5 rounded-lg px-2.5 text-xs font-medium transition-colors hover:bg-[var(--accent)]"
        style="color: var(--muted-foreground);"
        aria-expanded={showPortsPopover}
        title="Status port daemon lokal"
      >
        <span
          class="h-1.5 w-1.5 rounded-full"
          style="background-color: {isCaptureActive ? 'var(--vein-primary)' : 'var(--vein-ok)'};"
        ></span>
        <span>{isCaptureActive ? status?.active_capture?.label : 'Ready'}</span>
        {#if status}
          <span class="code-font text-[11px]">:{status.ports.http}</span>
        {/if}
      </button>

      {#if showPortsPopover && status}
        <div
          class="absolute top-9 left-0 z-50 w-64 rounded-lg border p-3 text-xs shadow-lg"
          style="background-color: var(--card); border-color: var(--border);"
          role="dialog"
          aria-label="Informasi daemon Vein"
        >
          <div class="mb-2 flex items-center justify-between">
            <span class="font-semibold">Vein Daemon</span>
            <span class="code-font text-[11px]" style="color: var(--muted-foreground);">
              v{status.version} · PID {status.pid}
            </span>
          </div>
          <dl class="space-y-1 text-[11px]">
            <div class="flex justify-between">
              <dt style="color: var(--muted-foreground);">HTTP Proxy</dt>
              <dd class="code-font">:{status.ports.http}</dd>
            </div>
            <div class="flex justify-between">
              <dt style="color: var(--muted-foreground);">PG Wire Proxy</dt>
              <dd class="code-font">:{status.ports.pg}</dd>
            </div>
            <div class="flex justify-between">
              <dt style="color: var(--muted-foreground);">UI Server</dt>
              <dd class="code-font">:{status.ports.ui}</dd>
            </div>
            <div class="flex justify-between">
              <dt style="color: var(--muted-foreground);">Buffer Events</dt>
              <dd class="code-font num-tabular">{status.rolling_buffer_events}</dd>
            </div>
          </dl>
        </div>
      {/if}
    </div>
  </div>

  <!-- Island 2: Fixed Views + Dynamic Work Tabs -->
  <div
    class="pointer-events-auto flex h-11 min-w-0 items-center gap-1 rounded-xl border px-2 shadow-md"
    style="background-color: var(--card); border-color: var(--border);"
  >
    <nav class="flex h-full shrink-0 items-center gap-1" aria-label="Tampilan utama">
      <button
        type="button"
        onclick={() => onSelectTab('findings')}
        aria-current={activeTab === 'findings' ? 'page' : undefined}
        class="inline-flex h-8 items-center gap-1.5 rounded-lg px-2.5 text-[12.5px] font-medium transition-colors hover:bg-[var(--accent)]/60"
        style:background-color={activeTab === 'findings' ? 'var(--accent)' : 'transparent'}
        style:color={activeTab === 'findings' ? 'var(--foreground)' : 'var(--muted-foreground)'}
      >
        <AlertTriangle class="h-4 w-4" style="color: {activeTab === 'findings' ? 'var(--vein-primary)' : 'currentColor'};" />
        <span>Findings</span>
        <span
          class="code-font num-tabular rounded px-1.5 py-0.5 text-[10.5px]"
          style="background-color: var(--background); color: var(--foreground);"
        >
          {findingsCount ?? '–'}
        </span>
      </button>

      <button
        type="button"
        onclick={() => onSelectTab('map')}
        aria-current={activeTab === 'map' ? 'page' : undefined}
        class="hidden h-8 items-center gap-1.5 rounded-lg px-2.5 text-[12.5px] font-medium transition-colors hover:bg-[var(--accent)]/60 lg:inline-flex"
        style:background-color={activeTab === 'map' ? 'var(--accent)' : 'transparent'}
        style:color={activeTab === 'map' ? 'var(--foreground)' : 'var(--muted-foreground)'}
      >
        <Network class="h-4 w-4" style="color: {activeTab === 'map' ? 'var(--vein-primary)' : 'currentColor'};" />
        <span>App Map</span>
      </button>

      <button
        type="button"
        onclick={() => onSelectTab('captures')}
        aria-current={activeTab === 'captures' ? 'page' : undefined}
        class="inline-flex h-8 items-center gap-1.5 rounded-lg px-2.5 text-[12.5px] font-medium transition-colors hover:bg-[var(--accent)]/60"
        style:background-color={activeTab === 'captures' ? 'var(--accent)' : 'transparent'}
        style:color={activeTab === 'captures' ? 'var(--foreground)' : 'var(--muted-foreground)'}
      >
        <GitCompare class="h-4 w-4" style="color: {activeTab === 'captures' ? 'var(--vein-primary)' : 'currentColor'};" />
        <span class="hidden sm:inline">Captures & Diff</span>
        <span class="sm:hidden">Diff</span>
        <span
          class="code-font num-tabular rounded px-1.5 py-0.5 text-[10.5px]"
          style="background-color: var(--background); color: var(--foreground);"
        >
          {capturesCount}
        </span>
      </button>
    </nav>

    {#if extraTabs}
      <div class="mx-0.5 h-5 w-px shrink-0" style="background-color: var(--border);"></div>
      <div class="flex h-full min-w-0 items-center">
        {@render extraTabs()}
      </div>
    {/if}
  </div>

  <!-- Island 3: Quick Actions -->
  <div
    class="pointer-events-auto flex h-11 shrink-0 items-center gap-1 rounded-xl border px-2 shadow-md"
    style="background-color: var(--card); border-color: var(--border);"
  >
    <button
      type="button"
      onclick={onOpenSearch}
      class="hidden h-8 items-center gap-1.5 rounded-lg px-2.5 text-xs font-medium transition-colors hover:bg-[var(--accent)] md:inline-flex"
      style="color: var(--muted-foreground);"
      title="Pencarian cepat (Ctrl+K)"
    >
      <Search class="h-4 w-4" />
      <span class="code-font">Ctrl+K</span>
    </button>

    <button
      type="button"
      onclick={onOpenExport}
      class="inline-flex h-8 items-center gap-1.5 rounded-lg px-2.5 text-[12.5px] font-medium transition-colors hover:bg-[var(--accent)]"
      style="color: var(--foreground);"
      title="Export laporan"
    >
      <Download class="h-4 w-4" style="color: var(--muted-foreground);" />
      <span class="hidden sm:inline">Export</span>
    </button>

    <button
      type="button"
      data-testid="hud-capture-button"
      aria-label="Capture"
      onclick={onToggleCapture}
      disabled={captureBusy}
      class="inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-[12.5px] font-medium transition-opacity"
      style="background-color: {isCaptureActive ? 'var(--accent)' : 'var(--vein-primary)'}; color: {isCaptureActive ? 'var(--foreground)' : '#FFFFFF'}; border: 1px solid {isCaptureActive ? 'var(--vein-critical)' : 'transparent'};"
    >
      {#if isCaptureActive}
        <span
          class="h-2 w-2 shrink-0 rounded-full animate-pulse"
          style="background-color: var(--vein-critical);"
          aria-hidden="true"
        ></span>
        <span>Recording</span>
      {:else}
        <Radio class="h-3.5 w-3.5" />
        <span>Capture</span>
      {/if}
    </button>

    <button
      type="button"
      onclick={onToggleTheme}
      class="inline-flex h-8 w-8 items-center justify-center rounded-lg transition-colors hover:bg-[var(--accent)]"
      style="color: var(--muted-foreground);"
      aria-label={theme === 'dark' ? 'Ganti ke tema terang' : 'Ganti ke tema gelap'}
      title={theme === 'dark' ? 'Tema Terang' : 'Tema Gelap'}
    >
      {#if theme === 'dark'}
        <Sun class="h-4 w-4" />
      {:else}
        <Moon class="h-4 w-4" />
      {/if}
    </button>
  </div>
</header>

<div
  class="hud-overlay fixed top-14 left-4 right-4 z-30 flex items-center gap-2 rounded-lg border px-3 py-1.5 text-[11px] lg:hidden"
  style="background-color: var(--card); border-color: var(--border); color: var(--muted-foreground);"
  role="status"
>
  <Activity class="h-3.5 w-3.5 shrink-0" style="color: var(--vein-high);" />
  <span class="truncate">
    Mode baca layar sempit — App Map & Trace penuh tersedia pada lebar ≥1024px.
  </span>
</div>
