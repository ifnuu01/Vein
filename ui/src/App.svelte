<script lang="ts">
  import { onMount } from 'svelte';
  import { RefreshCw, ShieldAlert, X } from 'lucide-svelte';
  import {
    ApiError,
    apiClient,
    extractTokenFromUrl,
    stripTokenFromUrl
  } from './lib/api/client';
  import type { CaptureListItem, DaemonStatusResponse, Finding, UiEvent } from './lib/api/types';
  import { createLiveBus } from './lib/recording/bus';
  import AuthGate from './lib/components/AuthGate.svelte';
  import TopHud, { type UiTheme, type WorkspaceTab } from './lib/components/TopHud.svelte';
  import {
    closeFlow,
    closeTrace,
    defaultScope,
    finishRecording,
    initialNav,
    openFlow,
    openTrace,
    startRecording,
    updateFlowTab,
    type NavActions,
    type NavState,
    type Scope,
    scopeCaptureId
  } from './lib/state/nav';
  import FindingsView from './lib/views/findings/FindingsView.svelte';
  import RequestsDrawer from './lib/views/findings/RequestsDrawer.svelte';
  import MapView from './lib/views/map/MapView.svelte';
  import TraceView from './lib/views/trace/TraceView.svelte';
  import CapturesView from './lib/views/captures/CapturesView.svelte';
  import ShellOverlays, { type Overlay } from './lib/views/shell/ShellOverlays.svelte';
  import CapturePopover from './lib/views/recording/CapturePopover.svelte';
  import RecordingView from './lib/views/recording/RecordingView.svelte';
  import FlowView from './lib/views/flow/FlowView.svelte';
  import FlowMenu from './lib/views/flow/FlowMenu.svelte';

  let loading = $state(true);
  let authRequired = $state(false);
  let authSubmitting = $state(false);
  let authError = $state<string | null>(null);
  let connectionError = $state<string | null>(null);

  let status = $state<DaemonStatusResponse | null>(null);
  let captures = $state<CaptureListItem[]>([]);
  let scope = $state<Scope>({ kind: 'rolling' });
  let scopeTouched = $state(false);
  let navState = $state<NavState>(initialNav());
  let overlay = $state<Overlay>(null);
  let findings = $state<Finding[]>([]);
  let findingsError = $state<string | null>(null);
  let findingsLoaded = $state(false);

  let theme = $state<UiTheme>('dark');
  /** K10: below 1024px the app is read-only (Findings + Captures & Diff); canvases are not rendered. */
  let narrow = $state(false);
  let listOpen = $state(false);
  let captureMenuOpen = $state(false);
  /** One WS connection (in ShellOverlays), fanned out to the live recording canvas. */
  const bus = createLiveBus();

  const fixedTab = $derived<WorkspaceTab | null>(
    navState.active === 'map' || navState.active === 'captures' || navState.active === 'findings'
      ? navState.active
      : null
  );
  const activeTrace = $derived(navState.traces.find((t) => t.key === navState.active) ?? null);
  const activeFlow = $derived(navState.flows.find((f) => f.key === navState.active) ?? null);

  const nav: NavActions = {
    openTrace: (t) => (navState = openTrace(navState, t)),
    showOnMap: (nodeId) => (navState = { ...navState, active: 'map', mapFocus: nodeId }),
    openDiff: (before, after) =>
      (navState = { ...navState, active: 'captures', diffPair: { before, after } }),
    select: (tab) => (navState = { ...navState, active: tab }),
    closeTrace: (key) => (navState = closeTrace(navState, key)),
    openFlow: (f) => (navState = openFlow(navState, f)),
    startRecording: (captureId, label) => (navState = startRecording(navState, captureId, label)),
    finishRecording: (captureId, flowId) =>
      (navState = finishRecording(navState, captureId, flowId)),
    updateFlowTab: (key, patch) => (navState = updateFlowTab(navState, key, patch)),
    closeFlow: (key) => (navState = closeFlow(navState, key))
  };

  /** A capture stopped anywhere (banner, CLI, MCP, timeout) ends its recording tab (K6). */
  function handleUiEvent(event: UiEvent): void {
    if (event.type === 'capture_stopped') nav.finishRecording(event.capture_id, event.flow_id);
    bus.emit(event);
  }

  function loadInitialTheme(): UiTheme {
    try {
      const saved = window.localStorage.getItem('vein.theme');
      if (saved === 'light' || saved === 'dark') return saved;
    } catch {
      // storage blocked: keep default
    }
    return 'dark';
  }

  $effect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      window.localStorage.setItem('vein.theme', theme);
    } catch {
      // storage blocked
    }
  });

  /** Reloads status + captures. Errors propagate: an empty list must never stand in for a failure. */
  async function refreshWorkspace(): Promise<void> {
    const [nextStatus, nextCaptures] = await Promise.all([
      apiClient.getStatus(),
      apiClient.getCaptures()
    ]);
    status = nextStatus;
    captures = nextCaptures;
    if (!scopeTouched) scope = defaultScope(nextStatus, nextCaptures);
  }

  async function refreshFindings(): Promise<void> {
    const wanted = scope;
    try {
      const next = await apiClient.getFindings(scopeCaptureId(wanted));
      if (wanted !== scope) return;
      findings = next;
      findingsError = null;
    } catch (err: unknown) {
      if (wanted !== scope) return;
      findingsError = err instanceof Error ? err.message : 'Gagal memuat findings.';
    } finally {
      findingsLoaded = true;
    }
  }

  $effect(() => {
    if (status === null) return;
    void scope;
    void refreshFindings();
  });

  async function authenticate(token: string | null): Promise<void> {
    authError = null;
    connectionError = null;
    try {
      status = await apiClient.authenticateAndGetStatus(token);
      authRequired = false;
      await refreshWorkspace();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) {
        authRequired = true;
        authError = token ? 'Token tidak cocok dengan workspace ini.' : null;
      } else {
        connectionError = err instanceof Error ? err.message : 'Gagal terhubung ke daemon Vein.';
      }
    } finally {
      loading = false;
      authSubmitting = false;
    }
  }

  async function handleManualTokenSubmit(token: string): Promise<void> {
    authSubmitting = true;
    await authenticate(token);
  }

  onMount(() => {
    theme = loadInitialTheme();
    const mq = window.matchMedia('(max-width: 1023.98px)');
    narrow = mq.matches;
    mq.addEventListener('change', (e) => (narrow = e.matches));
    // AC#1: the token leaves the address bar before any fetch or WS is opened.
    const token = extractTokenFromUrl(window.location);
    stripTokenFromUrl();
    void authenticate(token);
  });
</script>

{#if loading}
  <main class="flex h-screen w-full items-center justify-center canvas-dot-grid">
    <p class="code-font text-xs" style="color: var(--muted-foreground);">
      Menghubungkan ke daemon Vein...
    </p>
  </main>
{:else if authRequired}
  <AuthGate
    errorMessage={authError}
    submitting={authSubmitting}
    onSubmitToken={handleManualTokenSubmit}
  />
{:else if connectionError}
  <main class="flex h-screen w-full items-center justify-center p-6 canvas-dot-grid">
    <div
      class="w-full max-w-md rounded-xl border p-5"
      style="background-color: var(--card); border-color: var(--border);"
    >
      <div class="mb-3 flex items-center gap-2">
        <ShieldAlert class="h-4 w-4" style="color: var(--vein-critical);" />
        <h1 class="text-sm font-semibold">Koneksi Daemon Terputus</h1>
      </div>
      <p class="mb-4 text-xs" style="color: var(--muted-foreground);">
        {connectionError}
      </p>
      <button
        type="button"
        onclick={() => {
          loading = true;
          void authenticate(null);
        }}
        class="inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-xs font-medium text-white"
        style="background-color: var(--vein-primary);"
      >
        <RefreshCw class="h-3.5 w-3.5" />
        <span>Coba Lagi</span>
      </button>
    </div>
  </main>
{:else}
  <div class="relative h-screen w-full overflow-hidden canvas-dot-grid">
    <TopHud
      {status}
      activeTab={fixedTab}
      extraTabs={workTabs}
      {theme}
      findingsCount={findingsLoaded && findingsError === null ? findings.length : null}
      capturesCount={captures.length}
      {listOpen}
      onSelectTab={(tab) => nav.select(tab)}
      onToggleTheme={() => {
        theme = theme === 'dark' ? 'light' : 'dark';
      }}
      onToggleList={() => {
        listOpen = !listOpen;
      }}
      onOpenSearch={() => (overlay = 'search')}
      onOpenExport={() => (overlay = 'export')}
      onToggleCapture={() => (captureMenuOpen = !captureMenuOpen)}
    />

    <CapturePopover
      open={captureMenuOpen}
      activeCapture={status?.active_capture ?? null}
      onStarted={(captureId, label) => {
        captureMenuOpen = false;
        nav.startRecording(captureId, label);
        void refreshWorkspace();
      }}
      onOpenSetup={() => {
        captureMenuOpen = false;
        overlay = 'setup';
      }}
      onClose={() => (captureMenuOpen = false)}
    />

    {#snippet workTabs()}
      {#each navState.traces as t (t.key)}
        {@const active = t.key === navState.active}
        <div
          class="relative flex max-w-[220px] items-center gap-1 px-2 text-xs"
          style="color: {active ? 'var(--foreground)' : 'var(--muted-foreground)'};"
          data-testid="trace-tab"
        >
          <button
            type="button"
            class="code-font truncate"
            aria-current={active ? 'page' : undefined}
            title={t.endpoint}
            onclick={() => nav.select(t.key)}>{t.endpoint}</button
          >
          <button type="button" aria-label="Close trace tab" onclick={() => nav.closeTrace(t.key)}>
            <X class="h-3 w-3" />
          </button>
          {#if active}
            <span
              class="absolute right-1 bottom-0 left-1 h-0.5 rounded-full"
              style="background-color: var(--vein-primary);"
            ></span>
          {/if}
        </div>
      {/each}
      {#each navState.flows as f (f.key)}
        {@const active = f.key === navState.active}
        <div
          class="relative flex max-w-[200px] items-center gap-1 px-2 text-xs"
          style="color: {active ? 'var(--foreground)' : 'var(--muted-foreground)'};"
          data-testid="flow-tab"
          data-recording={f.recording ? 'true' : 'false'}
        >
          {#if f.recording}
            <span class="h-1.5 w-1.5 shrink-0 rounded-full" style="background-color: var(--vein-critical);"></span>
          {/if}
          <button
            type="button"
            class="truncate"
            aria-current={active ? 'page' : undefined}
            title={f.title}
            onclick={() => nav.select(f.key)}>{f.title}</button
          >
          {#if !f.recording}
            <button type="button" aria-label="Close flow tab" onclick={() => nav.closeFlow(f.key)}>
              <X class="h-3 w-3" />
            </button>
          {/if}
          {#if active}
            <span
              class="absolute right-1 bottom-0 left-1 h-0.5 rounded-full"
              style="background-color: var(--vein-primary);"
            ></span>
          {/if}
        </div>
      {/each}
      <FlowMenu {nav} />
    {/snippet}

    <RequestsDrawer open={listOpen} {scope} {findings} {nav} onClose={() => (listOpen = false)} />

    <ShellOverlays
      {overlay}
      {status}
      {captures}
      {scope}
      {nav}
      {narrow}
      onClose={() => (overlay = null)}
      onUiEvent={handleUiEvent}
      onLiveChange={() => {
        void refreshWorkspace().catch((err: unknown) => {
          connectionError = err instanceof Error ? err.message : 'Gagal memuat ulang workspace.';
        });
        void refreshFindings();
      }}
    />

    <main class="h-full w-full overflow-hidden" style="padding-top: var(--content-top);">
      {#if narrow && (activeTrace || activeFlow || navState.active === 'map')}
        <FindingsView
          {findings}
          {findingsError}
          loaded={findingsLoaded}
          onRetry={refreshFindings}
          {scope}
          {captures}
          {nav}
          onScopeChange={(s) => {
            scope = s;
            scopeTouched = true;
          }}
        />
      {:else if activeFlow}
        {@const showsRecording = activeFlow.recording || (activeFlow.captureId !== null && activeFlow.flowId === null)}
        {#key activeFlow.key + (showsRecording ? ':rec' : ':flow')}
          <!-- A recording that ended without a flow (empty capture) keeps its recording view and message. -->
          {#if showsRecording}
            <RecordingView tab={activeFlow} {bus} {nav} onCapturesChanged={refreshWorkspace} />
          {:else}
            <FlowView tab={activeFlow} {captures} {nav} onCapturesChanged={refreshWorkspace} />
          {/if}
        {/key}
      {:else if activeTrace}
        {#key activeTrace.key}
          <TraceView tab={activeTrace} {captures} {nav} />
        {/key}
      {:else if navState.active === 'map'}
        <MapView {scope} focus={navState.mapFocus} {nav} />
      {:else if navState.active === 'captures'}
        <CapturesView {captures} diffPair={navState.diffPair} {nav} onCapturesChanged={refreshWorkspace} />
      {:else}
        <FindingsView
          {findings}
          {findingsError}
          loaded={findingsLoaded}
          onRetry={refreshFindings}
          {scope}
          {captures}
          {nav}
          onScopeChange={(s) => {
            scope = s;
            scopeTouched = true;
          }}
        />
      {/if}
    </main>
  </div>
{/if}
