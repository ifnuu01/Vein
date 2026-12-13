<script lang="ts">
  import {
    AlertCircle,
    AlertTriangle,
    ArrowUpRight,
    Database,
    Gauge,
    RefreshCw,
    X
  } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import StandardBadges from '../../components/StandardBadges.svelte';
  import type {
    EnrichedQueryEvent,
    FeOrigin,
    Finding,
    FlowCaptureStatus,
    FlowStep,
    UiRequestDetail,
    WorkspaceMap
  } from '../../api/types';
  import { formatAttributionLabel } from '../../domain/attribution';
  import { methodColor, severityMeta } from '../../domain/severity';
  import { stepLanes } from '../../flow/steps';
  import type { NavActions } from '../../state/nav';
  import { stepFindingsFor, stepTablesFor } from './flowGraph';

  type FlowTabId = 'overview' | 'sql' | 'findings';
  const MAX_STEP_REQUESTS = 12;

  interface Props {
    nodeId: string;
    selectedKind: 'step' | 'db' | 'findings' | 'fe_origin';
    step: FlowStep;
    feOrigin?: FeOrigin | null;
    captureId: string | null;
    captureStatus: FlowCaptureStatus;
    findings: Finding[];
    captureMap: WorkspaceMap | null;
    nav: NavActions;
    onClose: () => void;
  }

  let {
    nodeId,
    selectedKind,
    step,
    feOrigin = null,
    captureId,
    captureStatus,
    findings,
    captureMap,
    nav,
    onClose
  }: Props = $props();

  let activeTab = $state<FlowTabId>('overview');
  let loading = $state(false);
  let loadError = $state<string | null>(null);
  let details = $state<UiRequestDetail[]>([]);
  let fetchSeq = 0;

  $effect(() => {
    void nodeId;
    activeTab = selectedKind === 'db' ? 'sql' : selectedKind === 'findings' ? 'findings' : 'overview';
  });

  const lanes = $derived(stepLanes(step));
  const tables = $derived(stepTablesFor(step, captureMap));
  const stepFindings = $derived(stepFindingsFor(step, findings));
  const matchedFindings = $derived.by(() => {
    const ids = new Set(stepFindings.map((f) => f.id));
    return findings.filter((f) => ids.has(f.id));
  });

  const detailByReqId = $derived(new Map(details.map((d) => [d.request.id, d])));
  const allQueries = $derived.by<EnrichedQueryEvent[]>(() =>
    details
      .flatMap((d) => d.queries)
      .sort((a, b) => a.start_ts_ms - b.start_ts_ms || (a.id < b.id ? -1 : 1))
  );
  const totalReqMs = $derived(details.reduce((s, d) => s + d.request.duration_ms, 0));
  const totalDbMs = $derived(allQueries.reduce((s, q) => s + q.duration_ms, 0));
  const canFetchDetails = $derived(captureId !== null && captureStatus !== 'expired');

  async function loadStepDetails(): Promise<void> {
    if (!canFetchDetails || captureId === null) {
      details = [];
      loading = false;
      loadError = null;
      return;
    }
    const seq = ++fetchSeq;
    loading = true;
    loadError = null;
    try {
      const ids: string[] = [];
      for (const lane of lanes) {
        for (const id of lane.request_ids) {
          if (ids.length < MAX_STEP_REQUESTS && !ids.includes(id)) ids.push(id);
        }
      }
      if (ids.length === 0) {
        const missingLanes = lanes.slice(0, 4);
        const pages = await Promise.all(
          missingLanes.map((l) => apiClient.getRequests({ captureId, route: l.normalized_route, limit: 10 }))
        );
        for (let i = 0; i < missingLanes.length; i++) {
          const lane = missingLanes[i];
          const match = pages[i]?.items.find(
            (r) => r.method.toUpperCase() === lane.method.toUpperCase() && r.normalized_route === lane.normalized_route
          );
          if (match && ids.length < MAX_STEP_REQUESTS && !ids.includes(match.id)) ids.push(match.id);
        }
      }
      const loaded = await Promise.all(ids.map((id) => apiClient.getRequestDetail(id)));
      if (seq !== fetchSeq) return;
      details = loaded;
    } catch (err: unknown) {
      if (seq !== fetchSeq) return;
      loadError = err instanceof Error ? err.message : 'Gagal memuat detail langkah.';
    } finally {
      if (seq === fetchSeq) loading = false;
    }
  }

  $effect(() => {
    void step;
    void captureId;
    void captureStatus;
    void loadStepDetails();
  });

  function primaryRequestForLane(lane: ReturnType<typeof stepLanes>[number]): UiRequestDetail | null {
    for (const id of lane.request_ids) {
      const found = detailByReqId.get(id);
      if (found) return found;
    }
    return (
      details.find(
        (d) =>
          d.request.method.toUpperCase() === lane.method.toUpperCase() &&
          d.request.normalized_route === lane.normalized_route
      ) ?? null
    );
  }

  function txLabel(tx: EnrichedQueryEvent['tx_state']): string {
    if (tx === 'failed') return 'Tx E';
    if (tx === 'in_transaction') return 'Tx T';
    return 'Tx I';
  }

  function txColor(tx: EnrichedQueryEvent['tx_state']): string {
    if (tx === 'failed') return '#EF4444';
    if (tx === 'in_transaction') return '#F59E0B';
    return 'var(--muted-foreground)';
  }

  const tabs: { id: FlowTabId; label: string }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'sql', label: 'SQL' },
    { id: 'findings', label: 'Findings' }
  ];
</script>

<aside
  data-testid="flow-inspector"
  aria-label="Step inspector"
  class="hud-overlay nowheel nopan selectable overscroll-contain fixed right-3 z-30 flex w-[396px] max-w-[calc(100vw-24px)] flex-col overflow-hidden rounded-[10px] border shadow-md"
  style="top: var(--hud-top, 60px); max-height: calc(100dvh - var(--hud-top, 60px) - 64px); background-color: var(--card); border-color: var(--border);"
  onwheel={(e) => e.stopPropagation()}
  onpointerdown={(e) => e.stopPropagation()}
>
  <div class="flex shrink-0 items-center justify-between gap-2 border-b px-4 py-3" style="border-color: var(--border);">
    <div class="min-w-0">
      <div class="text-[11px] font-medium tracking-wide" style="color: var(--muted-foreground);">
        STEP {step.order} · {selectedKind === 'fe_origin' ? 'FE ORIGIN' : selectedKind === 'db' ? 'DATABASE ACTIVITY' : selectedKind === 'findings' ? 'FINDINGS' : 'FLOW STEP'}
      </div>
      <h2 class="code-font truncate text-[14px] font-semibold tracking-tight">
        {selectedKind === 'fe_origin' && feOrigin ? `${feOrigin.action} · ${feOrigin.element}` : (lanes[0]?.endpoint ?? `${step.method} ${step.normalized_route}`)}
      </h2>
    </div>
    <button
      type="button"
      onclick={onClose}
      aria-label="Close inspector"
      class="flex h-6 w-6 shrink-0 items-center justify-center rounded transition-colors hover:bg-[var(--accent)]"
      style="color: var(--muted-foreground);"
    >
      <X class="h-3.5 w-3.5" />
    </button>
  </div>

  <div role="tablist" aria-label="Step sections" class="canvas-noselect flex shrink-0 items-center gap-4 border-b px-4 text-xs" style="border-color: var(--border);">
    {#each tabs as t (t.id)}
      {@const active = activeTab === t.id}
      <button
        type="button"
        role="tab"
        aria-selected={active}
        onclick={() => (activeTab = t.id)}
        class="border-b-2 py-2.5 transition-colors"
        style:border-color={active ? 'var(--vein-primary)' : 'transparent'}
        style:color={active ? 'var(--foreground)' : 'var(--muted-foreground)'}
        style:font-weight={active ? 600 : 500}
      >
        {t.label}{#if t.id === 'sql'} ({allQueries.length}){:else if t.id === 'findings'} ({matchedFindings.length}){/if}
      </button>
    {/each}
  </div>

  <div role="tabpanel" class="min-h-0 flex-1 overflow-y-auto overscroll-contain text-xs">
    {#if activeTab === 'overview'}
      <div class="divide-y" style="border-color: var(--border);">
        {#if selectedKind === 'fe_origin' && feOrigin}
          <div data-testid="flow-inspector-fe-origin" class="space-y-2 p-4">
            <div class="font-medium" style="color: #60A5FA;">FE Origin (Vein Bridge)</div>
            <div class="space-y-1.5 rounded-md border p-2.5 text-[11px]" style="background-color: var(--background); border-color: var(--border);">
              <div class="flex justify-between gap-2"><span style="color: var(--muted-foreground);">Page</span><span class="code-font break-all text-right">{feOrigin.page}</span></div>
              <div class="flex justify-between gap-2"><span style="color: var(--muted-foreground);">Action</span><span class="code-font text-right font-medium">{feOrigin.action}</span></div>
              <div class="flex justify-between gap-2"><span style="color: var(--muted-foreground);">Element</span><span class="code-font break-all text-right">{feOrigin.element}</span></div>
              <div class="flex justify-between gap-2"><span style="color: var(--muted-foreground);">Component</span><span class="code-font break-all text-right">{feOrigin.component ?? '–'}</span></div>
              <div class="flex justify-between gap-2"><span style="color: var(--muted-foreground);">Call site</span><span class="code-font break-all text-right">{feOrigin.call_site ?? '–'}</span></div>
              <div class="flex justify-between gap-2"><span style="color: var(--muted-foreground);">DOM effect</span><span class="break-all text-right">{feOrigin.dom_effect ?? '–'}</span></div>
              <div class="flex justify-between gap-2"><span style="color: var(--muted-foreground);">Trace ID</span><span class="code-font break-all text-right" style="color: var(--muted-foreground);">{feOrigin.trace_id}</span></div>
            </div>
          </div>
        {/if}

        <div class="grid grid-cols-3 gap-2 px-4 py-3 text-center">
          <div class="rounded-md border px-2 py-1.5" style="background-color: var(--background); border-color: var(--border);">
            <div class="text-[10px]" style="color: var(--muted-foreground);">Endpoint</div>
            <div class="code-font num-tabular font-semibold">{lanes.length} lane</div>
          </div>
          <div class="rounded-md border px-2 py-1.5" style="background-color: var(--background); border-color: var(--border);">
            <div class="text-[10px]" style="color: var(--muted-foreground);">SQL</div>
            <div class="code-font num-tabular font-semibold">{allQueries.length} · {totalDbMs} ms</div>
          </div>
          <div class="rounded-md border px-2 py-1.5" style="background-color: var(--background); border-color: var(--border);">
            <div class="text-[10px]" style="color: var(--muted-foreground);">Request</div>
            <div class="code-font num-tabular font-semibold">{totalReqMs > 0 ? `${totalReqMs} ms` : '–'}</div>
          </div>
        </div>

        <div class="space-y-2 p-4">
          <div class="font-medium" style="color: var(--muted-foreground);">Endpoint &amp; Trace ({lanes.length})</div>
          {#each lanes as lane (`${lane.method}:${lane.normalized_route}`)}
            {@const reqDet = primaryRequestForLane(lane)}
            <div class="space-y-2 rounded-md border p-2.5" style="background-color: var(--background); border-color: var(--border);">
              <div class="flex items-center justify-between gap-2">
                <div class="flex min-w-0 items-center gap-1.5">
                  <span class="code-font shrink-0 rounded px-1 py-0.5 text-[10px] font-semibold uppercase" style:color={methodColor(lane.method)} style:background-color="color-mix(in srgb, {methodColor(lane.method)} 14%, transparent)">
                    {lane.method}
                  </span>
                  <span class="code-font truncate font-medium" title={lane.normalized_route}>{lane.normalized_route}</span>
                </div>
                {#if reqDet}
                  <span class="code-font num-tabular shrink-0 text-[11px]" style:color={reqDet.request.status >= 400 ? '#EF4444' : '#10B981'}>
                    {reqDet.request.status} · {reqDet.request.duration_ms} ms
                  </span>
                {/if}
              </div>
              {#if canFetchDetails}
                <button
                  type="button"
                  data-testid="flow-open-trace"
                  onclick={() => nav.openTrace({
                    endpoint: lane.endpoint,
                    method: lane.method,
                    route: lane.normalized_route,
                    captureId,
                    requestId: lane.request_ids[0] ?? reqDet?.request.id ?? null
                  })}
                  class="inline-flex h-7 w-full items-center justify-center gap-1.5 rounded-md px-2.5 text-[11px] font-medium text-white transition-opacity hover:opacity-90"
                  style="background-color: var(--vein-primary);"
                >
                  <span>Open Trace</span>
                  <ArrowUpRight class="h-3.5 w-3.5" />
                </button>
              {/if}
            </div>
          {/each}
        </div>

        {#if tables.length > 0}
          <div class="space-y-1.5 p-4">
            <div class="font-medium" style="color: var(--muted-foreground);">Tabel DB ({tables.length})</div>
            {#each tables as tbl (tbl.table)}
              <div class="flex items-center justify-between rounded-md border px-2.5 py-1.5" style="background-color: var(--background); border-color: var(--border);">
                <span class="code-font flex items-center gap-1.5 font-medium">
                  <Database class="h-3.5 w-3.5" style="color: var(--muted-foreground);" />
                  <span>{tbl.table}</span>
                </span>
                <span class="code-font num-tabular text-[11px]" style="color: var(--muted-foreground);">{tbl.sqlCount} SQL</span>
              </div>
            {/each}
          </div>
        {/if}
      </div>
    {:else if activeTab === 'sql'}
      <div class="p-4 space-y-2.5">
        {#if !canFetchDetails}
          <p style="color: var(--muted-foreground);">
            {captureStatus === 'expired' ? 'Data capture sudah kedaluwarsa.' : 'Flow manual belum punya rekaman SQL.'}
          </p>
        {:else if loading}
          <div class="space-y-2">
            <div class="h-12 animate-pulse rounded-md border" style="background-color: var(--background); border-color: var(--border);"></div>
            <div class="h-12 animate-pulse rounded-md border" style="background-color: var(--background); border-color: var(--border);"></div>
          </div>
        {:else if loadError}
          <div class="space-y-2">
            <p style="color: var(--vein-critical);">{loadError}</p>
            <button type="button" onclick={() => void loadStepDetails()} class="inline-flex h-7 items-center gap-1.5 rounded border px-2.5 text-[11px]" style="border-color: var(--border);">
              <RefreshCw class="h-3 w-3" /><span>Coba lagi</span>
            </button>
          </div>
        {:else if allQueries.length === 0}
          <p style="color: var(--muted-foreground);">Tidak ada query SQL pada langkah ini.</p>
        {:else}
          {#each allQueries as q (q.id)}
            <div class="space-y-1.5 rounded-md border p-2.5" style="background-color: var(--background); border-color: var(--border);">
              <div class="flex items-center justify-between gap-2 text-[11px]">
                <span class="code-font truncate font-medium" style="color: var(--foreground);">
                  {(q.meta.sql_facts?.tables ?? []).join(', ') || 'SQL'}
                </span>
                <span class="code-font num-tabular shrink-0" style:color={txColor(q.tx_state)}>
                  {q.duration_ms} ms · {txLabel(q.tx_state)}
                </span>
              </div>
              <pre class="code-font overflow-x-auto whitespace-pre-wrap break-all text-[11px]" style="color: var(--foreground);">{q.sql_normalized || q.sql_fingerprint}</pre>
              <div class="flex flex-wrap items-center gap-2 text-[10.5px]" style="color: var(--muted-foreground);">
                <span>{formatAttributionLabel(q.attribution)}</span>
                {#if q.rows_affected !== null}<span>· {q.rows_affected} rows</span>{/if}
                {#if q.error_message}<span style="color: #EF4444;">· {q.error_message}</span>{/if}
              </div>
            </div>
          {/each}
        {/if}
      </div>
    {:else}
      <div class="p-4 space-y-2.5">
        {#if matchedFindings.length === 0}
          <p style="color: var(--muted-foreground);">Tidak ada finding pada langkah ini.</p>
        {:else}
          {#each matchedFindings as f (f.id)}
            {@const meta = severityMeta(f.class)}
            <div class="space-y-1.5 rounded-md border p-2.5" style="background-color: var(--background); border-color: var(--border);">
              <div class="flex items-center justify-between gap-2">
                <span class="inline-flex items-center gap-1.5">
                  {#if f.class === 'critical'}
                    <AlertTriangle class="h-3.5 w-3.5" style="color: {meta.color};" />
                  {:else if f.class === 'high'}
                    <AlertCircle class="h-3.5 w-3.5" style="color: {meta.color};" />
                  {:else}
                    <Gauge class="h-3.5 w-3.5" style="color: {meta.color};" />
                  {/if}
                  <span class="code-font font-semibold">{f.rule_id}</span>
                </span>
                <span class="code-font num-tabular text-[11px]" style="color: var(--muted-foreground);">{f.occurrences}x</span>
              </div>
              <div class="font-medium">{f.summary}</div>
              <StandardBadges standards={f.standards} />
              {#if f.why}<p class="text-[11px]" style="color: var(--muted-foreground);">{f.why}</p>{/if}
              {#if f.fix_direction}<p class="text-[11px]" style="color: #10B981;">{f.fix_direction}</p>{/if}
            </div>
          {/each}
        {/if}
      </div>
    {/if}
  </div>
</aside>
