<script lang="ts">
  import {
    AlertTriangle,
    ArrowUpRight,
    Check,
    Copy,
    Database,
    Gauge,
    Layers,
    Route,
    ShieldAlert,
    X
  } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import type {
    EndpointMapNode,
    MapFindingNode,
    TableMapNode,
    WorkspaceMap
  } from '../../api/types';
  import { formatAttributionLabel } from '../../domain/attribution';
  import { methodColor, severityMeta } from '../../domain/severity';
  import { copyChainForAi } from '../../graph/highlight';
  import type { BuiltGraph } from '../../graph/mapBuilder';
  import { scopeCaptureId, type NavActions, type Scope } from '../../state/nav';

  interface Props {
    map: WorkspaceMap;
    scope: Scope;
    selectedId: string;
    builtGraph: BuiltGraph;
    nav: NavActions;
    onClose: () => void;
    onSelectNode: (nodeId: string) => void;
  }

  let { map, scope, selectedId, builtGraph, nav, onClose, onSelectNode }: Props = $props();

  let copied = $state(false);
  let openingTrace = $state(false);
  let traceError = $state<string | null>(null);

  $effect(() => {
    void selectedId;
    traceError = null;
    copied = false;
  });

  const endpointNode = $derived<EndpointMapNode | null>(
    map.endpoints.find((e) => e.endpoint === selectedId) ?? null
  );

  const isBackground = $derived(selectedId === 'background' && map.background !== null);

  const tableNode = $derived<TableMapNode | null>(
    selectedId.startsWith('table:')
      ? (map.tables.find((t) => `table:${t.table}` === selectedId) ?? null)
      : null
  );

  const findingNode = $derived<MapFindingNode | null>(
    map.findings.find((f) => f.id === selectedId) ?? null
  );

  const endpointFindings = $derived(
    endpointNode ? map.findings.filter((f) => f.endpoint === endpointNode.endpoint) : []
  );

  const endpointTables = $derived(
    endpointNode
      ? map.edges.filter((e) => e.kind === 'endpoint_table' && e.from === endpointNode.endpoint)
      : []
  );

  const tableTouchers = $derived(
    tableNode
      ? map.edges.filter((e) => e.kind === 'endpoint_table' && e.to === `table:${tableNode.table}`)
      : []
  );

  const tableFindings = $derived.by(() => {
    if (!tableNode) return [];
    const targetIds = new Set(
      map.edges
        .filter((e) => e.kind === 'table_finding' && e.from === `table:${tableNode.table}`)
        .map((e) => e.to)
    );
    return map.findings.filter((f) => targetIds.has(f.id));
  });

  const findingOwnerEndpoint = $derived(
    findingNode ? (map.endpoints.find((e) => e.endpoint === findingNode.endpoint) ?? null) : null
  );

  const headerBadge = $derived(
    endpointNode
      ? 'HTTP ENDPOINT'
      : isBackground
        ? 'BACKGROUND SQL'
        : tableNode
          ? 'POSTGRES TABLE'
          : 'FINDING'
  );

  const headerTitle = $derived(
    endpointNode
      ? endpointNode.endpoint
      : isBackground
        ? 'Background Queries'
        : tableNode
          ? tableNode.table
          : (findingNode?.rule_id ?? selectedId)
  );

  async function handleCopyChain(): Promise<void> {
    const markdown = copyChainForAi(selectedId, builtGraph.nodes, builtGraph.edges);
    try {
      await navigator.clipboard.writeText(markdown);
      copied = true;
      setTimeout(() => (copied = false), 1500);
    } catch {
      traceError = 'Gagal menyalin ke clipboard.';
    }
  }

  async function handleOpenTrace(ep: EndpointMapNode): Promise<void> {
    openingTrace = true;
    traceError = null;
    const captureId = scopeCaptureId(scope);
    try {
      const page = await apiClient.getRequests({ captureId, route: ep.route });
      const match =
        page.items.find((r) => r.endpoint === ep.endpoint) ??
        page.items.find((r) => r.method === ep.method && r.normalized_route === ep.route) ??
        page.items[0];
      if (!match) {
        traceError = 'Belum ada request untuk endpoint ini pada scope aktif.';
        return;
      }
      nav.openTrace({
        endpoint: ep.endpoint,
        method: ep.method,
        route: ep.route,
        captureId,
        requestId: match.id
      });
    } catch (err: unknown) {
      traceError = err instanceof Error ? err.message : 'Gagal membuka trace endpoint.';
    } finally {
      openingTrace = false;
    }
  }

  function stopCanvasEvent(e: Event): void {
    e.stopPropagation();
  }
</script>

<aside
  id="node-inspector"
  data-testid="inspector"
  aria-label="Node inspector"
  class="hud-overlay nowheel nopan selectable overscroll-contain fixed right-3 z-30 flex w-[396px] max-w-[calc(100vw-24px)] flex-col overflow-hidden rounded-[10px] border shadow-md"
  style="top: var(--hud-top, 60px); max-height: calc(100dvh - var(--hud-top, 60px) - 64px); background-color: var(--card); border-color: var(--border);"
  onwheel={stopCanvasEvent}
  onpointerdown={stopCanvasEvent}
>
  <div
    class="flex shrink-0 items-center justify-between gap-2 border-b px-4 py-3"
    style="border-color: var(--border);"
  >
    <div class="min-w-0">
      <div class="text-[11px] font-medium tracking-wide" style="color: var(--muted-foreground);">
        {headerBadge}
      </div>
      <h2 class="code-font truncate text-[14px] font-semibold tracking-tight">
        {headerTitle}
      </h2>
    </div>
    <div class="flex shrink-0 items-center gap-1.5">
      <button
        type="button"
        onclick={() => void handleCopyChain()}
        class="inline-flex h-6 items-center gap-1 rounded border px-2 text-[11px] font-medium transition-colors hover:bg-[var(--accent)]"
        style="background-color: var(--background); border-color: var(--border);"
      >
        {#if copied}
          <Check class="h-3 w-3" style="color: var(--vein-ok);" />
          <span>Copied</span>
        {:else}
          <Copy class="h-3 w-3" style="color: var(--muted-foreground);" />
          <span>Copy chain for AI</span>
        {/if}
      </button>
      <button
        type="button"
        onclick={onClose}
        aria-label="Close inspector"
        class="flex h-6 w-6 items-center justify-center rounded transition-colors hover:bg-[var(--accent)]"
        style="color: var(--muted-foreground);"
      >
        <X class="h-3.5 w-3.5" />
      </button>
    </div>
  </div>

  <div class="min-h-0 flex-1 overflow-y-auto overscroll-contain text-xs">
    {#if endpointNode}
      <div class="divide-y" style="border-color: var(--border);">
        <div class="flex items-center justify-between gap-3 px-4 py-2.5">
          <span style="color: var(--muted-foreground);">Endpoint</span>
          <span class="flex items-center gap-1.5 min-w-0">
            <span
              class="code-font rounded px-1 py-0.5 text-[10px] font-semibold uppercase"
              style:color={methodColor(endpointNode.method)}
              style:background-color="color-mix(in srgb, {methodColor(endpointNode.method)} 14%, transparent)"
            >
              {endpointNode.method}
            </span>
            <span class="code-font truncate font-medium">{endpointNode.route}</span>
          </span>
        </div>
        <div class="flex justify-between gap-3 px-4 py-2.5" style="border-color: var(--border);">
          <span style="color: var(--muted-foreground);">Requests</span>
          <span class="code-font num-tabular font-medium">{endpointNode.request_count}</span>
        </div>
        <div class="flex justify-between gap-3 px-4 py-2.5" style="border-color: var(--border);">
          <span style="color: var(--muted-foreground);">Total SQL</span>
          <span class="code-font num-tabular font-medium">{endpointNode.total_sql}</span>
        </div>
        <div class="flex justify-between gap-3 px-4 py-2.5" style="border-color: var(--border);">
          <span style="color: var(--muted-foreground);">Avg DB</span>
          <span class="code-font num-tabular font-medium">{endpointNode.avg_db_ms} ms</span>
        </div>
        <div class="flex justify-between gap-3 px-4 py-2.5" style="border-color: var(--border);">
          <span style="color: var(--muted-foreground);">Findings</span>
          <span
            class="code-font num-tabular font-medium"
            style:color={endpointNode.highest_severity
              ? severityMeta(endpointNode.highest_severity).color
              : 'var(--foreground)'}
          >
            {endpointNode.finding_count}
            {#if endpointNode.highest_severity}
              · {severityMeta(endpointNode.highest_severity).label}
            {/if}
          </span>
        </div>

        {#if endpointTables.length > 0}
          <div class="space-y-1.5 p-4" style="border-color: var(--border);">
            <div class="font-medium" style="color: var(--muted-foreground);">
              Tables touched ({endpointTables.length})
            </div>
            {#each endpointTables as edge (edge.to)}
              <button
                type="button"
                onclick={() => onSelectNode(edge.to)}
                class="flex w-full items-center justify-between rounded-md border px-2.5 py-1.5 text-left transition-colors hover:bg-[var(--accent)]"
                style="background-color: var(--background); border-color: var(--border);"
              >
                <span class="code-font flex items-center gap-1.5 font-medium">
                  <Database class="h-3.5 w-3.5" style="color: var(--muted-foreground);" />
                  <span>{edge.to.replace(/^table:/, '')}</span>
                </span>
                <span class="code-font num-tabular text-[11px]" style="color: var(--muted-foreground);">
                  {edge.sql_count ?? 0} SQL
                </span>
              </button>
            {/each}
          </div>
        {/if}

        {#if endpointFindings.length > 0}
          <div class="space-y-2 p-4" style="border-color: var(--border);">
            <div class="font-medium" style="color: var(--muted-foreground);">
              Findings ({endpointFindings.length})
            </div>
            {#each endpointFindings as fn (fn.id)}
              {@const meta = severityMeta(fn.class)}
              <button
                type="button"
                onclick={() => onSelectNode(fn.id)}
                class="w-full space-y-1 rounded-md border p-2.5 text-left transition-colors hover:bg-[var(--accent)]"
                style="background-color: var(--background); border-color: var(--border);"
              >
                <div class="flex items-center justify-between gap-2">
                  <span class="inline-flex items-center gap-1.5">
                    {#if fn.class === 'critical'}
                      <ShieldAlert class="h-3.5 w-3.5" style="color: {meta.color};" />
                    {:else if fn.class === 'high'}
                      <AlertTriangle class="h-3.5 w-3.5" style="color: {meta.color};" />
                    {:else}
                      <Gauge class="h-3.5 w-3.5" style="color: {meta.color};" />
                    {/if}
                    <span class="code-font font-semibold">{fn.rule_id}</span>
                  </span>
                  <span class="code-font num-tabular text-[11px]" style="color: var(--muted-foreground);">
                    {fn.occurrences}x
                  </span>
                </div>
                <div class="text-[11px]" style="color: var(--muted-foreground);">{fn.summary}</div>
              </button>
            {/each}
          </div>
        {/if}

        <div class="space-y-2 p-4" style="border-color: var(--border);">
          {#if traceError}
            <p class="text-[11px]" style="color: var(--vein-critical);">{traceError}</p>
          {/if}
          <button
            type="button"
            disabled={openingTrace}
            onclick={() => void handleOpenTrace(endpointNode)}
            class="inline-flex h-8 w-full items-center justify-center gap-1.5 rounded-md px-3 text-xs font-medium text-white transition-opacity hover:opacity-90"
            style="background-color: var(--vein-primary);"
          >
            <span>{openingTrace ? 'Memuat trace...' : 'Open trace'}</span>
            <ArrowUpRight class="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    {:else if isBackground && map.background}
      <div class="divide-y" style="border-color: var(--border);">
        <div class="flex justify-between gap-3 px-4 py-2.5">
          <span style="color: var(--muted-foreground);">Total SQL</span>
          <span class="code-font num-tabular font-semibold">{map.background.query_count}</span>
        </div>
        <div class="flex justify-between gap-3 px-4 py-2.5" style="border-color: var(--border);">
          <span style="color: var(--muted-foreground);">Findings</span>
          <span class="code-font num-tabular">{map.background.finding_count}</span>
        </div>
        <div class="space-y-1.5 p-4" style="border-color: var(--border);">
          <div class="flex items-center gap-1.5 font-medium" style="color: var(--muted-foreground);">
            <Layers class="h-3.5 w-3.5" />
            <span>Tables touched ({map.background.tables.length})</span>
          </div>
          {#if map.background.tables.length === 0}
            <div style="color: var(--muted-foreground);">–</div>
          {:else}
            {#each map.background.tables as tbl (tbl)}
              <button
                type="button"
                onclick={() => onSelectNode(`table:${tbl}`)}
                class="code-font flex w-full items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-left font-medium transition-colors hover:bg-[var(--accent)]"
                style="background-color: var(--background); border-color: var(--border);"
              >
                <Database class="h-3.5 w-3.5" style="color: var(--muted-foreground);" />
                <span>{tbl}</span>
              </button>
            {/each}
          {/if}
        </div>
      </div>
    {:else if tableNode}
      <div class="divide-y" style="border-color: var(--border);">
        <div class="flex justify-between gap-3 px-4 py-2.5">
          <span style="color: var(--muted-foreground);">Table</span>
          <span class="code-font font-semibold">{tableNode.table}</span>
        </div>
        <div class="flex justify-between gap-3 px-4 py-2.5" style="border-color: var(--border);">
          <span style="color: var(--muted-foreground);">Total SQL</span>
          <span class="code-font num-tabular font-medium">{tableNode.query_count}</span>
        </div>
        <div class="flex justify-between gap-3 px-4 py-2.5" style="border-color: var(--border);">
          <span style="color: var(--muted-foreground);">Rows read / written</span>
          <span class="code-font num-tabular font-medium">
            {tableNode.rows_read} / {tableNode.rows_written}
          </span>
        </div>
        <div class="flex justify-between gap-3 px-4 py-2.5" style="border-color: var(--border);">
          <span style="color: var(--muted-foreground);">Findings</span>
          <span class="code-font num-tabular font-medium">{tableNode.finding_count}</span>
        </div>

        {#if tableTouchers.length > 0}
          <div class="space-y-1.5 p-4" style="border-color: var(--border);">
            <div class="font-medium" style="color: var(--muted-foreground);">
              Endpoints ({tableTouchers.length})
            </div>
            {#each tableTouchers as edge (edge.from)}
              <button
                type="button"
                onclick={() => onSelectNode(edge.from)}
                class="flex w-full items-center justify-between gap-2 rounded-md border px-2.5 py-1.5 text-left transition-colors hover:bg-[var(--accent)]"
                style="background-color: var(--background); border-color: var(--border);"
              >
                <span class="code-font flex min-w-0 items-center gap-1.5 font-medium">
                  <Route class="h-3.5 w-3.5 shrink-0" style="color: var(--muted-foreground);" />
                  <span class="truncate">{edge.from}</span>
                </span>
                <span class="code-font num-tabular shrink-0 text-[11px]" style="color: var(--muted-foreground);">
                  {edge.sql_count ?? 0} SQL
                </span>
              </button>
            {/each}
          </div>
        {/if}

        {#if tableFindings.length > 0}
          <div class="space-y-2 p-4" style="border-color: var(--border);">
            <div class="font-medium" style="color: var(--muted-foreground);">
              Findings ({tableFindings.length})
            </div>
            {#each tableFindings as fn (fn.id)}
              <button
                type="button"
                onclick={() => onSelectNode(fn.id)}
                class="w-full space-y-1 rounded-md border p-2.5 text-left transition-colors hover:bg-[var(--accent)]"
                style="background-color: var(--background); border-color: var(--border);"
              >
                <div class="code-font font-semibold">{fn.rule_id}</div>
                <div class="text-[11px]" style="color: var(--muted-foreground);">{fn.summary}</div>
              </button>
            {/each}
          </div>
        {/if}
      </div>
    {:else if findingNode}
      {@const meta = severityMeta(findingNode.class)}
      <div class="space-y-3 p-4">
        <div class="flex items-center justify-between gap-2">
          <span class="inline-flex items-center gap-1.5">
            {#if findingNode.class === 'critical'}
              <ShieldAlert class="h-4 w-4" style="color: {meta.color};" />
            {:else if findingNode.class === 'high'}
              <AlertTriangle class="h-4 w-4" style="color: {meta.color};" />
            {:else}
              <Gauge class="h-4 w-4" style="color: {meta.color};" />
            {/if}
            <span class="text-xs font-semibold" style:color={meta.color}>{meta.label}</span>
          </span>
          <span class="code-font text-[11px]" style="color: var(--muted-foreground);">
            {formatAttributionLabel(findingNode.attribution)} · {findingNode.occurrences}x
          </span>
        </div>

        <p class="text-[13px] font-medium">{findingNode.summary}</p>

        <div class="flex justify-between gap-2 text-[11px]">
          <span style="color: var(--muted-foreground);">Endpoint</span>
          <span class="code-font font-medium">{findingNode.endpoint}</span>
        </div>

        {#if findingNode.sql_fingerprint}
          <div class="space-y-1">
            <div class="text-[11px] font-medium" style="color: var(--muted-foreground);">
              SQL Pattern
            </div>
            <pre
              class="code-font overflow-x-auto whitespace-pre-wrap break-all rounded-md border p-2.5 text-[11px]"
              style="background-color: var(--background); border-color: var(--border);"
            >{findingNode.sql_fingerprint}</pre>
          </div>
        {/if}

        {#if findingOwnerEndpoint}
          {#if traceError}
            <p class="text-[11px]" style="color: var(--vein-critical);">{traceError}</p>
          {/if}
          <button
            type="button"
            disabled={openingTrace}
            onclick={() => void handleOpenTrace(findingOwnerEndpoint)}
            class="inline-flex h-8 w-full items-center justify-center gap-1.5 rounded-md px-3 text-xs font-medium text-white transition-opacity hover:opacity-90"
            style="background-color: var(--vein-primary);"
          >
            <span>{openingTrace ? 'Memuat trace...' : 'Open trace'}</span>
            <ArrowUpRight class="h-3.5 w-3.5" />
          </button>
        {/if}
      </div>
    {/if}
  </div>
</aside>
