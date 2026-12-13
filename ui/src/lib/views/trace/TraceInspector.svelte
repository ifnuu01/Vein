<script lang="ts">
  import { SvelteSet } from 'svelte/reactivity';
  import {
    AlertCircle,
    AlertTriangle,
    Check,
    Copy,
    Gauge,
    X
  } from 'lucide-svelte';
  import type { EnrichedQueryEvent, Finding, UiRequestDetail } from '../../api/types';
  import type { CanvasNode } from '../../canvas/types';
  import {
    formatAttributionLabel,
    formatAttributionMixSummary,
    formatCandidateOverlap
  } from '../../domain/attribution';
  import { methodColor, severityMeta } from '../../domain/severity';
  import { copyChainForAi } from '../../graph/highlight';
  import type { BuiltGraph } from '../../graph/mapBuilder';
  import { UNPARSED_TABLE } from '../../graph/traceBuilder';

  type InspectorTabId = 'overview' | 'sql' | 'headers' | 'body';

  const MAX_BODY_PREVIEW_BYTES = 64 * 1024;

  interface Props {
    detail: UiRequestDetail;
    findings: Finding[];
    selectedId: string;
    selectedNode: CanvasNode;
    baseGraph: BuiltGraph;
    onClose: () => void;
  }

  let { detail, findings, selectedId, selectedNode, baseGraph, onClose }: Props = $props();

  let activeTab = $state<InspectorTabId>('overview');
  let copied = $state(false);
  let copyError = $state<string | null>(null);

  $effect(() => {
    void selectedId;
    copied = false;
    copyError = null;
  });

  const selectedFinding = $derived(
    selectedNode.data.kind === 'finding' && selectedNode.data.findingId
      ? (findings.find((f) => f.id === selectedNode.data.findingId) ?? null)
      : null
  );

  const scopedQueries = $derived.by<EnrichedQueryEvent[]>(() => {
    const kind = selectedNode.data.kind;
    if (kind === 'table') {
      const tbl = selectedNode.data.label;
      return detail.queries.filter((q) => {
        const tables = q.meta.sql_facts?.tables ?? [];
        if (tbl === UNPARSED_TABLE) return tables.length === 0;
        return tables.includes(tbl);
      });
    }
    if (kind === 'pattern') {
      const fp = selectedNode.data.sqlFingerprint ?? '';
      const tbl = selectedNode.data.tableName ?? '';
      return detail.queries.filter((q) => {
        if (q.sql_fingerprint !== fp) return false;
        if (!tbl) return true;
        const tables = q.meta.sql_facts?.tables ?? [];
        return tbl === UNPARSED_TABLE ? tables.length === 0 : tables.includes(tbl);
      });
    }
    if (kind === 'finding' && selectedFinding && selectedFinding.sql_fingerprint !== '') {
      return detail.queries.filter((q) => q.sql_fingerprint === selectedFinding.sql_fingerprint);
    }
    return detail.queries;
  });

  const leakedPaths = $derived.by(() => {
    const set = new SvelteSet<string>();
    for (const f of findings) {
      const lp = f.evidence['leaked_paths'];
      if (Array.isArray(lp)) {
        for (const item of lp) {
          if (typeof item === 'string') set.add(item);
        }
      }
    }
    return set;
  });

  const fieldSizeByPath = $derived(
    new Map(detail.request.response_meta.field_sizes.map((fs) => [fs.path, fs.bytes]))
  );

  const responseBodyRaw = $derived(detail.request.response_body ?? '');
  const responseBodyTruncated = $derived(
    responseBodyRaw.length > MAX_BODY_PREVIEW_BYTES || detail.request.response_meta.scan_truncated
  );
  const responseBodyPreview = $derived(responseBodyRaw.slice(0, MAX_BODY_PREVIEW_BYTES));

  const requestBodyRaw = $derived(detail.request.request_body ?? '');
  const requestBodyPreview = $derived(requestBodyRaw.slice(0, MAX_BODY_PREVIEW_BYTES));

  const headerBadge = $derived.by(() => {
    switch (selectedNode.data.kind) {
      case 'endpoint':
        return 'HTTP REQUEST';
      case 'table':
        return 'POSTGRES TABLE';
      case 'pattern':
        return 'SQL PATTERN';
      case 'finding':
        return 'FINDING';
      case 'response':
        return 'HTTP RESPONSE';
      default:
        return 'TRACE NODE';
    }
  });

  const headerTitle = $derived.by(() => {
    if (selectedNode.data.kind === 'endpoint') return detail.request.endpoint;
    if (selectedNode.data.kind === 'pattern') return selectedNode.data.tableName ?? 'SQL Pattern';
    return selectedNode.data.label;
  });

  async function handleCopyChain(): Promise<void> {
    const targetId =
      selectedNode.data.kind === 'pattern' && selectedNode.data.tableNodeId
        ? selectedNode.data.tableNodeId
        : selectedId;
    const markdown = copyChainForAi(targetId, baseGraph.nodes, baseGraph.edges);
    try {
      await navigator.clipboard.writeText(markdown);
      copied = true;
      copyError = null;
      setTimeout(() => (copied = false), 1500);
    } catch {
      copyError = 'Gagal menyalin ke clipboard.';
    }
  }

  function formatBytes(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    return `${(bytes / 1024).toFixed(1)} KB`;
  }

  function stopCanvasEvent(e: Event): void {
    e.stopPropagation();
  }

  const tabs: { id: InspectorTabId; label: string }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'sql', label: 'SQL' },
    { id: 'headers', label: 'Headers' },
    { id: 'body', label: 'Body & Keys' }
  ];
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

  {#if copyError}
    <div class="border-b px-4 py-1.5 text-[11px]" style="border-color: var(--border); color: var(--vein-critical);">
      {copyError}
    </div>
  {/if}

  <div
    role="tablist"
    aria-label="Inspector sections"
    class="canvas-noselect flex shrink-0 items-center gap-4 border-b px-4 text-xs"
    style="border-color: var(--border);"
  >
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
        {t.label}{#if t.id === 'sql'} ({scopedQueries.length}){/if}
      </button>
    {/each}
  </div>

  <div role="tabpanel" class="min-h-0 flex-1 overflow-y-auto overscroll-contain text-xs">
    {#if activeTab === 'overview'}
      <div class="divide-y" style="border-color: var(--border);">
        <div class="flex items-center justify-between gap-3 px-4 py-2.5">
          <span style="color: var(--muted-foreground);">Endpoint</span>
          <span class="flex min-w-0 items-center gap-1.5">
            <span
              class="code-font rounded px-1 py-0.5 text-[10px] font-semibold uppercase"
              style:color={methodColor(detail.request.method)}
              style:background-color="color-mix(in srgb, {methodColor(detail.request.method)} 14%, transparent)"
            >
              {detail.request.method}
            </span>
            <span class="code-font truncate font-medium">{detail.request.normalized_route}</span>
          </span>
        </div>

        <div class="flex justify-between gap-3 px-4 py-2.5" style="border-color: var(--border);">
          <span style="color: var(--muted-foreground);">Status</span>
          <span class="code-font num-tabular font-medium">HTTP {detail.request.status}</span>
        </div>

        <div class="flex justify-between gap-3 px-4 py-2.5" style="border-color: var(--border);">
          <span style="color: var(--muted-foreground);">Timing</span>
          <span class="code-font num-tabular">
            {detail.aggregates.http_total_ms} ms total · {detail.aggregates.db_total_ms} ms DB
          </span>
        </div>

        <div class="flex justify-between gap-3 px-4 py-2.5" style="border-color: var(--border);">
          <span style="color: var(--muted-foreground);">SQL &amp; Rows</span>
          <span class="code-font num-tabular">
            {detail.aggregates.query_count} SQL · R {detail.aggregates.rows_read} / W {detail.aggregates.rows_written}
          </span>
        </div>

        <div class="flex justify-between gap-3 px-4 py-2.5" style="border-color: var(--border);">
          <span style="color: var(--muted-foreground);">Transaction</span>
          <span class="code-font">{detail.aggregates.final_tx_state}</span>
        </div>

        <div class="flex justify-between gap-3 px-4 py-2.5" style="border-color: var(--border);">
          <span style="color: var(--muted-foreground);">Attribution</span>
          <span class="code-font num-tabular text-right">
            {formatAttributionMixSummary(detail.attribution_mix)}
          </span>
        </div>

        {#if detail.twin}
          <div class="flex justify-between gap-3 px-4 py-2.5" style="border-color: var(--border);">
            <span style="color: var(--muted-foreground);">Twin replay</span>
            <span class="code-font num-tabular">
              {detail.twin.role} · delta {detail.twin.delta_ms} ms
            </span>
          </div>
        {/if}

        {#if selectedFinding}
          {@const meta = severityMeta(selectedFinding.class)}
          <div class="space-y-2.5 p-4" style="border-color: var(--border);">
            <div class="flex items-center justify-between gap-2">
              <span class="inline-flex items-center gap-1.5">
                {#if selectedFinding.class === 'critical'}
                  <AlertTriangle class="h-4 w-4" style="color: {meta.color};" />
                {:else if selectedFinding.class === 'high'}
                  <AlertCircle class="h-4 w-4" style="color: {meta.color};" />
                {:else}
                  <Gauge class="h-4 w-4" style="color: {meta.color};" />
                {/if}
                <span class="code-font font-semibold">{selectedFinding.rule_id}</span>
              </span>
              <span class="code-font text-[11px]" style="color: var(--muted-foreground);">
                {formatAttributionLabel(selectedFinding.attribution)}
              </span>
            </div>
            <div class="font-medium">{selectedFinding.summary}</div>
            {#if selectedFinding.why}
              <p class="text-[11px]" style="color: var(--muted-foreground);">{selectedFinding.why}</p>
            {/if}
            {#if selectedFinding.fix_direction}
              <p class="text-[11px]" style="color: var(--vein-ok);">{selectedFinding.fix_direction}</p>
            {/if}
          </div>
        {:else if findings.length > 0}
          <div class="space-y-2.5 p-4" style="border-color: var(--border);">
            <div class="font-medium" style="color: var(--muted-foreground);">
              Findings ({findings.length})
            </div>
            {#each findings as fn (fn.id)}
              {@const meta = severityMeta(fn.class)}
              <div
                class="space-y-1 rounded-md border p-2.5"
                style="background-color: var(--background); border-color: var(--border);"
              >
                <div class="flex items-center justify-between gap-2">
                  <span class="inline-flex items-center gap-1.5">
                    {#if fn.class === 'critical'}
                      <AlertTriangle class="h-3.5 w-3.5" style="color: {meta.color};" />
                    {:else if fn.class === 'high'}
                      <AlertCircle class="h-3.5 w-3.5" style="color: {meta.color};" />
                    {:else}
                      <Gauge class="h-3.5 w-3.5" style="color: {meta.color};" />
                    {/if}
                    <span class="code-font font-semibold">{fn.rule_id}</span>
                  </span>
                  <span class="code-font text-[11px]" style="color: var(--muted-foreground);">
                    {formatAttributionLabel(fn.attribution)}
                  </span>
                </div>
                <div class="font-medium">{fn.summary}</div>
                {#if fn.fix_direction}
                  <div class="text-[11px]" style="color: var(--muted-foreground);">
                    {fn.fix_direction}
                  </div>
                {/if}
              </div>
            {/each}
          </div>
        {/if}
      </div>
    {:else if activeTab === 'sql'}
      {#if scopedQueries.length === 0}
        <div class="p-4" style="color: var(--muted-foreground);">
          Tidak ada query SQL yang cocok pada node ini.
        </div>
      {:else}
        <div class="divide-y" style="border-color: var(--border);">
          {#each scopedQueries as q (q.id)}
            {@const attrText = formatAttributionLabel(q.attribution, q.candidates)}
            <div class="space-y-2 p-4" style="border-color: var(--border);">
              <div class="flex items-center justify-between gap-2">
                <span class="code-font num-tabular font-semibold">
                  {q.duration_ms} ms{#if q.command_tag} · {q.command_tag}{/if}{#if q.rows_affected !== null} · {q.rows_affected} rows{/if}
                </span>
                <span
                  class="code-font text-[11px]"
                  style:color={q.attribution === 'ambiguous' ? '#F59E0B' : 'var(--muted-foreground)'}
                  style:font-weight={q.attribution === 'ambiguous' ? 600 : 400}
                >
                  {attrText}
                </span>
              </div>

              <pre
                class="code-font whitespace-pre-wrap break-all rounded-md border p-2.5 text-[11px]"
                style="background-color: var(--background); border-color: var(--border);"
              >{q.sql_normalized || q.sql_fingerprint}</pre>

              <div class="code-font text-[11px]" style="color: var(--muted-foreground);">
                tx: {q.tx_state} · conn: {q.connection_id} · params: {q.params_redacted.length > 0
                  ? q.params_redacted.join(', ')
                  : '–'}
              </div>

              {#if q.error_message}
                <div class="code-font text-[11px]" style="color: var(--vein-critical);">
                  {q.error_message}
                </div>
              {/if}

              {#if q.candidates && q.candidates.length > 0}
                <div class="space-y-1 border-t pt-2 text-[11px]" style="border-color: var(--border);">
                  <div style="color: var(--muted-foreground);">Kandidat overlap:</div>
                  {#each q.candidates as cand (cand.request_id)}
                    <div class="code-font num-tabular">
                      {formatCandidateOverlap(cand)}
                    </div>
                  {/each}
                </div>
              {/if}
            </div>
          {/each}
        </div>
      {/if}
    {:else if activeTab === 'headers'}
      <div class="divide-y" style="border-color: var(--border);">
        {#if detail.request.query_string}
          <div class="space-y-1 p-4">
            <div class="font-medium" style="color: var(--muted-foreground);">Query String</div>
            <div class="code-font break-all text-[11px]">{detail.request.query_string}</div>
          </div>
        {/if}

        <div class="space-y-1.5 p-4" style="border-color: var(--border);">
          <div class="font-medium" style="color: var(--muted-foreground);">
            Request Headers ({detail.request.request_headers.length})
          </div>
          {#if detail.request.request_headers.length === 0}
            <div style="color: var(--muted-foreground);">–</div>
          {:else}
            {#each detail.request.request_headers as [name, value], idx (`req-${idx}-${name}`)}
              <div
                class="code-font flex justify-between gap-3 border-b py-1 text-[11px]"
                style="border-color: color-mix(in srgb, var(--border) 60%, transparent);"
              >
                <span class="shrink-0" style="color: var(--muted-foreground);">{name}</span>
                <span class="break-all text-right">{value}</span>
              </div>
            {/each}
          {/if}
        </div>

        <div class="space-y-1.5 p-4" style="border-color: var(--border);">
          <div class="font-medium" style="color: var(--muted-foreground);">
            Response Headers ({detail.request.response_headers.length})
          </div>
          {#if detail.request.response_headers.length === 0}
            <div style="color: var(--muted-foreground);">–</div>
          {:else}
            {#each detail.request.response_headers as [name, value], idx (`resp-${idx}-${name}`)}
              <div
                class="code-font flex justify-between gap-3 border-b py-1 text-[11px]"
                style="border-color: color-mix(in srgb, var(--border) 60%, transparent);"
              >
                <span class="shrink-0" style="color: var(--muted-foreground);">{name}</span>
                <span class="break-all text-right">{value}</span>
              </div>
            {/each}
          {/if}
        </div>
      </div>
    {:else}
      <div class="divide-y" style="border-color: var(--border);">
        <div class="space-y-1.5 p-4">
          <div class="flex items-center justify-between gap-2">
            <span class="font-medium" style="color: var(--muted-foreground);">
              Response Body Preview
            </span>
            <span class="code-font num-tabular" style="color: var(--muted-foreground);">
              {formatBytes(detail.request.response_meta.body_bytes)}
            </span>
          </div>
          {#if responseBodyPreview}
            <pre
              class="code-font max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-md border p-2.5 text-[11px]"
              style="background-color: var(--background); border-color: var(--border);"
            >{responseBodyPreview}</pre>
            {#if responseBodyTruncated}
              <p class="text-[11px]" style="color: var(--muted-foreground);">
                Preview dibatasi maksimal 64 KB.
              </p>
            {/if}
          {:else}
            <div style="color: var(--muted-foreground);">–</div>
          {/if}
        </div>

        {#if requestBodyPreview}
          <div class="space-y-1.5 p-4" style="border-color: var(--border);">
            <div class="flex items-center justify-between gap-2">
              <span class="font-medium" style="color: var(--muted-foreground);">
                Request Body Preview
              </span>
              <span class="code-font num-tabular" style="color: var(--muted-foreground);">
                {formatBytes(detail.request.request_meta.body_bytes)}
              </span>
            </div>
            <pre
              class="code-font max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-md border p-2.5 text-[11px]"
              style="background-color: var(--background); border-color: var(--border);"
            >{requestBodyPreview}</pre>
          </div>
        {/if}

        <div class="space-y-1.5 p-4" style="border-color: var(--border);">
          <div class="font-medium" style="color: var(--muted-foreground);">
            JSON Key Paths &amp; Field Sizes
          </div>
          {#if detail.request.response_meta.json_key_paths.length === 0 && detail.request.response_meta.field_sizes.length === 0}
            <div style="color: var(--muted-foreground);">–</div>
          {:else}
            {#each detail.request.response_meta.json_key_paths as kp (kp)}
              {@const sz = fieldSizeByPath.get(kp)}
              {@const isLeak = leakedPaths.has(kp)}
              <div
                class="code-font flex items-center justify-between gap-3 border-b py-1 text-[11px]"
                style="border-color: color-mix(in srgb, var(--border) 60%, transparent);"
              >
                <span
                  class="break-all"
                  style:color={isLeak ? '#EF4444' : 'var(--foreground)'}
                  style:font-weight={isLeak ? 600 : 450}
                >
                  {kp}{#if isLeak} [LEAK]{/if}
                </span>
                <span class="num-tabular shrink-0" style="color: var(--muted-foreground);">
                  {sz !== undefined ? formatBytes(sz) : '–'}
                </span>
              </div>
            {/each}
            {#each detail.request.response_meta.field_sizes.filter((fs) => !detail.request.response_meta.json_key_paths.includes(fs.path)) as fs (fs.path)}
              <div
                class="code-font flex items-center justify-between gap-3 border-b py-1 text-[11px]"
                style="border-color: color-mix(in srgb, var(--border) 60%, transparent);"
              >
                <span class="break-all">{fs.path}</span>
                <span class="num-tabular shrink-0" style="color: var(--muted-foreground);">
                  {formatBytes(fs.bytes)}
                </span>
              </div>
            {/each}
          {/if}
        </div>
      </div>
    {/if}
  </div>
</aside>
