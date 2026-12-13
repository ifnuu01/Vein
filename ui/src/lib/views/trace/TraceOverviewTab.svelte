<script lang="ts">
  import { AlertCircle, AlertTriangle, Gauge, Network, Play } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import type {
    EnrichedQueryEvent,
    ExplainResponse,
    FeOrigin,
    Finding,
    UiRequestDetail
  } from '../../api/types';
  import type { CanvasNode } from '../../canvas/types';
  import StandardBadges from '../../components/StandardBadges.svelte';
  import { formatAttributionLabel, formatAttributionMixSummary } from '../../domain/attribution';
  import { resolvePatternExplainSql } from '../../domain/explain';
  import { methodColor, severityMeta } from '../../domain/severity';
  import { parseTraceparentTraceId } from '../../domain/traceparent';

  interface Props {
    detail: UiRequestDetail;
    findings: Finding[];
    selectedFinding: Finding | null;
    selectedNode?: CanvasNode | null;
    selectedQuery?: EnrichedQueryEvent | null;
  }

  let {
    detail,
    findings,
    selectedFinding,
    selectedNode = null,
    selectedQuery = null
  }: Props = $props();

  let feOrigins = $state<FeOrigin[]>([]);
  let fetchSeq = 0;

  let explainLoading = $state(false);
  let explainResult = $state<ExplainResponse | null>(null);
  let explainError = $state<string | null>(null);
  let explainSeq = 0;

  const explainSql = $derived(resolvePatternExplainSql(selectedNode, selectedQuery));

  $effect(() => {
    void detail.request.id;
    void selectedNode?.id;
    void explainSql;
    explainSeq += 1;
    explainLoading = false;
    explainResult = null;
    explainError = null;
  });

  async function handleRunExplain(): Promise<void> {
    if (!explainSql || explainLoading) return;
    const seq = ++explainSeq;
    explainLoading = true;
    explainError = null;
    explainResult = null;
    try {
      const res = await apiClient.explainSql(explainSql);
      if (seq !== explainSeq) return;
      explainResult = res;
    } catch (err) {
      if (seq !== explainSeq) return;
      explainError = err instanceof Error ? err.message : 'Failed to run EXPLAIN.';
    } finally {
      if (seq === explainSeq) {
        explainLoading = false;
      }
    }
  }

  $effect(() => {
    const reqId = detail.request.id;
    const captureId = detail.request.capture_id;
    const traceId = parseTraceparentTraceId(detail.request.traceparent);
    void reqId;

    const seq = ++fetchSeq;
    if (!traceId) {
      feOrigins = [];
      return;
    }

    apiClient
      .getFeOrigins(captureId, traceId)
      .then((list) => {
        if (seq === fetchSeq) feOrigins = list;
      })
      .catch(() => {
        if (seq === fetchSeq) feOrigins = [];
      });
  });
</script>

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

  {#if explainSql}
    <div data-testid="explain-section" class="space-y-2.5 p-4" style="border-color: var(--border);">
      <div class="flex items-center justify-between gap-2">
        <span class="font-medium" style="color: var(--muted-foreground);">PostgreSQL EXPLAIN</span>
        <button
          type="button"
          data-testid="run-explain-btn"
          disabled={explainLoading}
          onclick={() => void handleRunExplain()}
          class="inline-flex h-6 items-center gap-1 rounded border px-2 text-[11px] font-medium transition-colors hover:bg-[var(--accent)] disabled:opacity-60"
          style="background-color: var(--background); border-color: var(--border); color: var(--foreground);"
        >
          <Play class="h-3 w-3 shrink-0" style="color: var(--vein-primary);" aria-hidden="true" />
          <span>{explainLoading ? 'Running...' : 'Run EXPLAIN'}</span>
        </button>
      </div>

      <pre
        class="code-font max-h-28 overflow-auto whitespace-pre-wrap break-all rounded-md border p-2 text-[11px]"
        style="background-color: var(--background); border-color: var(--border);"
      >{explainSql}</pre>

      {#if explainError}
        <div
          data-testid="explain-error"
          role="alert"
          class="rounded-md border p-2.5 text-[11px]"
          style="background-color: var(--background); border-color: var(--vein-critical); color: var(--vein-critical);"
        >
          {explainError}
        </div>
      {:else if explainResult}
        <div
          data-testid="explain-result"
          class="space-y-2 rounded-md border p-2.5 text-[11px]"
          style="background-color: var(--background); border-color: var(--border);"
        >
          <div class="flex items-center justify-between gap-2">
            <span style="color: var(--muted-foreground);">Total Cost</span>
            <span class="code-font num-tabular font-semibold">
              {explainResult.total_cost.toFixed(2)}
            </span>
          </div>

          <div class="flex flex-wrap items-center gap-1.5">
            {#if explainResult.has_seq_scan_warning}
              <span
                data-testid="explain-badge"
                class="code-font rounded px-1.5 py-0.5 text-[10px] font-semibold"
                style="color: #F59E0B; background-color: color-mix(in srgb, #F59E0B 14%, transparent);"
              >
                missing-index-seq-scan
              </span>
            {:else}
              <span
                data-testid="explain-badge"
                class="code-font rounded px-1.5 py-0.5 text-[10px] font-semibold"
                style="color: var(--vein-ok); background-color: color-mix(in srgb, var(--vein-ok) 14%, transparent);"
              >
                Index / No heavy Seq Scan
              </span>
            {/if}
          </div>

          {#if explainResult.recommendation}
            <p class="text-[11px]" style="color: var(--muted-foreground);">
              {explainResult.recommendation}
            </p>
          {/if}

          {#if explainResult.seq_scans.length > 0}
            <div class="space-y-1 border-t pt-2" style="border-color: var(--border);">
              {#each explainResult.seq_scans as scan, idx (`${scan.relation}-${idx}`)}
                <div class="space-y-0.5">
                  <div class="code-font num-tabular flex items-center justify-between gap-2">
                    <span class="font-medium">Seq Scan on {scan.relation}</span>
                    <span style="color: var(--muted-foreground);">
                      rows {scan.estimated_rows} · cost {scan.total_cost.toFixed(2)}
                    </span>
                  </div>
                  {#if scan.filter}
                    <div class="code-font break-all" style="color: var(--muted-foreground);">
                      Filter: {scan.filter}
                    </div>
                  {/if}
                </div>
              {/each}
            </div>
          {/if}
        </div>
      {/if}
    </div>
  {/if}

  {#if feOrigins.length > 0}
    <div data-testid="trace-fe-origin" class="space-y-2 p-4" style="border-color: var(--border);">
      <div class="flex items-center gap-1.5 font-medium" style="color: #60A5FA;">
        <Network class="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>FE Origin</span>
      </div>
      {#each feOrigins as origin (origin.id)}
        <div
          class="space-y-1 rounded-md border p-2.5 text-[11px]"
          style="background-color: var(--background); border-color: var(--border);"
        >
          <div class="code-font font-semibold" style="color: var(--foreground);">
            {origin.action} · {origin.element}
          </div>
          <div class="code-font truncate" style="color: var(--muted-foreground);" title={origin.page}>
            {origin.page}
          </div>
          {#if origin.component || origin.call_site}
            <div class="code-font truncate" style="color: var(--muted-foreground);">
              {#if origin.component}{origin.component}{/if}{#if origin.component && origin.call_site} · {/if}{#if origin.call_site}{origin.call_site}{/if}
            </div>
          {/if}
          {#if origin.dom_effect}
            <div style="color: #60A5FA;">{origin.dom_effect}</div>
          {/if}
        </div>
      {/each}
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
      <StandardBadges standards={selectedFinding.standards} />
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
          class="space-y-1.5 rounded-md border p-2.5"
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
          <StandardBadges standards={fn.standards} />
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
