<script lang="ts">
  import { AlertCircle, AlertTriangle, Gauge, Network } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import type { FeOrigin, Finding, UiRequestDetail } from '../../api/types';
  import StandardBadges from '../../components/StandardBadges.svelte';
  import { formatAttributionLabel, formatAttributionMixSummary } from '../../domain/attribution';
  import { methodColor, severityMeta } from '../../domain/severity';
  import { parseTraceparentTraceId } from '../../domain/traceparent';

  interface Props {
    detail: UiRequestDetail;
    findings: Finding[];
    selectedFinding: Finding | null;
  }

  let { detail, findings, selectedFinding }: Props = $props();

  let feOrigins = $state<FeOrigin[]>([]);
  let fetchSeq = 0;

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
