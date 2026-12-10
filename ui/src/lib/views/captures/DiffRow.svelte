<script lang="ts">
  import { Activity, ChevronRight } from 'lucide-svelte';
  import type { FindingDiffItem, RouteComparison } from '../../api/types';
  import { deriveRouteVerdict } from '../../domain/compare';
  import { methodColor, severityMeta } from '../../domain/severity';
  import { fmtNum, fmtSignedMs } from './format';

  interface Props {
    row: RouteComparison;
    maxSqlScale: number;
    expanded: boolean;
    onToggle: () => void;
    onOpenTrace: (row: RouteComparison) => void;
  }

  let { row, maxSqlScale, expanded, onToggle, onOpenTrace }: Props = $props();

  const verdict = $derived(deriveRouteVerdict(row));
  const beforeBarW = $derived(
    Math.max(4, Math.round(((row.before_avg_queries_per_req || 0) / Math.max(1, maxSqlScale)) * 100))
  );
  const afterBarW = $derived(
    Math.max(4, Math.round(((row.after_avg_queries_per_req || 0) / Math.max(1, maxSqlScale)) * 100))
  );

  interface FindingGroup {
    label: string;
    colorClass: string;
    items: FindingDiffItem[];
  }

  const groups = $derived<FindingGroup[]>([
    { label: 'New regression', colorClass: 'text-[#EF4444]', items: row.findings_new },
    { label: 'Open', colorClass: 'text-[#F59E0B]', items: row.findings_open },
    { label: 'Resolved', colorClass: 'text-[#10B981]', items: row.findings_resolved },
    { label: 'Not tested', colorClass: 'text-[var(--muted-foreground)]', items: row.findings_untested }
  ]);

  const totalFindings = $derived(
    row.findings_new.length +
      row.findings_open.length +
      row.findings_resolved.length +
      row.findings_untested.length
  );
</script>

<div>
  <div
    role="button"
    tabindex="0"
    data-testid="diff-row"
    aria-expanded={expanded}
    onclick={onToggle}
    onkeydown={(e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        onToggle();
      }
    }}
    class="px-3.5 sm:px-4 py-3 grid grid-cols-1 md:grid-cols-[minmax(0,1.25fr)_minmax(0,1.15fr)_minmax(0,1.2fr)] items-center gap-2.5 sm:gap-3 text-xs hover:bg-[var(--accent)]/20 transition cursor-pointer"
  >
    <div class="flex items-center gap-2 min-w-0">
      <span
        class="code-font text-[11px] font-semibold uppercase shrink-0"
        style="color: {methodColor(row.method)}"
      >
        {row.method}
      </span>
      <span class="code-font font-semibold truncate">{row.route}</span>
    </div>

    <div class="space-y-1.5 min-w-0">
      <div class="flex flex-wrap items-center justify-between gap-2 text-[11px] num-tabular">
        <span class="font-medium">
          SQL {fmtNum(row.before_avg_queries_per_req)} &rarr; {fmtNum(row.after_avg_queries_per_req)}
          <span class="text-[var(--muted-foreground)] font-normal">
            (req {row.before_requests} &rarr; {row.after_requests})
          </span>
        </span>
        <span class="text-[var(--muted-foreground)]">
          DB {fmtNum(row.before_p95_db_ms)}ms &rarr; {fmtNum(row.after_p95_db_ms)}ms ({fmtSignedMs(
            row.delta_p95_db_ms
          )})
        </span>
      </div>
      <div class="space-y-1">
        <div class="h-1 w-full rounded-full bg-[var(--background)] overflow-hidden">
          <div
            class="h-full rounded-full bg-[var(--muted-foreground)] opacity-55"
            style="width: {beforeBarW}%"
          ></div>
        </div>
        {#if row.presence !== 'before_only'}
          <div class="h-1 w-full rounded-full bg-[var(--background)] overflow-hidden">
            <div
              class="h-full rounded-full {row.findings_new.length > 0 ? 'bg-[#EF4444]' : 'bg-[#10B981]'}"
              style="width: {afterBarW}%"
            ></div>
          </div>
        {/if}
      </div>
    </div>

    <div class="flex items-center justify-between md:justify-end gap-2">
      <span class="{verdict.colorClass} font-medium text-[11px]">{verdict.label}</span>
      <button
        type="button"
        onclick={(e) => {
          e.stopPropagation();
          onOpenTrace(row);
        }}
        class="desktop-only-canvas h-6 px-2 rounded text-[11px] font-medium text-[var(--muted-foreground)] hover:text-[var(--foreground)] hover:bg-[var(--accent)] inline-flex items-center gap-1 transition"
        title="Open Trace"
      >
        <Activity class="w-3 h-3 shrink-0" aria-hidden="true" />
        <span>Trace</span>
      </button>
      <span class="w-4 h-4 flex items-center justify-center shrink-0 text-[var(--muted-foreground)]">
        <ChevronRight
          class="w-3.5 h-3.5 transition-transform {expanded ? 'rotate-90' : ''}"
          aria-hidden="true"
        />
      </span>
    </div>
  </div>

  {#if expanded}
    <div
      data-testid="diff-row-detail"
      class="px-6 py-2.5 bg-[var(--background)]/55 border-t border-[var(--border)] space-y-1.5 text-xs"
    >
      {#if totalFindings === 0}
        <div class="text-[11px] text-[var(--muted-foreground)]">
          Tidak ada temuan pada endpoint ini.
        </div>
      {:else}
        {#each groups as grp (grp.label)}
          {#each grp.items as item (`${grp.label}:${item.rule_id}:${item.sql_fingerprint}`)}
            {@const sev = severityMeta(item.class)}
            <div class="flex flex-wrap items-center gap-2">
              <span class="text-[11px] font-semibold {grp.colorClass}">{grp.label}</span>
              <span class="text-[11px] font-medium {sev.badgeTextClass}">[{sev.label}]</span>
              <span class="code-font font-semibold">{item.rule_id}</span>
              <span>{item.summary}</span>
              <span class="code-font text-[var(--muted-foreground)]">({item.occurrences}x)</span>
            </div>
          {/each}
        {/each}
      {/if}
    </div>
  {/if}
</div>
