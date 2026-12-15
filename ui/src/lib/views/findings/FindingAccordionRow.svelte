<script lang="ts">
  import {
    AlertCircle,
    AlertTriangle,
    Check,
    ChevronRight,
    Copy,
    Database,
    Gauge,
    GitBranch,
    Info,
    MapPin,
    Repeat,
    Tag
  } from 'lucide-svelte';
  import type { Finding } from '../../api/types';
  import StandardBadges from '../../components/StandardBadges.svelte';
  import { formatAttributionLabel } from '../../domain/attribution';
  import { findingEndpoint, findingToAiMarkdown } from '../../domain/inbox';
  import { severityMeta } from '../../domain/severity';
  import type { NavActions } from '../../state/nav';

  interface Props {
    finding: Finding;
    expanded: boolean;
    captureLabel: string | null;
    showCaptureLabel?: boolean;
    copiedKey: string | null;
    nav: NavActions;
    onToggle: (id: string) => void;
    onCopy: (text: string, key: string) => Promise<void>;
  }

  let {
    finding: f,
    expanded,
    captureLabel: capLabel,
    showCaptureLabel = true,
    copiedKey,
    nav,
    onToggle,
    onCopy
  }: Props = $props();

  const sev = $derived(severityMeta(f.class));

  function handleRowKeyDown(e: KeyboardEvent): void {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      onToggle(f.id);
    }
  }
</script>

<article
  style={expanded
    ? 'background-color: color-mix(in srgb, var(--accent) 10%, transparent);'
    : ''}
>
  <div
    data-testid="finding-row"
    role="button"
    tabindex={0}
    aria-expanded={expanded ? 'true' : 'false'}
    onclick={() => onToggle(f.id)}
    onkeydown={handleRowKeyDown}
    class="flex cursor-pointer select-none items-center justify-between gap-3 px-3.5 py-2.5 transition hover:bg-[var(--accent)]/20 sm:px-4"
  >
    <div class="flex min-w-0 flex-1 items-center gap-2">
      <ChevronRight
        class="h-3.5 w-3.5 shrink-0 transition-transform {expanded ? 'rotate-90' : ''}"
        style="color: var(--muted-foreground);"
      />
      <span class="inline-flex w-16 shrink-0 items-center gap-1.5">
        <span style="color: {sev.color};">
          {#if f.class === 'critical'}
            <AlertTriangle class="h-3.5 w-3.5" />
          {:else if f.class === 'high'}
            <AlertCircle class="h-3.5 w-3.5" />
          {:else}
            <Gauge class="h-3.5 w-3.5" />
          {/if}
        </span>
        <span class="text-[11px] font-medium" style="color: {sev.color};">
          {sev.label}
        </span>
      </span>
      <span class="code-font shrink-0 text-[12px] font-medium">
        {f.rule_id}
      </span>
      <span class="truncate text-[12.5px]" style="color: var(--muted-foreground);">
        {f.summary}
      </span>
    </div>

    <div class="flex shrink-0 items-center gap-2">
      <span
        class="num-tabular hidden text-[11.5px] md:inline"
        style="color: var(--muted-foreground);"
      >
        {showCaptureLabel && capLabel ? `${capLabel} · ` : ''}{f.occurrences}x
      </span>
      <button
        type="button"
        title="Open endpoint trace"
        onclick={(e) => {
          e.stopPropagation();
          nav.openTrace({
            endpoint: findingEndpoint(f),
            method: f.method,
            route: f.route,
            captureId: f.capture_id,
            requestId: null
          });
        }}
        class="desktop-only-canvas hidden h-6 items-center gap-1 rounded border px-1.5 text-[10.5px] font-medium transition hover:bg-[var(--accent)] hover:text-[var(--foreground)] sm:inline-flex"
        style="background-color: var(--card); border-color: var(--border); color: var(--muted-foreground);"
      >
        <GitBranch class="h-2.5 w-2.5 shrink-0" />
        <span>Trace</span>
      </button>
    </div>
  </div>

  {#if expanded}
    <div
      class="space-y-3 border-t py-3 pr-4 pl-9"
      style="background-color: color-mix(in srgb, var(--background) 35%, transparent); border-color: color-mix(in srgb, var(--border) 60%, transparent);"
    >
      <div class="space-y-1.5">
        <div class="text-[13px] font-medium leading-snug">{f.summary}</div>
        <div
          class="code-font flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]"
          style="color: var(--muted-foreground);"
        >
          <span class="inline-flex items-center gap-1">
            <Tag class="h-3 w-3 shrink-0" />
            <span>{formatAttributionLabel(f.attribution)}</span>
          </span>
          {#if capLabel}
            <span>{capLabel}</span>
          {/if}
          <span class="inline-flex items-center gap-1">
            <Repeat class="h-3 w-3 shrink-0" />
            <span class="num-tabular">{f.occurrences}x occurrences</span>
          </span>
        </div>
        <StandardBadges standards={f.standards} />
      </div>

      <div
        class="grid grid-cols-1 divide-y overflow-hidden rounded-lg border md:grid-cols-2 md:divide-x md:divide-y-0"
        style="background-color: color-mix(in srgb, var(--background) 80%, transparent); border-color: color-mix(in srgb, var(--border) 70%, transparent);"
      >
        <div class="space-y-1 p-3" style="border-color: color-mix(in srgb, var(--border) 70%, transparent);">
          <div
            class="flex items-center gap-1.5 text-[11px] font-semibold"
            style="color: var(--muted-foreground);"
          >
            <Info class="h-3 w-3 shrink-0" />
            <span>Why</span>
          </div>
          <div class="text-xs leading-relaxed opacity-90">{f.why}</div>
        </div>

        <div class="space-y-1 p-3" style="border-color: color-mix(in srgb, var(--border) 70%, transparent);">
          <div
            class="flex items-center gap-1.5 text-[11px] font-semibold"
            style="color: var(--vein-ok);"
          >
            <Check class="h-3 w-3 shrink-0" />
            <span>Recommended fix</span>
          </div>
          <div class="text-xs leading-relaxed opacity-90">{f.fix_direction}</div>
        </div>
      </div>

      {#if f.sql_fingerprint !== ''}
        <div
          class="overflow-hidden rounded-lg border"
          style="background-color: var(--background); border-color: color-mix(in srgb, var(--border) 60%, transparent);"
        >
          <div
            class="flex items-center justify-between gap-2 border-b px-3 py-1.5 text-[11px]"
            style="border-color: color-mix(in srgb, var(--border) 50%, transparent); color: var(--muted-foreground);"
          >
            <span class="inline-flex items-center gap-1.5 font-medium">
              <Database class="h-3 w-3 shrink-0" />
              <span>SQL Pattern</span>
            </span>
            <button
              type="button"
              onclick={() => void onCopy(f.sql_fingerprint, `sql:${f.id}`)}
              class="inline-flex h-5 items-center gap-1 rounded px-1.5 transition hover:bg-[var(--accent)] hover:text-[var(--foreground)]"
            >
              <Copy class="h-3 w-3 shrink-0" />
              <span>{copiedKey === `sql:${f.id}` ? 'Copied' : 'Copy SQL'}</span>
            </button>
          </div>
          <pre class="code-font overflow-x-auto px-3 py-2 text-[11px] opacity-85">{f.sql_fingerprint}</pre>
        </div>
      {/if}

      <div class="flex flex-wrap items-center justify-between gap-2 pt-0.5">
        <div class="flex flex-wrap items-center gap-1">
          <button
            type="button"
            onclick={() =>
              nav.openTrace({
                endpoint: findingEndpoint(f),
                method: f.method,
                route: f.route,
                captureId: f.capture_id,
                requestId: null
              })}
            class="desktop-only-canvas inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium transition hover:bg-[var(--accent)] hover:text-[var(--foreground)]"
            style="color: var(--muted-foreground);"
          >
            <GitBranch class="h-3 w-3 shrink-0" />
            <span>Open trace</span>
          </button>

          <button
            type="button"
            onclick={() => nav.showOnMap(f.id)}
            class="desktop-only-canvas inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium transition hover:bg-[var(--accent)] hover:text-[var(--foreground)]"
            style="color: var(--muted-foreground);"
          >
            <MapPin class="h-3 w-3 shrink-0" />
            <span>Show on map</span>
          </button>
        </div>

        <button
          type="button"
          onclick={() => void onCopy(findingToAiMarkdown(f), `ai:${f.id}`)}
          class="inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-xs font-medium transition hover:opacity-90"
          style="background-color: var(--accent); color: var(--foreground);"
        >
          <Copy class="h-3 w-3 shrink-0" />
          <span>{copiedKey === `ai:${f.id}` ? 'Copied' : 'Copy for AI'}</span>
        </button>
      </div>
    </div>
  {/if}
</article>
