<script lang="ts">
  import { onMount } from 'svelte';
  import {
    AlertOctagon,
    AlertTriangle,
    Check,
    ChevronDown,
    ChevronRight,
    Copy,
    Database,
    Gauge,
    GitBranch,
    Info,
    MapPin,
    RefreshCw,
    Repeat,
    Search,
    Tag
  } from 'lucide-svelte';
  import { apiClient } from '../../api/client';
  import type { Capture, DaemonPorts, Finding, RuleClass } from '../../api/types';
  import { formatAttributionLabel } from '../../domain/attribution';
  import { countBySeverity, findingEndpoint, findingToAiMarkdown, groupFindingsByRoute } from '../../domain/inbox';
  import { methodColor, severityMeta } from '../../domain/severity';
  import type { NavActions, Scope } from '../../state/nav';

  interface Props {
    /** Findings of `scope`, loaded by App (`GET /api/findings`), already ordered by the daemon. */
    findings: Finding[];
    /** Load error; when set, show it with a retry, never an empty inbox. */
    findingsError: string | null;
    loaded: boolean;
    onRetry: () => Promise<void>;
    scope: Scope;
    captures: Capture[];
    nav: NavActions;
    onScopeChange: (s: Scope) => void;
  }

  let { findings, findingsError, loaded, onRetry, scope, captures, nav, onScopeChange }: Props = $props();

  let scopeMenuOpen = $state(false);
  let severityFilter = $state<'all' | RuleClass>('all');
  let searchQuery = $state('');
  let expandedIds = $state<Record<string, boolean>>({});
  let copiedKey = $state<string | null>(null);
  let ports = $state<DaemonPorts | null>(null);
  let scopeMenuRef = $state<HTMLDivElement | null>(null);

  const sortedCaptures = $derived([...captures].sort((a, b) => b.started_ts_ms - a.started_ts_ms));

  const captureLabelMap = $derived.by(() => {
    const map: Record<string, string> = {};
    for (const c of captures) map[c.id] = c.label;
    return map;
  });

  const scopeLabel = $derived(
    scope.kind === 'rolling' ? 'Rolling buffer' : (captureLabelMap[scope.id] ?? scope.id)
  );

  const severityCounts = $derived(countBySeverity(findings));

  const filteredFindings = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return findings.filter((f) => {
      if (severityFilter !== 'all' && f.class !== severityFilter) return false;
      if (q !== '') {
        const hay = `${findingEndpoint(f)} ${f.rule_id} ${f.summary} ${f.sql_fingerprint}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  });

  const groups = $derived(groupFindingsByRoute(filteredFindings));

  const httpProxyUrl = $derived(ports ? `http://127.0.0.1:${ports.http}` : 'http://127.0.0.1:–');
  const databaseUrlExample = $derived(
    ports ? `DATABASE_URL=postgres://<user>:<password>@127.0.0.1:${ports.pg}/<database>` : 'DATABASE_URL=postgres://<user>:<password>@127.0.0.1:–/<database>'
  );

  onMount(() => {
    void apiClient
      .getStatus()
      .then((s) => {
        ports = s.ports;
      })
      .catch(() => {
        // Ports remain null and render as "–"
      });

    const handleWindowClick = (e: MouseEvent) => {
      if (!scopeMenuOpen || !scopeMenuRef) return;
      if (e.target instanceof Node && !scopeMenuRef.contains(e.target)) {
        scopeMenuOpen = false;
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && scopeMenuOpen) {
        scopeMenuOpen = false;
      }
    };
    window.addEventListener('click', handleWindowClick);
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('click', handleWindowClick);
      window.removeEventListener('keydown', handleKeyDown);
    };
  });

  function selectScope(next: Scope): void {
    scopeMenuOpen = false;
    onScopeChange(next);
  }

  function toggleFinding(id: string): void {
    expandedIds = { ...expandedIds, [id]: !expandedIds[id] };
  }

  function handleRowKeyDown(e: KeyboardEvent, id: string): void {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      toggleFinding(id);
    }
  }

  async function copyText(text: string, key: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      copiedKey = key;
      setTimeout(() => {
        if (copiedKey === key) copiedKey = null;
      }, 1500);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  }
</script>

<section
  data-testid="findings-view"
  aria-label="Findings Inbox"
  class="pointer-events-none flex h-full w-full flex-col overflow-hidden px-2.5 pb-6 sm:px-4"
>
  <div
    role="region"
    aria-label="Findings inbox panel"
    class="hud-overlay selectable pointer-events-auto mx-auto flex min-h-0 w-full max-w-[1180px] flex-1 flex-col"
    onwheel={(e) => e.stopPropagation()}
    onpointerdown={(e) => e.stopPropagation()}
  >
    <div
      class="flex max-h-full min-h-0 flex-col overflow-hidden rounded-[10px] border shadow-sm"
      style="background-color: var(--card); border-color: var(--border);"
    >
      <!-- Pinned Header -->
      <div
        class="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b px-3.5 py-2.5 sm:px-4"
        style="border-color: var(--border);"
      >
        <div>
          <h1 class="text-sm font-semibold tracking-tight">Findings Inbox</h1>
          <p class="text-[11px]" style="color: var(--muted-foreground);">
            Dikelompokkan per endpoint, klik baris untuk melihat detail Why, Fix, dan SQL.
          </p>
        </div>

        <div class="flex flex-wrap items-center gap-1.5">
          <!-- Severity Filter Pills -->
          <div
            class="flex items-center gap-0.5 rounded-md border p-0.5"
            style="background-color: var(--background); border-color: var(--border);"
          >
            {#each [
              { id: 'all', label: `All (${loaded && !findingsError ? findings.length : '–'})` },
              { id: 'critical', label: `Critical (${loaded && !findingsError ? severityCounts.critical : '–'})` },
              { id: 'high', label: `High (${loaded && !findingsError ? severityCounts.high : '–'})` },
              { id: 'performance', label: `Perf (${loaded && !findingsError ? severityCounts.performance : '–'})` }
            ] as pill (pill.id)}
              {@const active = severityFilter === pill.id}
              <button
                type="button"
                onclick={() => (severityFilter = pill.id as 'all' | RuleClass)}
                class="h-6 rounded px-2 text-[11px] font-medium transition num-tabular"
                style={active
                  ? 'background-color: var(--accent); color: var(--foreground); font-weight: 600;'
                  : 'color: var(--muted-foreground);'}
              >
                {pill.label}
              </button>
            {/each}
          </div>

          <!-- Custom Scope Picker (no native <select>) -->
          <div class="relative" bind:this={scopeMenuRef}>
            <button
              type="button"
              data-testid="scope-picker"
              aria-haspopup="menu"
              aria-expanded={scopeMenuOpen}
              onclick={() => (scopeMenuOpen = !scopeMenuOpen)}
              class="flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition"
              style="background-color: var(--background); border-color: var(--border);"
            >
              <span style="color: var(--muted-foreground);">Scope:</span>
              <span class="max-w-[180px] truncate">{scopeLabel}</span>
              <ChevronDown class="h-3 w-3 shrink-0" style="color: var(--muted-foreground);" />
            </button>

            {#if scopeMenuOpen}
              <div
                role="menu"
                aria-label="Select scope"
                class="absolute right-0 z-50 mt-1 max-h-64 w-56 overflow-y-auto overscroll-contain rounded-lg border py-1 shadow-lg"
                style="background-color: var(--card); border-color: var(--border);"
              >
                {#each sortedCaptures as cap (cap.id)}
                  {@const isSelected = scope.kind === 'capture' && scope.id === cap.id}
                  <button
                    type="button"
                    role="menuitem"
                    onclick={() => selectScope({ kind: 'capture', id: cap.id })}
                    class="flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left text-xs transition hover:bg-[var(--accent)]"
                    style={isSelected ? 'font-weight: 600; color: var(--foreground);' : 'color: var(--muted-foreground);'}
                  >
                    <span class="truncate">{cap.label}</span>
                    {#if isSelected}
                      <Check class="h-3 w-3 shrink-0" style="color: var(--vein-primary);" />
                    {/if}
                  </button>
                {/each}

                {#if sortedCaptures.length > 0}
                  <div class="my-1 border-t" style="border-color: var(--border);"></div>
                {/if}

                <button
                  type="button"
                  role="menuitem"
                  onclick={() => selectScope({ kind: 'rolling' })}
                  class="flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left text-xs transition hover:bg-[var(--accent)]"
                  style={scope.kind === 'rolling'
                    ? 'font-weight: 600; color: var(--foreground);'
                    : 'color: var(--muted-foreground);'}
                >
                  <span>Rolling buffer</span>
                  {#if scope.kind === 'rolling'}
                    <Check class="h-3 w-3 shrink-0" style="color: var(--vein-primary);" />
                  {/if}
                </button>
              </div>
            {/if}
          </div>

          <!-- Search Filter -->
          <div
            class="flex h-7 w-44 items-center gap-1.5 rounded-md border px-2 sm:w-52"
            style="background-color: var(--background); border-color: var(--border);"
          >
            <Search class="h-3 w-3 shrink-0" style="color: var(--muted-foreground);" />
            <input
              type="search"
              bind:value={searchQuery}
              placeholder="Filter rule, endpoint, SQL..."
              class="borderless-input w-full bg-transparent text-xs"
              style="color: var(--foreground);"
            />
          </div>
        </div>
      </div>

      <!-- Scrollable Body -->
      <div class="min-h-0 flex-1 overflow-y-auto overscroll-contain">
        {#if findingsError !== null}
          <div class="flex flex-col items-center justify-center gap-3 p-8 text-center">
            <p class="text-xs" style="color: var(--vein-critical);">{findingsError}</p>
            <button
              type="button"
              onclick={() => void onRetry()}
              class="inline-flex h-7 items-center gap-1.5 rounded-md px-3 text-xs font-medium text-white transition hover:opacity-90"
              style="background-color: var(--vein-primary);"
            >
              <RefreshCw class="h-3.5 w-3.5" />
              <span>Retry</span>
            </button>
          </div>
        {:else if !loaded}
          <div class="space-y-2 p-4">
            {#each [1, 2, 3] as idx (idx)}
              <div
                class="h-10 animate-pulse rounded-md border"
                style="background-color: var(--background); border-color: var(--border);"
              ></div>
            {/each}
          </div>
        {:else if findings.length === 0 && scope.kind === 'capture'}
          <div data-testid="findings-clean" class="mx-auto max-w-lg space-y-1 p-6">
            <h2 class="text-sm font-semibold tracking-tight">Capture "{scopeLabel}" bersih</h2>
            <p class="text-xs" style="color: var(--muted-foreground);">
              Tidak ada temuan di capture ini. Pilih capture lain atau Rolling buffer lewat Scope.
            </p>
          </div>
        {:else if findings.length === 0}
          <div data-testid="findings-empty" class="mx-auto max-w-lg space-y-4 p-6">
            <div class="space-y-1">
              <div
                class="text-[11px] font-medium uppercase tracking-wider"
                style="color: var(--muted-foreground);"
              >
                Findings Inbox
              </div>
              <h2 class="text-sm font-semibold tracking-tight">Belum ada temuan terekam</h2>
              <p class="text-xs" style="color: var(--muted-foreground);">
                Arahkan traffic aplikasi lokal melalui proxy HTTP dan Postgres Vein untuk mendeteksi N+1 query, mass write, write tanpa transaksi, dan leak field respons.
              </p>
            </div>

            <div
              class="divide-y border-y text-xs"
              style="border-color: var(--border);"
            >
              <div
                class="flex items-center justify-between gap-3 py-2.5"
                style="border-color: var(--border);"
              >
                <div class="min-w-0">
                  <div style="color: var(--muted-foreground);">1. HTTP proxy URL</div>
                  <div class="code-font mt-0.5 truncate">{httpProxyUrl}</div>
                </div>
                <button
                  type="button"
                  onclick={() => void copyText(httpProxyUrl, 'empty-http')}
                  disabled={!ports}
                  class="h-7 shrink-0 rounded-md border px-2.5 text-xs font-medium transition hover:bg-[var(--accent)]"
                  style="border-color: var(--border);"
                >
                  {copiedKey === 'empty-http' ? 'Copied' : 'Copy'}
                </button>
              </div>

              <div
                class="flex items-center justify-between gap-3 py-2.5"
                style="border-color: var(--border);"
              >
                <div class="min-w-0">
                  <div style="color: var(--muted-foreground);">2. Postgres proxy (DATABASE_URL)</div>
                  <div class="code-font mt-0.5 truncate">{databaseUrlExample}</div>
                </div>
                <button
                  type="button"
                  onclick={() => void copyText(databaseUrlExample, 'empty-pg')}
                  disabled={!ports}
                  class="h-7 shrink-0 rounded-md border px-2.5 text-xs font-medium transition hover:bg-[var(--accent)]"
                  style="border-color: var(--border);"
                >
                  {copiedKey === 'empty-pg' ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>
          </div>
        {:else if groups.length === 0}
          <div class="p-8 text-center text-xs" style="color: var(--muted-foreground);">
            Tidak ada finding yang cocok dengan filter saat ini.
          </div>
        {:else}
          <div class="divide-y" style="border-color: var(--border);">
            {#each groups as group (group.endpoint)}
              {@const groupSev = severityMeta(group.highest)}
              <div data-testid="finding-group">
                <!-- Route Group Header -->
                <div
                  class="flex items-center justify-between gap-2 border-b px-3.5 py-2 sm:px-4"
                  style="background-color: color-mix(in srgb, var(--background) 55%, transparent); border-color: var(--border);"
                >
                  <div class="flex min-w-0 items-center gap-2">
                    {#if group.method.trim() !== ''}
                      <span
                        class="code-font shrink-0 text-[11px] font-semibold uppercase"
                        style="color: {methodColor(group.method)};"
                      >
                        {group.method}
                      </span>
                    {/if}
                    <span class="code-font truncate text-xs font-semibold">{group.route}</span>
                    <span
                      class="inline-flex shrink-0 items-center gap-1 text-[11px] font-medium"
                      style="color: {groupSev.color};"
                    >
                      {#if group.highest === 'critical'}
                        <AlertOctagon class="h-3 w-3" />
                      {:else if group.highest === 'high'}
                        <AlertTriangle class="h-3 w-3" />
                      {:else}
                        <Gauge class="h-3 w-3" />
                      {/if}
                      <span>{groupSev.label}</span>
                    </span>
                  </div>
                  <span
                    class="num-tabular shrink-0 text-[11px]"
                    style="color: var(--muted-foreground);"
                  >
                    {group.findings.length} {group.findings.length === 1 ? 'finding' : 'findings'} · {group.occurrences}x
                  </span>
                </div>

                <!-- Findings in Group -->
                <div class="divide-y" style="border-color: var(--border);">
                  {#each group.findings as f (f.id)}
                    {@const isExp = !!expandedIds[f.id]}
                    {@const sev = severityMeta(f.class)}
                    {@const capLabel = f.capture_id ? captureLabelMap[f.capture_id] : null}
                    <article
                      style={isExp
                        ? 'background-color: color-mix(in srgb, var(--accent) 10%, transparent);'
                        : ''}
                    >
                      <div
                        data-testid="finding-row"
                        role="button"
                        tabindex={0}
                        aria-expanded={isExp ? 'true' : 'false'}
                        onclick={() => toggleFinding(f.id)}
                        onkeydown={(e) => handleRowKeyDown(e, f.id)}
                        class="flex cursor-pointer select-none items-center justify-between gap-3 px-3.5 py-2.5 transition hover:bg-[var(--accent)]/20 sm:px-4"
                      >
                        <div class="flex min-w-0 flex-1 items-center gap-2">
                          <ChevronRight
                            class="h-3.5 w-3.5 shrink-0 transition-transform {isExp ? 'rotate-90' : ''}"
                            style="color: var(--muted-foreground);"
                          />
                          <span class="inline-flex w-16 shrink-0 items-center gap-1.5">
                            <span style="color: {sev.color};">
                              {#if f.class === 'critical'}
                                <AlertOctagon class="h-3.5 w-3.5" />
                              {:else if f.class === 'high'}
                                <AlertTriangle class="h-3.5 w-3.5" />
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
                            {capLabel ? `${capLabel} · ` : ''}{f.occurrences}x
                          </span>
                        </div>
                      </div>

                      {#if isExp}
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
                                  onclick={() => void copyText(f.sql_fingerprint, `sql:${f.id}`)}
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
                              onclick={() => void copyText(findingToAiMarkdown(f), `ai:${f.id}`)}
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
                  {/each}
                </div>
              </div>
            {/each}
          </div>
        {/if}
      </div>
    </div>
  </div>
</section>
