<script lang="ts">
  import { untrack } from 'svelte';
  import { SvelteMap, SvelteSet } from 'svelte/reactivity';
  import {
    AlignLeft,
    ChevronDown,
    ChevronsDownUp,
    ChevronsUpDown,
    Clock,
    GitCompare,
    Play,
    RefreshCw,
    ShieldAlert
  } from 'lucide-svelte';
  import { ApiError, apiClient } from '../../api/client';
  import type {
    Capture,
    CompareOutput,
    FeOrigin,
    Finding,
    RequestListItem,
    RouteComparison,
    UiRequestDetail
  } from '../../api/types';
  import type { CanvasApi } from '../../canvas/CanvasControls.svelte';
  import FlowCanvas from '../../canvas/FlowCanvas.svelte';
  import { layoutGraphWithElk } from '../../canvas/elkLayout';
  import type { CanvasEdge, CanvasNode } from '../../canvas/types';
  import { deriveRouteVerdict } from '../../domain/compare';
  import { methodColor } from '../../domain/severity';
  import { parseTraceparentTraceId } from '../../domain/traceparent';
  import { computeConnectedSubgraph } from '../../graph/highlight';
  import type { BuiltGraph } from '../../graph/mapBuilder';
  import { buildTraceGraph } from '../../graph/traceBuilder';
  import type { NavActions, TraceTab } from '../../state/nav';
  import TraceInspector from './TraceInspector.svelte';
  import TraceReplayBanner from './TraceReplayBanner.svelte';
  import TraceWaterfall, { type TraceReplayStep } from './TraceWaterfall.svelte';

  // Props are the contract App.svelte uses; keep them.
  interface Props {
    tab: TraceTab;
    captures: Capture[];
    nav: NavActions;
  }

  let { tab, captures, nav }: Props = $props();

  interface NumberedRun {
    runNumber: number;
    item: RequestListItem;
  }

  let loading = $state(true);
  let loadError = $state<string | null>(null);
  let detail = $state<UiRequestDetail | null>(null);
  let scopedFindings = $state<Finding[]>([]);
  let traceFeOrigins = $state<FeOrigin[]>([]);
  let runs = $state<NumberedRun[]>([]);
  let activeRequestId = $state<string | null>(null);

  let comparePair = $state<{ before: Capture; after: Capture } | null>(null);
  let compareOutput = $state<CompareOutput | null>(null);
  let oppositeRun = $state<{ capture: Capture; requestId: string } | null>(null);

  let runMenuOpen = $state(false);
  let selectedId = $state<string | null>(null);
  let playActiveNodeId = $state<string | null>(null);
  let playActiveFingerprint = $state<string | null>(null);
  let playStep = $state<TraceReplayStep | null>(null);
  let playPlaying = $state(false);
  let playSpeed = $state<1 | 2>(1);
  let playPulseSeq = $state(0);
  let playHop = $state<0 | 1 | 2 | 3>(0);
  let waterfallOpen = $state(false);
  let stepPlayActive = $state(false);
  let traceWaterfallRef = $state<TraceWaterfall | null>(null);
  const expandedTables = new SvelteSet<string>();

  let baseGraph = $state<BuiltGraph>({ nodes: [], edges: [] });
  let flowNodes = $state.raw<CanvasNode[]>([]);
  let flowEdges = $state.raw<CanvasEdge[]>([]);
  let layoutVersion = $state(0);
  let canvasApi = $state<CanvasApi | null>(null);

  let fetchSeq = 0;
  let compareSeq = 0;
  let layoutSeq = 0;
  let lastLayoutRequestId: string | null = null;
  let savedPositions: Record<string, { x: number; y: number }> = {};
  const userDraggedIds = new SvelteSet<string>();

  function matchesEndpoint(r: RequestListItem, t: TraceTab): boolean {
    return r.endpoint === t.endpoint || (r.method === t.method && r.normalized_route === t.route);
  }

  function formatTime(tsMs: number): string {
    return new Date(tsMs).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false
    });
  }

  function captureLabelFor(capId: string | null): string {
    if (!capId) return 'Rolling';
    return captures.find((c) => c.id === capId)?.label ?? capId.slice(0, 8);
  }

  async function loadTrace(targetTab: TraceTab): Promise<void> {
    const seq = ++fetchSeq;
    loading = true;
    loadError = null;
    selectedId = null;
    playActiveNodeId = null;
    playActiveFingerprint = null;
    playStep = null;
    runMenuOpen = false;

    try {
      const page = await apiClient.getRequests({
        route: targetTab.route,
        limit: 50
      });
      if (seq !== fetchSeq) return;

      // Only runs of this exact endpoint (METHOD + route, K11): `?route=` also returns other methods.
      const pool = page.items.filter((r) => matchesEndpoint(r, targetTab));
      const asc = [...pool].sort((a, b) => a.start_ts_ms - b.start_ts_ms);
      const numbered: NumberedRun[] = asc.map((item, idx) => ({
        runNumber: idx + 1,
        item
      }));
      // Show newest runs first in the menu while preserving Run #1..#N chronological IDs.
      runs = [...numbered].reverse();

      const preferredInScope =
        targetTab.captureId !== null
          ? runs.find((r) => r.item.capture_id === targetTab.captureId)?.item.id
          : undefined;
      const fallbackId = preferredInScope ?? runs[0]?.item.id ?? null;
      let chosenId = targetTab.requestId ?? fallbackId;
      activeRequestId = chosenId;

      if (!chosenId) {
        detail = null;
        scopedFindings = [];
        return;
      }

      const fetchDetailWithFallback = async (id: string): Promise<{ usedId: string; reqDetail: UiRequestDetail } | null> => {
        try {
          const reqDetail = await apiClient.getRequestDetail(id);
          return { usedId: id, reqDetail };
        } catch (err: unknown) {
          if (err instanceof ApiError && err.status === 404 && targetTab.requestId === id) {
            if (fallbackId && fallbackId !== id) {
              const reqDetail = await apiClient.getRequestDetail(fallbackId);
              return { usedId: fallbackId, reqDetail };
            }
            return null;
          }
          throw err;
        }
      };

      const initialItem = runs.find((r) => r.item.id === chosenId)?.item ?? null;
      const initialCapId = initialItem?.capture_id ?? targetTab.captureId;
      const initialHintTid = parseTraceparentTraceId(initialItem?.traceparent);
      const [detailRes, allFindings, originsList] = await Promise.all([
        fetchDetailWithFallback(chosenId),
        apiClient.getFindings(initialCapId),
        initialHintTid
          ? apiClient.getFeOrigins(initialCapId, initialHintTid).catch(() => [] as FeOrigin[])
          : Promise.resolve([] as FeOrigin[])
      ]);
      if (seq !== fetchSeq) return;

      if (!detailRes) {
        activeRequestId = null;
        detail = null;
        traceFeOrigins = [];
        scopedFindings = [];
        return;
      }

      chosenId = detailRes.usedId;
      activeRequestId = chosenId;
      const reqDetail = detailRes.reqDetail;
      const chosenCaptureId =
        runs.find((r) => r.item.id === chosenId)?.item.capture_id ?? targetTab.captureId;
      const chosenItem = runs.find((r) => r.item.id === chosenId)?.item ?? null;
      const hintTraceId = parseTraceparentTraceId(chosenItem?.traceparent);

      let resolvedOrigins = chosenCaptureId === initialCapId && hintTraceId === initialHintTid ? originsList : [];
      if (resolvedOrigins.length === 0) {
        const detailTid = parseTraceparentTraceId(reqDetail.request.traceparent) ?? hintTraceId;
        if (detailTid) {
          resolvedOrigins = await apiClient
            .getFeOrigins(chosenCaptureId, detailTid)
            .catch(() => [] as FeOrigin[]);
          if (seq !== fetchSeq) return;
        }
      }

      detail = reqDetail;
      traceFeOrigins = resolvedOrigins;
      scopedFindings = allFindings.filter(
        (f) => f.method === targetTab.method && f.route === targetTab.route
      );
    } catch (err: unknown) {
      if (seq !== fetchSeq) return;
      loadError = err instanceof Error ? err.message : 'Failed to load request trace.';
    } finally {
      if (seq === fetchSeq) loading = false;
    }
  }

  async function loadCompare(targetTab: TraceTab, capList: Capture[]): Promise<void> {
    const seq = ++compareSeq;
    if (capList.length < 2) {
      comparePair = null;
      compareOutput = null;
      oppositeRun = null;
      return;
    }

    const sorted = [...capList].sort((a, b) => a.started_ts_ms - b.started_ts_ms);
    const newest = sorted[sorted.length - 1];
    const prev = sorted[sorted.length - 2];
    const currentCap = targetTab.captureId
      ? (sorted.find((c) => c.id === targetTab.captureId) ?? null)
      : null;

    const beforeCap =
      currentCap && currentCap.id !== newest.id ? currentCap : prev;
    const afterCap = newest;
    comparePair = { before: beforeCap, after: afterCap };

    const oppCap =
      targetTab.captureId === afterCap.id ? beforeCap : afterCap;

    try {
      const [cmp, oppPage] = await Promise.all([
        apiClient.compareCaptures(beforeCap.id, afterCap.id),
        apiClient.getRequests({ captureId: oppCap.id, route: targetTab.route })
      ]);
      if (seq !== compareSeq) return;
      compareOutput = cmp;
      const oppMatch =
        oppPage.items.find((r) => matchesEndpoint(r, targetTab)) ?? null;
      oppositeRun = oppMatch ? { capture: oppCap, requestId: oppMatch.id } : null;
    } catch {
      if (seq !== compareSeq) return;
      compareOutput = null;
      oppositeRun = null;
    }
  }

  $effect(() => {
    void loadTrace(tab);
  });

  $effect(() => {
    void loadCompare(tab, captures);
  });

  interface ExpandedGraph {
    nodes: CanvasNode[];
    edges: CanvasEdge[];
    patternToTable: Map<string, string>;
    patternToFingerprints: Map<string, string>;
  }

  function buildAugmentedGraph(
    base: BuiltGraph,
    expanded: Set<string>,
    findings: Finding[],
    reqQueries: UiRequestDetail['queries']
  ): ExpandedGraph {
    const findingByNodeId = new SvelteMap<string, Finding>();
    for (const f of findings) findingByNodeId.set(`trace:finding:${f.id}`, f);

    const reqNodeId = base.nodes.find((n) => n.data.kind === 'endpoint')?.id ?? '';
    const patternToTable = new SvelteMap<string, string>();
    const patternToFingerprints = new SvelteMap<string, string>();

    const outNodes: CanvasNode[] = [];
    const tablePatternsById = new SvelteMap<
      string,
      { id: string; sqlFingerprint: string; count: number; totalMs: number; hasAmbiguous: boolean }[]
    >();

    for (const n of base.nodes) {
      const isTable = n.data.kind === 'table';
      const isExpanded = isTable && expanded.has(n.id);
      outNodes.push({
        id: n.id,
        type: 'veinNode',
        position: n.position,
        data: {
          ...n.data,
          canExpand: isTable && (n.data.patternCount ?? 0) > 0,
          expanded: isExpanded,
          isTraceEntry: n.id === reqNodeId,
          dimmed: false,
          selected: false,
          highlighted: false
        }
      });

      if (isExpanded && n.data.patterns) {
        const list: {
          id: string;
          sqlFingerprint: string;
          count: number;
          totalMs: number;
          hasAmbiguous: boolean;
        }[] = [];

        n.data.patterns.forEach((pat, idx) => {
          const patId = `trace:pattern:${n.id}:${idx}`;
          const hasAmbig = reqQueries.some(
            (q) => q.sql_fingerprint === pat.sqlFingerprint && q.attribution === 'ambiguous'
          );
          list.push({
            id: patId,
            sqlFingerprint: pat.sqlFingerprint,
            count: pat.count,
            totalMs: pat.totalMs,
            hasAmbiguous: hasAmbig
          });
          patternToTable.set(patId, n.id);
          patternToFingerprints.set(patId, pat.sqlFingerprint);
          outNodes.push({
            id: patId,
            type: 'veinNode',
            position: { x: n.position.x + 180, y: n.position.y + idx * 80 },
            data: {
              kind: 'pattern',
              label: pat.sqlNormalized || pat.sqlFingerprint,
              subtitle: `${pat.count}x · ${pat.totalMs} ms`,
              tableNodeId: n.id,
              tableName: n.data.label,
              sqlFingerprint: pat.sqlFingerprint,
              totalMs: pat.totalMs,
              queryCount: pat.count,
              hasAmbiguous: hasAmbig,
              endpointNodeId: reqNodeId,
              dimmed: false,
              selected: false,
              highlighted: false
            }
          });
        });

        tablePatternsById.set(n.id, list);
      }
    }

    const nodeSeverity = new Map(base.nodes.map((n) => [n.id, n.data.severity ?? null]));
    const outEdges: CanvasEdge[] = [];

    for (const [tblId, patList] of tablePatternsById.entries()) {
      for (const pat of patList) {
        outEdges.push({
          id: `trace:edge:${tblId}->${pat.id}`,
          type: 'veinEdge',
          source: tblId,
          target: pat.id,
          label: `${pat.count}x`,
          data: {
            kind: 'pattern_link',
            hasAmbiguous: pat.hasAmbiguous,
            dimmed: false,
            highlighted: false
          }
        });
      }
    }

    for (const e of base.edges) {
      if (e.data.kind === 'table_finding' && tablePatternsById.has(e.source)) {
        const finding = findingByNodeId.get(e.target);
        const matchingPat = finding
          ? tablePatternsById.get(e.source)?.find((p) => p.sqlFingerprint === finding.sql_fingerprint)
          : undefined;
        if (matchingPat) {
          outEdges.push({
            id: `trace:edge:${matchingPat.id}->${e.target}`,
            type: 'veinEdge',
            source: matchingPat.id,
            target: e.target,
            label: e.label,
            data: {
              kind: 'table_finding',
              severity: nodeSeverity.get(e.target) ?? null,
              dashed: true,
              dimmed: false,
              highlighted: false
            }
          });
          continue;
        }
      }

      outEdges.push({
        id: e.id,
        type: 'veinEdge',
        source: e.source,
        target: e.target,
        label: e.label,
        data: {
          kind: e.data.kind,
          sqlCount: e.data.sqlCount,
          hasAmbiguous: e.data.hasAmbiguous,
          severity: nodeSeverity.get(e.target) ?? null,
          dashed: e.data.kind === 'endpoint_finding' || e.data.kind === 'table_finding',
          dimmed: false,
          highlighted: false
        }
      });
    }

    return { nodes: outNodes, edges: outEdges, patternToTable, patternToFingerprints };
  }

  function computeHighlightSets(
    selId: string | null,
    base: BuiltGraph,
    expandedNodes: readonly CanvasNode[],
    expandedEdges: readonly CanvasEdge[]
  ): { nodeIds: Set<string>; edgeIds: Set<string> } {
    if (!selId) return { nodeIds: new SvelteSet(), edgeIds: new SvelteSet() };

    const selNode = expandedNodes.find((n) => n.id === selId);
    if (!selNode) return { nodeIds: new SvelteSet(), edgeIds: new SvelteSet() };

    if (selNode.data.kind === 'pattern') {
      const tblId = selNode.data.tableNodeId ?? '';
      const baseSub = computeConnectedSubgraph(tblId, base.nodes, base.edges);
      const nodeIds = new SvelteSet<string>([selId, tblId]);
      const reqId = base.nodes.find((n) => n.data.kind === 'endpoint')?.id;
      const respId = base.nodes.find((n) => n.data.kind === 'response')?.id;
      if (reqId) nodeIds.add(reqId);
      if (respId) nodeIds.add(respId);

      const fp = selNode.data.sqlFingerprint ?? '';
      for (const f of scopedFindings) {
        if (f.sql_fingerprint === fp) nodeIds.add(`trace:finding:${f.id}`);
      }
      // Keep baseSub endpoint/resp/fe_origin if applicable
      for (const id of baseSub.nodeIds) {
        const bn = base.nodes.find((n) => n.id === id);
        if (
          bn &&
          (bn.data.kind === 'endpoint' || bn.data.kind === 'response' || bn.data.kind === 'fe_origin')
        ) {
          nodeIds.add(id);
        }
      }
      const edgeIds = new SvelteSet<string>();
      for (const e of expandedEdges) {
        if (nodeIds.has(e.source) && nodeIds.has(e.target)) edgeIds.add(e.id);
      }
      return { nodeIds, edgeIds };
    }

    const baseSub = computeConnectedSubgraph(selId, base.nodes, base.edges);
    const nodeIds = new SvelteSet(baseSub.nodeIds);
    for (const n of expandedNodes) {
      if (n.data.kind === 'pattern' && n.data.tableNodeId && nodeIds.has(n.data.tableNodeId)) {
        nodeIds.add(n.id);
      }
    }
    const edgeIds = new SvelteSet<string>();
    for (const e of expandedEdges) {
      if (baseSub.edgeIds.has(e.id) || (nodeIds.has(e.source) && nodeIds.has(e.target))) {
        edgeIds.add(e.id);
      }
    }
    return { nodeIds, edgeIds };
  }

  $effect(() => {
    const reqDetail = detail;
    if (!reqDetail) return;
    const nextBase = buildTraceGraph(reqDetail, scopedFindings, traceFeOrigins);
    baseGraph = nextBase;

    const expanded = expandedTables;
    const augmented = buildAugmentedGraph(nextBase, expanded, scopedFindings, reqDetail.queries);
    const reqId = reqDetail.request.id;

    if (reqId !== lastLayoutRequestId) {
      lastLayoutRequestId = reqId;
      savedPositions = {};
      userDraggedIds.clear();
      const seq = ++layoutSeq;
      void runTraceLayout(nextBase, augmented, seq);
      return;
    }

    // Preserve user-arranged / existing node positions on expand or collapse
    const currentNodes = untrack(() => flowNodes);
    for (const node of currentNodes) {
      savedPositions[node.id] = { x: Math.round(node.position.x), y: Math.round(node.position.y) };
    }

    // Place only newly expanded pattern nodes cleanly beside their parent table without overlapping
    const patternsByTable = new SvelteMap<string, CanvasNode[]>();
    for (const node of augmented.nodes) {
      if (node.data.kind === 'pattern' && node.data.tableNodeId && !savedPositions[node.id]) {
        const list = patternsByTable.get(node.data.tableNodeId) ?? [];
        list.push(node);
        patternsByTable.set(node.data.tableNodeId, list);
      }
    }
    const sortedPatternEntries = Array.from(patternsByTable.entries()).sort(
      ([a], [b]) => (savedPositions[a]?.y ?? 120) - (savedPositions[b]?.y ?? 120)
    );
    let maxPatternRight = -Infinity;
    let nextMinPatY = -Infinity;
    for (const [tableId, patNodes] of sortedPatternEntries) {
      const tablePos = savedPositions[tableId] ?? { x: 400, y: 120 };
      const offsetCenter = (patNodes.length - 1) / 2;
      const patX = Math.round(tablePos.x + 220);
      maxPatternRight = Math.max(maxPatternRight, patX + 260);
      patNodes.forEach((patNode, idx) => {
        const idealY = Math.round(tablePos.y + (idx - offsetCenter) * 78);
        const y = Math.max(idealY, nextMinPatY);
        nextMinPatY = y + 78;
        savedPositions[patNode.id] = { x: patX, y };
      });
    }

    // Shift only auto-placed downstream response/finding nodes; never override user-dragged nodes.
    if (sortedPatternEntries.length > 0 && Number.isFinite(maxPatternRight)) {
      const minTableX = Math.min(
        ...sortedPatternEntries.map(([id]) => savedPositions[id]?.x ?? 400)
      );
      const needsShift = Object.entries(savedPositions).some(([id, pos]) => {
        if (userDraggedIds.has(id)) return false;
        const node = augmented.nodes.find((n) => n.id === id);
        return (
          node &&
          node.data.kind !== 'pattern' &&
          pos.x > minTableX + 60 &&
          pos.x < maxPatternRight + 40
        );
      });
      if (needsShift) {
        const shiftX = Math.max(260, Math.round(maxPatternRight + 60 - minTableX));
        for (const [id, pos] of Object.entries(savedPositions)) {
          if (userDraggedIds.has(id)) continue;
          const node = augmented.nodes.find((n) => n.id === id);
          if (node && node.data.kind !== 'pattern' && pos.x > minTableX + 60) {
            savedPositions[id] = { x: Math.max(pos.x, minTableX + shiftX), y: pos.y };
          }
        }
      }
    }

    const posMap = new SvelteMap<string, { x: number; y: number }>();
    for (const [id, pos] of Object.entries(savedPositions)) {
      posMap.set(id, pos);
    }
    const styled = applyTraceVisualState(nextBase, augmented.nodes, augmented.edges, posMap);
    flowNodes = styled.nodes;
    flowEdges = styled.edges;
  });

  function txPlayColor(tx: 'I' | 'T' | 'E'): string {
    if (tx === 'E') return '#EF4444';
    if (tx === 'T') return '#F59E0B';
    return '#EA4B3E';
  }

  function statusPlayColor(status: number): string {
    if (status >= 500) return '#EF4444';
    if (status >= 400) return '#F59E0B';
    return '#10B981';
  }

  function severityPlayColor(sev?: string | null): string {
    if (sev === 'critical') return '#EF4444';
    if (sev === 'high') return '#F59E0B';
    return '#EA4B3E';
  }

  function applyTraceVisualState(
    base: BuiltGraph,
    sourceNodes: readonly CanvasNode[],
    sourceEdges: readonly CanvasEdge[],
    positions?: Map<string, { x: number; y: number }>
  ): { nodes: CanvasNode[]; edges: CanvasEdge[] } {
    const sel = untrack(() => selectedId);
    const playId = untrack(() => playActiveNodeId);
    const playFp = untrack(() => playActiveFingerprint);
    const step = untrack(() => playStep);
    const hop = untrack(() => playHop);
    const isPlaying = untrack(() => playPlaying);
    const speed = untrack(() => playSpeed);
    const pulse = untrack(() => playPulseSeq);
    const reqDetail = untrack(() => detail);

    const activeHighlightTarget = sel ?? playId;
    const sub = computeHighlightSets(activeHighlightTarget, base, sourceNodes, sourceEdges);
    const hasHighlight = activeHighlightTarget !== null && sub.nodeIds.size > 0;

    const hasPat = Boolean(
      step &&
        sourceNodes.some(
          (n) =>
            n.data.kind === 'pattern' &&
            n.data.tableNodeId === step.nodeId &&
            n.data.sqlFingerprint === step.fingerprint
        )
    );
    const hasFeNode = sourceNodes.some((n) => n.data.kind === 'fe_origin');
    const hasFeIntro = Boolean(step && step.stepIndex === 0 && hasFeNode);
    const feShift = hasFeIntro ? 1 : 0;
    const dbHop = feShift;
    const patHop = feShift + 1;
    const finalHop = hasPat ? feShift + 2 : feShift + 1;
    const stepMs = speed === 2 ? 900 : 1800;
    const hopDur =
      hasFeIntro && hasPat
        ? Math.max(160, Math.round(stepMs * 0.24))
        : Math.max(180, Math.round(stepMs * 0.34));
    const txCol = step ? txPlayColor(step.tick.tx) : '#EA4B3E';
    const isFinalStep = Boolean(step && step.stepIndex === step.totalSteps - 1);
    const repeatBadge =
      step && step.repeatTotal > 1 ? `${step.repeatIndex}/${step.repeatTotal}` : undefined;
    const matchedFindingIds = new SvelteSet<string>();
    if (step) {
      for (const f of scopedFindings) {
        if (f.sql_fingerprint !== '' && f.sql_fingerprint === step.fingerprint) {
          matchedFindingIds.add(`trace:finding:${f.id}`);
        }
      }
    }
    const respCol = reqDetail ? statusPlayColor(reqDetail.request.status) : '#10B981';

    const nodes = sourceNodes.map((n) => {
      const isFe = n.data.kind === 'fe_origin';
      const isTable = step !== null && n.id === step.nodeId;
      const isPat =
        n.data.kind === 'pattern' &&
        n.data.tableNodeId === playId &&
        playFp !== null &&
        n.data.sqlFingerprint === playFp;
      const isFinding = n.data.kind === 'finding' && matchedFindingIds.has(n.id);
      const isResp = n.data.kind === 'response' && isFinalStep;
      const arrivedAtEnd = !isPlaying || hop >= finalHop;
      const isPlayMatch =
        playId !== null &&
        (playId === n.id ||
          isPat ||
          (arrivedAtEnd && (isFinding || isResp)) ||
          (isFe && hasFeIntro && (!isPlaying || hop === 0)));
      const playArrived =
        isPlaying &&
        ((hasFeIntro && hop === 0 && isFe) ||
          (hop === dbHop + 1 && isTable) ||
          (hasPat && hop === patHop + 1 && isPat) ||
          (hop === finalHop && (isFinding || isResp)));

      return {
        ...n,
        position: positions?.get(n.id) ?? n.position,
        data: {
          ...n.data,
          selected: sel === n.id,
          playActive: isPlayMatch,
          playArrived,
          highlighted: hasHighlight && sub.nodeIds.has(n.id),
          dimmed: hasHighlight && !sub.nodeIds.has(n.id)
        }
      };
    });

    const nodeKindById = new Map(sourceNodes.map((n) => [n.id, n.data]));
    const edges = sourceEdges.map((e) => {
      const isHighlighted = hasHighlight && sub.edgeIds.has(e.id);
      let playFlow: 'active' | 'done' | undefined;
      let playColor: string | undefined;
      let playDurationMs: number | undefined;
      let playPulseKey: string | undefined;
      let playBadge: string | undefined;

      if (step && isHighlighted) {
        const targetData = nodeKindById.get(e.target);
        if (e.data?.kind === 'fe_origin') {
          playColor = '#60A5FA';
          if (hasFeIntro) {
            if (!isPlaying || hop >= 1) {
              playFlow = 'done';
            } else {
              playFlow = 'active';
              playDurationMs = hopDur;
              playPulseKey = `${pulse}-hfe`;
            }
          } else {
            playFlow = 'done';
          }
        } else if (e.data?.kind === 'endpoint_table' && e.target === step.nodeId) {
          playColor = txCol;
          playBadge = repeatBadge;
          if (!isPlaying || hop >= dbHop + 1) {
            playFlow = 'done';
          } else if (hop === dbHop) {
            playFlow = 'active';
            playDurationMs = hopDur;
            playPulseKey = `${pulse}-h0`;
          }
        } else if (
          e.data?.kind === 'pattern_link' &&
          e.source === step.nodeId &&
          targetData?.sqlFingerprint === step.fingerprint
        ) {
          playColor = txCol;
          playBadge = repeatBadge;
          if (!isPlaying || hop >= patHop + 1) {
            playFlow = 'done';
          } else if (hop === patHop) {
            playFlow = 'active';
            playDurationMs = hopDur;
            playPulseKey = `${pulse}-h1`;
          }
        } else if (e.data?.kind === 'table_finding' && matchedFindingIds.has(e.target)) {
          playColor = severityPlayColor(e.data.severity);
          if (!isPlaying) {
            playFlow = 'done';
          } else if (hop >= finalHop) {
            playFlow = 'active';
            playDurationMs = hopDur;
            playPulseKey = `${pulse}-hf`;
          }
        } else if (
          e.source === step.nodeId &&
          targetData?.kind === 'response' &&
          isFinalStep
        ) {
          playColor = respCol;
          if (!isPlaying) {
            playFlow = 'done';
          } else if (hop >= finalHop) {
            playFlow = 'active';
            playDurationMs = hopDur;
            playPulseKey = `${pulse}-hr`;
          }
        }
      }

      return {
        ...e,
        data: {
          ...e.data!,
          highlighted: isHighlighted,
          dimmed: hasHighlight && !isHighlighted,
          playFlow,
          playColor,
          playDurationMs,
          playPulseKey,
          playBadge
        }
      };
    });

    return { nodes, edges };
  }

  async function runTraceLayout(
    base: BuiltGraph,
    augmented: ExpandedGraph,
    seq: number
  ): Promise<void> {
    const positions = await layoutGraphWithElk(
      augmented.nodes.map((n) => ({
        id: n.id,
        kind: n.data.kind,
        fallbackPosition: n.position
      })),
      augmented.edges.map((e) => ({ id: e.id, source: e.source, target: e.target })),
      { hasPatternNodes: augmented.nodes.some((n) => n.data.kind === 'pattern') }
    );
    if (seq !== layoutSeq) return;

    for (const [id, pos] of positions.entries()) {
      savedPositions[id] = { x: Math.round(pos.x), y: Math.round(pos.y) };
    }
    const styled = applyTraceVisualState(base, augmented.nodes, augmented.edges, positions);
    flowNodes = styled.nodes;
    flowEdges = styled.edges;
    layoutVersion += 1;
  }

  $effect(() => {
    void selectedId;
    void playActiveNodeId;
    void playActiveFingerprint;
    void playStep;
    void playHop;
    void playPlaying;
    void playSpeed;
    void playPulseSeq;
    const currentNodes = untrack(() => flowNodes);
    const currentEdges = untrack(() => flowEdges);
    if (currentNodes.length === 0) return;

    const styled = applyTraceVisualState(baseGraph, currentNodes, currentEdges);
    flowNodes = styled.nodes;
    flowEdges = styled.edges;
  });

  $effect(() => {
    const step = playStep;
    const running = playPlaying;
    const speed = playSpeed;
    const hasFeIntro = Boolean(step && step.stepIndex === 0 && traceFeOrigins.length > 0);
    const hasPat = hasActiveExpandedPattern;
    void playPulseSeq;
    if (!step) {
      playHop = 0;
      return;
    }
    if (!running) {
      playHop = 3;
      return;
    }
    const stepMs = speed === 2 ? 900 : 1800;
    playHop = 0;
    if (hasFeIntro && hasPat) {
      const t1 = window.setTimeout(() => {
        playHop = 1;
      }, Math.round(stepMs * 0.25));
      const t2 = window.setTimeout(() => {
        playHop = 2;
      }, Math.round(stepMs * 0.5));
      const t3 = window.setTimeout(() => {
        playHop = 3;
      }, Math.round(stepMs * 0.75));
      return () => {
        window.clearTimeout(t1);
        window.clearTimeout(t2);
        window.clearTimeout(t3);
      };
    }
    if (hasFeIntro) {
      const t1 = window.setTimeout(() => {
        playHop = 1;
      }, Math.round(stepMs * 0.34));
      const t2 = window.setTimeout(() => {
        playHop = 2;
      }, Math.round(stepMs * 0.68));
      return () => {
        window.clearTimeout(t1);
        window.clearTimeout(t2);
      };
    }
    const t1 = window.setTimeout(() => {
      playHop = 1;
    }, Math.round(stepMs * 0.36));
    const t2 = window.setTimeout(() => {
      playHop = 2;
    }, Math.round(stepMs * 0.72));
    return () => {
      window.clearTimeout(t1);
      window.clearTimeout(t2);
    };
  });

  $effect(() => {
    const playId = playActiveNodeId;
    if (!playId || !canvasApi) return;
    void canvasApi.ensureNodeVisible(playId, untrack(() => selectedId) !== null);
  });

  function toggleTableExpand(tableNodeId: string): void {
    if (expandedTables.has(tableNodeId)) expandedTables.delete(tableNodeId);
    else expandedTables.add(tableNodeId);
  }

  const expandableTableIds = $derived(
    baseGraph.nodes
      .filter((n) => n.data.kind === 'table' && (n.data.patternCount ?? 0) > 0)
      .map((n) => n.id)
  );
  const allTablesExpanded = $derived(
    expandableTableIds.length > 0 && expandableTableIds.every((id) => expandedTables.has(id))
  );

  function toggleExpandAllTables(): void {
    if (allTablesExpanded) {
      expandedTables.clear();
    } else {
      for (const id of expandableTableIds) {
        expandedTables.add(id);
      }
    }
  }

  function selectNode(nodeId: string): void {
    selectedId = nodeId;
    runMenuOpen = false;
    if (canvasApi) {
      void canvasApi.ensureNodeVisible(nodeId, true);
    }
  }

  function clearSelection(): void {
    selectedId = null;
    runMenuOpen = false;
  }

  function handleWindowKeyDown(e: KeyboardEvent): void {
    if (e.key !== 'Escape') return;
    if (runMenuOpen) {
      runMenuOpen = false;
      return;
    }
    if (selectedId !== null) {
      selectedId = null;
    }
  }

  function stopCanvasEvent(e: Event): void {
    e.stopPropagation();
  }

  const activeRunEntry = $derived(
    runs.find((r) => r.item.id === activeRequestId) ?? runs[0] ?? null
  );

  const selectedCanvasNode = $derived(
    selectedId ? (flowNodes.find((n) => n.id === selectedId) ?? null) : null
  );

  const matchedRouteComparison = $derived<RouteComparison | null>(
    compareOutput
      ? (compareOutput.routes.find(
          (r) =>
            r.endpoint === tab.endpoint ||
            (r.method === tab.method && r.route === tab.route)
        ) ?? null)
      : null
  );
  const hasActiveExpandedPattern = $derived(
    Boolean(
      playStep &&
        flowNodes.some(
          (n) =>
            n.data.kind === 'pattern' &&
            n.data.tableNodeId === playStep?.nodeId &&
            n.data.sqlFingerprint === playStep?.fingerprint
        )
    )
  );
</script>

<svelte:window onkeydown={handleWindowKeyDown} />

<section
  data-testid="trace-view"
  class="relative h-full w-full overflow-hidden"
  aria-label="1-Endpoint Trace"
>
  <!-- Centered Subbar (Endpoint pill + Run Switcher + Compare Card) -->
  <div
    id="canvas-subbar"
    role="region"
    aria-label="Trace controls"
    class="hud-overlay nowheel nopan overscroll-contain fixed left-1/2 z-20 flex max-w-[calc(100vw-24px)] -translate-x-1/2 flex-col items-center gap-2"
    style="top: var(--hud-top, 60px);"
    onwheel={stopCanvasEvent}
    onpointerdown={stopCanvasEvent}
  >
    <div class="flex flex-wrap items-center justify-center gap-2">
      <div
        class="flex h-10 items-center gap-2 rounded-xl border px-3.5 text-xs shadow-sm"
        style="background-color: var(--card); border-color: var(--border);"
      >
        <span
          class="code-font text-[11px] font-semibold uppercase"
          style:color={methodColor(tab.method)}
        >
          {tab.method}
        </span>
        <span class="code-font max-w-[260px] truncate font-semibold">{tab.route}</span>
      </div>

      <div class="relative">
        <button
          type="button"
          data-testid="run-switcher"
          aria-haspopup="menu"
          aria-expanded={runMenuOpen}
          onclick={() => (runMenuOpen = !runMenuOpen)}
          class="flex h-9 items-center gap-2 rounded-[10px] border px-3 text-xs shadow-sm transition-colors hover:bg-[var(--accent)]"
          style="background-color: var(--card); border-color: var(--border);"
        >
          <Clock class="h-3.5 w-3.5 shrink-0" style="color: var(--muted-foreground);" />
          {#if activeRunEntry}
            <span class="code-font num-tabular font-medium">
              Run #{activeRunEntry.runNumber} · {captureLabelFor(activeRunEntry.item.capture_id)} · {formatTime(activeRunEntry.item.start_ts_ms)} · {activeRunEntry.item.status} · {activeRunEntry.item.query_count} SQL
            </span>
          {:else if loading}
            <span class="code-font" style="color: var(--muted-foreground);">Run –</span>
          {:else}
            <span class="code-font" style="color: var(--muted-foreground);">No runs</span>
          {/if}
          <ChevronDown class="h-3.5 w-3.5 shrink-0" style="color: var(--muted-foreground);" />
        </button>

        {#if runMenuOpen && runs.length > 0}
          <div
            role="menu"
            aria-label="Select request run"
            class="overscroll-contain absolute top-full left-0 z-40 mt-1.5 max-h-72 min-w-[360px] overflow-y-auto rounded-[10px] border p-1 shadow-xl"
            style="background-color: var(--card); border-color: var(--border);"
          >
            {#each runs as entry (entry.item.id)}
              {@const isCurrent = entry.item.id === activeRunEntry?.item.id}
              {@const capLabel = captureLabelFor(entry.item.capture_id)}
              <button
                type="button"
                role="menuitem"
                onclick={() => {
                  runMenuOpen = false;
                  nav.openTrace({
                    endpoint: tab.endpoint,
                    method: tab.method,
                    route: tab.route,
                    captureId: entry.item.capture_id,
                    requestId: entry.item.id
                  });
                }}
                class="code-font num-tabular flex w-full items-center justify-between gap-3 rounded-md px-2.5 py-2 text-left text-xs transition-colors hover:bg-[var(--accent)]"
                style:background-color={isCurrent ? 'var(--accent)' : 'transparent'}
                style:font-weight={isCurrent ? 600 : 450}
              >
                <span class="flex min-w-0 items-center gap-1.5">
                  <span
                    class="shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium"
                    style="background-color: var(--background); color: var(--muted-foreground);"
                  >
                    {capLabel}
                  </span>
                  <span class="truncate">
                    Run #{entry.runNumber} · {formatTime(entry.item.start_ts_ms)} · {entry.item.status} · {entry.item.query_count} SQL
                  </span>
                </span>
                <span class="shrink-0" style="color: var(--muted-foreground);">{entry.item.duration_ms} ms</span>
              </button>
            {/each}
          </div>
        {/if}
      </div>
    </div>

    {#if comparePair}
      {@const verdict = matchedRouteComparison ? deriveRouteVerdict(matchedRouteComparison) : null}
      <div
        class="selectable flex flex-wrap items-center justify-between gap-3 rounded-[10px] border px-3 py-1.5 text-xs shadow-sm"
        style="background-color: var(--card); border-color: var(--border);"
      >
        <div class="flex items-center gap-2 min-w-0">
          <GitCompare class="h-3.5 w-3.5 shrink-0" style="color: var(--muted-foreground);" />
          <span class="font-medium truncate">
            {comparePair.before.label} → {comparePair.after.label}
          </span>
        </div>

        {#if matchedRouteComparison && verdict}
          <div class="flex flex-wrap items-center gap-3">
            <span class="code-font num-tabular text-[11px]" style="color: var(--muted-foreground);">
              SQL {matchedRouteComparison.before_avg_queries_per_req} → {matchedRouteComparison.after_avg_queries_per_req}
            </span>
            <span class="code-font num-tabular text-[11px]" style="color: var(--muted-foreground);">
              p95 DB {matchedRouteComparison.before_p95_db_ms} ms → {matchedRouteComparison.after_p95_db_ms} ms
            </span>
            <span class="text-[11px] font-semibold {verdict.colorClass}">
              {verdict.label}
            </span>
          </div>
        {:else if compareOutput}
          <span class="text-[11px]" style="color: var(--muted-foreground);">
            Endpoint not recorded in this pair
          </span>
        {/if}

        <div class="flex items-center gap-1.5">
          {#if oppositeRun}
            <button
              type="button"
              onclick={() => {
                if (!oppositeRun) return;
                nav.openTrace({
                  endpoint: tab.endpoint,
                  method: tab.method,
                  route: tab.route,
                  captureId: oppositeRun.capture.id,
                  requestId: oppositeRun.requestId
                });
              }}
              class="h-6 rounded px-2 text-[11px] font-medium transition-colors hover:bg-[var(--accent)]"
              style="color: var(--vein-primary);"
            >
              View {oppositeRun.capture.label}
            </button>
          {/if}
          <button
            type="button"
            onclick={() => {
              if (!comparePair) return;
              nav.openDiff(comparePair.before.id, comparePair.after.id);
            }}
            class="h-6 rounded border px-2 text-[11px] font-medium transition-colors hover:bg-[var(--accent)]"
            style="background-color: var(--background); border-color: var(--border);"
          >
            Full diff
          </button>
        </div>
      </div>
    {/if}
  </div>

  {#if loading && !detail}
    <div class="flex h-full w-full items-center justify-center p-6">
      <div
        class="rounded-xl border px-4 py-3 text-xs"
        style="background-color: var(--card); border-color: var(--border); color: var(--muted-foreground);"
      >
        Loading trace {tab.endpoint}...
      </div>
    </div>
  {:else if loadError}
    <div class="flex h-full w-full items-center justify-center p-6">
      <div
        class="w-full max-w-md rounded-xl border p-5"
        style="background-color: var(--card); border-color: var(--border);"
      >
        <div class="mb-2 flex items-center gap-2">
          <ShieldAlert class="h-4 w-4" style="color: var(--vein-critical);" />
          <h2 class="text-sm font-semibold">Failed to Load Trace</h2>
        </div>
        <p class="mb-4 text-xs" style="color: var(--muted-foreground);">{loadError}</p>
        <button
          type="button"
          onclick={() => void loadTrace(tab)}
          class="inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-xs font-medium text-white"
          style="background-color: var(--vein-primary);"
        >
          <RefreshCw class="h-3.5 w-3.5" />
          <span>Retry</span>
        </button>
      </div>
    </div>
  {:else if !detail}
    <div class="flex h-full w-full items-center justify-center p-6">
      <div
        class="max-w-md rounded-xl border p-5 text-center text-xs"
        style="background-color: var(--card); border-color: var(--border);"
      >
        <p class="font-medium">No requests for {tab.endpoint} in this scope yet.</p>
      </div>
    </div>
  {:else}
    <FlowCanvas
      bind:nodes={flowNodes}
      bind:edges={flowEdges}
      {layoutVersion}
      fitPadding={{ top: '130px', bottom: '100px', x: '14%' }}
      inspectorOpen={selectedId !== null}
      onNodeClick={selectNode}
      onPaneClick={clearSelection}
      onNodeDragStop={(nodeId, position) => {
        userDraggedIds.add(nodeId);
        savedPositions[nodeId] = { x: Math.round(position.x), y: Math.round(position.y) };
      }}
      onToggleExpand={toggleTableExpand}
      onApiReady={(api) => {
        canvasApi = api;
      }}
    >
      {#snippet dockExtra()}
        <button
          type="button"
          aria-pressed={stepPlayActive}
          disabled={!detail || detail.queries.length === 0}
          onclick={() => traceWaterfallRef?.toggleStepPlay()}
          class="inline-flex h-8 items-center gap-1.5 rounded-xl px-3 text-[12.5px] font-medium transition-colors hover:bg-[var(--accent)]"
          style:background-color={stepPlayActive ? 'rgba(234, 75, 62, 0.12)' : 'transparent'}
          style:color={stepPlayActive ? '#EA4B3E' : 'var(--foreground)'}
          title="Step Play"
        >
          <Play class="h-4 w-4" />
          <span>Step Play</span>
        </button>
        <button
          type="button"
          aria-pressed={waterfallOpen}
          onclick={() => traceWaterfallRef?.toggleWaterfall()}
          class="inline-flex h-8 items-center gap-1.5 rounded-xl px-3 text-[12.5px] font-medium transition-colors hover:bg-[var(--accent)]"
          style:background-color={waterfallOpen ? 'var(--accent)' : 'transparent'}
          style:color={waterfallOpen ? 'var(--foreground)' : 'var(--muted-foreground)'}
          title="Connection Waterfall"
        >
          <AlignLeft class="h-4 w-4" />
          <span>Waterfall</span>
        </button>
        {#if expandableTableIds.length > 0}
          <button
            type="button"
            data-testid="trace-expand-all-btn"
            aria-pressed={allTablesExpanded}
            onclick={toggleExpandAllTables}
            class="inline-flex h-8 items-center gap-1.5 rounded-xl px-3 text-[12.5px] font-medium transition-colors hover:bg-[var(--accent)]"
            style:background-color={allTablesExpanded ? 'var(--accent)' : 'transparent'}
            style:color={allTablesExpanded ? 'var(--foreground)' : 'var(--muted-foreground)'}
            title={allTablesExpanded ? 'Collapse all SQL pattern details' : 'Expand all SQL pattern details'}
          >
            {#if allTablesExpanded}
              <ChevronsDownUp class="h-4 w-4" />
              <span>Collapse SQL</span>
            {:else}
              <ChevronsUpDown class="h-4 w-4" />
              <span>Expand SQL</span>
            {/if}
          </button>
        {/if}
      {/snippet}
      {#snippet inspector()}
        {#if detail && selectedId && selectedCanvasNode}
          <TraceInspector
            {detail}
            findings={scopedFindings}
            {selectedId}
            selectedNode={selectedCanvasNode}
            {baseGraph}
            onClose={clearSelection}
          />
        {/if}
      {/snippet}
    </FlowCanvas>

    <TraceWaterfall
      bind:this={traceWaterfallRef}
      bind:open={waterfallOpen}
      bind:stepActive={stepPlayActive}
      bind:playing={playPlaying}
      bind:playSpeed
      bind:pulseSeq={playPulseSeq}
      {detail}
      onSelectNode={selectNode}
      onPlayNodeChange={(id, fp, step) => {
        playActiveNodeId = id;
        playActiveFingerprint = fp ?? null;
        playStep = step ?? null;
      }}
    >
      {#snippet telemetry()}
        {#if playStep && detail}
          <TraceReplayBanner
            {detail}
            tick={playStep.tick}
            query={playStep.query}
            repeatIndex={playStep.repeatIndex}
            repeatTotal={playStep.repeatTotal}
            stepIndex={playStep.stepIndex}
            totalSteps={playStep.totalSteps}
            {playHop}
            hasExpandedPattern={hasActiveExpandedPattern}
            findings={scopedFindings}
            feOrigins={traceFeOrigins}
          />
        {/if}
      {/snippet}
    </TraceWaterfall>
  {/if}
</section>
