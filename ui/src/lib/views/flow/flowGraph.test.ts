import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { FeatureFlow, FeOrigin, Finding, WorkspaceMap } from '../../api/types';
import {
  buildFlowGraph,
  computeColumnLayout,
  FLOW_DB_X,
  FLOW_FE_X,
  FLOW_FINDING_X,
  FLOW_STEP_X,
  matchFeOriginsToSteps
} from './flowGraph';
import { resolveFlowSelection } from './flowTypes';

function live<T>(name: string): T {
  const url = new URL(`../../../../tests/fixtures/live/${name}`, import.meta.url);
  return JSON.parse(readFileSync(fileURLToPath(url), 'utf8')) as T;
}

const mapBefore = live<WorkspaceMap>('map_before.json');
const findingsBefore = live<Finding[]>('findings_before.json');
const flows = live<FeatureFlow[]>('flows.json');
const beforeFlow = flows.find((f) => f.title === 'before-fix');
if (!beforeFlow) throw new Error('before-fix fixture missing');

describe('buildFlowGraph (3-column Feature Flow)', () => {
  it('populates DB Activity and Findings nodes per step from map and findings', () => {
    const g = buildFlowGraph({
      steps: beforeFlow.steps,
      findings: findingsBefore,
      captureMap: mapBefore,
      layoutNodes: {},
      collapseClean: false,
      selectedNodeId: null,
      playStepKey: null,
      isManual: false,
      interactive: true
    });

    const stepNodes = g.nodes.filter((n) => n.type === 'flowStep');
    const dbNodes = g.nodes.filter((n) => n.type === 'flowDb');
    const findingNodes = g.nodes.filter((n) => n.type === 'flowFinding');

    expect(stepNodes).toHaveLength(5);
    expect(dbNodes).toHaveLength(5);
    expect(findingNodes).toHaveLength(3);

    expect(dbNodes[0].id).toBe('step-1:db');
    if (dbNodes[0].type === 'flowDb') {
      expect(dbNodes[0].data.totalSql).toBe(6);
      expect(dbNodes[0].data.tables).toEqual([{ table: 'products', sqlCount: 6, hasAmbiguous: false }]);
    }

    const step3Db = dbNodes.find((n) => n.id === 'step-3:db');
    expect(step3Db).toBeDefined();
    if (step3Db?.type === 'flowDb') {
      expect(step3Db.data.tables).toEqual([{ table: 'invoices', sqlCount: 1, hasAmbiguous: true }]);
    }

    const findingRuleIds = findingNodes.map((n) =>
      n.type === 'flowFinding' ? n.data.findings.map((f) => f.ruleId) : []
    );
    expect(findingRuleIds).toEqual([['n-plus-one'], ['mass-write'], ['slow-db']]);
  });

  it('wires horizontal right->left handles and vertical bottom->top sequence handles', () => {
    const g = buildFlowGraph({
      steps: beforeFlow.steps,
      findings: findingsBefore,
      captureMap: mapBefore,
      layoutNodes: {},
      collapseClean: false,
      selectedNodeId: null,
      playStepKey: null,
      isManual: false,
      interactive: true
    });

    const seqEdges = g.edges.filter((e) => e.id.startsWith('flow-seq:'));
    expect(seqEdges).toHaveLength(4);
    for (const e of seqEdges) {
      expect(e.sourceHandle).toBe('bottom');
      expect(e.targetHandle).toBe('top');
    }

    const dbEdge = g.edges.find((e) => e.id === 'flow-db:step-1->step-1:db');
    expect(dbEdge?.sourceHandle).toBe('right');
    expect(dbEdge?.targetHandle).toBe('left');
    expect(dbEdge?.label).toBe('6 SQL');

    const findingEdge = g.edges.find((e) => e.id === 'flow-finding:step-2:db->step-2:findings');
    expect(findingEdge?.sourceHandle).toBe('right');
    expect(findingEdge?.targetHandle).toBe('left');
    expect(findingEdge?.data?.dashed).toBe(true);
  });

  it('collapseClean hides clean steps and their DB nodes while keeping finding rows', () => {
    const g = buildFlowGraph({
      steps: beforeFlow.steps,
      findings: findingsBefore,
      captureMap: mapBefore,
      layoutNodes: {},
      collapseClean: true,
      selectedNodeId: null,
      playStepKey: null,
      isManual: false,
      interactive: true
    });

    expect(g.nodes.filter((n) => n.type === 'flowStep')).toHaveLength(3);
    expect(g.nodes.filter((n) => n.type === 'flowDb')).toHaveLength(3);
    expect(g.nodes.filter((n) => n.type === 'flowFinding')).toHaveLength(3);
  });

  it('produces no DB nodes when captureMap is null (manual or expired flow)', () => {
    const g = buildFlowGraph({
      steps: beforeFlow.steps,
      findings: [],
      captureMap: null,
      layoutNodes: {},
      collapseClean: false,
      selectedNodeId: null,
      playStepKey: null,
      isManual: true,
      interactive: true
    });

    expect(g.nodes.filter((n) => n.type === 'flowStep')).toHaveLength(5);
    expect(g.nodes.filter((n) => n.type === 'flowDb')).toHaveLength(0);
    expect(g.nodes.filter((n) => n.type === 'flowFinding')).toHaveLength(0);
  });

  it('computes non-overlapping column coordinates aligned with headers', () => {
    const layout = computeColumnLayout(beforeFlow.steps, findingsBefore, mapBefore);
    expect(layout['step-1'].x).toBe(FLOW_STEP_X);
    expect(layout['step-1:db'].x).toBe(FLOW_DB_X);
    expect(layout['step-1:findings'].x).toBe(FLOW_FINDING_X);
    expect(layout['step-2'].y).toBeGreaterThan(layout['step-1'].y);
    expect(layout['step-3'].y).toBeGreaterThan(layout['step-2'].y);
  });

  it('marks playActive and highlights edges across step, DB, and finding nodes for playStepKey', () => {
    const g = buildFlowGraph({
      steps: beforeFlow.steps,
      findings: findingsBefore,
      captureMap: mapBefore,
      layoutNodes: {},
      collapseClean: false,
      selectedNodeId: null,
      playStepKey: 'step-2',
      isManual: false,
      interactive: true
    });

    expect(g.nodes.find((n) => n.id === 'step-2')?.data.playActive).toBe(true);
    expect(g.nodes.find((n) => n.id === 'step-2:db')?.data.playActive).toBe(true);
    expect(g.nodes.find((n) => n.id === 'step-2:findings')?.data.playActive).toBe(true);
    expect(g.nodes.find((n) => n.id === 'step-1')?.data.playActive).toBe(false);

    expect(g.edges.find((e) => e.id === 'flow-db:step-2->step-2:db')?.data?.highlighted).toBe(true);
    expect(g.edges.find((e) => e.id === 'flow-finding:step-2:db->step-2:findings')?.data?.highlighted).toBe(true);
    expect(g.edges.find((e) => e.id === 'flow-finding:step-2:db->step-2:findings')?.label).toBe('1 finding');
    expect(g.edges.find((e) => e.id === 'flow-db:step-1->step-1:db')?.data?.highlighted).toBe(false);
    expect(g.nodes.find((n) => n.id === 'step-1')?.data.dimmed).toBe(true);
    expect(g.nodes.find((n) => n.id === 'step-2')?.data.dimmed).toBe(false);
  });

  it('places fe-origin:<id> upstream at FLOW_FE_X linked to matching Flow Steps and resolves selection', () => {
    const sampleOrigins: FeOrigin[] = [
      {
        id: 'fe_1',
        trace_id: '00000000000000000000000000000002',
        capture_id: beforeFlow.capture_id,
        page: '/products',
        action: 'click',
        element: 'button#load',
        component: 'ProductList',
        call_site: 'src/ProductList.tsx:12',
        dom_effect: 'rendered 6 rows',
        ts_ms: beforeFlow.steps[0].start_ts_ms ?? 0
      }
    ];
    const traceMap = new Map<string, string | null>([
      ['b_products', '00000000000000000000000000000002']
    ]);

    const g = buildFlowGraph({
      steps: beforeFlow.steps,
      findings: findingsBefore,
      captureMap: mapBefore,
      layoutNodes: {},
      collapseClean: false,
      selectedNodeId: 'fe-origin:fe_1',
      playStepKey: null,
      isManual: false,
      interactive: true,
      feOrigins: sampleOrigins,
      requestTraceIds: traceMap
    });

    const feNode = g.nodes.find((n) => n.id === 'fe-origin:fe_1');
    const step1 = g.nodes.find((n) => n.id === 'step-1');
    expect(feNode).toBeDefined();
    expect(feNode?.type).toBe('fe_origin');
    expect(feNode?.position.x).toBe(FLOW_FE_X);
    expect(feNode?.position.y).toBe(step1?.position.y);
    expect(feNode?.data.selected).toBe(true);
    expect(step1?.data.dimmed).toBe(false);
    expect(g.nodes.find((n) => n.id === 'step-2')?.data.dimmed).toBe(true);

    const feEdge = g.edges.find((e) => e.id === 'flow-fe:fe-origin:fe_1->step-1');
    expect(feEdge?.source).toBe('fe-origin:fe_1');
    expect(feEdge?.target).toBe('step-1');
    expect(feEdge?.sourceHandle).toBe('right');
    expect(feEdge?.targetHandle).toBe('left');
    expect(feEdge?.data?.kind).toBe('fe_origin');
    expect(feEdge?.data?.highlighted).toBe(true);

    const matches = matchFeOriginsToSteps(sampleOrigins, beforeFlow.steps, traceMap).byNodeId;
    const sel = resolveFlowSelection('fe-origin:fe_1', beforeFlow.steps, matches);
    expect(sel?.kind).toBe('fe_origin');
    expect(sel?.order).toBe(1);
    expect(sel?.feOrigin?.id).toBe('fe_1');
  });

  it('animates FE Click -> Step -> DB -> Finding sequentially across playHop 0, 1, 2', () => {
    const sampleOrigins: FeOrigin[] = [
      {
        id: 'fe_1',
        trace_id: '00000000000000000000000000000002',
        capture_id: beforeFlow.capture_id,
        page: '/products',
        action: 'click',
        element: 'button#load',
        component: 'ProductList',
        call_site: 'src/ProductList.tsx:12',
        dom_effect: 'rendered 6 rows',
        ts_ms: beforeFlow.steps[0].start_ts_ms ?? 0
      },
      {
        id: 'fe_2',
        trace_id: '00000000000000000000000000000003',
        capture_id: beforeFlow.capture_id,
        page: '/cart',
        action: 'click',
        element: 'button#clear',
        component: 'CartDrawer',
        call_site: 'src/CartDrawer.tsx:8',
        dom_effect: null,
        ts_ms: beforeFlow.steps[1].start_ts_ms ?? 0
      }
    ];
    const traceMap = new Map<string, string | null>([
      ['b_products', '00000000000000000000000000000002'],
      ['b_cart', '00000000000000000000000000000003']
    ]);

    const runHop = (playStepKey: string, playHop: 0 | 1 | 2) =>
      buildFlowGraph({
        steps: beforeFlow.steps,
        findings: findingsBefore,
        captureMap: mapBefore,
        layoutNodes: {},
        collapseClean: false,
        selectedNodeId: null,
        playStepKey,
        playHop,
        playPulseKey: 'p1',
        playDurationMs: 500,
        isPlaying: true,
        isManual: false,
        interactive: true,
        feOrigins: sampleOrigins,
        requestTraceIds: traceMap
      });

    const g0 = runHop('step-1', 0);
    expect(g0.edges.find((e) => e.id === 'flow-fe:fe-origin:fe_1->step-1')?.data?.playFlow).toBe('active');
    expect(g0.edges.find((e) => e.id === 'flow-db:step-1->step-1:db')?.data?.playFlow).toBeUndefined();
    expect(
      g0.edges.find((e) => e.id === 'flow-finding:step-1:db->step-1:findings')?.data?.playFlow
    ).toBeUndefined();

    const g1 = runHop('step-1', 1);
    expect(g1.edges.find((e) => e.id === 'flow-fe:fe-origin:fe_1->step-1')?.data?.playFlow).toBe('done');
    expect(g1.edges.find((e) => e.id === 'flow-db:step-1->step-1:db')?.data?.playFlow).toBe('active');
    expect(
      g1.edges.find((e) => e.id === 'flow-finding:step-1:db->step-1:findings')?.data?.playFlow
    ).toBeUndefined();

    const g2 = runHop('step-1', 2);
    expect(g2.edges.find((e) => e.id === 'flow-fe:fe-origin:fe_1->step-1')?.data?.playFlow).toBe('done');
    expect(g2.edges.find((e) => e.id === 'flow-db:step-1->step-1:db')?.data?.playFlow).toBe('done');
    expect(
      g2.edges.find((e) => e.id === 'flow-finding:step-1:db->step-1:findings')?.data?.playFlow
    ).toBe('active');

    const gStep2 = runHop('step-2', 0);
    expect(gStep2.edges.find((e) => e.id === 'flow-seq:step-1->step-2')?.data?.playFlow).toBe('active');
    expect(gStep2.edges.find((e) => e.id === 'flow-fe:fe-origin:fe_2->step-2')?.data?.playFlow).toBe('active');
  });

  it('deduplicates same-page click+submit FE origins and activates only the matching trace during play', () => {
    const startTs = beforeFlow.steps[0].start_ts_ms ?? 1000;
    const origins: FeOrigin[] = [
      {
        id: 'fe_dup_click',
        trace_id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        capture_id: beforeFlow.capture_id,
        page: '/admin',
        action: 'click',
        element: 'button Create Product',
        component: null,
        call_site: null,
        dom_effect: '+1/-0 nodes',
        ts_ms: startTs - 10
      },
      {
        id: 'fe_dup_submit',
        trace_id: '00000000000000000000000000000002',
        capture_id: beforeFlow.capture_id,
        page: '/admin',
        action: 'submit',
        element: 'form Create Product',
        component: null,
        call_site: null,
        dom_effect: '+1/-0 nodes',
        ts_ms: startTs
      },
      {
        id: 'fe_later_click',
        trace_id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        capture_id: beforeFlow.capture_id,
        page: '/admin',
        action: 'click',
        element: 'button Reload',
        component: null,
        call_site: null,
        dom_effect: null,
        ts_ms: startTs + 500
      }
    ];
    const traceMap = new Map<string, string | null>([
      ['b_products', '00000000000000000000000000000002']
    ]);

    const matched = matchFeOriginsToSteps(origins, beforeFlow.steps, traceMap);
    const step1Origins = matched.byStepOrder.get(1) ?? [];
    expect(step1Origins.map((o) => o.id)).toEqual(['fe_dup_submit', 'fe_later_click']);
    expect(matched.byNodeId.has('fe-origin:fe_dup_click')).toBe(false);

    const g = buildFlowGraph({
      steps: beforeFlow.steps,
      findings: findingsBefore,
      captureMap: mapBefore,
      layoutNodes: {},
      collapseClean: false,
      selectedNodeId: null,
      playStepKey: 'step-1',
      playHop: 0,
      playTarget: {
        stepKey: 'step-1',
        lanePrefix: 'step-1',
        requestId: 'b_products',
        endpoint: 'GET /api/products',
        table: 'products',
        fingerprint: 'fp',
        queryId: 'q1',
        tx: 'I',
        durationMs: 10,
        repeatIndex: 1,
        repeatTotal: 1,
        queryIndexInStep: 1,
        queryCountInStep: 1,
        isFirstInStep: true,
        isLastInLane: true,
        isLastInStep: true
      },
      isPlaying: true,
      isManual: false,
      interactive: true,
      feOrigins: origins,
      requestTraceIds: traceMap
    });

    const activeFeEdge = g.edges.find((e) => e.id === 'flow-fe:fe-origin:fe_dup_submit->step-1');
    const inactiveFeEdge = g.edges.find((e) => e.id === 'flow-fe:fe-origin:fe_later_click->step-1');
    expect(activeFeEdge?.data?.playFlow).toBe('active');
    expect(inactiveFeEdge?.data?.playFlow).toBeUndefined();
    expect(inactiveFeEdge?.data?.dimmed).toBe(true);
  });
});
