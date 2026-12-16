import { describe, expect, it } from 'vitest';
import type { FeOrigin, FlowStep } from '../../api/types';
import { focusIdsForPlayTarget, groupStepsByPage, initialFocusIdsForFlow, rowNodeIdsForStep } from './flowCamera';
import { buildFlowGraph } from './flowGraph';
import type { FlowActivePlayTarget } from './flowReplay';

function makeSteps(count: number): FlowStep[] {
  return Array.from({ length: count }, (_, idx) => ({
    order: idx + 1,
    method: 'GET',
    normalized_route: `/api/item/${idx + 1}`,
    hit_count: 1,
    start_ts_ms: 1000 + idx * 1500,
    end_ts_ms: 1100 + idx * 1500,
    lanes: [
      {
        method: 'GET',
        normalized_route: `/api/item/${idx + 1}`,
        endpoint: `GET /api/item/${idx + 1}`,
        hit_count: 1,
        request_ids: [`req_${idx + 1}`]
      }
    ]
  }));
}

describe('flowCamera helpers', () => {
  it('returns undefined initialFocusIds for short flows (<= 5 steps) and first 3 steps for long flows', () => {
    const shortSteps = makeSteps(5);
    const shortGraph = buildFlowGraph({
      steps: shortSteps,
      findings: [],
      captureMap: null,
      layoutNodes: {},
      collapseClean: false,
      selectedNodeId: null,
      playStepKey: null,
      isManual: false,
      interactive: true
    });
    expect(initialFocusIdsForFlow(shortSteps, shortGraph.nodes)).toBeUndefined();

    const longSteps = makeSteps(12);
    const origins: FeOrigin[] = [
      {
        id: 'fe1',
        trace_id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        capture_id: 'c1',
        page: '/',
        action: 'click',
        element: 'button Load',
        component: 'Catalog',
        call_site: null,
        dom_effect: null,
        ts_ms: 1000
      }
    ];
    const traceIds = new Map<string, string | null>([['req_1', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa']]);
    const longGraph = buildFlowGraph({
      steps: longSteps,
      findings: [],
      captureMap: null,
      layoutNodes: {},
      collapseClean: false,
      selectedNodeId: null,
      playStepKey: null,
      isManual: false,
      interactive: true,
      feOrigins: origins,
      requestTraceIds: traceIds
    });

    const row1 = rowNodeIdsForStep('step-1', longGraph.nodes);
    expect(row1).toEqual(['fe-origin:fe1', 'step-1']);

    const initIds = initialFocusIdsForFlow(longSteps, longGraph.nodes);
    expect(initIds).toEqual(['fe-origin:fe1', 'step-1', 'step-2', 'step-3']);
  });

  it('groups consecutive steps by originating FE page', () => {
    const steps = makeSteps(4);
    const origins: FeOrigin[] = [
      {
        id: 'f1',
        trace_id: '11111111111111111111111111111111',
        capture_id: 'c1',
        page: '/',
        action: 'click',
        element: 'btn',
        component: null,
        call_site: null,
        dom_effect: null,
        ts_ms: 1000
      },
      {
        id: 'f2',
        trace_id: '22222222222222222222222222222222',
        capture_id: 'c1',
        page: '/cart',
        action: 'click',
        element: 'btn2',
        component: null,
        call_site: null,
        dom_effect: null,
        ts_ms: 2500
      },
      {
        id: 'f3',
        trace_id: '33333333333333333333333333333333',
        capture_id: 'c1',
        page: '/cart',
        action: 'submit',
        element: 'form',
        component: null,
        call_site: null,
        dom_effect: null,
        ts_ms: 4000
      },
      {
        id: 'f4',
        trace_id: '44444444444444444444444444444444',
        capture_id: 'c1',
        page: '/admin',
        action: 'click',
        element: 'btn3',
        component: null,
        call_site: null,
        dom_effect: null,
        ts_ms: 5500
      }
    ];
    const traceIds = new Map<string, string | null>([
      ['req_1', '11111111111111111111111111111111'],
      ['req_2', '22222222222222222222222222222222'],
      ['req_3', '33333333333333333333333333333333'],
      ['req_4', '44444444444444444444444444444444']
    ]);

    const groups = groupStepsByPage(steps, origins, traceIds);
    expect(groups.map((g) => ({ page: g.page, orders: g.steps.map((s) => s.order) }))).toEqual([
      { page: '/', orders: [1] },
      { page: '/cart', orders: [2, 3] },
      { page: '/admin', orders: [4] }
    ]);
  });

  it('focusIdsForPlayTarget narrows multi-lane expanded rows to the active lane only', () => {
    const nodes = [
      { id: 'step-1', type: 'flowStep', position: { x: 60, y: 100 }, data: { kind: 'endpoint' } },
      { id: 'step-1:lane:0', type: 'veinNode', position: { x: 500, y: 100 }, data: { kind: 'endpoint' } },
      { id: 'step-1:lane:0:resp', type: 'veinNode', position: { x: 900, y: 100 }, data: { kind: 'response' } },
      { id: 'step-1:lane:1', type: 'veinNode', position: { x: 500, y: 240 }, data: { kind: 'endpoint' } },
      { id: 'step-1:lane:1:table:reviews', type: 'veinNode', position: { x: 900, y: 240 }, data: { kind: 'table' } },
      { id: 'step-1:lane:1:resp', type: 'veinNode', position: { x: 1220, y: 240 }, data: { kind: 'response' } }
    ] as unknown as Parameters<typeof focusIdsForPlayTarget>[2];

    const target: FlowActivePlayTarget = {
      stepKey: 'step-1',
      lanePrefix: 'step-1:lane:1',
      requestId: 'req_2',
      endpoint: 'GET /api/products',
      table: 'reviews',
      fingerprint: 'fp_rev',
      queryId: 'q1',
      tx: 'I',
      durationMs: 12,
      repeatIndex: 1,
      repeatTotal: 6,
      queryIndexInStep: 2,
      queryCountInStep: 7,
      isFirstInStep: false,
      isLastInLane: false,
      isLastInStep: false
    };

    expect(focusIdsForPlayTarget('step-1', target, nodes)).toEqual([
      'step-1:lane:1',
      'step-1:lane:1:table:reviews',
      'step-1:lane:1:resp'
    ]);
    expect(focusIdsForPlayTarget('step-1', null, nodes)).toEqual([
      'step-1',
      'step-1:lane:0',
      'step-1:lane:0:resp',
      'step-1:lane:1',
      'step-1:lane:1:table:reviews',
      'step-1:lane:1:resp'
    ]);
  });
});
