import { describe, expect, it } from 'vitest';
import type { EnrichedQueryEvent, Finding, FlowStep, IngestMeta, UiRequestDetail } from '../../api/types';
import { buildWaterfall, type PlayableStep } from '../../waterfall/model';
import { buildFlowGraph } from './flowGraph';
import { buildFlowPlayFrames } from './flowReplay';
import { stepPatternNodeId, stepTableNodeId } from './flowTraceExpand';

function makeMeta(table: string | null): IngestMeta {
  return {
    json_key_paths: [],
    field_sizes: [],
    body_bytes: 0,
    scan_truncated: false,
    redaction_report: { hits: [] },
    params_hmac: null,
    sqlcommenter: null,
    sql_facts: table
      ? {
          kind: 'SELECT',
          tables: [table],
          write_tables: [],
          has_where: true,
          has_limit: false,
          has_ctes: false,
          insert_columns: [],
          ddl_kind: null,
          where_columns: []
        }
      : null
  };
}

function makeQuery(params: {
  id: string;
  requestId: string;
  table: string;
  fp: string;
  sql: string;
  start: number;
  dur?: number;
}): EnrichedQueryEvent {
  const dur = params.dur ?? 8;
  return {
    id: params.id,
    capture_id: 'cap-1',
    connection_id: 'conn-1',
    request_id: params.requestId,
    attribution: 'exact',
    sql_normalized: params.sql,
    sql_fingerprint: params.fp,
    param_count: 0,
    param_types: null,
    params_redacted: [],
    command_tag: 'SELECT',
    rows_affected: 1,
    tx_state: 'idle',
    error_message: null,
    parse_failed: false,
    start_ts_ms: params.start,
    end_ts_ms: params.start + dur,
    duration_ms: dur,
    traceparent: null,
    meta: makeMeta(params.table)
  };
}

function makeDetail(requestId: string, method: string, route: string, queries: EnrichedQueryEvent[], start: number, end: number): UiRequestDetail {
  return {
    request: {
      id: requestId,
      capture_id: 'cap-1',
      method,
      path: route,
      normalized_route: route,
      endpoint: `${method} ${route}`,
      query_string: null,
      status: 200,
      start_ts_ms: start,
      end_ts_ms: end,
      duration_ms: end - start,
      request_headers: [],
      response_headers: [],
      request_body: null,
      response_body: null,
      request_meta: makeMeta(null),
      response_meta: makeMeta(null),
      traceparent: null
    },
    queries,
    aggregates: {
      http_total_ms: end - start,
      db_total_ms: queries.reduce((s, q) => s + q.duration_ms, 0),
      query_count: queries.length,
      rows_read: queries.length,
      rows_written: 0,
      final_tx_state: 'idle'
    },
    attribution_mix: { exact: queries.length, likely: 0, ambiguous: 0 },
    twin: null
  };
}

function makeStep2Fixture() {
  const queries: EnrichedQueryEvent[] = [
    makeQuery({
      id: 'q-prod',
      requestId: 'req-p',
      table: 'products',
      fp: 'fp-products',
      sql: 'SELECT id, name FROM products WHERE name ILIKE $1',
      start: 100
    }),
    ...Array.from({ length: 6 }, (_, i) =>
      makeQuery({
        id: `q-rev-${i + 1}`,
        requestId: 'req-p',
        table: 'reviews',
        fp: 'fp-reviews',
        sql: 'SELECT id, author, rating FROM reviews WHERE product_id = $1',
        start: 110 + i * 10
      })
    )
  ];

  const steps: FlowStep[] = [
    {
      order: 2,
      method: 'GET',
      normalized_route: '/api/products',
      hit_count: 1,
      start_ts_ms: 95,
      end_ts_ms: 190,
      lanes: [
        {
          method: 'GET',
          normalized_route: '/api/products',
          endpoint: 'GET /api/products',
          hit_count: 1,
          request_ids: ['req-p']
        }
      ]
    }
  ];

  const playable: PlayableStep[] = [
    {
      key: 'step-2',
      label: 'GET /api/products',
      start: 95,
      end: 190,
      requestIds: ['req-p']
    }
  ];

  const details = new Map<string, UiRequestDetail>([
    ['req-p', makeDetail('req-p', 'GET', '/api/products', queries, 95, 190)]
  ]);

  const findings: Finding[] = [
    {
      id: 'f-n1',
      capture_id: 'cap-1',
      rule_id: 'n-plus-one',
      class: 'performance',
      method: 'GET',
      route: '/api/products',
      sql_fingerprint: 'fp-reviews',
      attribution: 'exact',
      summary: 'N+1 query burst',
      why: 'Repeated query',
      fix_direction: 'Join or batch',
      evidence: {},
      occurrences: 6,
      first_seen_ts_ms: 110,
      last_seen_ts_ms: 168
    }
  ];

  const model = buildWaterfall(queries, { start: 95, end: 190 });
  return { queries, steps, playable, details, findings, model };
}

describe('flowReplay sequential Step Play', () => {
  it('collapsed steps produce 1 frame per step with null targets', () => {
    const { queries, steps, playable, details, findings, model } = makeStep2Fixture();
    const res = buildFlowPlayFrames({
      steps,
      playable,
      model,
      expandedStepKeys: new Set(),
      queries,
      requestDetails: details,
      captureMap: null,
      findings
    });

    expect(res.frames).toHaveLength(1);
    expect(res.targets).toEqual([null]);
    expect(res.frames[0].focusKey).toBe('step-2');
    expect(res.frames[0].tickIds).toHaveLength(7);
  });

  it('expanded Step 2 (products 1x + reviews 6x) produces 7 sequential per-query frames', () => {
    const { queries, steps, playable, details, findings, model } = makeStep2Fixture();
    const res = buildFlowPlayFrames({
      steps,
      playable,
      model,
      expandedStepKeys: new Set(['step-2']),
      queries,
      requestDetails: details,
      captureMap: null,
      findings
    });

    expect(res.frames).toHaveLength(7);
    expect(res.frames[0].tickIds).toEqual(['q-prod']);
    expect(res.targets[0]).toMatchObject({
      stepKey: 'step-2',
      lanePrefix: 'step-2',
      table: 'products',
      fingerprint: 'fp-products',
      repeatIndex: 1,
      repeatTotal: 1,
      isFirstInStep: true,
      isLastInLane: false
    });

    for (let i = 1; i <= 6; i++) {
      expect(res.frames[i].tickIds).toEqual([`q-rev-${i}`]);
      expect(res.targets[i]).toMatchObject({
        stepKey: 'step-2',
        lanePrefix: 'step-2',
        table: 'reviews',
        fingerprint: 'fp-reviews',
        repeatIndex: i,
        repeatTotal: 6,
        isFirstInStep: false,
        isLastInLane: i === 6
      });
    }
  });

  it('lights ONLY products on Frame 0 (dbHop vs patHop) and leaves reviews unlit', () => {
    const { queries, steps, playable, details, findings, model } = makeStep2Fixture();
    const res = buildFlowPlayFrames({
      steps,
      playable,
      model,
      expandedStepKeys: new Set(['step-2']),
      queries,
      requestDetails: details,
      captureMap: null,
      findings
    });

    const expandedSubIds = new Set([
      stepTableNodeId('step-2', 'products'),
      stepTableNodeId('step-2', 'reviews')
    ]);
    const prodPatId = stepPatternNodeId('step-2', 'products', 0);

    // Hop 0: Step -> products is active, pattern_link is still unlit, reviews is completely unlit
    const gHop0 = buildFlowGraph({
      steps,
      findings,
      captureMap: null,
      layoutNodes: {},
      collapseClean: false,
      selectedNodeId: null,
      playStepKey: 'step-2',
      playHop: 0,
      playTarget: res.targets[0],
      isPlaying: true,
      isManual: false,
      interactive: true,
      expandedStepKeys: new Set(['step-2']),
      expandedSubIds,
      requestDetails: details
    });

    expect(gHop0.edges.find((e) => e.id === 'flow-exp:step-2->step-2:table:products')?.data?.playFlow).toBe('active');
    expect(gHop0.edges.find((e) => e.id === 'flow-exp:step-2->step-2:table:reviews')?.data?.playFlow).toBeUndefined();
    expect(gHop0.edges.find((e) => e.id === `flow-exp:step-2:table:products->${prodPatId}`)?.data?.playFlow).toBeUndefined();

    // Hop 1: endpoint_table finishes ('done'), ONLY products pattern_link is 'active'; reviews stays unlit
    const gHop1 = buildFlowGraph({
      steps,
      findings,
      captureMap: null,
      layoutNodes: {},
      collapseClean: false,
      selectedNodeId: null,
      playStepKey: 'step-2',
      playHop: 1,
      playTarget: res.targets[0],
      isPlaying: true,
      isManual: false,
      interactive: true,
      expandedStepKeys: new Set(['step-2']),
      expandedSubIds,
      requestDetails: details
    });

    expect(gHop1.edges.find((e) => e.id === 'flow-exp:step-2->step-2:table:products')?.data?.playFlow).toBe('done');
    expect(gHop1.edges.find((e) => e.id === `flow-exp:step-2:table:products->${prodPatId}`)?.data?.playFlow).toBe('active');
    expect(gHop1.edges.find((e) => e.id === 'flow-exp:step-2->step-2:table:reviews')?.data?.playFlow).toBeUndefined();
  });

  it('lights ONLY reviews with 1/6 badge on Frame 1 and leaves products unlit', () => {
    const { queries, steps, playable, details, findings, model } = makeStep2Fixture();
    const res = buildFlowPlayFrames({
      steps,
      playable,
      model,
      expandedStepKeys: new Set(['step-2']),
      queries,
      requestDetails: details,
      captureMap: null,
      findings
    });

    const gRev1 = buildFlowGraph({
      steps,
      findings,
      captureMap: null,
      layoutNodes: {},
      collapseClean: false,
      selectedNodeId: null,
      playStepKey: 'step-2',
      playHop: 0,
      playTarget: res.targets[1],
      isPlaying: true,
      isManual: false,
      interactive: true,
      expandedStepKeys: new Set(['step-2']),
      expandedSubIds: new Set([stepTableNodeId('step-2', 'reviews')]),
      requestDetails: details
    });

    const revEdge = gRev1.edges.find((e) => e.id === 'flow-exp:step-2->step-2:table:reviews');
    const prodEdge = gRev1.edges.find((e) => e.id === 'flow-exp:step-2->step-2:table:products');
    expect(revEdge?.data?.playFlow).toBe('active');
    expect(revEdge?.data?.playBadge).toBe('1/6');
    expect(prodEdge?.data?.playFlow).toBeUndefined();
  });

  it('multi-lane expanded step lights ONLY the active lane and never both lanes simultaneously', () => {
    const qHome = makeQuery({
      id: 'q-home',
      requestId: 'req-home',
      table: 'settings',
      fp: 'fp-settings',
      sql: 'SELECT key FROM settings',
      start: 50
    });
    const qProd = makeQuery({
      id: 'q-prod',
      requestId: 'req-prod',
      table: 'products',
      fp: 'fp-prod',
      sql: 'SELECT id FROM products',
      start: 70
    });
    const steps: FlowStep[] = [
      {
        order: 1,
        method: 'GET',
        normalized_route: '/',
        hit_count: 1,
        start_ts_ms: 45,
        end_ts_ms: 90,
        lanes: [
          { method: 'GET', normalized_route: '/', endpoint: 'GET /', hit_count: 1, request_ids: ['req-home'] },
          { method: 'GET', normalized_route: '/api/products', endpoint: 'GET /api/products', hit_count: 1, request_ids: ['req-prod'] }
        ]
      }
    ];
    const playable: PlayableStep[] = [
      { key: 'step-1', label: 'GET /', start: 45, end: 90, requestIds: ['req-home', 'req-prod'] }
    ];
    const details = new Map<string, UiRequestDetail>([
      ['req-home', makeDetail('req-home', 'GET', '/', [qHome], 45, 60)],
      ['req-prod', makeDetail('req-prod', 'GET', '/api/products', [qProd], 65, 90)]
    ]);
    const model = buildWaterfall([qHome, qProd], { start: 45, end: 90 });

    const res = buildFlowPlayFrames({
      steps,
      playable,
      model,
      expandedStepKeys: new Set(['step-1']),
      queries: [qHome, qProd],
      requestDetails: details,
      captureMap: null,
      findings: []
    });

    expect(res.frames).toHaveLength(2);
    expect(res.targets[0]?.lanePrefix).toBe('step-1:lane:0');
    expect(res.targets[1]?.lanePrefix).toBe('step-1:lane:1');

    const gLane0 = buildFlowGraph({
      steps,
      findings: [],
      captureMap: null,
      layoutNodes: {},
      collapseClean: false,
      selectedNodeId: null,
      playStepKey: 'step-1',
      playHop: 0,
      playTarget: res.targets[0],
      isPlaying: true,
      isManual: false,
      interactive: true,
      expandedStepKeys: new Set(['step-1']),
      expandedSubIds: new Set(),
      requestDetails: details
    });

    expect(gLane0.edges.find((e) => e.id === 'flow-exp:step-1->step-1:lane:0')?.data?.playFlow).toBe('active');
    expect(gLane0.edges.find((e) => e.id === 'flow-exp:step-1->step-1:lane:1')?.data?.playFlow).toBeUndefined();
    expect(gLane0.edges.find((e) => e.id === 'flow-exp:step-1:lane:0->step-1:lane:0:table:settings')?.data?.playFlow).toBe('active');
    expect(gLane0.edges.find((e) => e.id === 'flow-exp:step-1:lane:1->step-1:lane:1:table:products')?.data?.playFlow).toBeUndefined();

    // Inactive lane nodes & edges are dimmed and have highlighted=false (no false red clutter)
    const lane1Node = gLane0.nodes.find((n) => n.id === 'step-1:lane:1');
    const lane1Edge = gLane0.edges.find((e) => e.id === 'flow-exp:step-1->step-1:lane:1');
    expect(lane1Node?.data.dimmed).toBe(true);
    expect(lane1Edge?.data?.dimmed).toBe(true);
    expect(lane1Edge?.data?.highlighted).toBe(false);
  });

  it('ignores non-matching SQL-specific findings on isLastInLane while firing HTTP-level findings', () => {
    const { queries, steps, playable, details, findings, model } = makeStep2Fixture();
    const extraFindings: Finding[] = [
      ...findings,
      {
        ...findings[0],
        id: 'f-unparam-other',
        rule_id: 'unparameterized-sql',
        sql_fingerprint: 'fp-other-sql',
        summary: 'Literal predicate on another query'
      },
      {
        ...findings[0],
        id: 'f-http-auth',
        rule_id: 'unauthenticated-mutation',
        sql_fingerprint: '',
        summary: 'HTTP-level finding'
      }
    ];
    const res = buildFlowPlayFrames({
      steps,
      playable,
      model,
      expandedStepKeys: new Set(['step-2']),
      queries,
      requestDetails: details,
      captureMap: null,
      findings: extraFindings
    });
    const lastReviewsTarget = res.targets[6];
    expect(lastReviewsTarget?.isLastInLane).toBe(true);

    const gLast = buildFlowGraph({
      steps,
      findings: extraFindings,
      captureMap: null,
      layoutNodes: {},
      collapseClean: false,
      selectedNodeId: null,
      playStepKey: 'step-2',
      playHop: 1,
      playTarget: lastReviewsTarget,
      isPlaying: true,
      isManual: false,
      interactive: true,
      expandedStepKeys: new Set(['step-2']),
      expandedSubIds: new Set(),
      requestDetails: details
    });

    expect(gLast.edges.find((e) => e.id === 'flow-exp:step-2:table:reviews->step-2:finding:f-n1')?.data?.playFlow).toBe('active');
    expect(gLast.edges.find((e) => e.id === 'flow-exp:step-2->step-2:finding:f-unparam-other')?.data?.playFlow).toBeUndefined();
    expect(gLast.edges.find((e) => e.id === 'flow-exp:step-2->step-2:finding:f-http-auth')?.data?.playFlow).toBe('active');
  });
});
