import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { FeatureFlow, Finding, WorkspaceMap } from '../../api/types';
import { buildFlowGraph, computeColumnLayout, FLOW_DB_X, FLOW_FINDING_X, FLOW_STEP_X } from './flowGraph';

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
});
