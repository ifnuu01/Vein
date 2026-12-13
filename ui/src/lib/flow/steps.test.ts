import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { FlowStep } from '../api/types';
import { STEP_GAP_MS, groupSteps, isNoiseRoute, stepLanes, type StepItem } from './steps';

interface VectorCase {
  name: string;
  requests: StepItem[];
  expect: string[][];
}

const vectors = JSON.parse(
  readFileSync(fileURLToPath(new URL('../../../tests/fixtures/flow-step-vectors.json', import.meta.url)), 'utf8')
) as { gap_ms: number; cases: VectorCase[] };

describe('shared step rule (same vectors as the daemon)', () => {
  it('uses the same gap as the daemon', () => {
    expect(vectors.gap_ms).toBe(STEP_GAP_MS);
    expect(vectors.cases.length).toBeGreaterThanOrEqual(10);
  });

  for (const c of vectors.cases) {
    it(c.name, () => {
      const steps = groupSteps(c.requests);
      expect(steps.map((s) => s.lanes.map((l) => `${l.method} ${l.route} x${l.items.length}`))).toEqual(c.expect);
      expect(steps.map((s) => s.order)).toEqual(steps.map((_, i) => i + 1));
    });
  }
});

describe('stepLanes', () => {
  it('reads a pre-07b-2 step as one lane', () => {
    const old: FlowStep = { order: 1, method: 'POST', normalized_route: '/api/orders', hit_count: 3 };
    expect(stepLanes(old)).toEqual([
      { method: 'POST', normalized_route: '/api/orders', endpoint: 'POST /api/orders', hit_count: 3, request_ids: [] }
    ]);
  });

  it('keeps the lanes of a stored step', () => {
    const lanes = [
      { method: 'GET', normalized_route: '/a', endpoint: 'GET /a', hit_count: 1, request_ids: ['r1'] },
      { method: 'GET', normalized_route: '/b', endpoint: 'GET /b', hit_count: 2, request_ids: ['r2', 'r3'] }
    ];
    expect(stepLanes({ order: 1, method: 'GET', normalized_route: '/a', hit_count: 1, lanes })).toBe(lanes);
  });
});

describe('isNoiseRoute mirrors the daemon list filter', () => {
  it.each([
    '/_next/webpack-hmr',
    '/@vite/client',
    '/__vite_ping',
    '/_next/static/chunks/main.js',
    '/app.JS',
    '/styles.css?v=2',
    '/favicon.ico',
    '/logo.svg'
  ])('%s is noise', (route) => expect(isNoiseRoute(route)).toBe(true));

  it.each(['/api/products', '/api/data.json', '/api/js', '/api/orders/:id'])('%s is not noise', (route) =>
    expect(isNoiseRoute(route)).toBe(false)
  );
});
