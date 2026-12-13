/**
 * H2 contract: Feature Flow tab (AC#2 capture numbers, AC#4, AC#5, edge case 4).
 *
 * Seed flows (shared step rule): `before-fix` has 5 steps, step 3 holds two parallel lanes
 * (GET /api/invoices | GET /api/me). Tests that change data create their own flow or capture
 * through the API, so the shared seed stays as other specs expect it.
 */
import { api, expect, seed, test } from './fixtures';
import type { APIRequestContext, Locator, Page } from '@playwright/test';

interface FlowJson {
  id: string;
  title: string;
  capture_id: string | null;
  steps: unknown[];
  layout: unknown;
}

async function openFromMenu(app: Page, title: string): Promise<Locator> {
  await app.getByTestId('flow-menu-button').click();
  await app.getByRole('menuitem', { name: title, exact: true }).click();
  const view = app.getByTestId('flow-view');
  await expect(view).toBeVisible();
  return view;
}

/** A private copy of the seeded before-fix flow, so edits do not leak into other tests. */
async function copyOfBeforeFlow(request: APIRequestContext, id: string, title: string): Promise<void> {
  const source = await api<FlowJson>(request, 'GET', `/api/flows/flow_${seed.before()}`);
  await api(request, 'PUT', `/api/flows/${id}`, {
    title,
    capture_id: seed.before(),
    steps: source.steps,
    layout: null
  });
}

async function reloadAndReopen(app: Page, title: string): Promise<Locator> {
  await app.reload();
  return openFromMenu(app, title);
}

const left = async (l: Locator): Promise<number> => (await l.boundingBox())?.x ?? NaN;

test('a saved flow opens from + with read-only step labels, parallel lanes and FE Origins enabled', async ({
  app
}) => {
  const view = await openFromMenu(app, 'before-fix');
  await expect(view).toHaveAttribute('data-flow-id', `flow_${seed.before()}`);
  const steps = view.getByTestId('flow-step');
  await expect(steps).toHaveCount(5);
  await expect(steps.nth(2).getByTestId('flow-lane')).toHaveCount(2);
  await expect(steps.first().getByTestId('step-label')).toHaveText(/Step 1 · GET \/api\/products/);
  await steps.first().getByTestId('step-label').dblclick();
  await expect(steps.first().getByRole('textbox')).toHaveCount(0);
  const origins = view.getByRole('button', { name: 'FE Origins' });
  await expect(origins).toBeEnabled();
  await expect(origins).toHaveAttribute('title', /Tampilkan asal interaksi FE \(Vein Bridge\)/);
});

test('toggling FE Origins fetches /api/fe-origins, renders upstream node without XSS and inspects details', async ({
  app,
  request,
  dialogs
}) => {
  const reqDetail = await api<{ request: { traceparent: string | null; start_ts_ms: number } }>(
    request,
    'GET',
    '/api/requests/b_products'
  );
  const traceId =
    reqDetail.request.traceparent?.split('-')[1] ?? '00000000000000000000000000000002';

  const originPayload = {
    id: 'fe_e2e_1',
    trace_id: traceId,
    capture_id: seed.before(),
    page: '/products',
    action: 'click',
    element: 'btn <script>alert(1)</script>',
    component: 'ProductList',
    call_site: 'src/ProductList.tsx:12',
    dom_effect: 'rendered 6 rows',
    ts_ms: reqDetail.request.start_ts_ms
  };

  const auth = { Authorization: `Bearer ${seed.token()}` };
  let bridgeRes = await request.post(`${seed.daemonUrl()}/api/bridge/events`, {
    headers: auth,
    data: originPayload
  });
  if (bridgeRes.status() === 400 || bridgeRes.status() === 422) {
    bridgeRes = await request.post(`${seed.daemonUrl()}/api/bridge/events`, {
      headers: auth,
      data: { events: [originPayload] }
    });
  }
  expect(bridgeRes.ok()).toBe(true);

  const view = await openFromMenu(app, 'before-fix');
  const originsBtn = view.getByRole('button', { name: 'FE Origins' });
  await originsBtn.click();
  await expect(originsBtn).toHaveAttribute('aria-pressed', 'true');

  const feNode = view.getByTestId('flow-fe-origin').first();
  await expect(feNode).toBeVisible();
  await expect(feNode).toContainText('/products');
  await expect(feNode).toContainText('click');
  await expect(feNode).toContainText('<script>alert(1)</script>');
  await expect(feNode.locator('script')).toHaveCount(0);

  await feNode.click();
  const inspector = view.getByTestId('flow-inspector-fe-origin');
  await expect(inspector).toBeVisible();
  await expect(inspector).toContainText('ProductList');
  await expect(inspector).toContainText(traceId);

  await originsBtn.click();
  await expect(originsBtn).toHaveAttribute('aria-pressed', 'false');
  await expect(view.getByTestId('flow-fe-origin')).toHaveCount(0);
  expect(dialogs).toEqual([]);
});

test('renaming the flow, a canvas text and a dragged step survive a reload (AC#4, AC#5)', async ({
  app,
  request,
  dialogs
}) => {
  await copyOfBeforeFlow(request, 'e2e-flow-layout', 'e2e layout');
  let view = await openFromMenu(app, 'e2e layout');

  await view.getByTestId('flow-title').dblclick();
  const titleBox = view.getByRole('textbox', { name: 'Judul flow' });
  await titleBox.fill('Checkout "kutip" <b>x</b>');
  await titleBox.press('Enter');
  await expect(app.getByTestId('flow-tab').filter({ hasText: 'Checkout "kutip" <b>x</b>' })).toBeVisible();

  await view.getByRole('button', { name: 'Add Text', exact: true }).click();
  const pane = view.getByTestId('flow-canvas');
  await pane.click({ position: { x: 120, y: 420 } });
  await app.keyboard.type('Catatan <i>miring</i>');
  await pane.click({ position: { x: 600, y: 600 } });
  await expect(view.getByTestId('canvas-text').filter({ hasText: 'Catatan <i>miring</i>' })).toBeVisible();

  const first = view.getByTestId('flow-step').first();
  const second = view.getByTestId('flow-step').nth(1);
  const gapBefore = (await left(second)) - (await left(first));
  const box = await first.boundingBox();
  if (!box) throw new Error('first step has no box');
  await app.mouse.move(box.x + 20, box.y + 10);
  await app.mouse.down();
  await app.mouse.move(box.x - 100, box.y + 10, { steps: 8 });
  await app.mouse.up();
  const gapDragged = (await left(second)) - (await left(first));
  expect(gapDragged - gapBefore).toBeGreaterThan(60);

  view = await reloadAndReopen(app, 'Checkout "kutip" <b>x</b>');
  await expect(view.getByTestId('canvas-text').filter({ hasText: 'Catatan <i>miring</i>' })).toBeVisible();
  await expect(view.locator('i')).toHaveCount(0);
  const gapAfter =
    (await left(view.getByTestId('flow-step').nth(1))) - (await left(view.getByTestId('flow-step').first()));
  expect(Math.abs(gapAfter - gapDragged)).toBeLessThan(8);
  expect(dialogs).toEqual([]);
});

test('canvas text: select shows the style toolbar, Delete removes it, empty text is dropped (AC#5)', async ({
  app,
  request
}) => {
  await copyOfBeforeFlow(request, 'e2e-flow-text', 'e2e text');
  const view = await openFromMenu(app, 'e2e text');
  const pane = view.getByTestId('flow-canvas');
  const before = await view.getByTestId('canvas-text').count();

  await view.getByRole('button', { name: 'Add Text', exact: true }).click();
  await pane.click({ position: { x: 140, y: 460 } });
  await pane.click({ position: { x: 600, y: 600 } });
  await expect(view.getByTestId('canvas-text')).toHaveCount(before);

  await view.getByRole('button', { name: 'Add Text', exact: true }).click();
  await pane.click({ position: { x: 140, y: 460 } });
  await app.keyboard.type('Hapus aku');
  await pane.click({ position: { x: 600, y: 600 } });
  const text = view.getByTestId('canvas-text').filter({ hasText: 'Hapus aku' });
  await text.click();
  const toolbar = view.getByTestId('text-style-toolbar');
  await expect(toolbar).toBeVisible();
  await toolbar.getByRole('button', { name: 'Bold' }).click();
  await expect(text).toHaveCSS('font-weight', '700');
  await app.keyboard.press('Delete');
  await expect(text).toHaveCount(0);
});

test('column headers are canvas texts that can be edited (AC#5)', async ({ app, request }) => {
  await copyOfBeforeFlow(request, 'e2e-flow-header', 'e2e header');
  const view = await openFromMenu(app, 'e2e header');
  const header = view.getByTestId('canvas-text').filter({ hasText: 'Flow Steps' });
  await header.dblclick();
  await app.keyboard.press('Control+A');
  await app.keyboard.type('Langkah Checkout');
  await view.getByTestId('flow-canvas').click({ position: { x: 600, y: 600 } });
  const reopened = await reloadAndReopen(app, 'e2e header');
  await expect(reopened.getByTestId('canvas-text').filter({ hasText: 'Langkah Checkout' })).toBeVisible();
});

test('Tidy can be undone (AC#5)', async ({ app, request }) => {
  await copyOfBeforeFlow(request, 'e2e-flow-tidy', 'e2e tidy');
  const view = await openFromMenu(app, 'e2e tidy');
  const first = view.getByTestId('flow-step').first();
  const box = await first.boundingBox();
  if (!box) throw new Error('first step has no box');
  await app.mouse.move(box.x + 20, box.y + 10);
  await app.mouse.down();
  await app.mouse.move(box.x + 20, box.y + 210, { steps: 8 });
  await app.mouse.up();
  const moved = (await first.boundingBox())?.y ?? NaN;
  await view.getByRole('button', { name: 'Tidy', exact: true }).click();
  await expect.poll(async () => (await first.boundingBox())?.y).not.toBe(moved);
  await view.getByRole('button', { name: 'Undo', exact: true }).click();
  await expect.poll(async () => Math.round((await first.boundingBox())?.y ?? NaN)).toBe(Math.round(moved));
});

test('Collapse clean hides steps without findings and keeps the layout', async ({ app }) => {
  const view = await openFromMenu(app, 'before-fix');
  const steps = view.getByTestId('flow-step');
  await expect(steps).toHaveCount(5);
  await view.getByRole('button', { name: 'Collapse clean' }).click();
  // before-fix: products (n+1), orders (mass-write) and reports/export (slow-db) have findings.
  await expect(steps).toHaveCount(3);
  await view.getByRole('button', { name: 'Collapse clean' }).click();
  await expect(steps).toHaveCount(5);
});

test('a manual flow without a capture: pick routes, add and remove steps, survives reload (AC#4)', async ({
  app
}) => {
  await app.getByTestId('flow-menu-button').click();
  await app.getByRole('menuitem', { name: 'Flow manual baru' }).click();
  const view = app.getByTestId('flow-view');
  await view.getByTestId('flow-title').dblclick();
  await view.getByRole('textbox', { name: 'Judul flow' }).fill('e2e manual');
  await view.getByRole('textbox', { name: 'Judul flow' }).press('Enter');

  for (const endpoint of ['POST /api/orders', 'GET /api/products']) {
    await view.getByRole('button', { name: 'Tambah langkah' }).click();
    await app.getByRole('option', { name: endpoint }).click();
  }
  await expect(view.getByTestId('flow-step')).toHaveCount(2);
  await view.getByTestId('flow-step').first().getByRole('button', { name: 'Hapus langkah' }).click();
  await expect(view.getByTestId('flow-step')).toHaveCount(1);

  const reopened = await reloadAndReopen(app, 'e2e manual');
  await expect(reopened.getByTestId('flow-step')).toHaveCount(1);
  await expect(reopened.getByTestId('step-label')).toHaveText(/Step 1 · GET \/api\/products/);
});

test('a flow whose capture was deleted says the capture data expired (AC#4)', async ({ app, request }) => {
  const started = await api<{ capture: { id: string } }>(request, 'POST', '/api/captures/start', {
    label: 'e2e-expire'
  });
  const capId = started.capture.id;
  await api(request, 'POST', '/api/captures/stop', { create_flow: false });
  await api(request, 'PUT', '/api/flows/e2e-flow-expired', {
    title: 'e2e expired',
    capture_id: capId,
    steps: [{ order: 1, method: 'GET', normalized_route: '/api/products', hit_count: 1 }],
    layout: null
  });
  await api(request, 'DELETE', `/api/captures/${capId}`);
  const view = await openFromMenu(app, 'e2e expired');
  await expect(view).toContainText('data capture sudah kedaluwarsa');
});

test('capture cards show request and finding counts from the API (AC#2)', async ({ app }) => {
  await app.getByRole('button', { name: /Captures & Diff/ }).click();
  const card = app.getByTestId('capture-item').filter({ hasText: 'before-fix' });
  await expect(card).toContainText('6 reqs');
  await expect(card).toContainText('3 findings');
});

test('Feature Flow populates Database Activity and Findings columns per step (V2)', async ({
  app
}) => {
  const view = await openFromMenu(app, 'before-fix');
  const dbNodes = view.getByTestId('flow-db-node');
  const findingNodes = view.getByTestId('flow-finding-node');

  await expect(dbNodes).toHaveCount(5);
  await expect(findingNodes).toHaveCount(3);
  await expect(dbNodes.nth(0)).toContainText('products');
  await expect(dbNodes.nth(0)).toContainText('6 SQL');
  await expect(dbNodes.nth(1)).toContainText('inventory');
  await expect(dbNodes.nth(2)).toContainText('invoices');
  await expect(dbNodes.nth(3)).toContainText('orders');

  await expect(findingNodes.nth(0)).toContainText('n-plus-one');
  await expect(findingNodes.nth(1)).toContainText('mass-write');
  await expect(findingNodes.nth(2)).toContainText('slow-db');

  await view.getByRole('button', { name: 'Collapse clean' }).click();
  await expect(dbNodes).toHaveCount(3);
  await expect(findingNodes).toHaveCount(3);
  await view.getByRole('button', { name: 'Collapse clean' }).click();
  await expect(dbNodes).toHaveCount(5);

  await app.getByTestId('flow-menu-button').click();
  await app.getByRole('menuitem', { name: 'Flow manual baru' }).click();
  await expect(view).toContainText('Manual flow');
  await expect(view.getByTestId('flow-db-node')).toHaveCount(0);
  await expect(view.getByTestId('flow-finding-node')).toHaveCount(0);
});
