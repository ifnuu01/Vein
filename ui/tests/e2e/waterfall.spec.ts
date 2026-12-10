/**
 * H3 contract: Connection Waterfall (AC#6) and Step Play with smart auto-close (AC#7) on the
 * 1-Endpoint Trace. Seed: before-fix GET /api/products runs an N+1 of six identical SELECTs on
 * connection `c1` (Tx idle). Flow-tab playback is checked after H2 and H3 are merged.
 */
import { expect, test } from './fixtures';
import type { Locator, Page } from '@playwright/test';

async function openProductsTrace(app: Page): Promise<Locator> {
  await app.getByTestId('scope-picker').click();
  await app.getByRole('menuitem', { name: 'before-fix' }).click();
  await app.getByRole('button', { name: 'App Map' }).click();
  await app.locator('[data-node-id="GET /api/products"]').click();
  await app.getByTestId('inspector').getByRole('button', { name: 'Open trace' }).click();
  const trace = app.getByTestId('trace-view');
  await expect(trace).toBeVisible();
  return trace;
}

test('waterfall: one lane per connection, a row of N+1 ticks, Tx marks, click selects the SQL node (AC#6)', async ({
  app
}) => {
  const trace = await openProductsTrace(app);
  await trace.getByRole('button', { name: 'Waterfall', exact: true }).click();
  const dock = app.getByTestId('waterfall-dock');
  await expect(dock).toBeVisible();
  const lanes = dock.getByTestId('waterfall-lane');
  await expect(lanes).toHaveCount(1);
  await expect(lanes.first()).toContainText('PG conn-1 · 6 SQL');
  await expect(lanes.first().getByTestId('waterfall-lane-label')).toHaveAttribute('title', /c1/);
  const ticks = dock.getByTestId('waterfall-tick');
  await expect(ticks).toHaveCount(6);
  for (let i = 0; i < 6; i++) await expect(ticks.nth(i)).toHaveAttribute('data-tx', 'I');
  await expect(ticks.first()).toHaveAttribute('data-repeat', '6');

  await ticks.nth(2).click();
  const inspector = app.getByTestId('inspector');
  await expect(inspector).toBeVisible();
  await expect(inspector).toContainText('products');
});

test('Step Play opened the waterfall, so Stop and Esc close it again (AC#7)', async ({ app }) => {
  const trace = await openProductsTrace(app);
  const dock = app.getByTestId('waterfall-dock');
  await expect(dock).toBeHidden();

  await trace.getByRole('button', { name: 'Step Play', exact: true }).click();
  await expect(dock).toBeVisible();
  const caption = dock.getByTestId('step-caption');
  await expect(caption).toContainText('Step 1/6');
  await dock.getByRole('button', { name: 'Pause' }).click();
  await dock.getByRole('button', { name: 'Next' }).click();
  await expect(caption).toContainText('Step 2/6');
  await dock.getByRole('button', { name: 'Prev' }).click();
  await expect(caption).toContainText('Step 1/6');
  await dock.getByRole('button', { name: '1x' }).click();
  await expect(dock.getByRole('button', { name: '2x' })).toBeVisible();
  await expect(dock.getByTestId('waterfall-tick').first()).toHaveAttribute('data-active', 'true');
  await dock.getByRole('button', { name: 'Stop' }).click();
  await expect(dock).toBeHidden();

  await trace.getByRole('button', { name: 'Step Play', exact: true }).click();
  await expect(dock).toBeVisible();
  await app.keyboard.press('Escape');
  await expect(dock).toBeHidden();
});

test('a waterfall the user opened stays open when Step Play stops (AC#7)', async ({ app }) => {
  const trace = await openProductsTrace(app);
  await trace.getByRole('button', { name: 'Waterfall', exact: true }).click();
  const dock = app.getByTestId('waterfall-dock');
  await expect(dock).toBeVisible();
  await trace.getByRole('button', { name: 'Step Play', exact: true }).click();
  await expect(dock.getByTestId('step-caption')).toContainText('Step 1/6');
  await dock.getByRole('button', { name: 'Stop' }).click();
  await expect(dock).toBeVisible();
  await expect(dock.getByTestId('step-caption')).toHaveCount(0);
  await app.keyboard.press('Escape');
  await expect(dock).toBeVisible();
});

test('playback walks the trace: the active step highlights its node', async ({ app }) => {
  const trace = await openProductsTrace(app);
  await trace.getByRole('button', { name: 'Step Play', exact: true }).click();
  const dock = app.getByTestId('waterfall-dock');
  await dock.getByRole('button', { name: 'Pause' }).click();
  await expect(app.locator('[data-node-id="trace:table:products"]')).toHaveAttribute('data-play-active', 'true');
  await dock.getByRole('button', { name: 'Stop' }).click();
  await expect(app.locator('[data-play-active="true"]')).toHaveCount(0);
});

test('Step Play on a Feature Flow walks its steps and lights the step and its SQL (AC#7, after merge)', async ({
  app
}) => {
  await app.getByTestId('flow-menu-button').click();
  await app.getByRole('menuitem', { name: 'before-fix', exact: true }).click();
  const view = app.getByTestId('flow-view');
  await expect(view.getByTestId('flow-step')).toHaveCount(5);
  const dock = app.getByTestId('waterfall-dock');
  await expect(dock).toBeHidden();

  await view.getByRole('button', { name: 'Step Play', exact: true }).click();
  await expect(dock).toBeVisible();
  await dock.getByRole('button', { name: 'Pause' }).click();
  const caption = dock.getByTestId('step-caption');
  await expect(caption).toContainText('Step 1/5 · GET /api/products');
  await expect(view.getByTestId('flow-step').first()).toHaveAttribute('data-play-active', 'true');
  await expect(dock.locator('[data-testid="waterfall-tick"][data-active="true"]')).toHaveCount(6);

  await dock.getByRole('button', { name: 'Next' }).click();
  await expect(caption).toContainText('Step 2/5');
  await expect(view.getByTestId('flow-step').nth(1)).toHaveAttribute('data-play-active', 'true');
  await expect(view.getByTestId('flow-step').first()).not.toHaveAttribute('data-play-active', 'true');

  await dock.getByRole('button', { name: 'Stop' }).click();
  await expect(dock).toBeHidden();
  await expect(view.locator('[data-play-active="true"]')).toHaveCount(0);
});

test('a manual flow has nothing to play: Step Play is disabled with a reason', async ({ app }) => {
  await app.getByTestId('flow-menu-button').click();
  await app.getByRole('menuitem', { name: 'Flow manual baru' }).click();
  const play = app.getByTestId('flow-view').getByRole('button', { name: 'Step Play', exact: true });
  await expect(play).toBeDisabled();
  await expect(play).toHaveAttribute('title', /Butuh flow hasil rekaman/);
});
