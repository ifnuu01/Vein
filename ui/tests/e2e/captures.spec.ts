/**
 * Side-by-Side Workflow Compare (Opsi B): compares measurable totals (requests, SQL, ms, findings)
 * and lets the user inspect or trace either side (`Trace Before` vs `Trace After`) independently.
 */
import { expect, test } from './fixtures';
import type { Locator, Page } from '@playwright/test';

async function openDiff(app: Page): Promise<void> {
  await app.getByRole('button', { name: /Captures & Diff/ }).click();
  await expect(app.getByTestId('captures-view')).toBeVisible();
}

const beforeCard = (app: Page, endpoint: string): Locator =>
  app.getByTestId('before-column').locator(`[data-testid="compare-endpoint-card"][data-endpoint="${endpoint}"]`);

const afterCard = (app: Page, endpoint: string): Locator =>
  app.getByTestId('after-column').locator(`[data-testid="compare-endpoint-card"][data-endpoint="${endpoint}"]`);

test('KPI strip reports honest workflow totals in requests, SQL, ms, and findings', async ({ app }) => {
  await openDiff(app);
  await expect(app.getByTestId('kpi-requests')).toBeVisible();
  await expect(app.getByTestId('kpi-sql')).toBeVisible();
  await expect(app.getByTestId('kpi-db-ms')).toContainText('350');
  await expect(app.getByTestId('kpi-db-ms')).toContainText('9');
  await expect(app.getByTestId('kpi-findings')).toBeVisible();
});

test('side-by-side columns separate pruned vs new endpoints, support Swap, and open Before/After trace', async ({
  app
}) => {
  await openDiff(app);
  await expect(beforeCard(app, 'GET /api/reports/export')).toContainText('Tidak ada di After');
  await expect(afterCard(app, 'DELETE /api/cart')).toContainText('Baru di After');
  await expect(afterCard(app, 'GET /api/products')).toContainText('SQL -5');

  await app.getByRole('button', { name: 'Swap' }).click();
  await expect(afterCard(app, 'GET /api/reports/export')).toContainText('Baru di After');
  await expect(beforeCard(app, 'DELETE /api/cart')).toContainText('Tidak ada di After');

  await beforeCard(app, 'DELETE /api/cart').getByTestId('trace-before-btn').click();
  await expect(app.getByTestId('trace-view')).toBeVisible();
  await expect(app.getByTestId('trace-view')).toContainText('/api/cart');
});

test('clicking a card expands its findings detail', async ({ app }) => {
  await openDiff(app);
  await afterCard(app, 'DELETE /api/cart').getByRole('button').first().click();
  await expect(app.getByTestId('compare-card-detail')).toContainText('mass-write');
});

test('picking the same capture on both sides swaps instead of self-comparing', async ({ app }) => {
  await openDiff(app);
  await app.getByTestId('before-picker').click();
  await app.getByRole('menuitem', { name: 'after-fix' }).click();
  await expect(app.getByTestId('before-picker')).toContainText('after-fix');
  await expect(app.getByTestId('after-picker')).toContainText('before-fix');
});

test('rail shows Before/After role badges; deleting a pinned capture says Unpin first', async ({ app }) => {
  await openDiff(app);
  const rail = app.getByTestId('capture-rail');
  await expect(rail.getByTestId('capture-item').filter({ hasText: 'before-fix' })).toContainText('Before');
  await expect(rail.getByTestId('capture-item').filter({ hasText: 'after-fix' })).toContainText('After');
  const pinned = rail.getByTestId('capture-item').filter({ hasText: 'before-fix' });
  await pinned.getByRole('button', { name: 'Delete' }).click();
  await expect(app.getByText(/Unpin first/i)).toBeVisible();
});

test('rename goes through PATCH and Undo cancels a delete', async ({ app }) => {
  await openDiff(app);
  const rail = app.getByTestId('capture-rail');
  const item = rail.getByTestId('capture-item').filter({ hasText: 'after-fix' });
  await item.getByRole('button', { name: 'Rename' }).click();
  await app.keyboard.press('Control+A');
  await app.keyboard.type('after-fix-2');
  await app.keyboard.press('Enter');
  await expect(rail.getByTestId('capture-item').filter({ hasText: 'after-fix-2' })).toBeVisible();

  const renamed = rail.getByTestId('capture-item').filter({ hasText: 'after-fix-2' });
  await renamed.getByRole('button', { name: 'Rename' }).click();
  await app.keyboard.press('Control+A');
  await app.keyboard.type('after-fix');
  await app.keyboard.press('Enter');

  const again = rail.getByTestId('capture-item').filter({ hasText: 'after-fix' });
  await again.getByRole('button', { name: 'Delete' }).click();
  await app.getByRole('button', { name: 'Undo' }).click();
  await app.waitForTimeout(5_500);
  await app.reload();
  await openDiff(app);
  await expect(app.getByTestId('capture-rail').getByTestId('capture-item')).toHaveCount(2);
});
