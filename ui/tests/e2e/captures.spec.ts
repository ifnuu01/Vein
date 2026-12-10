/**
 * H4 contract: Captures & Diff (AC#5). Seed compare before-fix -> after-fix:
 * Resolved 2 findings / 2 routes, Regressions 1 / 1, Not tested 1 / 1, Open 0.
 * GET /api/reports/export is BeforeOnly; DELETE /api/cart is AfterOnly with a new finding.
 * before-fix is pinned. Tests that mutate run last and restore what they change.
 */
import { expect, test } from './fixtures';
import type { Page } from '@playwright/test';

async function openDiff(app: Page): Promise<void> {
  await app.getByRole('button', { name: /Captures & Diff/ }).click();
  await expect(app.getByTestId('captures-view')).toBeVisible();
}

const row = (app: Page, endpoint: string) => app.getByTestId('diff-row').filter({ hasText: endpoint });

test('KPI strip is in finding units with route counts as sub-text', async ({ app }) => {
  await openDiff(app);
  await expect(app.getByTestId('kpi-resolved')).toContainText('2');
  await expect(app.getByTestId('kpi-resolved')).toContainText('2 routes');
  await expect(app.getByTestId('kpi-regressions')).toContainText('1');
  await expect(app.getByTestId('kpi-untested')).toContainText('1');
  await expect(app.getByTestId('kpi-p95')).toContainText('350');
  await expect(app.getByTestId('kpi-p95')).toContainText('9');
});

test('verdicts are honest and Swap recomputes them', async ({ app }) => {
  await openDiff(app);
  await expect(row(app, 'GET /api/reports/export')).toContainText('Not tested in After');
  await expect(row(app, 'DELETE /api/cart')).toContainText('+1 New regression');
  await expect(row(app, 'POST /api/orders')).toContainText('Resolved');
  await app.getByRole('button', { name: 'Swap' }).click();
  await expect(row(app, 'DELETE /api/cart')).toContainText('Not tested in After');
  await expect(row(app, 'GET /api/reports/export')).not.toContainText('Resolved');
});

test('a row expands to list its findings by kind (X4)', async ({ app }) => {
  await openDiff(app);
  await row(app, 'POST /api/orders').click();
  await expect(app.getByTestId('diff-row-detail')).toContainText('mass-write');
});

test('picking the same capture on both sides swaps instead of self-comparing', async ({ app }) => {
  await openDiff(app);
  await app.getByTestId('before-picker').click();
  await app.getByRole('menuitem', { name: 'after-fix' }).click();
  await expect(app.getByTestId('before-picker')).toContainText('after-fix');
  await expect(app.getByTestId('after-picker')).toContainText('before-fix');
});

test('rail shows role badges; deleting a pinned capture says Unpin first', async ({ app }) => {
  await openDiff(app);
  const rail = app.getByTestId('capture-rail');
  await expect(rail.getByTestId('capture-item').filter({ hasText: 'before-fix' })).toContainText('Baseline');
  await expect(rail.getByTestId('capture-item').filter({ hasText: 'after-fix' })).toContainText('Compare');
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
