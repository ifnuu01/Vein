/**
 * H2 contract: Findings inbox (AC#2, K7) + List drawer. Seed: before-fix has 3 findings
 * (mass-write Critical on POST /api/orders, n-plus-one and slow-db Perf); after-fix (newest, the
 * default scope) has 1 (mass-write Critical on DELETE /api/cart).
 */
import { expect, test, XSS_ROUTE } from './fixtures';
import type { Page } from '@playwright/test';

async function openFindings(app: Page): Promise<void> {
  await app.locator('nav[aria-label="Primary views"]').getByRole('button', { name: /Findings/ }).click();
  await expect(app.getByTestId('findings-view')).toBeVisible();
}

async function pickScope(app: Page, label: string): Promise<void> {
  await openFindings(app);
  await app.getByTestId('scope-picker').click();
  await app.getByRole('menuitem', { name: label }).click();
}

test('default scope is the newest capture when opening the Findings inbox', async ({ app }) => {
  await openFindings(app);
  await expect(app.getByTestId('scope-picker')).toContainText('after-fix');
  const groups = app.getByTestId('finding-group');
  await expect(groups).toHaveCount(1);
  await expect(groups.first()).toContainText('DELETE /api/cart');
});

test('groups per METHOD route, Critical first, rows collapsed until clicked', async ({ app }) => {
  await pickScope(app, 'before-fix');
  const groups = app.getByTestId('finding-group');
  await expect(groups).toHaveCount(3);
  await expect(groups.nth(0)).toContainText('POST /api/orders');
  await expect(groups.nth(0)).toContainText('Critical');

  const row = groups.nth(0).getByTestId('finding-row').first();
  await expect(row).toHaveAttribute('aria-expanded', 'false');
  await expect(app.getByText('Recommended fix')).toHaveCount(0);
  await row.click();
  await expect(row).toHaveAttribute('aria-expanded', 'true');
  await expect(app.getByText('Recommended fix')).toBeVisible();
  await expect(app.getByText('UPDATE inventory SET reserved_qty = $1').first()).toBeVisible();
  await row.press('Enter');
  await expect(row).toHaveAttribute('aria-expanded', 'false');
});

test('Copy for AI puts the rule text and evidence on the clipboard', async ({ app, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await pickScope(app, 'before-fix');
  await app.getByTestId('finding-row').first().click();
  await app.getByRole('button', { name: 'Copy for AI' }).click();
  const text = await app.evaluate(() => navigator.clipboard.readText());
  expect(text).toContain('POST /api/orders');
  expect(text).toContain('"missing_where": true');
});

test('Open trace opens one trace tab for the endpoint', async ({ app }) => {
  await pickScope(app, 'before-fix');
  await app.getByTestId('finding-row').first().click();
  await app.getByRole('button', { name: 'Open trace' }).click();
  await expect(app.getByTestId('trace-view')).toContainText('POST /api/orders');
});

test('rolling buffer scope with no findings shows setup steps, not a blank list', async ({ app }) => {
  await pickScope(app, 'Rolling buffer');
  await expect(app.getByTestId('findings-empty')).toContainText('DATABASE_URL');
  await expect(app.getByTestId('finding-group')).toHaveCount(0);
});

test('List drawer: Requests tab lists the scope requests; hostile route text stays text', async ({ app, dialogs }) => {
  await pickScope(app, 'before-fix');
  await app.getByRole('button', { name: /List/ }).click();
  const drawer = app.getByTestId('list-drawer');
  await expect(drawer).toBeVisible();
  await drawer.getByRole('tab', { name: 'Requests' }).click();
  await expect(drawer.getByTestId('request-row')).toHaveCount(6);
  await expect(drawer.getByText(XSS_ROUTE, { exact: false })).toBeVisible();
  expect(dialogs).toEqual([]);
  await app.keyboard.press('Escape');
  await expect(drawer).toBeHidden();
});

test('Audit Pack filter chips show real counts, empty-filter state, and reset button', async ({ app }) => {
  await pickScope(app, 'before-fix');
  const bar = app.getByTestId('pack-filter-bar');
  await expect(bar).toContainText('All (3)');
  await expect(bar).toContainText('Security (');
  await expect(bar).toContainText('Integrity (');
  await expect(bar).toContainText('PG & ORM (');
  await expect(bar).toContainText('Hygiene (');
  await expect(bar).toContainText('AI Agentic (');

  const zeroChip = bar.locator('button', { hasText: '(0)' }).first();
  if ((await zeroChip.count()) > 0) {
    await zeroChip.click();
    await expect(app.getByTestId('findings-filter-empty')).toBeVisible();
    await app.getByTestId('reset-findings-filter').click();
    await expect(app.getByTestId('finding-group')).toHaveCount(3);
  }
});

test('Standard tag badges render as plain text and appear in Copy for AI when present', async ({
  app,
  context,
  dialogs
}) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await app.route('**/api/findings*', async (route) => {
    const res = await route.fetch();
    const json = (await res.json()) as Array<Record<string, unknown>>;
    const enriched = json.map((item) => {
      if (item['rule_id'] === 'mass-write') {
        return { ...item, pack: 'integrity', standards: ['OWASP API3:2023', 'CWE-89', '<img src=x onerror=alert(1)>'] };
      }
      return item;
    });
    await route.fulfill({ response: res, json: enriched });
  });

  await pickScope(app, 'before-fix');
  const bar = app.getByTestId('pack-filter-bar');
  await expect(bar).toContainText('Integrity (1)');
  await expect(bar).toContainText('PG & ORM (2)');

  await app.getByTestId('pack-chip-integrity').click();
  await expect(app.getByTestId('finding-group')).toHaveCount(1);
  await app.getByTestId('finding-row').first().click();

  const badges = app.getByTestId('standard-badges');
  await expect(badges).toContainText('OWASP API3:2023');
  await expect(badges).toContainText('CWE-89');
  await expect(badges).toContainText('<img src=x onerror=alert(1)>');
  expect(dialogs).toEqual([]);

  await app.getByRole('button', { name: 'Copy for AI' }).click();
  const text = await app.evaluate(() => navigator.clipboard.readText());
  expect(text).toContain('- Standards: OWASP API3:2023, CWE-89, <img src=x onerror=alert(1)>');
});
