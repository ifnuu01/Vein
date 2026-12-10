import { expect, seed, test } from './fixtures';

test('token leaves the address bar and the shell loads (AC#1)', async ({ app }) => {
  await expect(app.getByTestId('findings-view')).toBeVisible();
  expect(app.url()).not.toContain('token=');
});

test('a wrong token shows the 401 gate with a copyable `vein status`', async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(`${seed.appUrl()}/?token=wrong`);
  await expect(page.getByRole('code').filter({ hasText: 'vein status' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Copy' })).toBeVisible();
  await ctx.close();
});
