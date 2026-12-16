/**
 * C4: the embedded bundle (served by the daemon itself, `rust-embed` of ui/dist) runs under the
 * daemon CSP with zero violations, and traffic text never executes. Run `npm run build` first.
 */
import { expect, seed, test } from './fixtures';

test('embedded UI loads under the daemon CSP with no violations', async ({ page }) => {
  const violations: string[] = [];
  const dialogs: string[] = [];
  page.on('dialog', async (d) => {
    dialogs.push(d.message());
    await d.dismiss();
  });
  page.on('console', (m) => {
    if (/Content Security Policy|Refused to/i.test(m.text())) violations.push(m.text());
  });
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      console.error(`Refused to load (CSP) ${e.violatedDirective} ${e.blockedURI}`);
    });
  });

  const resp = await page.goto(`${seed.daemonUrl()}/?token=${seed.token()}`);
  expect(resp?.headers()['content-security-policy']).toContain("script-src 'self'");
  await expect(page.getByTestId('map-view')).toBeVisible();
  expect(page.url()).not.toContain('token=');
  await page.locator('nav[aria-label="Primary views"]').getByRole('button', { name: /Findings/ }).click();
  await page.getByRole('button', { name: /Captures & Diff/ }).click();
  await page.waitForTimeout(500);

  expect(violations).toEqual([]);
  expect(dialogs).toEqual([]);
});
