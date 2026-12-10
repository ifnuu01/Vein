import { expect, test as base, type Page } from '@playwright/test';

function env(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`${name} missing: global-setup did not run`);
  return v;
}

export const seed = {
  appUrl: (): string => env('E2E_APP_URL'),
  daemonUrl: (): string => env('E2E_DAEMON_URL'),
  token: (): string => env('E2E_TOKEN'),
  before: (): string => env('E2E_BEFORE'),
  after: (): string => env('E2E_AFTER')
};

/** Route text recorded by the seed to prove traffic is rendered as inert text. */
export const XSS_ROUTE = '/api/search/<script>alert(1)</script>';

/** `app`: a page opened with `?token=` (as `vein` prints it), with dialog/console guards. */
export const test = base.extend<{ app: Page; dialogs: string[] }>({
  // Playwright requires an object pattern for a fixture with no dependencies.
  // eslint-disable-next-line no-empty-pattern
  dialogs: async ({}, use) => {
    await use([]);
  },
  app: async ({ page, dialogs }, use) => {
    page.on('dialog', async (d) => {
      dialogs.push(d.message());
      await d.dismiss();
    });
    await page.goto(`${seed.appUrl()}/?token=${seed.token()}`);
    await use(page);
  }
});

export { expect };
