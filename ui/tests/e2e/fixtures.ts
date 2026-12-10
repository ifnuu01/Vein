import { expect, test as base, type APIRequestContext, type Page } from '@playwright/test';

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

/** Daemon API with the seed token, for test set-up the UI is not under test for. */
export async function api<T = unknown>(
  request: APIRequestContext,
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
  path: string,
  data?: unknown
): Promise<T> {
  const res = await request.fetch(`${seed.daemonUrl()}${path}`, {
    method,
    headers: { Authorization: `Bearer ${seed.token()}` },
    data
  });
  if (!res.ok()) throw new Error(`${method} ${path} -> ${res.status()} ${await res.text()}`);
  return (await res.json()) as T;
}

/** Stops whatever capture is running, so one failed recording test cannot leak into the next. */
export async function stopActiveCapture(request: APIRequestContext): Promise<void> {
  const status = await api<{ active_capture: { id: string } | null }>(request, 'GET', '/api/status');
  if (status.active_capture) await api(request, 'POST', '/api/captures/stop', { create_flow: true });
}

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
