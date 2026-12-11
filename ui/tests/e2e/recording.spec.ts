/**
 * H1 contract: live recording canvas (AC#1, AC#2 tab half, AC#3, edge cases 3 and 4).
 *
 * The seed (`--hold`) records `ui_seed/live.rs` into any capture whose label starts with
 * `e2e-live`, in real time: 1) GET /api/products with an N+1; 2) five different GETs within
 * 100 ms (one step, five lanes); 3) a clean GET /api/health; 4) POST /api/orders mass-write
 * (Critical). A label containing `empty` gets no traffic.
 */
import { api, expect, seed, stopActiveCapture, test } from './fixtures';
import type { Page } from '@playwright/test';

test.afterEach(async ({ request }) => {
  await stopActiveCapture(request);
});

async function startRecording(app: Page, label: string): Promise<void> {
  await app.getByRole('button', { name: 'Capture', exact: true }).click();
  const pop = app.getByTestId('capture-popover');
  await pop.getByRole('textbox', { name: 'Nama capture' }).fill(label);
  await pop.getByRole('button', { name: 'Mulai rekam' }).click();
}

test('Capture -> label -> live tab: steps arrive, settle, and the burst is one step with five lanes', async ({
  app
}) => {
  await startRecording(app, 'e2e-live-1');
  const tab = app.getByTestId('flow-tab').filter({ hasText: 'e2e-live-1' });
  await expect(tab).toHaveAttribute('data-recording', 'true');
  const view = app.getByTestId('recording-view');
  await expect(view).toBeVisible();

  // U9: one stop button; U10: tools that need a finished flow are disabled while recording.
  await expect(app.getByRole('button', { name: /stop/i })).toHaveCount(1);
  await expect(app.getByRole('button', { name: 'Stop & Save' })).toBeVisible();
  for (const name of ['Step Play', 'Compare', 'Add Text', 'Tidy']) {
    await expect(view.getByRole('button', { name, exact: true })).toBeDisabled();
  }

  const steps = view.getByTestId('live-step');
  await expect(steps).toHaveCount(4, { timeout: 20_000 });
  await expect(steps.nth(1).getByTestId('live-lane')).toHaveCount(5);
  await expect(steps.first().getByTestId('step-label')).toHaveText(/Step 1 · GET \/api\/products/);

  // A clean request ends settled with 0 findings, never "Analyzing..." forever (AC#1).
  const health = view.getByTestId('live-lane').filter({ hasText: '/api/health' });
  await expect(health).toHaveAttribute('data-phase', 'settled', { timeout: 15_000 });
  await expect(health).toContainText('0 findings');
  const orders = view.getByTestId('live-lane').filter({ hasText: 'POST /api/orders' });
  await expect(orders).toHaveAttribute('data-severity', 'critical', { timeout: 15_000 });
  await expect(view.getByTestId('live-lane').filter({ hasText: 'GET /api/products' })).toHaveAttribute(
    'data-severity',
    'performance'
  );

  // System step labels are read-only (K5): no editor on double click.
  await steps.first().getByTestId('step-label').dblclick();
  await expect(steps.first().getByRole('textbox')).toHaveCount(0);

  // AC#2: Stop & Save keeps the tab and shows the stored flow.
  await app.getByRole('button', { name: 'Stop & Save' }).click();
  await expect(tab).toHaveAttribute('data-recording', 'false');
  await expect(app.getByTestId('flow-view')).toHaveAttribute('data-flow-id', /^flow_/);
  await expect(app.getByRole('button', { name: 'Stop & Save' })).toHaveCount(0);
});

test('while recording, the HUD Capture button does not start a second capture', async ({ app }) => {
  await startRecording(app, 'e2e-live-2');
  await expect(app.getByTestId('recording-view')).toBeVisible();
  await app.getByRole('button', { name: 'Findings' }).first().click();
  await app.getByRole('button', { name: 'Capture', exact: true }).click();
  const pop = app.getByTestId('capture-popover');
  await expect(pop.getByRole('button', { name: 'Mulai rekam' })).toHaveCount(0);
  await pop.getByRole('button', { name: 'Buka rekaman' }).click();
  await expect(app.getByTestId('recording-view')).toBeVisible();
});

test('an empty recording says no flow was made, and a hostile label stays text (edge cases 3, 4)', async ({
  app,
  dialogs
}) => {
  const label = 'e2e-live-empty <img src=x onerror=alert(1)>';
  await startRecording(app, label);
  await expect(app.getByTestId('flow-tab').filter({ hasText: label })).toBeVisible();
  await app.getByRole('button', { name: 'Stop & Save' }).click();
  const view = app.getByTestId('recording-view');
  await expect(view.getByTestId('recording-empty')).toContainText('tidak ada request');
  await expect(view.getByTestId('flow-view')).toHaveCount(0);
  expect(dialogs).toEqual([]);
});

test('WS disconnect during recording shows sync banner and resyncs missed steps (edge case 2)', async ({
  page,
  request,
  dialogs
}) => {
  page.on('dialog', async (d) => {
    dialogs.push(d.message());
    await d.dismiss();
  });

  let dropped = false;
  let allowReconnect = false;
  let firstWs: { close: () => void } | null = null;
  let gateResync = false;
  let resyncHit = false;
  let releaseResync: () => void = () => {};
  const resyncGate = new Promise<void>((resolve) => {
    releaseResync = resolve;
  });

  await page.route('**/api/requests*', async (route) => {
    if (!gateResync) {
      await route.continue();
      return;
    }
    gateResync = false;
    resyncHit = true;
    await resyncGate;
    await route.continue();
  });

  await page.routeWebSocket(/\/api\/ws$/, (ws) => {
    if (dropped && !allowReconnect) {
      ws.close();
      return;
    }
    if (!firstWs) firstWs = ws;
    const server = ws.connectToServer();
    server.onMessage((msg) => {
      if (!dropped || allowReconnect) ws.send(msg);
    });
    ws.onMessage((msg) => server.send(msg));
  });

  await page.goto(`${seed.appUrl()}/?token=${seed.token()}`);
  await startRecording(page, 'e2e-live-resync');
  const view = page.getByTestId('recording-view');
  await expect(view).toBeVisible();
  const captureId = await view.getAttribute('data-capture-id');
  if (!captureId) throw new Error('recording-view missing data-capture-id');

  const steps = view.getByTestId('live-step');
  await expect(steps).toHaveCount(1, { timeout: 15_000 });
  await expect(steps.first().getByTestId('step-label')).toHaveText(/Step 1 · GET \/api\/products/);

  // Drop the WebSocket while ui_seed/live.rs keeps recording steps 2, 3, and 4 on the daemon.
  dropped = true;
  if (!firstWs) throw new Error('expected active WS before drop');
  (firstWs as { close: () => void }).close();

  await expect
    .poll(
      async () => {
        const res = await api<{ items: { settled: boolean }[] }>(
          request,
          'GET',
          `/api/requests?capture_id=${encodeURIComponent(captureId)}`
        );
        return res.items.length === 8 && res.items.every((item) => item.settled);
      },
      { timeout: 15_000 }
    )
    .toBe(true);

  // Allow reconnect and hold the resync GET /api/requests response long enough to observe the banner.
  gateResync = true;
  allowReconnect = true;

  const banner = view.getByTestId('recording-banner');
  await expect(banner).toContainText('koneksi terputus, menyinkronkan', { timeout: 15_000 });

  await expect.poll(() => resyncHit, { timeout: 10_000 }).toBe(true);
  releaseResync();

  await expect(banner).not.toContainText('koneksi terputus, menyinkronkan', { timeout: 10_000 });
  await expect(steps).toHaveCount(4, { timeout: 10_000 });
  await expect(steps.nth(1).getByTestId('live-lane')).toHaveCount(5);

  const health = view.getByTestId('live-lane').filter({ hasText: '/api/health' });
  await expect(health).toHaveAttribute('data-phase', 'settled');
  await expect(health).toContainText('0 findings');
  await expect(view.getByTestId('live-lane').filter({ hasText: 'POST /api/orders' })).toHaveAttribute(
    'data-severity',
    'critical'
  );

  await page.getByRole('button', { name: 'Stop & Save' }).click();
  await expect(page.getByTestId('flow-view')).toHaveAttribute('data-flow-id', /^flow_/);
  expect(dialogs).toEqual([]);
});
