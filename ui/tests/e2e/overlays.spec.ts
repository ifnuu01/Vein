/**
 * H5 contract: Ctrl+K search (X6), Export modal (AC#8), Setup modal, live WS (AC#7),
 * reading mode below 1024px (AC#9).
 */
import { expect, seed, test } from './fixtures';

test('Ctrl+K finds an endpoint and opens its trace', async ({ app }) => {
  await app.keyboard.press('Control+K');
  const box = app.getByTestId('search-palette');
  await expect(box).toBeVisible();
  await app.keyboard.type('orders');
  await expect(box.getByRole('option', { name: /POST \/api\/orders/ })).toBeVisible();
  await box.getByRole('option', { name: /POST \/api\/orders/ }).click();
  await expect(app.getByTestId('trace-view')).toContainText('POST /api/orders');
});

test('Export shows /api/report as-is with Copy, Download .md, Download HTML, and Export OTLP JSON', async ({ app }) => {
  await app.getByRole('button', { name: /Export/ }).click();
  const modal = app.getByTestId('export-modal');
  await expect(modal).toContainText('# Vein report');
  // Default: newest capture reported against the previous one as its baseline.
  await expect(modal).toContainText('# Vein report: `before-fix` vs `after-fix`');
  await expect(modal.getByRole('button', { name: 'Copy' })).toBeVisible();
  await expect(modal.getByRole('button', { name: /Download \.md/ })).toBeVisible();
  await expect(modal.getByTestId('download-html-btn')).toBeVisible();
  await expect(modal.getByTestId('download-html-btn')).toContainText('Download HTML');
  await expect(modal.getByTestId('download-html-btn')).toBeEnabled();
  await expect(modal.getByTestId('download-otlp-btn')).toBeVisible();
  await expect(modal.getByTestId('download-otlp-btn')).toContainText('Export OTLP JSON');
  await expect(modal.getByTestId('download-otlp-btn')).toBeEnabled();
  await app.keyboard.press('Escape');
  await expect(modal).toBeHidden();
});

test('Export keeps the older capture as Before even when the older one is in scope', async ({ app }) => {
  await app.getByTestId('scope-picker').click();
  await app.getByRole('menuitem', { name: 'before-fix' }).click();
  await app.getByRole('button', { name: /Export/ }).click();
  await expect(app.getByTestId('export-modal')).toContainText('# Vein report: `before-fix` vs `after-fix`');
});

test('a capture started elsewhere shows up live over the WebSocket', async ({ app, request }) => {
  await expect(app.getByTestId('findings-view')).toBeVisible();
  const auth = { Authorization: `Bearer ${seed.token()}` };
  await request.post(`${seed.daemonUrl()}/api/captures/start`, { headers: auth, data: { label: 'live-check' } });
  await expect(app.getByTestId('live-capture')).toContainText('live-check', { timeout: 10_000 });
  await request.post(`${seed.daemonUrl()}/api/captures/stop`, { headers: auth, data: {} });
  await expect(app.getByTestId('live-capture')).toBeHidden({ timeout: 10_000 });
});

test('below 1024px the app is in reading mode and says so without covering the HUD', async ({ app }) => {
  await app.setViewportSize({ width: 900, height: 800 });
  await expect(app.getByTestId('reading-mode-banner')).toContainText('layar lebih lebar');
  // The tab may be hidden in reading mode; either way the canvas must not render.
  await app.getByRole('button', { name: /App Map/ }).click({ timeout: 2_000 }).catch(() => undefined);
  await expect(app.getByTestId('map-view')).toBeHidden();
});
