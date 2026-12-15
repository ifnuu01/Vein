/**
 * H3 contract: App Map (AC#3), X2 highlight, Inspector, 1-Endpoint Trace (AC#4), canvas (AC#6).
 * Seed (before-fix scope): GET /api/products and the XSS route share table `products`;
 * only GET /api/products owns the n-plus-one finding.
 */
import { expect, test, XSS_ROUTE } from './fixtures';
import type { Locator, Page } from '@playwright/test';

const node = (app: Page, id: string): Locator => app.locator(`[data-node-id="${id.replace(/"/g, '\\"')}"]`);

async function openMap(app: Page): Promise<void> {
  await app.getByTestId('scope-picker').click();
  await app.getByRole('menuitem', { name: 'before-fix' }).click();
  await app.getByRole('button', { name: 'App Map' }).click();
  await expect(app.getByTestId('map-view')).toBeVisible();
}

test('map shows endpoints, tables, findings and keeps hostile text inert', async ({ app, dialogs }) => {
  await openMap(app);
  await expect(node(app, 'POST /api/orders')).toBeVisible();
  await expect(node(app, 'table:inventory')).toBeVisible();
  await expect(node(app, 'background')).toBeVisible();
  await expect(node(app, `GET ${XSS_ROUTE}`)).toContainText('<script>');
  expect(dialogs).toEqual([]);
});

test('the map keeps one column per kind: every endpoint left of every table', async ({ app }) => {
  await openMap(app);
  const lefts = async (sel: string) =>
    app.locator(sel).evaluateAll((els) => els.map((e) => e.getBoundingClientRect().left));
  const endpoints = await lefts('[data-node-kind="endpoint"]');
  const tables = await lefts('[data-node-kind="table"]');
  expect(endpoints.length).toBeGreaterThan(1);
  expect(new Set(endpoints.map(Math.round)).size).toBe(1);
  expect(Math.max(...endpoints)).toBeLessThan(Math.min(...tables));
});

test('clicking an endpoint highlights only its own chain (X2) and opens the inspector', async ({ app }) => {
  await openMap(app);
  await node(app, `GET ${XSS_ROUTE}`).click();
  await expect(node(app, 'table:products')).toHaveAttribute('data-dimmed', 'false');
  await expect(node(app, 'GET /api/products')).toHaveAttribute('data-dimmed', 'true');
  await expect(app.getByTestId('inspector')).toBeVisible();

  await app.getByTestId('canvas-pane').click({ position: { x: 5, y: 5 } });
  await expect(app.getByTestId('inspector')).toBeHidden();
  await expect(node(app, 'GET /api/products')).toHaveAttribute('data-dimmed', 'false');
});

test('trace: run switcher, inspector tabs, redaction and ambiguous candidates (AC#4, K4)', async ({ app }) => {
  await openMap(app);
  await node(app, 'GET /api/invoices').click();
  await app.getByTestId('inspector').getByRole('button', { name: 'Open trace' }).click();
  const trace = app.getByTestId('trace-view');
  await expect(trace).toBeVisible();
  await expect(trace.getByTestId('run-switcher')).toContainText('Run #');

  const inspector = app.getByTestId('inspector');
  await node(app, 'trace:table:invoices').click();
  await inspector.getByRole('tab', { name: 'SQL' }).click();
  await expect(inspector).toContainText('ambiguous · 2 candidates');
  await expect(inspector).toContainText('/api/me');
  await expect(inspector).toContainText('[REDACTED]');
  await expect(inspector).not.toContainText('%');

  await inspector.getByRole('tab', { name: 'Headers' }).click();
  await expect(inspector).toContainText('authorization');
  await expect(inspector).not.toContainText('secret-token-123');

  await expect(trace.getByRole('button', { name: 'Full diff' })).toBeVisible();
});

test('wheel over the inspector does not zoom the canvas (overlay isolation)', async ({ app }) => {
  await openMap(app);
  await node(app, 'POST /api/orders').click();
  const before = await app.getByTestId('zoom-input').inputValue();
  await app.getByTestId('inspector').hover();
  await app.mouse.wheel(0, 600);
  await expect(app.getByTestId('zoom-input')).toHaveValue(before);
});

test('trace pattern: opt-in Run EXPLAIN renders Seq Scan warning safely without HTML injection', async ({
  app,
  dialogs
}) => {
  await app.route('**/api/explain', async (route) => {
    const body = route.request().postDataJSON() as { sql?: string };
    expect(body.sql?.trim().toUpperCase().startsWith('SELECT')).toBe(true);
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        sql: body.sql ?? '',
        total_cost: 284.5,
        seq_scans: [
          {
            relation: 'products',
            estimated_rows: 1850,
            total_cost: 284.5,
            filter: '<img src=x onerror=alert(1)>'
          }
        ],
        has_seq_scan_warning: true,
        recommendation: 'Consider adding an index on products(id)',
        raw_plan: []
      })
    });
  });

  await openMap(app);
  await node(app, 'GET /api/products').click();
  await app.getByTestId('inspector').getByRole('button', { name: 'Open trace' }).click();
  const trace = app.getByTestId('trace-view');
  await expect(trace).toBeVisible();

  await trace.getByTestId('trace-expand-all-btn').click();
  const patternNode = app.locator('[data-node-kind="pattern"]').first();
  await expect(patternNode).toBeVisible();
  await patternNode.click();

  const inspector = app.getByTestId('inspector');
  const runExplainBtn = inspector.getByTestId('run-explain-btn');
  await expect(runExplainBtn).toBeVisible();
  await runExplainBtn.click();

  const explainResult = inspector.getByTestId('explain-result');
  await expect(explainResult).toBeVisible();
  await expect(explainResult).toContainText('284.50');
  await expect(explainResult).toContainText('missing-index-seq-scan');
  await expect(explainResult).toContainText('Seq Scan on products');
  await expect(explainResult).toContainText('<img src=x onerror=alert(1)>');
  expect(dialogs).toEqual([]);
});
