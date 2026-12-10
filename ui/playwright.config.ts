import { defineConfig } from '@playwright/test';

/**
 * End-to-end runs against a real daemon seeded by `cargo run -p vein-cli --example ui_seed -- --hold`
 * (see tests/e2e/global-setup.ts). The UI is served by Vite with `/api` proxied to that daemon, so
 * each worktree tests its own source. `csp.spec.ts` instead hits the daemon's embedded bundle.
 */
export default defineConfig({
  testDir: 'tests/e2e',
  globalSetup: './tests/e2e/global-setup.ts',
  fullyParallel: false,
  workers: 1,
  timeout: 30_000,
  reporter: [['list']],
  use: {
    channel: 'chrome',
    viewport: { width: 1440, height: 900 },
    trace: 'retain-on-failure'
  }
});
