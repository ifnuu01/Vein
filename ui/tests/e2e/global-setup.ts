import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { createServer, type ViteDevServer } from 'vite';

interface SeedInfo {
  ui_port: number;
  token: string;
  workspace_id: string;
  before: string;
  after: string;
}

/** Prebuilt seed binary (fast) or `cargo run` from the repo root (first run compiles). */
function seedCommand(): { cmd: string; args: string[]; cwd: string } {
  const repo = resolve(import.meta.dirname, '../../..');
  const exe = process.env.VEIN_SEED_BIN ?? resolve(repo, 'target/debug/examples/ui_seed.exe');
  if (existsSync(exe)) return { cmd: exe, args: ['--hold'], cwd: repo };
  return { cmd: 'cargo', args: ['run', '-q', '-p', 'vein-cli', '--example', 'ui_seed', '--', '--hold'], cwd: repo };
}

function startSeed(): Promise<{ child: ChildProcess; info: SeedInfo }> {
  const { cmd, args, cwd } = seedCommand();
  const child = spawn(cmd, args, { cwd, stdio: ['ignore', 'pipe', 'inherit'] });
  return new Promise((ok, fail) => {
    let buf = '';
    const timer = setTimeout(() => fail(new Error('ui_seed did not report within 600 s')), 600_000);
    child.on('exit', (code) => fail(new Error(`ui_seed exited early (${code})`)));
    child.stdout?.on('data', (chunk: Buffer) => {
      buf += chunk.toString('utf8');
      const line = buf.split('\n').find((l) => l.trim().startsWith('{'));
      if (!line) return;
      clearTimeout(timer);
      ok({ child, info: JSON.parse(line) as SeedInfo });
    });
  });
}

export default async function globalSetup(): Promise<() => Promise<void>> {
  const { child, info } = await startSeed();
  const daemon = `http://127.0.0.1:${info.ui_port}`;
  const vite: ViteDevServer = await createServer({
    configFile: resolve(import.meta.dirname, '../../vite.config.ts'),
    root: resolve(import.meta.dirname, '../..'),
    server: { port: 0, strictPort: false, proxy: { '/api': { target: daemon, ws: true } } },
    logLevel: 'warn'
  });
  await vite.listen();
  const url = vite.resolvedUrls?.local[0];
  if (!url) throw new Error('vite did not report a URL');

  process.env.E2E_APP_URL = url.replace(/\/$/, '');
  process.env.E2E_DAEMON_URL = daemon;
  process.env.E2E_TOKEN = info.token;
  process.env.E2E_BEFORE = info.before;
  process.env.E2E_AFTER = info.after;

  return async () => {
    await vite.close();
    child.kill();
  };
}
