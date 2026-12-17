#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { ensureBinary } from '../scripts/install.mjs';

async function main() {
  const binPath = await ensureBinary();
  const result = spawnSync(binPath, process.argv.slice(2), {
    stdio: 'inherit'
  });

  if (result.error) {
    process.stderr.write(`[vein-cli] Failed to launch vein binary: ${result.error.message}\n`);
    process.exit(1);
  }

  if (result.signal) {
    process.kill(process.pid, result.signal);
    return;
  }

  process.exit(result.status ?? 0);
}

main().catch((err) => {
  process.stderr.write(`[vein-cli] Error: ${err.message}\n`);
  process.exit(1);
});
