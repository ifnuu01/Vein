import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  buildReleaseUrls,
  computeSha256,
  parseSha256Sums,
  resolveTarget,
  verifySha256
} from '../lib/platform.mjs';
import { ensureBinary } from '../scripts/install.mjs';

test('resolveTarget maps supported platforms accurately', () => {
  assert.deepEqual(resolveTarget('win32', 'x64'), {
    target: 'x86_64-pc-windows-msvc',
    ext: 'zip',
    binName: 'vein.exe'
  });
  assert.deepEqual(resolveTarget('darwin', 'arm64'), {
    target: 'aarch64-apple-darwin',
    ext: 'tar.gz',
    binName: 'vein'
  });
  assert.deepEqual(resolveTarget('darwin', 'x64'), {
    target: 'x86_64-apple-darwin',
    ext: 'tar.gz',
    binName: 'vein'
  });
  assert.deepEqual(resolveTarget('linux', 'x64'), {
    target: 'x86_64-unknown-linux-gnu',
    ext: 'tar.gz',
    binName: 'vein'
  });
  assert.deepEqual(resolveTarget('linux', 'arm64'), {
    target: 'aarch64-unknown-linux-gnu',
    ext: 'tar.gz',
    binName: 'vein'
  });
  assert.throws(() => resolveTarget('freebsd', 'x64'), /Unsupported platform/);
});

test('buildReleaseUrls formats GitHub release asset URLs', () => {
  const urls = buildReleaseUrls('0.1.0', resolveTarget('linux', 'x64'), '');
  assert.equal(urls.tag, 'v0.1.0');
  assert.equal(urls.archiveName, 'vein-v0.1.0-x86_64-unknown-linux-gnu.tar.gz');
  assert.equal(
    urls.archiveUrl,
    'https://github.com/ifnuu01/Vein/releases/download/v0.1.0/vein-v0.1.0-x86_64-unknown-linux-gnu.tar.gz'
  );
  assert.equal(
    urls.checksumsUrl,
    'https://github.com/ifnuu01/Vein/releases/download/v0.1.0/SHA256SUMS.txt'
  );

  const armUrls = buildReleaseUrls('0.2.0', resolveTarget('linux', 'arm64'), '');
  assert.equal(armUrls.archiveName, 'vein-v0.2.0-aarch64-unknown-linux-gnu.tar.gz');

  const intelMacUrls = buildReleaseUrls('0.2.0', resolveTarget('darwin', 'x64'), '');
  assert.equal(intelMacUrls.archiveName, 'vein-v0.2.0-x86_64-apple-darwin.tar.gz');
});

test('parseSha256Sums and verifySha256 validate digests and reject tampered payloads', () => {
  const sample = Buffer.from('vein-binary-payload');
  const digest = computeSha256(sample);
  const parsed = parseSha256Sums(`${digest}  vein-v0.1.0-x86_64-unknown-linux-gnu.tar.gz\n`);
  assert.equal(parsed.get('vein-v0.1.0-x86_64-unknown-linux-gnu.tar.gz'), digest);
  assert.equal(verifySha256(sample, digest, 'test.tar.gz'), digest);
  assert.throws(
    () => verifySha256(Buffer.from('tampered'), digest, 'test.tar.gz'),
    /SHA256 mismatch/
  );
});

test('ensureBinary downloads, verifies SHA256, extracts, and caches binary', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vein-wrapper-test-'));
  const targetInfo = resolveTarget(process.platform, process.arch);
  const archiveName = `vein-v0.1.0-${targetInfo.target}.${targetInfo.ext}`;
  const stageDir = path.join(tmpRoot, 'stage');
  const fakePkgRoot = path.join(tmpRoot, 'pkg');
  fs.mkdirSync(stageDir, { recursive: true });
  fs.mkdirSync(fakePkgRoot, { recursive: true });

  const binFile = path.join(stageDir, targetInfo.binName);
  fs.writeFileSync(binFile, 'mock-vein-binary-content', 'utf8');

  const archivePath = path.join(tmpRoot, archiveName);
  if (targetInfo.ext === 'tar.gz') {
    execFileSync('tar', ['-czf', archivePath, '-C', stageDir, targetInfo.binName]);
  } else {
    execFileSync('tar', ['-a', '-cf', archivePath, '-C', stageDir, targetInfo.binName]);
  }

  const archiveBuf = fs.readFileSync(archivePath);
  const sha = computeSha256(archiveBuf);
  const sumsText = `${sha}  ${archiveName}\n`;

  let requests = 0;
  const server = http.createServer((req, res) => {
    requests += 1;
    if (req.url === `/${archiveName}`) {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.end(archiveBuf);
      return;
    }
    if (req.url === '/SHA256SUMS.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(sumsText);
      return;
    }
    res.writeHead(404);
    res.end('Not found');
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const installedPath = await ensureBinary({
      pkgRoot: fakePkgRoot,
      version: '0.1.0',
      baseUrlOverride: baseUrl,
      quiet: true
    });
    assert.equal(fs.readFileSync(installedPath, 'utf8'), 'mock-vein-binary-content');
    assert.equal(requests, 2);

    // Second call uses cached version marker without hitting HTTP server again
    const cachedPath = await ensureBinary({
      pkgRoot: fakePkgRoot,
      version: '0.1.0',
      baseUrlOverride: baseUrl,
      quiet: true
    });
    assert.equal(cachedPath, installedPath);
    assert.equal(requests, 2);
  } finally {
    server.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('ensureBinary rejects tampered archive checksum and leaves vendor untouched', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vein-wrapper-tamper-'));
  const targetInfo = resolveTarget(process.platform, process.arch);
  const archiveName = `vein-v0.1.0-${targetInfo.target}.${targetInfo.ext}`;
  const fakePkgRoot = path.join(tmpRoot, 'pkg');
  fs.mkdirSync(fakePkgRoot, { recursive: true });

  const tamperedBuf = Buffer.from('not-a-valid-archive');
  const wrongSha = '0'.repeat(64);
  const sumsText = `${wrongSha}  ${archiveName}\n`;

  const server = http.createServer((req, res) => {
    if (req.url === `/${archiveName}`) {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.end(tamperedBuf);
      return;
    }
    if (req.url === '/SHA256SUMS.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(sumsText);
      return;
    }
    res.writeHead(404);
    res.end('Not found');
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  try {
    await assert.rejects(
      () =>
        ensureBinary({
          pkgRoot: fakePkgRoot,
          version: '0.1.0',
          baseUrlOverride: `http://127.0.0.1:${port}`,
          quiet: true
        }),
      /SHA256 mismatch/
    );
    assert.equal(fs.existsSync(path.join(fakePkgRoot, 'vendor')), false);
  } finally {
    server.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});
