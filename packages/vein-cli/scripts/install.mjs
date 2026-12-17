import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  buildReleaseUrls,
  getBinaryPath,
  parseSha256Sums,
  resolveTarget,
  verifySha256
} from '../lib/platform.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const PKG_ROOT = path.resolve(__dirname, '..');

function readPackageVersion(pkgRoot) {
  const pkg = JSON.parse(fs.readFileSync(path.join(pkgRoot, 'package.json'), 'utf8'));
  return pkg.version;
}

async function fetchBuffer(url) {
  const res = await fetch(url, { redirect: 'follow' });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} downloading ${url}`);
  }
  return Buffer.from(await res.arrayBuffer());
}

function extractArchive(archivePath, ext, destDir) {
  if (ext === 'tar.gz') {
    execFileSync('tar', ['-xzf', archivePath, '-C', destDir], { stdio: 'pipe' });
    return;
  }

  try {
    execFileSync('tar', ['-xf', archivePath, '-C', destDir], { stdio: 'pipe' });
  } catch {
    execFileSync(
      'powershell',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        `Expand-Archive -LiteralPath '${archivePath.replace(/'/g, "''")}' -DestinationPath '${destDir.replace(/'/g, "''")}' -Force`
      ],
      { stdio: 'pipe' }
    );
  }
}

export async function ensureBinary({
  pkgRoot = PKG_ROOT,
  platform = process.platform,
  arch = process.arch,
  version = readPackageVersion(pkgRoot),
  baseUrlOverride = process.env.VEIN_RELEASE_BASE_URL,
  quiet = false
} = {}) {
  const targetInfo = resolveTarget(platform, arch);
  const vendorDir = path.join(pkgRoot, 'vendor');
  const binPath = getBinaryPath(pkgRoot, targetInfo.binName);
  const versionMarker = path.join(vendorDir, '.version');

  if (
    fs.existsSync(binPath) &&
    fs.existsSync(versionMarker) &&
    fs.readFileSync(versionMarker, 'utf8').trim() === `${version}:${targetInfo.target}`
  ) {
    return binPath;
  }

  const { archiveName, archiveUrl, checksumsUrl } = buildReleaseUrls(
    version,
    targetInfo,
    baseUrlOverride
  );

  if (!baseUrlOverride && (!archiveUrl.startsWith('https://') || !checksumsUrl.startsWith('https://'))) {
    throw new Error('Refusing non-HTTPS release download URL');
  }

  if (!quiet) {
    process.stderr.write(`[vein-cli] Downloading ${archiveName}...\n`);
  }

  const [archiveBuf, checksumsBuf] = await Promise.all([
    fetchBuffer(archiveUrl),
    fetchBuffer(checksumsUrl)
  ]);

  const sums = parseSha256Sums(checksumsBuf.toString('utf8'));
  const expectedSha = sums.get(archiveName);
  if (!expectedSha) {
    throw new Error(`Archive "${archiveName}" was not listed in ${checksumsUrl}`);
  }
  verifySha256(archiveBuf, expectedSha, archiveName);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vein-cli-'));
  const tmpArchive = path.join(tmpDir, archiveName);
  const extractDir = path.join(tmpDir, 'extract');
  try {
    fs.writeFileSync(tmpArchive, archiveBuf);
    fs.mkdirSync(extractDir, { recursive: true });
    extractArchive(tmpArchive, targetInfo.ext, extractDir);

    // Extract in isolation and copy only the expected regular file to defend against Zip-Slip/symlinks
    const extractedBin = path.join(extractDir, targetInfo.binName);
    if (!fs.existsSync(extractedBin) || !fs.lstatSync(extractedBin).isFile()) {
      throw new Error(`Extracted archive did not contain regular file "${targetInfo.binName}"`);
    }

    fs.mkdirSync(vendorDir, { recursive: true });
    fs.copyFileSync(extractedBin, binPath);
    if (platform !== 'win32') {
      fs.chmodSync(binPath, 0o755);
    }
    fs.writeFileSync(versionMarker, `${version}:${targetInfo.target}\n`, 'utf8');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  return binPath;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain && process.env.VEIN_SKIP_DOWNLOAD !== '1') {
  ensureBinary().catch((err) => {
    process.stderr.write(
      `[vein-cli] Warning: postinstall binary download failed (${err.message}).\n` +
      `[vein-cli] The binary will be downloaded automatically on first run, or install from source via Cargo.\n`
    );
  });
}
