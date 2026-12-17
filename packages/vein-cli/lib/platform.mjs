import crypto from 'node:crypto';
import path from 'node:path';

export const DEFAULT_REPO = 'ifnuu01/Vein';

const TARGET_MAP = new Map([
  ['win32:x64', { target: 'x86_64-pc-windows-msvc', ext: 'zip', binName: 'vein.exe' }],
  ['darwin:arm64', { target: 'aarch64-apple-darwin', ext: 'tar.gz', binName: 'vein' }],
  ['darwin:x64', { target: 'x86_64-apple-darwin', ext: 'tar.gz', binName: 'vein' }],
  ['linux:x64', { target: 'x86_64-unknown-linux-gnu', ext: 'tar.gz', binName: 'vein' }],
  ['linux:arm64', { target: 'aarch64-unknown-linux-gnu', ext: 'tar.gz', binName: 'vein' }]
]);

export function resolveTarget(platform = process.platform, arch = process.arch) {
  const key = `${platform}:${arch}`;
  const info = TARGET_MAP.get(key);
  if (!info) {
    throw new Error(
      `Unsupported platform/architecture "${key}". Prebuilt Vein binaries support win32/x64, darwin/arm64, darwin/x64, linux/x64, and linux/arm64. Build from source with: cargo install --git https://github.com/${DEFAULT_REPO} vein-cli`
    );
  }
  return info;
}

export function buildReleaseUrls(version, targetInfo, baseUrlOverride = process.env.VEIN_RELEASE_BASE_URL) {
  const tag = version.startsWith('v') ? version : `v${version}`;
  const archiveName = `vein-${tag}-${targetInfo.target}.${targetInfo.ext}`;
  const baseUrl = (baseUrlOverride || `https://github.com/${DEFAULT_REPO}/releases/download/${tag}`).replace(/\/+$/, '');
  return {
    tag,
    archiveName,
    archiveUrl: `${baseUrl}/${archiveName}`,
    checksumsUrl: `${baseUrl}/SHA256SUMS.txt`
  };
}

export function parseSha256Sums(content) {
  const sums = new Map();
  for (const rawLine of String(content).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = /^([a-fA-F0-9]{64})\s+\*?(.+)$/.exec(line);
    if (!match) continue;
    sums.set(match[2].trim(), match[1].toLowerCase());
  }
  return sums;
}

export function computeSha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

export function verifySha256(buffer, expectedHex, archiveName) {
  const actual = computeSha256(buffer);
  const expected = expectedHex.toLowerCase();
  if (actual !== expected) {
    throw new Error(
      `SHA256 mismatch for ${archiveName}: expected ${expected}, got ${actual}`
    );
  }
  return actual;
}

export function getBinaryPath(pkgRoot, binName) {
  return path.join(pkgRoot, 'vendor', binName);
}
