/**
 * Single-file `cswarm` CLI artifact verifier and stager for `shell/apps/desktop`
 * (`extraResources/cli`).
 *
 * Security invariants:
 * - Validates full canonical ancestry of `cliDir` from `/` (root/current-user owned,
 *   no group/world write bits except root-owned sticky higher dirs, no untrusted symlinks).
 * - Opens both `cswarm` and `cswarm.sha256` once with `O_RDONLY | O_NOFOLLOW` and verifies
 *   file type, owner (root or current user), mode (`(mode & 0o022) === 0`), and bounded size
 *   directly on the open file descriptors before reading from those descriptors.
 * - Requires strict `cswarm.sha256` format and exact SHA-256 digest match before staging.
 * - Requires `cswarm` to begin with the `#!/usr/bin/env node` shebang.
 * - Stages `cswarm` with mode `0755` alongside `cli-artifact-manifest.json` so Desktop
 *   and `after-pack.mjs` can verify integrity fail-closed at package time and runtime.
 */
import { createHash, timingSafeEqual } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { chmod, lstat, mkdir, open, readlink, rm, writeFile } from "node:fs/promises";
import { isAbsolute, join, resolve } from "node:path";

export const CLI_ARTIFACT_MANIFEST_FILENAME = "cli-artifact-manifest.json";

const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const SHA256_LINE_RE = /^([0-9a-f]{64})(?:[ \t]+\*?(?:\.\/)?cswarm)?$/;
const NODE_SHEBANG_PREFIX = Buffer.from("#!/usr/bin/env node", "utf8");
const MAX_CLI_BYTES = 64 * 1024 * 1024;
const MAX_CHECKSUM_BYTES = 4 * 1024;
const MAX_ANCESTOR_SYMLINK_HOPS = 16;

export function parseCswarmChecksumFile(rawText) {
  const lines = String(rawText ?? "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (lines.length !== 1) {
    throw new Error("cswarm.sha256 must contain exactly one checksum line.");
  }
  const match = SHA256_LINE_RE.exec(lines[0]);
  if (!match) {
    throw new Error("cswarm.sha256 has invalid format; expected '<64-hex>  cswarm'.");
  }
  return match[1];
}

async function verifyTrustedDirectoryAncestry(rawDir, uid) {
  if (typeof rawDir !== "string" || !isAbsolute(rawDir) || CONTROL_CHARS_RE.test(rawDir)) {
    throw new Error("CLI staging requires a clean absolute --cli-dir path.");
  }
  const rawSegments = rawDir.split("/").filter((seg) => seg.length > 0 && seg !== ".");
  if (rawSegments.length < 1 || rawSegments.some((seg) => seg === "..")) {
    throw new Error("CLI staging source directory must not contain traversal segments.");
  }
  const rootStat = await lstat("/");
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory() || rootStat.uid !== 0 || (rootStat.mode & 0o022) !== 0) {
    throw new Error("Filesystem root failed ancestry trust check for CLI staging.");
  }

  let remaining = [...rawSegments];
  let currentPath = "/";
  let symlinkHops = 0;

  while (remaining.length > 0) {
    const segment = remaining.shift();
    const isFinal = remaining.length === 0;
    const nextPath = currentPath === "/" ? `/${segment}` : join(currentPath, segment);
    const st = await lstat(nextPath);

    if (st.isSymbolicLink()) {
      if (isFinal) {
        throw new Error("CLI staging source directory must be a regular non-symlink directory.");
      }
      if (st.uid !== 0) {
        throw new Error("CLI staging ancestor symlink must be root-owned.");
      }
      symlinkHops += 1;
      if (symlinkHops > MAX_ANCESTOR_SYMLINK_HOPS) {
        throw new Error("CLI staging exceeded ancestor symlink hop limit.");
      }
      const target = await readlink(nextPath);
      if (!target || CONTROL_CHARS_RE.test(target)) {
        throw new Error("CLI staging encountered an invalid ancestor symlink target.");
      }
      const resolvedAncestor = isAbsolute(target) ? resolve(target) : resolve(currentPath, target);
      const resolvedSegments = resolvedAncestor.split("/").filter((seg) => seg.length > 0 && seg !== ".");
      if (resolvedSegments.some((seg) => seg === "..")) {
        throw new Error("CLI staging symlink resolution escaped canonical path rules.");
      }
      remaining = [...resolvedSegments, ...remaining];
      currentPath = "/";
      continue;
    }

    if (!st.isDirectory()) {
      throw new Error("CLI staging source directory ancestor must be a directory.");
    }
    if (uid !== null && st.uid !== 0 && st.uid !== uid) {
      throw new Error("CLI staging source directory ancestor must be owned by root or the current user.");
    }
    if ((st.mode & 0o022) !== 0) {
      const isRootStickyHigher = !isFinal && st.uid === 0 && (st.mode & 0o1000) !== 0;
      if (!isRootStickyHigher) {
        throw new Error("CLI staging source directory must not be group- or world-writable.");
      }
    }
    currentPath = nextPath;
  }

  return currentPath;
}

async function readTrustedFileNoFollow(filePath, maxBytes, uid, label) {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let handle = null;
  try {
    handle = await open(filePath, flags);
    const st = await handle.stat();
    if (!st.isFile()) {
      throw new Error(`${label} must be a regular non-symlink file.`);
    }
    if (uid !== null && st.uid !== 0 && st.uid !== uid) {
      throw new Error(`${label} must be owned by root or the current user.`);
    }
    if ((st.mode & 0o022) !== 0) {
      throw new Error(`${label} must not be group- or world-writable.`);
    }
    if (st.size <= 0 || st.size > maxBytes) {
      throw new Error(`${label} size is outside allowed bounds.`);
    }
    const bytes = await handle.readFile();
    if (bytes.length <= 0 || bytes.length > maxBytes) {
      throw new Error(`${label} size is outside allowed bounds.`);
    }
    return bytes;
  } catch (err) {
    if (err && typeof err === "object" && err.code === "ELOOP") {
      throw new Error(`${label} must be a regular non-symlink file.`);
    }
    throw err;
  } finally {
    if (handle) {
      await handle.close().catch(() => undefined);
    }
  }
}

export async function stageBundledCliArtifact(options) {
  const cliDir = options?.cliDir;
  const targetDir = options?.targetDir;

  if (typeof cliDir !== "string" || !isAbsolute(cliDir) || CONTROL_CHARS_RE.test(cliDir)) {
    throw new Error("CLI staging requires a clean absolute --cli-dir path.");
  }
  if (typeof targetDir !== "string" || !isAbsolute(targetDir) || CONTROL_CHARS_RE.test(targetDir)) {
    throw new Error("CLI staging requires a clean absolute targetDir path.");
  }

  const uid = typeof process.getuid === "function" ? process.getuid() : null;
  const canonicalCliRoot = await verifyTrustedDirectoryAncestry(cliDir, uid);

  const binarySrc = join(canonicalCliRoot, "cswarm");
  const checksumSrc = join(canonicalCliRoot, "cswarm.sha256");

  const [binaryBytes, checksumBuf] = await Promise.all([
    readTrustedFileNoFollow(binarySrc, MAX_CLI_BYTES, uid, "cswarm artifact"),
    readTrustedFileNoFollow(checksumSrc, MAX_CHECKSUM_BYTES, uid, "cswarm.sha256"),
  ]);
  const checksumText = checksumBuf.toString("utf8");

  if (
    binaryBytes.length < NODE_SHEBANG_PREFIX.length ||
    !binaryBytes.subarray(0, NODE_SHEBANG_PREFIX.length).equals(NODE_SHEBANG_PREFIX)
  ) {
    throw new Error("cswarm artifact is missing the required #!/usr/bin/env node shebang.");
  }

  const expectedSha = parseCswarmChecksumFile(checksumText);
  const actualSha = createHash("sha256").update(binaryBytes).digest("hex");
  if (!timingSafeEqual(Buffer.from(actualSha, "utf8"), Buffer.from(expectedSha, "utf8"))) {
    throw new Error(`cswarm SHA-256 mismatch (expected ${expectedSha}, got ${actualSha}).`);
  }

  await rm(targetDir, { recursive: true, force: true });
  await mkdir(targetDir, { recursive: true });

  const stagedBinaryPath = join(targetDir, "cswarm");
  await writeFile(stagedBinaryPath, binaryBytes, { mode: 0o755 });
  await chmod(stagedBinaryPath, 0o755);

  const manifest = {
    schemaVersion: 1,
    artifact: "cswarm",
    sha256: actualSha,
    files: {
      cswarm: actualSha,
    },
  };
  const manifestPath = join(targetDir, CLI_ARTIFACT_MANIFEST_FILENAME);
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o644 });

  return {
    targetDir,
    binaryPath: stagedBinaryPath,
    manifestPath,
    sha256: actualSha,
    byteLength: binaryBytes.length,
  };
}
