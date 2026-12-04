/**
 * Pinned redistribution-approved local Engine artifact verifier and stager for
 * `shell/apps/desktop` (`extraResources/engine`).
 *
 * Security invariants:
 * - Reads `deploy/host-engine/engine-pin.json` and requires exact match on
 *   `upstreamRepository`, `pinnedCommit` (40-hex), and `upstreamLicense === "MIT"`.
 * - Verifies `engine-artifact-manifest.json` SHA-256 digest for EVERY runtime file
 *   before copying into `targetDir`.
 * - Strips `.map` sourcemaps from the staged copy and emits a cleaned manifest so
 *   `after-pack.mjs` enforces zero `.map`, `.env`, `.key`, `.pem`, symlink escapes,
 *   or `service_role` JWTs across both `app.asar` and `extraResources/engine/**`.
 * - Never stages into any tracked repository source directory.
 */
import { createHash } from "node:crypto";
import { copyFile, lstat, mkdir, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_ENGINE_PIN_PATH = resolve(SCRIPT_DIR, "../../../../deploy/host-engine/engine-pin.json");

const FORBIDDEN_ENGINE_BASENAME_RE = /(?:^\.env(?:\.|$)|\.(?:p12|pfx|key|pem|mobileprovision|map)$)/i;

function isInsideRoot(candidate, root) {
  return candidate === root || candidate.startsWith(`${root}${sep}`);
}

export async function stageBundledEngineArtifact(options) {
  const engineDir = options?.engineDir;
  const targetDir = options?.targetDir;
  const enginePinPath = options?.enginePinPath ?? DEFAULT_ENGINE_PIN_PATH;

  if (typeof engineDir !== "string" || !isAbsolute(engineDir) || /[\x00-\x1f\x7f]/.test(engineDir)) {
    throw new Error("Engine staging requires a clean absolute --engine-dir path.");
  }
  if (typeof targetDir !== "string" || !isAbsolute(targetDir) || /[\x00-\x1f\x7f]/.test(targetDir)) {
    throw new Error("Engine staging requires a clean absolute targetDir path.");
  }

  const pin = JSON.parse(await readFile(enginePinPath, "utf8"));
  if (!pin || typeof pin !== "object" || Array.isArray(pin)) {
    throw new Error(`Invalid engine pin manifest: ${enginePinPath}`);
  }
  if (pin.upstreamLicense !== "MIT") {
    throw new Error(`Refusing to bundle non-MIT engine license: ${String(pin.upstreamLicense)}`);
  }
  if (typeof pin.pinnedCommit !== "string" || !/^[0-9a-f]{40}$/.test(pin.pinnedCommit)) {
    throw new Error("Engine pin manifest missing valid 40-hex pinnedCommit.");
  }
  if (typeof pin.upstreamRepository !== "string" || pin.upstreamRepository.trim().length === 0) {
    throw new Error("Engine pin manifest missing upstreamRepository.");
  }

  const canonicalEngineRoot = await realpath(engineDir);
  const manifestPath = join(canonicalEngineRoot, "engine-artifact-manifest.json");
  const manifestStat = await lstat(manifestPath);
  if (manifestStat.isSymbolicLink() || !manifestStat.isFile()) {
    throw new Error("engine-artifact-manifest.json must be a regular non-symlink file.");
  }

  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error("engine-artifact-manifest.json must be a JSON object.");
  }
  if (manifest.schemaVersion !== 1) {
    throw new Error(`Unsupported engine-artifact-manifest.json schemaVersion: ${String(manifest.schemaVersion)}`);
  }
  if (manifest.pinnedCommit !== pin.pinnedCommit) {
    throw new Error(
      `Engine artifact commit ${String(manifest.pinnedCommit)} does not match pinned commit ${pin.pinnedCommit}.`,
    );
  }
  if (manifest.upstreamRepository !== pin.upstreamRepository) {
    throw new Error(
      `Engine artifact repository ${String(manifest.upstreamRepository)} does not match pinned ${pin.upstreamRepository}.`,
    );
  }
  if (manifest.listenHost !== "127.0.0.1") {
    throw new Error(`Engine artifact listenHost must be 127.0.0.1 (got ${String(manifest.listenHost)}).`);
  }
  if (!manifest.files || typeof manifest.files !== "object" || Array.isArray(manifest.files)) {
    throw new Error("engine-artifact-manifest.json missing files digest map.");
  }
  if (typeof manifest.files["bundle/bin.mjs"] !== "string") {
    throw new Error("engine-artifact-manifest.json missing bundle/bin.mjs entrypoint.");
  }

  await rm(targetDir, { recursive: true, force: true });
  await mkdir(targetDir, { recursive: true });

  const shippedFiles = {};
  let strippedSourceMaps = 0;

  for (const [relPath, expectedSha] of Object.entries(manifest.files)) {
    if (typeof expectedSha !== "string" || !/^[0-9a-f]{64}$/.test(expectedSha)) {
      throw new Error(`Invalid SHA-256 digest in engine manifest for ${relPath}.`);
    }
    if (relPath.startsWith("/") || relPath.includes("..") || relPath.includes("\\")) {
      throw new Error(`Unsafe relative path in engine manifest: ${relPath}`);
    }
    const baseName = relPath.split("/").pop() ?? relPath;
    if (baseName.endsWith(".map")) {
      strippedSourceMaps += 1;
      continue;
    }
    if (FORBIDDEN_ENGINE_BASENAME_RE.test(baseName)) {
      throw new Error(`Forbidden file in engine artifact: ${relPath}`);
    }
    // Skip root-only launcher shell script / pf verifier if present; Desktop spawns bundle/bin.mjs directly.
    if (relPath === "commonswarm-engine" || relPath === "verify-pf-anchor.mjs") {
      continue;
    }

    const srcPath = resolve(canonicalEngineRoot, relPath);
    if (!isInsideRoot(srcPath, canonicalEngineRoot)) {
      throw new Error(`Engine file escapes root directory: ${relPath}`);
    }
    const st = await lstat(srcPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new Error(`Engine file must be a regular non-symlink file: ${relPath}`);
    }
    const resolvedSrc = await realpath(srcPath);
    if (!isInsideRoot(resolvedSrc, canonicalEngineRoot)) {
      throw new Error(`Engine file realpath escapes root directory: ${relPath}`);
    }

    const bytes = await readFile(srcPath);
    const actualSha = createHash("sha256").update(bytes).digest("hex");
    if (actualSha !== expectedSha) {
      throw new Error(`Engine file SHA-256 mismatch for ${relPath}.`);
    }

    const dstPath = resolve(targetDir, relPath);
    await mkdir(dirname(dstPath), { recursive: true });
    await copyFile(srcPath, dstPath);
    shippedFiles[relPath] = expectedSha;
  }

  const cleanedManifest = {
    schemaVersion: 1,
    upstreamRepository: manifest.upstreamRepository,
    pinnedCommit: manifest.pinnedCommit,
    listenHost: "127.0.0.1",
    listenPort: manifest.listenPort,
    artifactSha256: manifest.artifactSha256,
    fileCount: Object.keys(shippedFiles).length,
    files: shippedFiles,
  };
  await writeFile(
    join(targetDir, "engine-artifact-manifest.json"),
    `${JSON.stringify(cleanedManifest, null, 2)}\n`,
    "utf8",
  );

  return {
    targetDir,
    pinnedCommit: manifest.pinnedCommit,
    artifactSha256: manifest.artifactSha256,
    shippedFileCount: Object.keys(shippedFiles).length,
    strippedSourceMaps,
  };
}
