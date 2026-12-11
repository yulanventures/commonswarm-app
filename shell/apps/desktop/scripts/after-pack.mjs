/**
 * Electron packaging `afterPack` security integrity hook for `shell/apps/desktop`.
 *
 * Fails the build closed if the packed output directory (including INSIDE `.asar` archives!)
 * contains:
 * - Any symlink escaping `appOutDir` (or archive link escaping ASAR root)
 * - Any corrupt or unreadable `.asar` archive
 * - Any forbidden credential, key, certificate, `.env*`, or `.map` sourcemap file
 * - Any scannable text/JS/JSON/HTML/CSS/plist file exceeding `maxScanFileBytes` (fail closed!)
 * - Any embedded `service_role` JWT in unpacked OR ASAR-packed text/JS/JSON/HTML files
 */
import { createHash } from "node:crypto";
import { cp, lstat, readdir, readFile, realpath, rm } from "node:fs/promises";
import { dirname, extname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { adhocSignAndVerifyMacAppBundle } from "./adhoc-sign.mjs";
import { parseAsarBuffer } from "./asar-util.mjs";
import { validateBundledPublicConfigObject } from "./build.mjs";
import { auditDesktopRuntimeFiles, isAuditedDesktopRuntimeJsPath } from "./runtime-imports.mjs";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_ENGINE_PIN_PATH = resolve(SCRIPT_DIR, "../../../../deploy/host-engine/engine-pin.json");
const ENGINE_MANIFEST_BASENAME = "engine-artifact-manifest.json";
const CLI_MANIFEST_BASENAME = "cli-artifact-manifest.json";
const NODE_SHEBANG_PREFIX = Buffer.from("#!/usr/bin/env node", "utf8");

const FORBIDDEN_FILE_RE = /(?:^\.env(?:\.|$)|\.(?:p12|pfx|key|pem|mobileprovision|map)$)/i;
const SCANNABLE_EXTS = new Set([".js", ".mjs", ".cjs", ".json", ".html", ".css", ".txt", ".plist"]);
export const DEFAULT_MAX_SCAN_FILE_BYTES = 32 * 1024 * 1024;
const JWT_TOKEN_RE = /eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+/g;

function isInsideRoot(candidate, root) {
  return candidate === root || candidate.startsWith(`${root}${sep}`);
}

function hasServiceRoleJwt(content) {
  const matches = content.match(JWT_TOKEN_RE);
  if (!matches) return false;
  for (const token of matches) {
    try {
      const payloadPart = token.split(".")[1];
      if (!payloadPart) continue;
      const padded = payloadPart
        .replace(/-/g, "+")
        .replace(/_/g, "/")
        .padEnd(Math.ceil(payloadPart.length / 4) * 4, "=");
      const parsed = JSON.parse(Buffer.from(padded, "base64").toString("utf8"));
      if (parsed && typeof parsed === "object" && parsed.role === "service_role") {
        return true;
      }
    } catch {
      // Ignore non-JSON JWT-like substrings.
    }
  }
  return false;
}

function isValidBundledPublicConfig(text) {
  try {
    validateBundledPublicConfigObject(JSON.parse(text));
    return true;
  } catch {
    return false;
  }
}

function auditAsarEntries(asarRelPath, buffer, maxScanBytes, violations, options = {}) {
  let parsed;
  try {
    parsed = parseAsarBuffer(buffer);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    violations.push(`corrupt_asar:${asarRelPath}(${msg})`);
    return { scannedCount: 0, validPublicConfig: false, runtimeJsFilesAudited: 0 };
  }

  let scannedCount = 0;
  let validPublicConfig = false;
  const allFilePaths = new Set();
  const runtimeJsContents = new Map();
  for (const entry of parsed.entries) {
    if (entry.kind === "link") continue;

    if (FORBIDDEN_FILE_RE.test(entry.name)) {
      violations.push(`asar_forbidden_file:${asarRelPath}!${entry.path}`);
      continue;
    }

    allFilePaths.add(entry.path.replaceAll("\\", "/"));

    if (entry.kind === "unpacked") {
      // Unpacked entries live under `<asar>.unpacked/...` which the filesystem walk audits.
      continue;
    }

    if (SCANNABLE_EXTS.has(extname(entry.name).toLowerCase())) {
      if (entry.size > maxScanBytes) {
        violations.push(`unscannable_oversized_file:${asarRelPath}!${entry.path}`);
        continue;
      }
      const text = entry.readBytes().toString("utf8");
      scannedCount += 1;
      if (hasServiceRoleJwt(text)) {
        violations.push(`asar_service_role_jwt:${asarRelPath}!${entry.path}`);
      }
      if (entry.path === "dist/public-config.json") {
        if (isValidBundledPublicConfig(text)) {
          validPublicConfig = true;
        } else {
          violations.push(`invalid_public_config:${asarRelPath}!${entry.path}`);
        }
      }
      if (isAuditedDesktopRuntimeJsPath(entry.path)) {
        runtimeJsContents.set(entry.path, text);
      }
    }
  }
  const runtimeAudit = auditDesktopRuntimeFiles(allFilePaths, runtimeJsContents, {
    requireRuntimeEntries: options.requireRuntimeEntries === true,
  });
  for (const violation of runtimeAudit.violations) {
    violations.push(`asar_runtime_import:${asarRelPath}!${violation}`);
  }
  return {
    scannedCount,
    validPublicConfig,
    runtimeJsFilesAudited: runtimeAudit.auditedJsFiles,
  };
}

async function auditBundledEngineExtraResource(engineDir, canonicalAppRoot, enginePinPath, violations) {
  const relEngineDir = relative(canonicalAppRoot, engineDir).replaceAll("\\", "/");
  let pin;
  try {
    pin = JSON.parse(await readFile(enginePinPath, "utf8"));
  } catch {
    violations.push(`engine_pin_unreadable:${relEngineDir}`);
    return;
  }
  if (
    !pin ||
    typeof pin !== "object" ||
    pin.upstreamLicense !== "MIT" ||
    typeof pin.pinnedCommit !== "string" ||
    !/^[0-9a-f]{40}$/.test(pin.pinnedCommit) ||
    typeof pin.upstreamRepository !== "string"
  ) {
    violations.push(`engine_pin_invalid:${relEngineDir}`);
    return;
  }

  let manifest;
  try {
    manifest = JSON.parse(await readFile(join(engineDir, ENGINE_MANIFEST_BASENAME), "utf8"));
  } catch {
    violations.push(`engine_manifest_invalid:${relEngineDir}`);
    return;
  }
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest) || manifest.schemaVersion !== 1) {
    violations.push(`engine_manifest_schema:${relEngineDir}`);
    return;
  }
  if (manifest.pinnedCommit !== pin.pinnedCommit) {
    violations.push(`engine_commit_mismatch:${relEngineDir}`);
  }
  if (manifest.upstreamRepository !== pin.upstreamRepository) {
    violations.push(`engine_repo_mismatch:${relEngineDir}`);
  }
  if (manifest.listenHost !== "127.0.0.1") {
    violations.push(`engine_listen_host_invalid:${relEngineDir}`);
  }
  if (!manifest.files || typeof manifest.files !== "object" || Array.isArray(manifest.files)) {
    violations.push(`engine_manifest_files_missing:${relEngineDir}`);
    return;
  }
  if (typeof manifest.files["bundle/bin.mjs"] !== "string") {
    violations.push(`engine_entry_missing:${relEngineDir}`);
  }

  const allowedRelPaths = new Set([ENGINE_MANIFEST_BASENAME]);
  for (const [relPath, expectedSha] of Object.entries(manifest.files)) {
    if (typeof expectedSha !== "string" || !/^[0-9a-f]{64}$/.test(expectedSha)) {
      violations.push(`engine_bad_digest_entry:${relEngineDir}/${relPath}`);
      continue;
    }
    if (relPath.startsWith("/") || relPath.includes("..") || relPath.includes("\\")) {
      violations.push(`engine_unsafe_path:${relEngineDir}/${relPath}`);
      continue;
    }
    const base = relPath.split("/").pop() ?? relPath;
    if (FORBIDDEN_FILE_RE.test(base)) {
      violations.push(`engine_forbidden_manifest_file:${relEngineDir}/${relPath}`);
      continue;
    }
    const fullPath = resolve(engineDir, relPath);
    if (!isInsideRoot(fullPath, engineDir)) {
      violations.push(`engine_path_escape:${relEngineDir}/${relPath}`);
      continue;
    }
    try {
      const st = await lstat(fullPath);
      if (st.isSymbolicLink() || !st.isFile()) {
        violations.push(`engine_non_regular_file:${relEngineDir}/${relPath}`);
        continue;
      }
      const actualSha = createHash("sha256").update(await readFile(fullPath)).digest("hex");
      if (actualSha !== expectedSha) {
        violations.push(`engine_digest_mismatch:${relEngineDir}/${relPath}`);
        continue;
      }
      allowedRelPaths.add(relPath);
    } catch {
      violations.push(`engine_missing_file:${relEngineDir}/${relPath}`);
    }
  }

  async function walkEngineDir(dir) {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = join(dir, entry.name);
      const rel = relative(engineDir, fullPath).replaceAll("\\", "/");
      const st = await lstat(fullPath);
      if (st.isSymbolicLink()) {
        violations.push(`engine_symlink_forbidden:${relEngineDir}/${rel}`);
        continue;
      }
      if (st.isDirectory()) {
        await walkEngineDir(fullPath);
        continue;
      }
      if (!allowedRelPaths.has(rel)) {
        violations.push(`engine_unmanifested_file:${relEngineDir}/${rel}`);
      }
    }
  }
  await walkEngineDir(engineDir);
}

async function auditBundledCliExtraResource(cliDir, canonicalAppRoot, violations) {
  const relCliDir = relative(canonicalAppRoot, cliDir).replaceAll("\\", "/");
  let manifest;
  try {
    manifest = JSON.parse(await readFile(join(cliDir, CLI_MANIFEST_BASENAME), "utf8"));
  } catch {
    violations.push(`cli_manifest_invalid:${relCliDir}`);
    return;
  }
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest) || manifest.schemaVersion !== 1) {
    violations.push(`cli_manifest_schema:${relCliDir}`);
    return;
  }
  if (!manifest.files || typeof manifest.files !== "object" || Array.isArray(manifest.files)) {
    violations.push(`cli_manifest_files_missing:${relCliDir}`);
    return;
  }
  const expectedSha = manifest.files.cswarm;
  if (typeof expectedSha !== "string" || !/^[0-9a-f]{64}$/.test(expectedSha)) {
    violations.push(`cli_bad_digest_entry:${relCliDir}/cswarm`);
    return;
  }
  if (typeof manifest.sha256 === "string" && manifest.sha256 !== expectedSha) {
    violations.push(`cli_manifest_digest_mismatch:${relCliDir}`);
  }
  const cswarmPath = resolve(cliDir, "cswarm");
  try {
    const st = await lstat(cswarmPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      violations.push(`cli_non_regular_file:${relCliDir}/cswarm`);
    } else {
      const bytes = await readFile(cswarmPath);
      if (
        bytes.length < NODE_SHEBANG_PREFIX.length ||
        !bytes.subarray(0, NODE_SHEBANG_PREFIX.length).equals(NODE_SHEBANG_PREFIX)
      ) {
        violations.push(`cli_missing_shebang:${relCliDir}/cswarm`);
      }
      const actualSha = createHash("sha256").update(bytes).digest("hex");
      if (actualSha !== expectedSha) {
        violations.push(`cli_digest_mismatch:${relCliDir}/cswarm`);
      }
      if (hasServiceRoleJwt(bytes.toString("utf8"))) {
        violations.push(`service_role_jwt:${relCliDir}/cswarm`);
      }
    }
  } catch {
    violations.push(`cli_missing_file:${relCliDir}/cswarm`);
  }
  const allowedRelPaths = new Set([CLI_MANIFEST_BASENAME, "cswarm"]);
  const entries = await readdir(cliDir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = join(cliDir, entry.name);
    const st = await lstat(fullPath);
    if (st.isSymbolicLink()) {
      violations.push(`cli_symlink_forbidden:${relCliDir}/${entry.name}`);
      continue;
    }
    if (st.isDirectory() || !allowedRelPaths.has(entry.name)) {
      violations.push(`cli_unmanifested_file:${relCliDir}/${entry.name}`);
    }
  }
}

export async function auditPackedDesktopBundle(appOutDir, options = {}) {
  const maxScanBytes = options.maxScanFileBytes ?? DEFAULT_MAX_SCAN_FILE_BYTES;
  const enginePinPath = options.enginePinPath ?? DEFAULT_ENGINE_PIN_PATH;
  const requirePublicConfig = options.requirePublicConfig === true;
  const requireRuntimeEntries = options.requireRuntimeEntries ?? requirePublicConfig;
  const canonicalRoot = await realpath(appOutDir);
  const violations = [];
  let asarArchivesAudited = 0;
  let engineDirsAudited = 0;
  let cliDirsAudited = 0;
  let scannedFiles = 0;
  let runtimeJsFilesAudited = 0;
  let runtimeAppAsarPublicConfigValid = false;
  let runtimeAppAsarRuntimeEntriesAudited = false;
  const discoveredEngineDirs = new Set();
  const discoveredCliDirs = new Set();

  let expectedRuntimeAppAsarPath = null;
  if (requirePublicConfig || requireRuntimeEntries) {
    try {
      const resourcesDir = await resolvePackedResourcesDir(canonicalRoot);
      expectedRuntimeAppAsarPath = join(resourcesDir, "app.asar");
    } catch {
      violations.push("missing_runtime_resources_dir");
    }
  }

  async function walk(currentDir) {
    const entries = await readdir(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = join(currentDir, entry.name);
      const relPath = relative(canonicalRoot, fullPath);
      const st = await lstat(fullPath);

      if (st.isSymbolicLink()) {
        const resolved = await realpath(fullPath).catch(() => null);
        if (!resolved || !isInsideRoot(resolved, canonicalRoot)) {
          violations.push(`symlink_escape:${relPath}`);
        }
        continue;
      }

      if (st.isDirectory()) {
        await walk(fullPath);
        continue;
      }

      if (FORBIDDEN_FILE_RE.test(entry.name)) {
        violations.push(`forbidden_file:${relPath}`);
        continue;
      }

      if (st.isFile() && entry.name === ENGINE_MANIFEST_BASENAME) {
        discoveredEngineDirs.add(dirname(fullPath));
      }
      if (st.isFile() && entry.name === CLI_MANIFEST_BASENAME) {
        discoveredCliDirs.add(dirname(fullPath));
      }

      const ext = extname(entry.name).toLowerCase();
      if (st.isFile() && ext === ".asar") {
        asarArchivesAudited += 1;
        let rawAsar;
        try {
          rawAsar = await readFile(fullPath);
        } catch {
          violations.push(`corrupt_asar:${relPath}(unreadable)`);
          continue;
        }
        const isExpectedRuntimeAppAsar =
          expectedRuntimeAppAsarPath !== null && fullPath === expectedRuntimeAppAsarPath;
        const asarResult = auditAsarEntries(relPath, rawAsar, maxScanBytes, violations, {
          requireRuntimeEntries: requireRuntimeEntries && isExpectedRuntimeAppAsar,
        });
        scannedFiles += asarResult.scannedCount;
        runtimeJsFilesAudited += asarResult.runtimeJsFilesAudited;
        if (isExpectedRuntimeAppAsar) {
          runtimeAppAsarRuntimeEntriesAudited = true;
        }
        if (asarResult.validPublicConfig && isExpectedRuntimeAppAsar) {
          runtimeAppAsarPublicConfigValid = true;
        }
        continue;
      }

      if (st.isFile() && SCANNABLE_EXTS.has(ext)) {
        if (st.size > maxScanBytes) {
          violations.push(`unscannable_oversized_file:${relPath}`);
          continue;
        }
        let text;
        try {
          text = await readFile(fullPath, "utf8");
        } catch {
          violations.push(`unscannable_file:${relPath}`);
          continue;
        }
        scannedFiles += 1;
        if (hasServiceRoleJwt(text)) {
          violations.push(`service_role_jwt:${relPath}`);
        }
      }
    }
  }

  await walk(canonicalRoot);
  for (const engineDir of discoveredEngineDirs) {
    engineDirsAudited += 1;
    await auditBundledEngineExtraResource(engineDir, canonicalRoot, enginePinPath, violations);
  }
  for (const cliDir of discoveredCliDirs) {
    cliDirsAudited += 1;
    await auditBundledCliExtraResource(cliDir, canonicalRoot, violations);
  }
  if (requireRuntimeEntries && !runtimeAppAsarRuntimeEntriesAudited) {
    violations.push("missing_runtime_app_asar");
  }
  if (requirePublicConfig && !runtimeAppAsarPublicConfigValid) {
    violations.push("missing_public_config_in_asar:dist/public-config.json");
  }
  if (violations.length > 0) {
    throw new Error(`Desktop afterPack security audit failed: ${violations.join(", ")}`);
  }
  return {
    ok: true,
    root: canonicalRoot,
    asarArchivesAudited,
    engineDirsAudited,
    cliDirsAudited,
    scannedFiles,
    runtimeJsFilesAudited,
    runtimeAppAsarPublicConfigValid,
  };
}

async function resolvePackedMacAppBundle(appOutDir) {
  const entries = await readdir(appOutDir, { withFileTypes: true });
  const appBundles = [];
  for (const entry of entries) {
    if (entry.name.endsWith(".app")) {
      const candidate = join(appOutDir, entry.name);
      const st = await lstat(candidate).catch(() => null);
      if (st && st.isDirectory() && !st.isSymbolicLink()) {
        appBundles.push(candidate);
      }
    }
  }
  if (appBundles.length !== 1) {
    throw new Error(`Expected exactly one .app bundle under ${appOutDir} (found ${appBundles.length}).`);
  }
  return appBundles[0];
}

async function resolvePackedResourcesDir(appOutDir) {
  const entries = await readdir(appOutDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isDirectory() && entry.name.endsWith(".app")) {
      const macResources = join(appOutDir, entry.name, "Contents", "Resources");
      const st = await lstat(macResources).catch(() => null);
      if (st && st.isDirectory() && !st.isSymbolicLink()) {
        return macResources;
      }
    }
  }
  const directResources = join(appOutDir, "resources");
  const st = await lstat(directResources).catch(() => null);
  if (st && st.isDirectory() && !st.isSymbolicLink()) {
    return directResources;
  }
  throw new Error(`Could not locate packed resources directory under ${appOutDir}.`);
}

export default async function afterPack(context) {
  if (!context || typeof context.appOutDir !== "string" || context.appOutDir.length === 0) {
    throw new Error("afterPack context.appOutDir is required.");
  }
  const stagedEngineDir =
    typeof process.env.CS_DESKTOP_STAGED_ENGINE_DIR === "string"
      ? process.env.CS_DESKTOP_STAGED_ENGINE_DIR.trim()
      : "";
  if (stagedEngineDir) {
    const st = await lstat(stagedEngineDir);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`CS_DESKTOP_STAGED_ENGINE_DIR must be a real directory: ${stagedEngineDir}`);
    }
    const resourcesDir = await resolvePackedResourcesDir(context.appOutDir);
    const targetEngineDir = join(resourcesDir, "engine");
    await rm(targetEngineDir, { recursive: true, force: true });
    await cp(stagedEngineDir, targetEngineDir, { recursive: true, dereference: false });
  }
  const stagedCliDir =
    typeof process.env.CS_DESKTOP_STAGED_CLI_DIR === "string"
      ? process.env.CS_DESKTOP_STAGED_CLI_DIR.trim()
      : "";
  if (stagedCliDir) {
    const st = await lstat(stagedCliDir);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`CS_DESKTOP_STAGED_CLI_DIR must be a real directory: ${stagedCliDir}`);
    }
    const resourcesDir = await resolvePackedResourcesDir(context.appOutDir);
    const targetCliDir = join(resourcesDir, "cli");
    await rm(targetCliDir, { recursive: true, force: true });
    await cp(stagedCliDir, targetCliDir, { recursive: true, dereference: false });
  }
  // Unsigned macOS builds (`CS_DESKTOP_SIGN !== "1"`) must re-seal the bundle with an inside-out
  // ad-hoc signature so Info.plist and Sealed Resources are bound (preventing macOS Gatekeeper
  // from reporting `"is damaged and can't be opened"`). Runs BEFORE `auditPackedDesktopBundle`
  // so the audit proves `Contents/Resources/engine/**` digests were never mutated.
  if (
    context.electronPlatformName === "darwin" &&
    process.env.CS_DESKTOP_SIGN !== "1" &&
    process.platform === "darwin"
  ) {
    const appBundleDir = await resolvePackedMacAppBundle(context.appOutDir);
    const expectedAppId = context?.packager?.appInfo?.id || "com.commonswarm.desktop";
    await adhocSignAndVerifyMacAppBundle(appBundleDir, { expectedAppId });
  }
  const requirePublicConfig = process.env.CS_DESKTOP_REQUIRE_PUBLIC_CONFIG === "1";
  const result = await auditPackedDesktopBundle(context.appOutDir, {
    requirePublicConfig,
    requireRuntimeEntries: requirePublicConfig,
  });
  if (stagedEngineDir && result.engineDirsAudited < 1) {
    throw new Error("Desktop afterPack expected bundled engine directory to be audited.");
  }
  if (stagedCliDir && result.cliDirsAudited < 1) {
    throw new Error("Desktop afterPack expected bundled CLI directory to be audited.");
  }
}
