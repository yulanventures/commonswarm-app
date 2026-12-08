#!/usr/bin/env node
/**
 * Upstream mirror keeper driven by `shell/UPSTREAM_MIRROR.json`.
 *
 * The fork boundary has four parts:
 *   1. mirrored  - upstream files copied byte for byte into a mirror root. Never edited here.
 *   2. wrapped   - upstream files copied byte for byte into a mirror root AND wrapped by a
 *                  shim at the same relative path under a shim root (importing the stock
 *                  original via `~upstream/*` or a relative path leaving the shim root).
 *                  The upstream blob is hash-checked and sync reports when the original changes.
 *   3. shimmed   - upstream module paths the mirror imports that CommonSwarm replaces completely,
 *                  at the same relative path under a shim root. The upstream blob is recorded
 *                  so a sync can say when upstream changed a file we replaced.
 *   4. everything else under `apps/web/src` - CommonSwarm's own layer.
 *
 * Commands:
 *   verify                      Offline. Every mirrored/wrapped file hashes to its manifest blob,
 *                               mirrored/wrapped/shimmed sets are disjoint, and the pin agrees
 *                               with UPSTREAM_PIN.json.
 *   sync --from <checkout>      Copy every mirrored/wrapped file from an upstream checkout at the
 *        [--add <path>...]      pinned commit, record blobs, and report wrapped/shimmed drift.
 *        [--advance]            Accept the checkout's HEAD as the new pin and automatically update
 *                               UPSTREAM_PIN.json, THIRD_PARTY_NOTICES.md, attribution.ts,
 *                               deploy/host-engine/engine-pin.json, and engine build pin comment.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_SHELL_ROOT = resolve(SCRIPT_DIR, "..");
export const MIRROR_MANIFEST = "UPSTREAM_MIRROR.json";
/** The fixed mirror mappings. The hygiene exemption and bundler are pinned to the same paths. */
export const FIXED_MIRROR_ROOTS = Object.freeze([
  Object.freeze({
    upstream: "apps/web/src/",
    local: "apps/web/upstream/src/",
    shims: "apps/web/src/upstream-shims/",
  }),
  Object.freeze({
    upstream: "apps/mobile/src/",
    local: "apps/mobile/upstream/src/",
    shims: "apps/mobile/src/upstream-shims/",
  }),
  Object.freeze({
    upstream: "packages/contracts/src/",
    local: "packages/upstream-orchestration/upstream/contracts/",
    shims: "packages/upstream-orchestration/src/shims/contracts/",
  }),
  Object.freeze({
    upstream: "packages/client-runtime/src/",
    local: "packages/upstream-orchestration/upstream/client-runtime/",
    shims: "packages/upstream-orchestration/src/shims/client-runtime/",
  }),
  Object.freeze({
    upstream: "packages/shared/src/",
    local: "packages/upstream-orchestration/upstream/shared/",
    shims: "packages/upstream-orchestration/src/shims/shared/",
  }),
]);
export const MIRROR_ROOTS = FIXED_MIRROR_ROOTS[0];

/** Git blob id of a byte buffer, so manifest entries compare directly with `git ls-tree`. */
export function gitBlobSha(bytes) {
  return createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
}

export function loadMirrorManifest(shellRoot = DEFAULT_SHELL_ROOT) {
  const manifest = JSON.parse(readFileSync(join(shellRoot, MIRROR_MANIFEST), "utf8"));
  if (!/^[0-9a-f]{40}$/.test(String(manifest?.pinnedCommit ?? ""))) {
    throw new Error(`${MIRROR_MANIFEST}: pinnedCommit must be a 40-hex commit.`);
  }
  const rootsMatch =
    Array.isArray(manifest.roots) &&
    manifest.roots.length === FIXED_MIRROR_ROOTS.length &&
    FIXED_MIRROR_ROOTS.every(
      (expected, index) =>
        manifest.roots[index]?.upstream === expected.upstream &&
        manifest.roots[index]?.local === expected.local &&
        manifest.roots[index]?.shims === expected.shims,
    );
  if (!rootsMatch) {
    throw new Error(`${MIRROR_MANIFEST}: roots must be exactly ${JSON.stringify(FIXED_MIRROR_ROOTS)}.`);
  }
  for (const key of ["mirrored", "shimmed", "moduleShims"]) {
    if (manifest[key] === null || typeof manifest[key] !== "object" || Array.isArray(manifest[key])) {
      throw new Error(`${MIRROR_MANIFEST}: ${key} must be an object.`);
    }
  }
  if (manifest.wrapped === undefined) {
    manifest.wrapped = {};
  } else if (manifest.wrapped === null || typeof manifest.wrapped !== "object" || Array.isArray(manifest.wrapped)) {
    throw new Error(`${MIRROR_MANIFEST}: wrapped must be an object.`);
  }
  return manifest;
}

/** Map an upstream repository path to its place in a mirror or shim root. */
export function localPathFor(manifest, upstreamPath, kind = "local") {
  if (upstreamPath.includes("..") || upstreamPath.startsWith("/")) {
    throw new Error(`Unsafe upstream path: ${upstreamPath}`);
  }
  const root = manifest.roots
    .filter((r) => upstreamPath.startsWith(r.upstream))
    .sort((a, b) => b.upstream.length - a.upstream.length)[0];
  if (!root) throw new Error(`No mirror root covers upstream path: ${upstreamPath}`);
  return root[kind] + upstreamPath.slice(root.upstream.length);
}

function walk(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

/**
 * Offline integrity check of the fork boundary.
 * @returns {{ ok: boolean; mirrored: number; wrapped: number; shimmed: number; problems: string[] }}
 */
export function verifyMirror(shellRoot = DEFAULT_SHELL_ROOT) {
  const manifest = loadMirrorManifest(shellRoot);
  const problems = [];
  const pin = JSON.parse(readFileSync(join(shellRoot, "UPSTREAM_PIN.json"), "utf8"));
  if (pin.pinnedCommit !== manifest.pinnedCommit) {
    problems.push(`pin mismatch: UPSTREAM_PIN.json ${pin.pinnedCommit} vs ${MIRROR_MANIFEST} ${manifest.pinnedCommit}`);
  }
  if (pin.upstreamRepository !== manifest.upstreamRepository) {
    problems.push("upstreamRepository differs between UPSTREAM_PIN.json and the mirror manifest");
  }

  const expectedLocal = new Set();
  for (const [upstreamPath, blob] of Object.entries(manifest.mirrored)) {
    const local = localPathFor(manifest, upstreamPath);
    expectedLocal.add(local);
    const full = join(shellRoot, local);
    if (!existsSync(full)) {
      problems.push(`missing mirrored file: ${local}`);
      continue;
    }
    const actual = gitBlobSha(readFileSync(full));
    if (actual !== blob) problems.push(`edited mirrored file: ${local} (${actual} != ${blob})`);
    if (Object.hasOwn(manifest.shimmed, upstreamPath)) {
      problems.push(`path is both mirrored and shimmed: ${upstreamPath}`);
    }
    if (Object.hasOwn(manifest.wrapped, upstreamPath)) {
      problems.push(`path is both mirrored and wrapped: ${upstreamPath}`);
    }
  }
  for (const [upstreamPath, entry] of Object.entries(manifest.wrapped)) {
    const local = localPathFor(manifest, upstreamPath, "local");
    expectedLocal.add(local);
    const fullLocal = join(shellRoot, local);
    if (!existsSync(fullLocal)) {
      problems.push(`missing wrapped original: ${local}`);
    } else {
      const actual = gitBlobSha(readFileSync(fullLocal));
      if (actual !== entry?.upstreamBlob) {
        problems.push(`edited wrapped original: ${local} (${actual} != ${entry?.upstreamBlob})`);
      }
    }
    const shim = localPathFor(manifest, upstreamPath, "shims");
    if (!existsSync(join(shellRoot, shim))) {
      problems.push(`missing wrapper shim: ${shim}`);
    }
    if (!/^[0-9a-f]{40}$/.test(String(entry?.upstreamBlob ?? ""))) {
      problems.push(`wrapped entry has no recorded upstream blob: ${upstreamPath}`);
    }
    if (typeof entry?.why !== "string" || entry.why.length < 8) {
      problems.push(`wrapped entry has no reason: ${upstreamPath}`);
    }
    if (Object.hasOwn(manifest.shimmed, upstreamPath)) {
      problems.push(`path is both wrapped and shimmed: ${upstreamPath}`);
    }
  }
  for (const root of manifest.roots) {
    for (const full of walk(join(shellRoot, root.local))) {
      const rel = relative(shellRoot, full).replaceAll("\\", "/");
      if (!expectedLocal.has(rel)) problems.push(`file in mirror root is not in the manifest: ${rel}`);
    }
  }
  for (const [upstreamPath, shim] of Object.entries(manifest.shimmed)) {
    const local = localPathFor(manifest, upstreamPath, "shims");
    if (!existsSync(join(shellRoot, local))) problems.push(`missing shim: ${local}`);
    if (!/^[0-9a-f]{40}$/.test(String(shim?.upstreamBlob ?? ""))) {
      problems.push(`shim has no recorded upstream blob: ${upstreamPath}`);
    }
    if (typeof shim?.why !== "string" || shim.why.length < 8) problems.push(`shim has no reason: ${upstreamPath}`);
  }
  for (const [specifier, shim] of Object.entries(manifest.moduleShims)) {
    if (!existsSync(join(shellRoot, String(shim?.local ?? "")))) problems.push(`missing module shim: ${specifier}`);
    if (typeof shim?.why !== "string" || shim.why.length < 8) problems.push(`module shim has no reason: ${specifier}`);
  }
  return {
    ok: problems.length === 0,
    mirrored: Object.keys(manifest.mirrored).length,
    wrapped: Object.keys(manifest.wrapped).length,
    shimmed: Object.keys(manifest.shimmed).length + Object.keys(manifest.moduleShims).length,
    problems,
  };
}

function git(checkout, args) {
  return execFileSync("git", ["-C", checkout, ...args], { encoding: "utf8" }).trim();
}

/**
 * Update all pin bookkeeping files in lockstep when advancing the upstream pin.
 *
 * Updates:
 * - `shell/UPSTREAM_PIN.json`
 * - `shell/THIRD_PARTY_NOTICES.md` (if present)
 * - `shell/packages/contracts/src/attribution.ts` (if present)
 * - `deploy/host-engine/engine-pin.json` (if present at repo root)
 * - `scripts/build-commonswarm-engine.mjs` pin comment (if present at repo root)
 *
 * Fails closed if the upstream LICENSE blob changed unexpectedly or a required pin marker is missing.
 */
export function updatePinMetadata(shellRoot, { pinnedCommit, pinnedDate, upstreamLicenseBlob = null }) {
  if (!/^[0-9a-f]{40}$/.test(pinnedCommit)) {
    throw new Error(`Invalid pinnedCommit: ${pinnedCommit}`);
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(pinnedDate)) {
    throw new Error(`Invalid pinnedDate: ${pinnedDate}`);
  }

  const updatedFiles = [];

  // 1. shell/UPSTREAM_PIN.json
  const pinPath = join(shellRoot, "UPSTREAM_PIN.json");
  const pin = JSON.parse(readFileSync(pinPath, "utf8"));
  if (upstreamLicenseBlob !== null && pin.upstreamLicenseBlob && upstreamLicenseBlob !== pin.upstreamLicenseBlob) {
    throw new Error(
      `Upstream LICENSE blob changed (${pin.upstreamLicenseBlob} -> ${upstreamLicenseBlob}); review MIT license text manually before advancing the pin.`,
    );
  }
  const licenseBlob = upstreamLicenseBlob ?? pin.upstreamLicenseBlob ?? "";
  pin.pinnedCommit = pinnedCommit;
  pin.pinnedDate = pinnedDate;
  if (typeof pin.upstreamLicenseVerifiedAt === "string") {
    pin.upstreamLicenseVerifiedAt = pinnedDate;
  }
  writeFileSync(pinPath, `${JSON.stringify(pin, null, 2)}\n`);
  updatedFiles.push("shell/UPSTREAM_PIN.json");

  // 2. shell/THIRD_PARTY_NOTICES.md
  const noticesPath = join(shellRoot, "THIRD_PARTY_NOTICES.md");
  if (existsSync(noticesPath)) {
    const notices = readFileSync(noticesPath, "utf8");
    const noticeRe = /\(pinned at commit `[0-9a-f]{40}`, \d{4}-\d{2}-\d{2}, `LICENSE` blob `[0-9a-f]{40}`\)/;
    if (!noticeRe.test(notices)) {
      throw new Error("Could not locate pinned commit metadata line in THIRD_PARTY_NOTICES.md.");
    }
    const nextNotices = notices.replace(
      noticeRe,
      `(pinned at commit \`${pinnedCommit}\`, ${pinnedDate}, \`LICENSE\` blob \`${licenseBlob}\`)`,
    );
    writeFileSync(noticesPath, nextNotices);
    updatedFiles.push("shell/THIRD_PARTY_NOTICES.md");
  }

  // 3. shell/packages/contracts/src/attribution.ts
  const attributionPath = join(shellRoot, "packages/contracts/src/attribution.ts");
  if (existsSync(attributionPath)) {
    const attribution = readFileSync(attributionPath, "utf8");
    const fieldRe = /(upstreamPinnedCommit:\s*")[0-9a-f]{40}(")/;
    const stmtRe = /(\(pinned at )[0-9a-f]{40}(\))/;
    if (!fieldRe.test(attribution) || !stmtRe.test(attribution)) {
      throw new Error("Could not locate pinned commit metadata in packages/contracts/src/attribution.ts.");
    }
    const nextAttribution = attribution
      .replace(fieldRe, `$1${pinnedCommit}$2`)
      .replace(stmtRe, `$1${pinnedCommit}$2`);
    writeFileSync(attributionPath, nextAttribution);
    updatedFiles.push("shell/packages/contracts/src/attribution.ts");
  }

  // 4. Repo-root host-engine pin metadata (outside shell/).
  const repoRoot = resolve(shellRoot, "..");
  const enginePinPath = join(repoRoot, "deploy/host-engine/engine-pin.json");
  let missingOverlayPatch = null;
  if (existsSync(enginePinPath)) {
    const rawEnginePin = readFileSync(enginePinPath, "utf8");
    let nextEnginePin = rawEnginePin;
    const commitFieldRe = /("pinnedCommit":\s*")[0-9a-f]{40}(")/;
    const dateFieldRe = /("pinnedDate":\s*")\d{4}-\d{2}-\d{2}(")/;
    if (!commitFieldRe.test(nextEnginePin) || !dateFieldRe.test(nextEnginePin)) {
      throw new Error("Could not locate pinnedCommit/pinnedDate fields in deploy/host-engine/engine-pin.json.");
    }
    nextEnginePin = nextEnginePin
      .replace(commitFieldRe, `$1${pinnedCommit}$2`)
      .replace(dateFieldRe, `$1${pinnedDate}$2`);
    const overlayFieldRe = /("providerMcpOverlayCommit":\s*")[0-9a-f]{40}(")/;
    if (overlayFieldRe.test(nextEnginePin)) {
      nextEnginePin = nextEnginePin.replace(overlayFieldRe, `$1${pinnedCommit}$2`);
    }
    // Validate JSON parses cleanly before writing.
    JSON.parse(nextEnginePin);
    writeFileSync(enginePinPath, nextEnginePin);
    updatedFiles.push("deploy/host-engine/engine-pin.json");

    const expectedPatchRel = `deploy/host-engine/${pinnedCommit}.patch`;
    if (!existsSync(join(repoRoot, expectedPatchRel))) {
      missingOverlayPatch = expectedPatchRel;
    }
  }

  // 5. scripts/build-commonswarm-engine.mjs pin comment (if present).
  const engineBuildPath = join(repoRoot, "scripts/build-commonswarm-engine.mjs");
  if (existsSync(engineBuildPath)) {
    const engineBuild = readFileSync(engineBuildPath, "utf8");
    const commentRe = /(\/\/ Mirror upstream `scripts\/lib\/cli-external-packages\.ts` \(pinned `)[0-9a-f]{40}(`\)\.)/;
    if (commentRe.test(engineBuild)) {
      const nextEngineBuild = engineBuild.replace(commentRe, `$1${pinnedCommit}$2`);
      writeFileSync(engineBuildPath, nextEngineBuild);
      updatedFiles.push("scripts/build-commonswarm-engine.mjs");
    }
  }

  return { updatedFiles, missingOverlayPatch };
}

export function syncMirror(shellRoot, { from, add = [], advance = false }) {
  const manifest = loadMirrorManifest(shellRoot);
  const head = git(from, ["rev-parse", "HEAD"]);
  let pinUpdatedFiles = [];
  let missingOverlayPatch = null;
  if (head !== manifest.pinnedCommit) {
    if (!advance) {
      throw new Error(`Checkout is at ${head} but the pin is ${manifest.pinnedCommit}. Check out the pin, or pass --advance.`);
    }
    const pinnedDate = git(from, ["log", "-1", "--format=%cs"]);
    let upstreamLicenseBlob = null;
    try {
      upstreamLicenseBlob = git(from, ["rev-parse", "HEAD:LICENSE"]);
    } catch {
      upstreamLicenseBlob = null;
    }
    const pinResult = updatePinMetadata(shellRoot, {
      pinnedCommit: head,
      pinnedDate,
      upstreamLicenseBlob,
    });
    pinUpdatedFiles = pinResult.updatedFiles;
    missingOverlayPatch = pinResult.missingOverlayPatch;
    manifest.pinnedCommit = head;
  }
  for (const path of add) manifest.mirrored[path] ??= "";

  const changed = [];
  for (const upstreamPath of Object.keys(manifest.mirrored).sort()) {
    const bytes = readFileSync(join(from, upstreamPath));
    const blob = gitBlobSha(bytes);
    if (blob !== git(from, ["rev-parse", `HEAD:${upstreamPath}`])) {
      throw new Error(`Checkout has local edits in ${upstreamPath}; sync needs a clean checkout.`);
    }
    if (manifest.mirrored[upstreamPath] !== blob) changed.push(upstreamPath);
    manifest.mirrored[upstreamPath] = blob;
    const target = join(shellRoot, localPathFor(manifest, upstreamPath));
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, bytes);
  }
  const wrappedDrift = [];
  for (const [upstreamPath, entry] of Object.entries(manifest.wrapped).sort(([a], [b]) => a.localeCompare(b))) {
    const bytes = readFileSync(join(from, upstreamPath));
    const blob = gitBlobSha(bytes);
    if (blob !== git(from, ["rev-parse", `HEAD:${upstreamPath}`])) {
      throw new Error(`Checkout has local edits in ${upstreamPath}; sync needs a clean checkout.`);
    }
    if (entry.upstreamBlob && entry.upstreamBlob !== blob) wrappedDrift.push(upstreamPath);
    entry.upstreamBlob = blob;
    const target = join(shellRoot, localPathFor(manifest, upstreamPath, "local"));
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, bytes);
  }
  const shimDrift = [];
  for (const [upstreamPath, shim] of Object.entries(manifest.shimmed)) {
    const blob = git(from, ["rev-parse", `HEAD:${upstreamPath}`]);
    if (shim.upstreamBlob && shim.upstreamBlob !== blob) shimDrift.push(upstreamPath);
    shim.upstreamBlob = blob;
  }
  manifest.mirrored = Object.fromEntries(Object.entries(manifest.mirrored).sort(([a], [b]) => a.localeCompare(b)));
  manifest.wrapped = Object.fromEntries(Object.entries(manifest.wrapped).sort(([a], [b]) => a.localeCompare(b)));
  manifest.shimmed = Object.fromEntries(Object.entries(manifest.shimmed).sort(([a], [b]) => a.localeCompare(b)));
  writeFileSync(join(shellRoot, MIRROR_MANIFEST), `${JSON.stringify(manifest, null, 2)}\n`);
  return {
    pinnedCommit: manifest.pinnedCommit,
    changed,
    wrappedDrift,
    shimDrift,
    pinUpdatedFiles,
    missingOverlayPatch,
  };
}

function main(argv) {
  const [command, ...rest] = argv;
  if (command === "verify") {
    const result = verifyMirror();
    if (!result.ok) {
      console.error(`upstream mirror check FAILED (${result.problems.length}):`);
      for (const p of result.problems) console.error(`  - ${p}`);
      process.exit(1);
    }
    console.log(`upstream mirror ok: ${result.mirrored} mirrored, ${result.wrapped} wrapped, ${result.shimmed} shimmed`);
    return;
  }
  if (command === "sync") {
    const opts = { from: "", add: [], advance: false };
    for (let i = 0; i < rest.length; i += 1) {
      if (rest[i] === "--from") opts.from = resolve(rest[(i += 1)] ?? "");
      else if (rest[i] === "--advance") opts.advance = true;
      else if (rest[i] === "--add") {
        while (rest[i + 1] && !rest[i + 1].startsWith("--")) opts.add.push(rest[(i += 1)]);
      } else throw new Error(`Unknown argument: ${rest[i]}`);
    }
    if (!opts.from) throw new Error("sync needs --from <upstream checkout>");
    const result = syncMirror(DEFAULT_SHELL_ROOT, opts);
    console.log(`synced at ${result.pinnedCommit}: ${result.changed.length} mirrored file(s) changed`);
    for (const p of result.changed) console.log(`  ~ ${p}`);
    if (result.pinUpdatedFiles.length > 0) {
      console.log(`updated pin metadata (${result.pinUpdatedFiles.length}):`);
      for (const p of result.pinUpdatedFiles) console.log(`  * ${p}`);
    }
    if (result.missingOverlayPatch) {
      console.log(`engine overlay patch needed for new pin: ${result.missingOverlayPatch}`);
    }
    if (result.wrappedDrift.length > 0) {
      console.log("upstream changed files CommonSwarm wraps; review each wrapper:");
      for (const p of result.wrappedDrift) console.log(`  ^ ${p}`);
    }
    if (result.shimDrift.length > 0) {
      console.log("upstream changed files CommonSwarm shims; review each shim:");
      for (const p of result.shimDrift) console.log(`  ! ${p}`);
    }
    return;
  }
  console.error("usage: upstream-mirror.mjs verify | sync --from <checkout> [--add <path>...] [--advance]");
  process.exit(2);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2));
}
