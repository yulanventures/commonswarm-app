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
import { existsSync, mkdirSync, readFileSync, readdirSync, lstatSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, posix, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { browserImports, htmlSinks, isDeniedBrowserImport, isDeniedBrowserUrl, isReviewedHtmlSinkMirrorPath } from "./web-source-security.mjs";
import { desktopSourceViolations, isDeniedDesktopMirrorFile } from "./desktop-source-security.mjs";
import { isDeniedMobileMirrorFile, mobileSourceViolations } from "./mobile-source-security.mjs";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_SHELL_ROOT = resolve(SCRIPT_DIR, "..");
export const MIRROR_MANIFEST = "UPSTREAM_MIRROR.json";
export const MOBILE_MIRROR_ROOT = Object.freeze({
  upstream: "apps/mobile/src/",
  local: "apps/mobile/upstream/src/",
  shims: "apps/mobile/src/upstream-shims/",
  mode: "denylist",
});
export const DESKTOP_MIRROR_ROOT = Object.freeze({
  upstream: "apps/desktop/src/",
  local: "apps/desktop/upstream/src/",
  shims: "apps/desktop/src/upstream-shims/",
  mode: "denylist",
});
/** The fixed mirror mappings. The hygiene exemption and bundler are pinned to the same paths. */
const DEFINITION_PACKAGES = [
  "issue-tracker-linear", "provider-acp-registry", "provider-core", "provider-cursor", "provider-fx",
  "provider-kiro", "provider-muse", "provider-opencode", "provider-pi", "secret-provider-core",
  "secret-provider-definitions", "secret-provider-onepassword", "source-control-azure-devops",
  "source-control-bitbucket", "source-control-core", "source-control-cursor-origin",
  "source-control-definitions", "source-control-forgejo", "source-control-gitcafe",
  "source-control-github", "source-control-gitlab", "source-control-tanstack-source",
];
export const FIXED_MIRROR_ROOTS = Object.freeze([
  Object.freeze({
    upstream: "apps/web/src/",
    mode: "denylist",
    local: "apps/web/upstream/src/",
    shims: "apps/web/src/upstream-shims/",
  }),
  MOBILE_MIRROR_ROOT,
  DESKTOP_MIRROR_ROOT,
  Object.freeze({
    upstream: "packages/contracts/src/",
    mode: "denylist",
    local: "packages/upstream-orchestration/upstream/contracts/",
    shims: "packages/upstream-orchestration/src/shims/contracts/",
  }),
  Object.freeze({
    upstream: "packages/client-runtime/src/",
    mode: "denylist",
    local: "packages/upstream-orchestration/upstream/client-runtime/",
    shims: "packages/upstream-orchestration/src/shims/client-runtime/",
  }),
  Object.freeze({
    upstream: "packages/shared/src/",
    mode: "denylist",
    local: "packages/upstream-orchestration/upstream/shared/",
    shims: "packages/upstream-orchestration/src/shims/shared/",
  }),
  ...DEFINITION_PACKAGES.map((name) => Object.freeze({
    upstream: `packages/${name}/src/`,
    local: `packages/upstream-orchestration/upstream/definitions/${name}/`,
    shims: `packages/upstream-orchestration/src/shims/definitions/${name}/`,
    mode: "denylist",
  })),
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
        manifest.roots[index]?.mode === expected.mode &&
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
  if (upstreamPath.split("/").includes("..") || upstreamPath.startsWith("/") || upstreamPath.includes("\\")) {
    throw new Error(`Unsafe upstream path: ${upstreamPath}`);
  }
  const root = manifest.roots
    .filter((r) => upstreamPath.startsWith(r.upstream))
    .sort((a, b) => b.upstream.length - a.upstream.length)[0];
  if (!root) throw new Error(`No mirror root covers upstream path: ${upstreamPath}`);
  if (kind === "shims" && manifest.shimmed[upstreamPath]?.companyRoute === true) {
    const match = /^apps\/web\/src\/routes\/(pair|guest|connect|connect-agent|approve-agent)\.tsx$/.exec(upstreamPath);
    if (!match) throw new Error(`Invalid company route shim: ${upstreamPath}`);
    return `apps/web/src/company-routes/${match[1]}.tsx`;
  }
  return root[kind] + upstreamPath.slice(root.upstream.length);
}

export function isDeniedMirrorPath(manifest, upstreamPath) {
  return (upstreamPath.startsWith(DESKTOP_MIRROR_ROOT.upstream) &&
      isDeniedDesktopMirrorFile(upstreamPath.slice(DESKTOP_MIRROR_ROOT.upstream.length))) ||
    (upstreamPath.startsWith(MOBILE_MIRROR_ROOT.upstream) &&
      isDeniedMobileMirrorFile(upstreamPath.slice(MOBILE_MIRROR_ROOT.upstream.length))) ||
    Object.hasOwn(manifest.shimmed, upstreamPath) ||
    (manifest.denylist ?? []).some((path) => path.endsWith("/") ? upstreamPath.startsWith(path) : upstreamPath === path) ||
    /(?:^|\/)(?:tests|fixtures|__tests__|__fixtures__|__snapshots__)(?:\/|$)|\.(?:test|spec|story|stories|bench)(?:\.|\/)|\.(?:ico|svg|png|jpe?g|webp|gif|avif|mp[34]|woff2?|wasm|glb|ttf|otf|tgz|zip)$/i.test(upstreamPath);
}

function resolveImport(upstreamPath, specifier) {
  if (specifier.startsWith("~/")) return `apps/web/src/${specifier.slice(2)}`;
  if (specifier.startsWith(".")) return posix.normalize(posix.join(posix.dirname(upstreamPath), specifier));
  return specifier;
}

export function mirrorSourceProblems(manifest, upstreamPath, source) {
  if (!/\.[cm]?[jt]sx?$/.test(upstreamPath)) return [];
  if (upstreamPath.startsWith(MOBILE_MIRROR_ROOT.upstream)) {
    return mobileSourceViolations(manifest, upstreamPath, source);
  }
  if (upstreamPath.startsWith(DESKTOP_MIRROR_ROOT.upstream)) {
    return desktopSourceViolations(source).map((problem) => `${upstreamPath}: ${problem}`);
  }
  const problems = isReviewedHtmlSinkMirrorPath(upstreamPath)
    ? []
    : [...new Set(htmlSinks(source))].map((sink) => `${upstreamPath}: unreviewed HTML sink ${sink}`);
  if (isDeniedBrowserUrl(source)) problems.push(`${upstreamPath}: denied upstream service URL`);
  for (const rawSpecifier of new Set(browserImports(source))) {
    const specifier = rawSpecifier.split("?")[0];
    const target = resolveImport(upstreamPath, specifier);
    const blocked = (isDeniedBrowserImport(specifier) && !Object.hasOwn(manifest.moduleShims, specifier)) ||
      Boolean(manifest.stockWorkspaceExports?.[specifier] && isDeniedMirrorPath(manifest, manifest.stockWorkspaceExports[specifier])) ||
      (manifest.denylist ?? []).some((path) => path.endsWith("/")
        ? target.startsWith(path)
        : target === path || target === path.replace(/\.[cm]?[jt]sx?$/, ""));
    if (blocked && (isDeniedBrowserImport(specifier) || !manifest.reviewedShimImports?.[upstreamPath]?.includes(rawSpecifier))) {
      problems.push(`${upstreamPath}: unreviewed denied-module import ${specifier}`);
    }
  }
  return problems;
}

function walk(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (lstatSync(full).isDirectory()) walk(full, out);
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
    if (isDeniedMirrorPath(manifest, upstreamPath) && !Object.hasOwn(manifest.shimmed, upstreamPath)) {
      problems.push(`denied file in mirror manifest: ${upstreamPath}`);
    }
    expectedLocal.add(local);
    const full = join(shellRoot, local);
    if (!existsSync(full)) {
      problems.push(`missing mirrored file: ${local}`);
      continue;
    }
    if (!lstatSync(full).isFile()) {
      problems.push(`non-regular mirrored file: ${local}`);
      continue;
    }
    const bytes = readFileSync(full);
    const actual = gitBlobSha(bytes);
    problems.push(...mirrorSourceProblems(manifest, upstreamPath, bytes.toString("utf8")));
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
    if (isDeniedMirrorPath(manifest, upstreamPath) && !Object.hasOwn(manifest.shimmed, upstreamPath)) {
      problems.push(`denied wrapped original: ${upstreamPath}`);
    }
    expectedLocal.add(local);
    const fullLocal = join(shellRoot, local);
    if (!existsSync(fullLocal)) {
      problems.push(`missing wrapped original: ${local}`);
    } else if (!lstatSync(fullLocal).isFile()) {
      problems.push(`non-regular wrapped original: ${local}`);
    } else {
      const bytes = readFileSync(fullLocal);
      const actual = gitBlobSha(bytes);
      problems.push(...mirrorSourceProblems(manifest, upstreamPath, bytes.toString("utf8")));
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
      const upstreamPath = root.upstream + rel.slice(root.local.length);
      if (isDeniedMirrorPath(manifest, upstreamPath)) problems.push(`denied file in mirror root: ${rel}`);
      if (!expectedLocal.has(rel)) problems.push(`file in mirror root is not in the manifest: ${rel}`);
    }
  }
  for (const [upstreamPath, shim] of Object.entries(manifest.shimmed)) {
    const local = localPathFor(manifest, upstreamPath, "shims");
    const generatedRouteTree = shim?.generated === true && upstreamPath === "apps/web/src/routeTree.gen.ts";
    if (shim?.generated === true && !generatedRouteTree) {
      problems.push(`generated shim exemption is only allowed for apps/web/src/routeTree.gen.ts: ${upstreamPath}`);
    }
    if (!generatedRouteTree && !existsSync(join(shellRoot, local))) problems.push(`missing shim: ${local}`);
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

function syncStockExports(manifest, checkout, shellRoot) {
  const exports = {};
  for (const root of manifest.roots) {
    if (!root.upstream.startsWith("packages/")) continue;
    const base = root.upstream.slice(0, -"src/".length);
    const pkg = JSON.parse(git(checkout, ["show", `HEAD:${base}package.json`]));
    for (const [key, entry] of Object.entries(pkg.exports ?? {})) {
      const target = typeof entry === "string" ? entry : entry.import ?? entry.default;
      if (typeof target !== "string" || !target.startsWith("./src/") || key.includes("*")) continue;
      const upstream = base + target.slice(2);
      if (root.local.includes("/definitions/") && isDeniedMirrorPath(manifest, upstream) &&
          !existsSync(join(shellRoot, localPathFor(manifest, upstream, "shims")))) continue;
      const specifier = key === "." ? pkg.name : pkg.name + key.slice(1);
      exports[specifier] = upstream;
    }
  }
  return Object.fromEntries(Object.entries(exports).sort(([a], [b]) => a.localeCompare(b)));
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
  if (head !== manifest.pinnedCommit && !advance) {
    throw new Error(`Checkout is at ${head} but the pin is ${manifest.pinnedCommit}. Check out the pin, or pass --advance.`);
  }

  const tree = new Map(git(from, ["ls-tree", "-rz", "--full-tree", "HEAD", "--", ...manifest.roots.map(({ upstream }) => upstream)])
    .split("\0").filter(Boolean).map((entry) => {
      const tab = entry.indexOf("\t");
      const [mode, , blob] = entry.slice(0, tab).split(" ");
      return [entry.slice(tab + 1), { mode, blob }];
    }));
  if (manifest.stockWorkspaceExports) manifest.stockWorkspaceExports = syncStockExports(manifest, from, shellRoot);
  const automatic = (path) => manifest.roots.some((root) => root.mode === "denylist" && path.startsWith(root.upstream));
  const selected = new Set(Object.keys(manifest.mirrored).filter((path) => !automatic(path)));
  for (const path of add) {
    if (isDeniedMirrorPath(manifest, path)) throw new Error(`Cannot add denied mirror path: ${path}`);
    selected.add(path);
  }
  for (const path of tree.keys()) {
    if (automatic(path) && !isDeniedMirrorPath(manifest, path) && !Object.hasOwn(manifest.wrapped, path)) selected.add(path);
  }

  const changed = [];
  const removed = Object.keys(manifest.mirrored).filter((path) => !selected.has(path));
  const wrappedDrift = [];
  const shimDrift = [];
  const problems = [];
  const writes = new Map();
  const mirrored = {};
  function stageCopy(path, previousBlob, drift) {
    const entry = tree.get(path);
    if (!entry || !/^(?:100644|100755)$/.test(entry.mode)) throw new Error(`Upstream mirror path is missing or is not a regular file: ${path}`);
    if (isDeniedMirrorPath(manifest, path)) throw new Error(`Cannot copy denied mirror path: ${path}`);
    const source = join(from, path);
    if (!lstatSync(source).isFile()) throw new Error(`Checkout path is not a regular file: ${path}`);
    const bytes = readFileSync(source);
    if (gitBlobSha(bytes) !== entry.blob) throw new Error(`Checkout has local edits in ${path}; sync needs a clean checkout.`);
    problems.push(...mirrorSourceProblems(manifest, path, bytes.toString("utf8")));
    if (previousBlob !== entry.blob) drift.push(path);
    writes.set(localPathFor(manifest, path), bytes);
    return entry.blob;
  }
  for (const path of [...selected].sort()) mirrored[path] = stageCopy(path, manifest.mirrored[path], changed);
  for (const [path, entry] of Object.entries(manifest.wrapped)) {
    if (selected.has(path)) throw new Error(`Path is both mirrored and wrapped: ${path}`);
    entry.upstreamBlob = stageCopy(path, entry.upstreamBlob, wrappedDrift);
  }
  for (const [path, shim] of Object.entries(manifest.shimmed)) {
    const entry = tree.get(path);
    if (shim.upstreamBlob && shim.upstreamBlob !== entry?.blob) shimDrift.push(path);
    if (!entry) problems.push(`${path}: shimmed upstream path was removed; review the shim`);
    else shim.upstreamBlob = entry.blob;
  }
  if (problems.length > 0) {
    const drift = [...wrappedDrift, ...shimDrift].map((path) => `${path}: wrapped or shimmed upstream source changed`);
    throw new Error(`Upstream mirror review required:\n${[...problems, ...drift].join("\n")}`);
  }

  let pinUpdatedFiles = [];
  let missingOverlayPatch = null;
  if (head !== manifest.pinnedCommit) {
    const pinnedDate = git(from, ["log", "-1", "--format=%cs"]);
    const upstreamLicenseBlob = git(from, ["rev-parse", "HEAD:LICENSE"]);
    ({ updatedFiles: pinUpdatedFiles, missingOverlayPatch } = updatePinMetadata(shellRoot, {
      pinnedCommit: head, pinnedDate, upstreamLicenseBlob,
    }));
    manifest.pinnedCommit = head;
  }
  const repoRoot = resolve(shellRoot, "..");
  const upstreamModelManifestPath = join(from, "apps/server/src/provider/model-manifest.json");
  const localHostEngineDir = join(repoRoot, "deploy/host-engine");
  if (
    existsSync(localHostEngineDir) &&
    existsSync(upstreamModelManifestPath) &&
    lstatSync(upstreamModelManifestPath).isFile()
  ) {
    const manifestBytes = readFileSync(upstreamModelManifestPath);
    const localModelManifestPath = join(localHostEngineDir, "model-manifest.json");
    if (
      !existsSync(localModelManifestPath) ||
      !lstatSync(localModelManifestPath).isFile() ||
      !manifestBytes.equals(readFileSync(localModelManifestPath))
    ) {
      writeFileSync(localModelManifestPath, manifestBytes);
      pinUpdatedFiles.push("deploy/host-engine/model-manifest.json");
    }
  }
  for (const root of manifest.roots) {
    for (const full of walk(join(shellRoot, root.local))) {
      const local = relative(shellRoot, full).replaceAll("\\", "/");
      if (!writes.has(local)) rmSync(full);
    }
  }
  for (const [local, bytes] of writes) {
    const target = join(shellRoot, local);
    if (existsSync(target) && lstatSync(target).isFile() && bytes.equals(readFileSync(target))) continue;
    if (existsSync(target) && lstatSync(target).isSymbolicLink()) rmSync(target);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, bytes);
  }
  manifest.mirrored = mirrored;
  manifest.wrapped = Object.fromEntries(Object.entries(manifest.wrapped).sort(([a], [b]) => a.localeCompare(b)));
  manifest.shimmed = Object.fromEntries(Object.entries(manifest.shimmed).sort(([a], [b]) => a.localeCompare(b)));
  writeFileSync(join(shellRoot, MIRROR_MANIFEST), `${JSON.stringify(manifest, null, 2)}\n`);
  return {
    pinnedCommit: manifest.pinnedCommit,
    changed,
    removed,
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
    for (const p of result.removed) console.log(`  - ${p}`);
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
