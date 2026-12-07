#!/usr/bin/env node
/**
 * Upstream mirror keeper driven by `shell/UPSTREAM_MIRROR.json`.
 *
 * The fork boundary has three parts:
 *   1. mirrored  - upstream files copied byte for byte into a mirror root. Never edited here.
 *   2. shimmed   - upstream module paths the mirror imports that CommonSwarm implements itself,
 *                  at the same relative path under a shim root. The upstream blob is recorded
 *                  so a sync can say when upstream changed a file we replaced.
 *   3. everything else under `apps/web/src` - CommonSwarm's own layer.
 *
 * Commands:
 *   verify                      Offline. Every mirrored file hashes to its manifest blob, no path is
 *                               both mirrored and shimmed, and the pin agrees with UPSTREAM_PIN.json.
 *   sync --from <checkout>      Copy every manifest file from an upstream checkout at the pinned
 *        [--add <path>...]      commit, record blobs, and report shimmed files upstream changed.
 *        [--advance]            Accept the checkout's HEAD as the new pin (also rewrites
 *                               UPSTREAM_PIN.json; notices and attribution are updated by hand).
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
 * @returns {{ ok: boolean; mirrored: number; shimmed: number; problems: string[] }}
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
    shimmed: Object.keys(manifest.shimmed).length + Object.keys(manifest.moduleShims).length,
    problems,
  };
}

function git(checkout, args) {
  return execFileSync("git", ["-C", checkout, ...args], { encoding: "utf8" }).trim();
}

function syncMirror(shellRoot, { from, add, advance }) {
  const manifest = loadMirrorManifest(shellRoot);
  const head = git(from, ["rev-parse", "HEAD"]);
  if (head !== manifest.pinnedCommit) {
    if (!advance) {
      throw new Error(`Checkout is at ${head} but the pin is ${manifest.pinnedCommit}. Check out the pin, or pass --advance.`);
    }
    manifest.pinnedCommit = head;
    const pinPath = join(shellRoot, "UPSTREAM_PIN.json");
    const pin = JSON.parse(readFileSync(pinPath, "utf8"));
    pin.pinnedCommit = head;
    pin.pinnedDate = git(from, ["log", "-1", "--format=%cs"]);
    writeFileSync(pinPath, `${JSON.stringify(pin, null, 2)}\n`);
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
  const shimDrift = [];
  for (const [upstreamPath, shim] of Object.entries(manifest.shimmed)) {
    const blob = git(from, ["rev-parse", `HEAD:${upstreamPath}`]);
    if (shim.upstreamBlob && shim.upstreamBlob !== blob) shimDrift.push(upstreamPath);
    shim.upstreamBlob = blob;
  }
  manifest.mirrored = Object.fromEntries(Object.entries(manifest.mirrored).sort(([a], [b]) => a.localeCompare(b)));
  manifest.shimmed = Object.fromEntries(Object.entries(manifest.shimmed).sort(([a], [b]) => a.localeCompare(b)));
  writeFileSync(join(shellRoot, MIRROR_MANIFEST), `${JSON.stringify(manifest, null, 2)}\n`);
  return { pinnedCommit: manifest.pinnedCommit, changed, shimDrift };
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
    console.log(`upstream mirror ok: ${result.mirrored} mirrored, ${result.shimmed} shimmed`);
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
