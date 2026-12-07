/**
 * Hardened Electron V8 bytecode compile cache (`compileCache` / `serverCompileCache`).
 *
 * Security invariants:
 * - Writes strictly inside app-owned `userData/compile-cache/<version-key>/<processKind>`
 *   (NEVER shared `/tmp` or shared `$XDG_CACHE_HOME`, zero cross-profile sharing).
 * - Creates cache directories with mode `0700` and refuses to follow pre-existing symlinks.
 * - Scopes every cache directory to exact app version + Electron/Node/platform/arch/V8 ABI tag,
 *   and best-effort prunes stale version directories on upgrade.
 * - Clean fail-open fallback on any filesystem or Node module cache error so Desktop startup
 *   never fails if compile cache is unavailable or read-only.
 */
import {
  chmodSync,
  existsSync,
  linkSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
} from "node:fs";
import { createHash } from "node:crypto";
import * as NodeModule from "node:module";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import * as NodeV8 from "node:v8";
import * as NodeZlib from "node:zlib";

export type CompileCacheProcessKind = "main" | "engine";

export interface CompileCacheResult {
  readonly enabled: boolean;
  readonly directory: string | null;
  readonly preparedSeeded: boolean;
  readonly reason?: string;
}

export interface EnableDesktopCompileCacheOptions {
  readonly userDataDir: string;
  readonly appVersion: string;
  readonly processKind: CompileCacheProcessKind;
  readonly preparedResourcesDir?: string | null;
  readonly entryPath?: string | null;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly platform?: NodeJS.Platform;
  readonly arch?: string;
  readonly enableNodeCompileCache?: (directory: string) => unknown;
}

const SAFE_VERSION_RE = /[^A-Za-z0-9._-]+/g;
const PREPARED_FILE_HASH_RE = /^[a-f0-9]{8}$/;
const PREPARED_MODULE_REL_RE = /^(?:app|server)\.asar\/apps\/server\/dist\/[A-Za-z0-9._-]+\.mjs$/;

export function computeCompileCacheRuntimeTag(input?: {
  readonly appVersion?: string;
  readonly platform?: NodeJS.Platform;
  readonly arch?: string;
}): string {
  const appVer = (input?.appVersion ?? "0.0.0").trim().replace(SAFE_VERSION_RE, "_") || "0.0.0";
  const electronVer = process.versions?.electron ?? "node";
  const nodeVer = process.version ?? "unknown";
  const platform = input?.platform ?? process.platform;
  const arch = input?.arch ?? process.arch;
  let v8Tag = "0";
  try {
    v8Tag = String(NodeV8.cachedDataVersionTag());
  } catch {
    v8Tag = "0";
  }
  const digest = createHash("sha256")
    .update(`${appVer}|${electronVer}|${nodeVer}|${platform}|${arch}|${v8Tag}`, "utf8")
    .digest("hex")
    .slice(0, 16);
  return `v-${appVer.slice(0, 32)}-${digest}`;
}

export function computePreparedServerRuntimeIdentity(input?: {
  readonly platform?: NodeJS.Platform;
  readonly arch?: string;
}): string {
  let v8Tag = "0";
  try {
    v8Tag = String(NodeV8.cachedDataVersionTag());
  } catch {
    v8Tag = "0";
  }
  return [
    process.versions?.electron ?? "",
    process.version ?? "",
    input?.platform ?? process.platform,
    input?.arch ?? process.arch,
    v8Tag,
  ].join("-");
}

export function computeServerCompileCacheKey(activeDir: string, filename: string): string {
  const rel = relative(activeDir, filename);
  return NodeZlib.crc32(rel, NodeZlib.crc32(Buffer.from([1])))
    .toString(16)
    .padStart(8, "0");
}

function isConfinedWithin(candidate: string, root: string): boolean {
  return candidate === root || candidate.startsWith(`${root}${sep}`);
}

function assertNotSymlinkIfExists(targetPath: string): void {
  if (!existsSync(targetPath)) return;
  const st = lstatSync(targetPath);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Compile cache path must be a real directory: ${targetPath}`);
  }
}

function ensurePrivateDir0700(dirPath: string): void {
  if (existsSync(dirPath)) {
    const st = lstatSync(dirPath);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`Refusing non-directory or symlink at compile cache path: ${dirPath}`);
    }
  } else {
    mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  }
  try {
    chmodSync(dirPath, 0o700);
  } catch {
    // Best-effort on non-POSIX filesystems.
  }
}

function pruneStaleVersionDirs(cacheBaseDir: string, currentVersionKey: string): void {
  try {
    for (const entry of readdirSync(cacheBaseDir, { withFileTypes: true })) {
      if (entry.name === currentVersionKey) continue;
      if (!entry.name.startsWith("v-")) continue;
      const candidate = join(cacheBaseDir, entry.name);
      const st = lstatSync(candidate);
      if (st.isSymbolicLink() || !st.isDirectory()) continue;
      rmSync(candidate, { recursive: true, force: true });
    }
  } catch {
    // Never fail startup while pruning stale compile cache directories.
  }
}

function resolveCanonicalUserDataRoot(rawUserDataDir: string): string {
  const resolved = resolve(rawUserDataDir);
  if (!resolved || !isAbsolute(resolved)) {
    throw new Error("userDataDir must be an absolute path.");
  }
  if (existsSync(resolved)) {
    const st = lstatSync(resolved);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`Refusing symlink or non-directory userDataDir: ${resolved}`);
    }
    const canonical = realpathSync(resolved);
    try {
      chmodSync(canonical, 0o700);
    } catch {
      // Best-effort on non-POSIX filesystems.
    }
    return canonical;
  }

  // Canonicalize the deepest existing trusted ancestor (e.g. macOS /var -> /private/var)
  // before creating missing app-owned leaf directories with mode 0700.
  const missingSegments: string[] = [];
  let cursor = resolved;
  while (!existsSync(cursor)) {
    const parent = dirname(cursor);
    if (parent === cursor) {
      throw new Error(`No existing ancestor directory for userDataDir: ${resolved}`);
    }
    missingSegments.unshift(basename(cursor));
    cursor = parent;
  }
  const canonicalAncestor = realpathSync(cursor);
  let current = canonicalAncestor;
  for (const segment of missingSegments) {
    current = join(current, segment);
    assertNotSymlinkIfExists(current);
    ensurePrivateDir0700(current);
  }
  const canonical = realpathSync(current);
  if (!isConfinedWithin(canonical, canonicalAncestor)) {
    throw new Error("Resolved userDataDir escaped ancestor confinement.");
  }
  return canonical;
}

/**
 * Resolve and create the app-owned, version-scoped `0700` compile cache directory
 * strictly inside `userDataDir`. Refuses relative paths or symlink escapes.
 */
export function resolveVersionedCompileCacheDir(input: {
  readonly userDataDir: string;
  readonly appVersion: string;
  readonly processKind: CompileCacheProcessKind;
  readonly platform?: NodeJS.Platform;
  readonly arch?: string;
}): string {
  const canonicalUserData = resolveCanonicalUserDataRoot(input.userDataDir);

  const cacheBaseDir = join(canonicalUserData, "compile-cache");
  assertNotSymlinkIfExists(cacheBaseDir);
  ensurePrivateDir0700(cacheBaseDir);

  const versionKey = computeCompileCacheRuntimeTag({
    appVersion: input.appVersion,
    platform: input.platform,
    arch: input.arch,
  });
  pruneStaleVersionDirs(cacheBaseDir, versionKey);

  const versionDir = join(cacheBaseDir, versionKey);
  assertNotSymlinkIfExists(versionDir);
  ensurePrivateDir0700(versionDir);

  const kindDir = join(versionDir, input.processKind);
  assertNotSymlinkIfExists(kindDir);
  ensurePrivateDir0700(kindDir);

  const canonicalKindDir = realpathSync(kindDir);
  if (!isConfinedWithin(canonicalKindDir, canonicalUserData)) {
    throw new Error("Resolved compile cache directory escaped userData confinement.");
  }
  return canonicalKindDir;
}

/**
 * Seed a prepared read-only server bytecode cache from signed app resources into an
 * app-owned writable `0700` active cache directory. Strictly validates manifest schema,
 * runtime identity, filename regex, and realpath confinement.
 */
export function seedPreparedServerCompileCache(input: {
  readonly preparedDir: string;
  readonly activeDir: string;
  readonly expectedRuntime?: string;
  readonly platform?: NodeJS.Platform;
  readonly arch?: string;
}): boolean {
  try {
    if (!existsSync(input.preparedDir)) return false;
    const canonicalPrepared = realpathSync(input.preparedDir);
    const manifestPath = join(canonicalPrepared, "manifest.json");
    if (!existsSync(manifestPath)) return false;
    const manifestStat = lstatSync(manifestPath);
    if (manifestStat.isSymbolicLink() || !manifestStat.isFile()) return false;

    const parsed: unknown = JSON.parse(readFileSync(manifestPath, "utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return false;
    const manifest = parsed as {
      readonly format?: unknown;
      readonly runtime?: unknown;
      readonly entries?: unknown;
    };
    const expectedRuntime =
      input.expectedRuntime ??
      computePreparedServerRuntimeIdentity({ platform: input.platform, arch: input.arch });
    if (
      manifest.format !== 1 ||
      manifest.runtime !== expectedRuntime ||
      !Array.isArray(manifest.entries) ||
      manifest.entries.length === 0
    ) {
      return false;
    }

    ensurePrivateDir0700(input.activeDir);
    const resourcesRoot = dirname(canonicalPrepared);

    for (const rawEntry of manifest.entries) {
      if (!rawEntry || typeof rawEntry !== "object" || Array.isArray(rawEntry)) return false;
      const entry = rawEntry as { readonly module?: unknown; readonly file?: unknown };
      if (
        typeof entry.module !== "string" ||
        typeof entry.file !== "string" ||
        !PREPARED_FILE_HASH_RE.test(entry.file) ||
        !PREPARED_MODULE_REL_RE.test(entry.module)
      ) {
        return false;
      }
      const source = join(canonicalPrepared, basename(entry.file));
      if (!existsSync(source)) return false;
      const sourceReal = realpathSync(source);
      if (!isConfinedWithin(sourceReal, canonicalPrepared)) return false;

      const destName = computeServerCompileCacheKey(
        input.activeDir,
        join(resourcesRoot, entry.module),
      );
      const destination = join(input.activeDir, destName);
      if (!existsSync(destination)) {
        try {
          if ((input.platform ?? process.platform) === "win32") {
            linkSync(sourceReal, destination);
          } else {
            symlinkSync(sourceReal, destination);
          }
        } catch {
          // Concurrent launch may have already created the entry.
        }
      }
      if (!existsSync(destination)) return false;
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Enable V8 compile cache for the Electron main process or packaged engine worker
 * strictly inside app-owned `userData` (`0700`, version-scoped, fail-open on error).
 */
export function enableDesktopCompileCache(options: EnableDesktopCompileCacheOptions): CompileCacheResult {
  try {
    const env = options.env ?? process.env;
    if (env.CS_DISABLE_COMPILE_CACHE === "1") {
      return { enabled: false, directory: null, preparedSeeded: false, reason: "disabled_by_env" };
    }
    // AppImage mount paths change every launch unless running a prepared server cache.
    const isAppImage = Boolean(env.APPIMAGE);
    const cacheDir = resolveVersionedCompileCacheDir({
      userDataDir: options.userDataDir,
      appVersion: options.appVersion,
      processKind: options.processKind,
      platform: options.platform,
      arch: options.arch,
    });

    let preparedSeeded = false;
    if (options.processKind === "engine" && options.preparedResourcesDir) {
      const preparedDir = join(options.preparedResourcesDir, "server-compile-cache");
      preparedSeeded = seedPreparedServerCompileCache({
        preparedDir,
        activeDir: cacheDir,
        platform: options.platform,
        arch: options.arch,
      });
    }

    if (isAppImage && !preparedSeeded) {
      return { enabled: false, directory: cacheDir, preparedSeeded: false, reason: "appimage_ephemeral_mount" };
    }

    const enableFn =
      options.enableNodeCompileCache ??
      (typeof NodeModule.enableCompileCache === "function"
        ? (dir: string) => NodeModule.enableCompileCache(dir)
        : null);
    if (!enableFn) {
      return { enabled: false, directory: cacheDir, preparedSeeded, reason: "node_api_unavailable" };
    }

    enableFn(cacheDir);
    return { enabled: true, directory: cacheDir, preparedSeeded };
  } catch (err) {
    return {
      enabled: false,
      directory: null,
      preparedSeeded: false,
      reason: err instanceof Error ? err.message : "compile_cache_error",
    };
  }
}
