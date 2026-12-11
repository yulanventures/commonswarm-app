/**
 * Metro upstream-overlay resolver and brand-rewrite transform for CommonSwarm Mobile.
 *
 * Mirrors `shell/apps/web/vite/upstream-overlay.ts`:
 * - Resolves imports from `apps/mobile/upstream/src/` and `apps/mobile/src/upstream-shims/`
 *   shim-first (with React Native platform extensions `.ios`/`.android`/`.native`), falling back
 *   to the byte-identical upstream mirror.
 * - Enforces canonical `realpathSync` containment on all mirror/shim resolutions and rejects
 *   symlink escapes and mirror relative escapes fail-closed (never falling through to Metro).
 * - Restricts `~upstream/*` imports strictly to `apps/mobile/src/upstream-shims/`.
 * - Maps upstream workspace package exports through `UPSTREAM_MIRROR.json#stockWorkspaceExports`
 *   (shim-first, fail-closed on denied paths).
 * - Blocks denied mobile imports, denied upstream URLs, and `node:*` imports fail-closed.
 * - Applies `brandRewriteRules` and per-file `brandRewrites` from `UPSTREAM_MIRROR.json` to
 *   mirrored upstream sources before Metro/Babel bundling.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { applyBrandRewrites, compileBrandRewriteRules } from "../../../scripts/brand-rewrites.mjs";
import { isDeniedMobileImport, isDeniedMobileUrl } from "../../../scripts/mobile-source-security.mjs";
import { isDeniedMirrorPath } from "../../../scripts/upstream-mirror.mjs";

const UPSTREAM_SCOPE = ["@t3", "tools/"].join("");
const WORDMARK_NAME = ["T3", "Wordmark"].join("");
const OVERLAY_SELF_PATH = fileURLToPath(import.meta.url);
const MOBILE_SECURITY_SELF_PATH = resolve(dirname(OVERLAY_SELF_PATH), "../../../scripts/mobile-source-security.mjs");

/**
 * Lean Slice 1A module shims for optional native/media packages and virtual upstream mobile modules.
 * Stripped security surfaces (Clerk, Expo Observe, Expo Updates, Expo Widgets) are NEVER shimmed
 * here and remain strictly denied by `isDeniedMobileImport`.
 */
export const MOBILE_OPTIONAL_MODULE_SHIMS = Object.freeze({
  [`${UPSTREAM_SCOPE}mobile-highlights-native`]: "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  [`${UPSTREAM_SCOPE}mobile-review-diff-native`]: "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  [`${UPSTREAM_SCOPE}mobile-source-text`]: "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  [`${UPSTREAM_SCOPE}mobile-terminal-native`]: "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  [`${UPSTREAM_SCOPE}mobile-device-stream`]: "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  [`${UPSTREAM_SCOPE}mobile-preview-stream`]: "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  [`${UPSTREAM_SCOPE}mobile-third-party-licenses`]: "apps/mobile/src/upstream-shims/_modules/mobile-third-party-licenses.ts",
  "expo-crypto": "apps/mobile/src/upstream-shims/_modules/expo-crypto.ts",
  "expo-audio": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "expo-camera": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "expo-document-picker": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "expo-image-manipulator": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "expo-image-picker": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "expo-keep-awake": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "expo-notifications": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "expo-paste-input": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "expo-quick-actions": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "expo-sensors": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "expo-sharing": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "expo-speech": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "expo-video": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "@react-native-menu/menu": "apps/mobile/src/upstream-shims/_modules/react-native-menu.tsx",
  "@material/material-color-utilities": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "@exodus/bytes": "apps/mobile/src/upstream-shims/_modules/exodus-bytes.ts",
  "@exodus/bytes/base64.js": "apps/mobile/src/upstream-shims/_modules/exodus-bytes.ts",
  "@exodus/bytes/encoding.js": "apps/mobile/src/upstream-shims/_modules/exodus-bytes.ts",
  "@exodus/bytes/utf8.js": "apps/mobile/src/upstream-shims/_modules/exodus-bytes.ts",
  "react-native-enriched-markdown": "apps/mobile/src/upstream-shims/_modules/react-native-enriched-markdown.tsx",
  "react-native-image-viewing": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "react-native-nitro-modules": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "react-native-pdf-jsi": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "react-native-webview": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "emojibase-data/en/shortcodes/cldr.json": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  "@zip.js/zip.js/index-native.cjs": "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
});

function buildPlatformExtensions(platform) {
  const plat = platform === "ios" || platform === "android" ? [`.${platform}`, ".native"] : [".native"];
  const exts = [""];
  for (const p of plat) {
    exts.push(`${p}.tsx`, `${p}.ts`, `${p}.jsx`, `${p}.js`);
  }
  exts.push(".tsx", ".ts", ".jsx", ".js", ".json");
  for (const p of plat) {
    exts.push(`/index${p}.tsx`, `/index${p}.ts`, `/index${p}.js`);
  }
  exts.push("/index.tsx", "/index.ts", "/index.js");
  return exts;
}

function probeFile(base, platform) {
  const cleanBase = base.replace(/\.[cm]?[jt]sx?$/, (ext) => {
    // Try exact file first when an explicit extension was given.
    return existsSync(base) && statSync(base).isFile() ? ext : "";
  });
  if (cleanBase !== base && existsSync(base) && statSync(base).isFile()) {
    return base;
  }
  const exts = buildPlatformExtensions(platform);
  for (const ext of exts) {
    const candidate = cleanBase + ext;
    if (existsSync(candidate) && statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}

function inside(file, dir) {
  return file === dir || file.startsWith(dir + sep);
}

function canonicalPath(p) {
  const abs = resolve(p);
  if (existsSync(abs)) {
    return realpathSync(abs);
  }
  const parent = dirname(abs);
  if (parent !== abs && existsSync(parent)) {
    return join(realpathSync(parent), basename(abs));
  }
  return abs;
}

function isEscapingRelative(rel) {
  return !rel || rel === ".." || rel.startsWith("../") || rel.startsWith("/");
}

export function createMobileOverlay(shellRoot) {
  const canonicalShellRoot = canonicalPath(shellRoot);
  const manifestPath = join(canonicalShellRoot, "UPSTREAM_MIRROR.json");
  const rawManifest = readFileSync(manifestPath, "utf8");
  const manifest = JSON.parse(rawManifest);
  const mobileRoot = manifest.roots.find((entry) => entry.upstream === "apps/mobile/src/");
  if (
    !mobileRoot ||
    mobileRoot.mode !== "denylist" ||
    mobileRoot.local !== "apps/mobile/upstream/src/" ||
    mobileRoot.shims !== "apps/mobile/src/upstream-shims/"
  ) {
    throw new Error("UPSTREAM_MIRROR.json must declare the fixed apps/mobile/src/ denylist mirror mapping.");
  }

  const canonicalMirrorRoot = resolve(canonicalShellRoot, mobileRoot.local);
  const canonicalShimRoot = resolve(canonicalShellRoot, mobileRoot.shims);
  const canonicalOptionalShimsRoot = join(canonicalShimRoot, "_modules");
  const canonicalMobileAppRoot = resolve(canonicalShellRoot, "apps/mobile");
  const canonicalMobileAssetsRoot = join(canonicalMobileAppRoot, "assets");
  const packageRoots = manifest.roots.filter(({ upstream }) => upstream.startsWith("packages/"));
  const canonicalPackageRoots = packageRoots.map((entry) => ({
    ...entry,
    shimDir: resolve(canonicalShellRoot, entry.shims),
    mirrorDir: resolve(canonicalShellRoot, entry.local),
  }));
  const allCanonicalMirrorRoots = [
    canonicalMirrorRoot,
    ...canonicalPackageRoots.map((entry) => entry.mirrorDir),
  ];

  // Declared owning shim roots for manifest.moduleShims (sorted longest-first so narrower roots win).
  const declaredShimRoots = [
    ...manifest.roots
      .filter((entry) => typeof entry.shims === "string" && entry.shims.length > 0)
      .map((entry) => {
        const rootDir = resolve(canonicalShellRoot, entry.shims);
        return { lexicalDir: rootDir, canonicalDir: rootDir };
      }),
    {
      lexicalDir: resolve(canonicalShellRoot, "packages/upstream-orchestration/src/shims"),
      canonicalDir: resolve(canonicalShellRoot, "packages/upstream-orchestration/src/shims"),
    },
  ].sort((a, b) => b.lexicalDir.length - a.lexicalDir.length);

  // Explicit cross-root allowlist for deliberate authored-shim imports (never mirror roots or repoRoot).
  const shimAllowedExternalDirs = [
    resolve(canonicalShellRoot, "apps/mobile/src"),
    canonicalMobileAssetsRoot,
    resolve(canonicalShellRoot, "packages/contracts/src"),
    resolve(canonicalShellRoot, "packages/runtime/src"),
    resolve(canonicalShellRoot, "packages/session-client/src"),
    resolve(canonicalShellRoot, "packages/cloud-transport/src"),
    resolve(canonicalShellRoot, "packages/upstream-orchestration/src/generated"),
  ];
  const shimAllowedExternalFiles = new Set([
    join(canonicalMobileAppRoot, "global.css"),
    join(canonicalMobileAppRoot, "generated-uniwind-default-theme-variables.json"),
  ]);

  const moduleShims = new Map(
    Object.entries(manifest.moduleShims ?? {}).map(([spec, shim]) => {
      const rawTarget = resolve(canonicalShellRoot, shim.local);
      const owner = declaredShimRoots.find((entry) => inside(rawTarget, entry.lexicalDir)) ?? null;
      return [spec, { rawTarget, owningRoot: owner?.canonicalDir ?? null }];
    }),
  );
  const optionalShims = new Map(
    Object.entries(MOBILE_OPTIONAL_MODULE_SHIMS).map(([spec, local]) => [
      spec,
      resolve(canonicalShellRoot, local),
    ]),
  );
  const formatjsStubRawTarget = resolve(
    canonicalShellRoot,
    "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
  );

  const patternRules = [
    ...compileBrandRewriteRules(manifest.brandRewriteRules, "vite"),
    ...compileBrandRewriteRules(
      (manifest.brandRewriteRules ?? []).filter((rule) => rule.scope === "stock"),
      "stock",
    ),
  ];

  const fileRewrites = new Map();
  for (const [upstreamPath, list] of Object.entries(manifest.brandRewrites ?? {})) {
    const matchedRoot = [mobileRoot, ...packageRoots].find((entry) => upstreamPath.startsWith(entry.upstream));
    if (matchedRoot) {
      fileRewrites.set(
        canonicalPath(resolve(canonicalShellRoot, matchedRoot.local, upstreamPath.slice(matchedRoot.upstream.length))),
        list,
      );
    }
  }

  const cacheKeySalt = createHash("sha256")
    .update(rawManifest)
    .update(readFileSync(OVERLAY_SELF_PATH, "utf8"))
    .update(readFileSync(MOBILE_SECURITY_SELF_PATH, "utf8"))
    .update("commonswarm-mobile-overlay-v3")
    .digest("hex")
    .slice(0, 16);

  function assertCanonicalFileInRoot(candidatePath, canonicalRoot, label) {
    const abs = resolve(candidatePath);
    if (!existsSync(abs) || !statSync(abs).isFile()) {
      throw new Error(`Missing or non-file overlay target (${label}): ${candidatePath}`);
    }
    const canonicalTarget = realpathSync(abs);
    if (!inside(canonicalTarget, canonicalRoot)) {
      throw new Error(`Canonical path escape rejected (${label}): ${candidatePath}`);
    }
    return canonicalTarget;
  }

  function resolveOverlayPath(roots, target, platform, upstreamPrefix) {
    if (isEscapingRelative(target)) {
      throw new Error(`Escaping overlay target rejected: ${target}`);
    }
    for (let i = 0; i < roots.length; i += 1) {
      const canonicalRoot = resolve(roots[i]);
      const candidateBase = resolve(canonicalRoot, target);
      if (!inside(candidateBase, canonicalRoot)) {
        throw new Error(`Escaping overlay target rejected: ${target}`);
      }
      const hit = probeFile(candidateBase, platform);
      if (hit) {
        const canonicalHit = assertCanonicalFileInRoot(hit, canonicalRoot, target);
        if (i === roots.length - 1 && upstreamPrefix) {
          const relFromMirror = relative(canonicalRoot, canonicalHit).replaceAll("\\", "/");
          const upstreamPath = upstreamPrefix + relFromMirror;
          if (isDeniedMirrorPath(manifest, upstreamPath)) {
            throw new Error(`Denied upstream mobile module: ${upstreamPath}`);
          }
        }
        return canonicalHit;
      }
    }
    return null;
  }

  function resolveMappedModuleShim(source) {
    const entry = moduleShims.get(source);
    if (!entry) return null;
    if (!entry.owningRoot) {
      throw new Error(`Mapped module shim outside allowed shim root (${source}): ${entry.rawTarget}`);
    }
    const canonicalHit = assertCanonicalFileInRoot(entry.rawTarget, entry.owningRoot, source);
    if (allCanonicalMirrorRoots.some((mirrorDir) => inside(canonicalHit, mirrorDir))) {
      throw new Error(`Mapped module shim may not resolve into mirror root (${source}): ${canonicalHit}`);
    }
    return { filePath: canonicalHit };
  }

  function resolveOptionalShimTarget(rawTarget, label) {
    if (!inside(rawTarget, canonicalOptionalShimsRoot)) {
      throw new Error(`Optional module shim outside _modules root (${label}): ${rawTarget}`);
    }
    return { filePath: assertCanonicalFileInRoot(rawTarget, canonicalOptionalShimsRoot, label) };
  }

  function resolveWordmarkShim(source) {
    const wordmarkPath = join(canonicalShimRoot, "components", "CommonSwarmWordmark.tsx");
    return { filePath: assertCanonicalFileInRoot(wordmarkPath, canonicalShimRoot, source) };
  }

  function resolveMirrorStaticAllowlist(relTarget) {
    if (relTarget === "../global.css") {
      return {
        filePath: assertCanonicalFileInRoot(
          join(canonicalMobileAppRoot, "global.css"),
          canonicalMobileAppRoot,
          relTarget,
        ),
      };
    }
    if (relTarget === "../generated-uniwind-default-theme-variables.json") {
      return {
        filePath: assertCanonicalFileInRoot(
          join(canonicalMobileAppRoot, "generated-uniwind-default-theme-variables.json"),
          canonicalMobileAppRoot,
          relTarget,
        ),
      };
    }
    if (relTarget.startsWith("../assets/") && /\.(?:png|jpe?g|webp|gif)$/i.test(relTarget)) {
      const assetName = relTarget.split("/").pop();
      const safeName =
        assetName && assetName !== "." && assetName !== ".." && !assetName.includes("\\") ? assetName : "";
      const localAsset = safeName ? join(canonicalMobileAssetsRoot, safeName) : "";
      const chosen =
        localAsset && existsSync(localAsset)
          ? localAsset
          : join(canonicalMobileAssetsRoot, "placeholder-icon.png");
      return {
        filePath: assertCanonicalFileInRoot(chosen, canonicalMobileAssetsRoot, relTarget),
      };
    }
    return null;
  }

  function resolveAllowedShimExternal(fromFile, sourceSpec, platform) {
    const candidate = resolve(dirname(fromFile), sourceSpec);
    const hit = probeFile(candidate, platform);
    if (!hit) {
      throw new Error(
        `Authored shim cross-root import could not be resolved safely: ${sourceSpec} from ${relative(canonicalShellRoot, fromFile)}`,
      );
    }
    const canonicalHit = canonicalPath(hit);
    if (!inside(canonicalHit, canonicalShellRoot)) {
      throw new Error(`Authored shim import escapes shell root: ${sourceSpec}`);
    }
    if (allCanonicalMirrorRoots.some((mirrorDir) => inside(canonicalHit, mirrorDir))) {
      throw new Error(
        `Authored shim may not import mirror files via relative path (use ~upstream/* or @stock/*): ${sourceSpec}`,
      );
    }
    const allowed =
      shimAllowedExternalFiles.has(canonicalHit) ||
      shimAllowedExternalDirs.some((dir) => inside(canonicalHit, dir));
    if (!allowed) {
      throw new Error(
        `Authored shim import outside allowed shell directories: ${sourceSpec} -> ${relative(canonicalShellRoot, canonicalHit)}`,
      );
    }
    return { filePath: canonicalHit };
  }

  function resolveMobileModule(rawSource, originModulePath, platform = "ios") {
    const queryStart = rawSource.indexOf("?");
    const source = queryStart === -1 ? rawSource : rawSource.slice(0, queryStart);
    const from = originModulePath ? canonicalPath(originModulePath.split("?")[0]) : "";

    if (moduleShims.has(source)) {
      return resolveMappedModuleShim(source);
    }
    if (isDeniedMobileImport(source)) {
      throw new Error(`Denied mobile import: ${source}`);
    }
    if (isDeniedMobileUrl(source)) {
      throw new Error(`Denied mobile URL import: ${source}`);
    }
    if (source.startsWith("node:") && !from.includes(`${sep}node_modules${sep}`)) {
      throw new Error(`Node import in mobile graph: ${source}`);
    }
    if (source === "expo" && from && inside(from, canonicalMirrorRoot)) {
      return resolveOptionalShimTarget(
        resolve(canonicalShellRoot, "apps/mobile/src/upstream-shims/_modules/expo-upstream-mirror.tsx"),
        source,
      );
    }
    if (optionalShims.has(source)) {
      return resolveOptionalShimTarget(optionalShims.get(source), source);
    }
    if (source.startsWith("@formatjs/")) {
      return resolveOptionalShimTarget(formatjsStubRawTarget, source);
    }
    if (source.startsWith(UPSTREAM_SCOPE) || source.startsWith("@stock/")) {
      const spec = source.replace(/^@stock\//, UPSTREAM_SCOPE);
      if (optionalShims.has(spec)) {
        return resolveOptionalShimTarget(optionalShims.get(spec), spec);
      }
      const upstream = manifest.stockWorkspaceExports?.[spec];
      if (!upstream) {
        throw new Error(
          `Unmapped pinned workspace export ${source} from ${from ? relative(canonicalShellRoot, from) : "<entry>"}`,
        );
      }
      const pkgEntry = canonicalPackageRoots.find((entry) => upstream.startsWith(entry.upstream));
      if (!pkgEntry) {
        throw new Error(`Workspace export outside pinned package roots: ${source} (${upstream})`);
      }
      const relInPkg = upstream.slice(pkgEntry.upstream.length);
      if (isEscapingRelative(relInPkg)) {
        throw new Error(`Escaping workspace export target rejected: ${source} (${upstream})`);
      }
      const shimBase = resolve(pkgEntry.shimDir, relInPkg);
      if (!inside(shimBase, pkgEntry.shimDir)) {
        throw new Error(`Escaping workspace shim target rejected: ${source} (${upstream})`);
      }
      const shimHit = probeFile(shimBase, platform);
      if (shimHit) {
        return { filePath: assertCanonicalFileInRoot(shimHit, pkgEntry.shimDir, source) };
      }
      if (isDeniedMirrorPath(manifest, upstream)) {
        throw new Error(`Denied workspace module: ${source}`);
      }
      const mirrorBase = resolve(pkgEntry.mirrorDir, relInPkg);
      if (!inside(mirrorBase, pkgEntry.mirrorDir)) {
        throw new Error(`Escaping workspace mirror target rejected: ${source} (${upstream})`);
      }
      const mirrorHit = probeFile(mirrorBase, platform);
      if (!mirrorHit) {
        throw new Error(`Missing mirrored workspace export ${source} (${upstream})`);
      }
      const canonicalMirrorHit = assertCanonicalFileInRoot(mirrorHit, pkgEntry.mirrorDir, source);
      const canonicalUpstreamPath =
        pkgEntry.upstream + relative(pkgEntry.mirrorDir, canonicalMirrorHit).replaceAll("\\", "/");
      if (isDeniedMirrorPath(manifest, canonicalUpstreamPath)) {
        throw new Error(`Denied workspace module: ${source} (${canonicalUpstreamPath})`);
      }
      return { filePath: canonicalMirrorHit };
    }

    if (source.startsWith("~upstream/")) {
      if (!inside(from, canonicalShimRoot)) {
        throw new Error(
          `~upstream/* imports are restricted to ${mobileRoot.shims} (importer: ${from ? relative(canonicalShellRoot, from) : "<entry>"}).`,
        );
      }
      const target = source.slice("~upstream/".length);
      const hit = resolveOverlayPath([canonicalMirrorRoot], target, platform, mobileRoot.upstream);
      return hit ? { filePath: hit } : null;
    }

    if (source.startsWith(".") && from) {
      // Package-internal relative imports inside mirrored orchestration packages.
      for (const pkgEntry of canonicalPackageRoots) {
        if (inside(from, pkgEntry.mirrorDir)) {
          const relTarget = relative(pkgEntry.mirrorDir, resolve(dirname(from), source)).replaceAll("\\", "/");
          if (isEscapingRelative(relTarget)) {
            throw new Error(
              `Mirrored package module may not escape mirror root: ${source} from ${relative(canonicalShellRoot, from)}`,
            );
          }
          const hit = resolveOverlayPath(
            [pkgEntry.shimDir, pkgEntry.mirrorDir],
            relTarget,
            platform,
            pkgEntry.upstream,
          );
          return hit ? { filePath: hit } : null;
        }
        if (inside(from, pkgEntry.shimDir)) {
          const relTarget = relative(pkgEntry.shimDir, resolve(dirname(from), source)).replaceAll("\\", "/");
          if (!isEscapingRelative(relTarget)) {
            const hit = resolveOverlayPath(
              [pkgEntry.shimDir, pkgEntry.mirrorDir],
              relTarget,
              platform,
              pkgEntry.upstream,
            );
            return hit ? { filePath: hit } : null;
          }
          return resolveAllowedShimExternal(from, source, platform);
        }
      }

      // Mirrored mobile files: static allowlist for app CSS/theme/assets, fail-closed on any other escape.
      if (inside(from, canonicalMirrorRoot)) {
        if (source.endsWith("/CommonSwarmWordmark") || source.endsWith(`/${WORDMARK_NAME}`)) {
          return resolveWordmarkShim(source);
        }
        const relTarget = relative(canonicalMirrorRoot, resolve(dirname(from), source)).replaceAll("\\", "/");
        const staticHit = resolveMirrorStaticAllowlist(relTarget);
        if (staticHit) return staticHit;
        if (isEscapingRelative(relTarget)) {
          throw new Error(
            `Mirrored mobile module may not escape mirror root: ${source} from ${relative(canonicalShellRoot, from)}`,
          );
        }
        const hit = resolveOverlayPath([canonicalShimRoot, canonicalMirrorRoot], relTarget, platform, mobileRoot.upstream);
        return hit ? { filePath: hit } : null;
      }

      // Authored mobile shims: shim-first overlay inside root, explicit canonical allowlist for cross-root imports.
      if (inside(from, canonicalShimRoot)) {
        if (source.endsWith("/CommonSwarmWordmark") || source.endsWith(`/${WORDMARK_NAME}`)) {
          return resolveWordmarkShim(source);
        }
        const relTarget = relative(canonicalShimRoot, resolve(dirname(from), source)).replaceAll("\\", "/");
        const staticHit = resolveMirrorStaticAllowlist(relTarget);
        if (staticHit) return staticHit;
        if (!isEscapingRelative(relTarget)) {
          const hit = resolveOverlayPath([canonicalShimRoot, canonicalMirrorRoot], relTarget, platform, mobileRoot.upstream);
          return hit ? { filePath: hit } : null;
        }
        return resolveAllowedShimExternal(from, source, platform);
      }
    }

    return null;
  }

  function transformMobileSource(source, filePath) {
    const absPath = canonicalPath(filePath.split("?")[0]);
    const relFromShell = relative(canonicalShellRoot, absPath).replaceAll("\\", "/");
    const isCode = /\.[cm]?[jt]sx?$/.test(absPath);
    if (!isCode || absPath.includes(`${sep}node_modules${sep}`)) {
      return { code: source, changed: false };
    }

    if (inside(absPath, canonicalMirrorRoot)) {
      const upstreamPath = mobileRoot.upstream + relative(canonicalMirrorRoot, absPath).replaceAll("\\", "/");
      if (isDeniedMirrorPath(manifest, upstreamPath)) {
        throw new Error(`Denied upstream mobile module: ${relFromShell}`);
      }
      if (isDeniedMobileUrl(source)) {
        throw new Error(`Denied service URL in ${relFromShell}`);
      }
      return applyBrandRewrites(source, relFromShell, {
        fileRewrites: fileRewrites.get(absPath) ?? [],
        patternRules,
      });
    }

    const pkgEntry = canonicalPackageRoots.find((entry) => inside(absPath, entry.mirrorDir));
    if (pkgEntry) {
      const upstreamPath = pkgEntry.upstream + relative(pkgEntry.mirrorDir, absPath).replaceAll("\\", "/");
      if (isDeniedMirrorPath(manifest, upstreamPath)) {
        throw new Error(`Denied upstream package module: ${relFromShell}`);
      }
      if (isDeniedMobileUrl(source)) {
        throw new Error(`Denied service URL in ${relFromShell}`);
      }
      return applyBrandRewrites(source, relFromShell, {
        fileRewrites: fileRewrites.get(absPath) ?? [],
        patternRules,
      });
    }

    if (inside(absPath, canonicalPath(resolve(canonicalShellRoot, "apps/mobile/src")))) {
      if (isDeniedMobileUrl(source)) {
        throw new Error(`Denied service URL in ${relFromShell}`);
      }
    }

    return { code: source, changed: false };
  }

  return {
    cacheKeySalt,
    resolveMobileModule,
    transformMobileSource,
  };
}
