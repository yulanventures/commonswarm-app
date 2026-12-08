/**
 * Resolves imports for the byte-identical upstream mirror (`upstream/src`).
 *
 * Mirrored files import each other through `~/...` and relative paths. Each lookup tries
 * CommonSwarm's shim root first, generated workspace-rewritten mirrors second, and the raw
 * mirror third, so a module the shell implements itself replaces the upstream one without
 * editing any mirrored file. TypeScript applies the same rule through `paths` and `rootDirs`
 * in tsconfig.json.
 *
 * Wrapper shims (declared under `wrapped` in UPSTREAM_MIRROR.json) can import the stock
 * original via `~upstream/...` (which skips the shim root and resolves generated -> mirror)
 * or via a relative path leaving the shim root. Non-shim files are refused `~upstream/...`.
 *
 * `brandRewriteRules` (global pattern rules) and `brandRewrites` (narrow per-file fail-closed
 * literal overrides) in UPSTREAM_MIRROR.json rewrite upstream runtime strings at build time.
 *
 * `outputCssRewrites` replaces the `url(...)` value of a named custom property in the built CSS.
 * The mirrored stylesheet is inlined by the CSS toolchain, so this runs on the final asset.
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import type { Plugin } from "vite";
import {
  applyBrandRewrites,
  compileBrandRewriteRules,
  type BrandRewriteRuleSpec,
  type FileBrandRewriteSpec,
} from "../../../scripts/brand-rewrites.mjs";

interface MirrorManifest {
  readonly roots: ReadonlyArray<{ readonly upstream: string; readonly local: string; readonly shims: string }>;
  readonly moduleShims: Readonly<Record<string, { readonly local: string }>>;
  readonly brandRewriteRules?: ReadonlyArray<BrandRewriteRuleSpec>;
  readonly brandRewrites?: Readonly<Record<string, ReadonlyArray<FileBrandRewriteSpec>>>;
  readonly outputCssRewrites?: ReadonlyArray<{ readonly property: string; readonly to: string }>;
}

const EXTENSIONS = ["", ".ts", ".tsx", "/index.ts", "/index.tsx"];

function probe(base: string): string | null {
  for (const ext of EXTENSIONS) {
    const candidate = base + ext;
    if (existsSync(candidate) && statSync(candidate).isFile()) return candidate;
  }
  return null;
}

export function upstreamOverlayPlugin(shellRoot: string): Plugin {
  const manifest = JSON.parse(readFileSync(join(shellRoot, "UPSTREAM_MIRROR.json"), "utf8")) as MirrorManifest;
  const root = manifest.roots.find((entry) => entry.upstream === "apps/web/src/");
  if (
    !root ||
    root.upstream !== "apps/web/src/" ||
    root.local !== "apps/web/upstream/src/" ||
    root.shims !== "apps/web/src/upstream-shims/"
  ) {
    throw new Error("UPSTREAM_MIRROR.json must declare the fixed apps/web/src/ mirror mapping.");
  }
  const mirrorRoot = resolve(shellRoot, root.local);
  const generatedRoot = resolve(shellRoot, "apps/web/src/upstream-generated");
  const shimRoot = resolve(shellRoot, root.shims);
  const moduleShims = new Map(
    Object.entries(manifest.moduleShims).map(([specifier, shim]) => [specifier, resolve(shellRoot, shim.local)]),
  );
  const patternRules = compileBrandRewriteRules(manifest.brandRewriteRules, "vite");
  const rewrites = new Map(
    Object.entries(manifest.brandRewrites ?? {})
      .filter(([upstreamPath]) => upstreamPath.startsWith(root.upstream))
      .map(([upstreamPath, list]) => [
        resolve(mirrorRoot, upstreamPath.slice(root.upstream.length)),
        list,
      ]),
  );
  const inside = (file: string, dir: string) => file.startsWith(dir + sep);

  return {
    name: "commonswarm-upstream-overlay",
    enforce: "pre",
    resolveId(source, importer) {
      const moduleShim = moduleShims.get(source);
      if (moduleShim) return moduleShim;

      if (source.startsWith("~upstream/")) {
        const from = importer ? importer.split("?")[0]! : "";
        if (!inside(from, shimRoot)) {
          throw new Error(
            `~upstream/* imports are restricted to ${root.shims} (importer: ${from ? relative(shellRoot, from) : "<entry>"}).`,
          );
        }
        const target = source.slice("~upstream/".length);
        return probe(join(generatedRoot, target)) ?? probe(join(mirrorRoot, target));
      }

      let overlayPath: string | null = null;
      if (source.startsWith("~/")) {
        overlayPath = source.slice(2);
      } else if (source.startsWith(".") && importer) {
        const from = importer.split("?")[0]!;
        const owner = [mirrorRoot, generatedRoot, shimRoot].find((dir) => inside(from, dir));
        if (owner) {
          const rel = relative(owner, resolve(dirname(from), source));
          if (!rel.startsWith("..")) overlayPath = rel;
        }
      }
      if (overlayPath === null) return null;
      return probe(join(shimRoot, overlayPath)) ?? probe(join(generatedRoot, overlayPath)) ?? probe(join(mirrorRoot, overlayPath));
    },
    transform(code, id) {
      const cleanId = id.split("?")[0]!;
      if (!inside(cleanId, mirrorRoot)) return null;
      const result = applyBrandRewrites(code, relative(shellRoot, cleanId), {
        fileRewrites: rewrites.get(cleanId) ?? [],
        patternRules,
      });
      return result.changed ? { code: result.code, map: null } : null;
    },
    generateBundle(_options, bundle) {
      for (const { property, to } of manifest.outputCssRewrites ?? []) {
        const escaped = property.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const pattern = new RegExp(`(${escaped}:\\s*)url\\((?:"[^"]*"|'[^']*'|[^)]*)\\)`, "g");
        let replaced = 0;
        for (const asset of Object.values(bundle)) {
          if (asset.type !== "asset" || !asset.fileName.endsWith(".css")) continue;
          const css = typeof asset.source === "string" ? asset.source : Buffer.from(asset.source).toString("utf8");
          asset.source = css.replace(pattern, (_match, head: string) => {
            replaced += 1;
            return `${head}${to}`;
          });
        }
        if (replaced === 0) throw new Error(`Stale output CSS rewrite: no url() value found for ${property}.`);
      }
    },
  };
}
