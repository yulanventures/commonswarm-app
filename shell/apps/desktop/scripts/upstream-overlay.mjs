import { realpathSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { dirname, extname, relative } from "node:path";
import { applyBrandRewrites, compileBrandRewriteRules } from "../../../scripts/brand-rewrites.mjs";
import { desktopSourceViolations, isDeniedDesktopImport } from "../../../scripts/desktop-source-security.mjs";
import { DESKTOP_MIRROR_ROOT, gitBlobSha, isDeniedMirrorPath, loadMirrorManifest, verifyMirror } from "../../../scripts/upstream-mirror.mjs";

const SHIPPING_MODULES = new Set([
  "app/stdioErrors.ts",
  "ipc/channels.ts",
  "linuxSecretStorage.ts",
  "updates/updateMachine.ts",
  "window/SpellCheckerLanguages.ts",
]);

export function desktopOverlay(shellRoot) {
  const root = realpathSync(shellRoot);
  const verification = verifyMirror(root);
  if (!verification.ok) throw new Error(`Desktop mirror verification failed:\n${verification.problems.join("\n")}`);
  const manifest = loadMirrorManifest(root);
  const patternRules = compileBrandRewriteRules(manifest.brandRewriteRules, "stock");

  return {
    name: "desktop-upstream-overlay",
    setup(plugin) {
      plugin.onResolve({ filter: /.*/ }, ({ path }) => {
        if (isDeniedDesktopImport(path)) return { errors: [{ text: "Denied Desktop dependency" }] };
      });
      plugin.onLoad({ filter: /\.[cm]?[jt]sx?$/ }, async ({ path }) => {
        const canonicalPath = realpathSync(path);
        const file = relative(root, canonicalPath).replaceAll("\\", "/");
        const bytes = await readFile(canonicalPath);
        const source = bytes.toString("utf8");
        const violations = desktopSourceViolations(source);
        if (violations.length) return { errors: violations.map((text) => ({ text: `${file}: ${text}` })) };
        const loader = extname(path).replace(/^\.[cm]?/, "");
        if (!file.startsWith(DESKTOP_MIRROR_ROOT.local)) {
          return { contents: source, loader, resolveDir: dirname(path) };
        }

        const relativePath = file.slice(DESKTOP_MIRROR_ROOT.local.length);
        const upstream = DESKTOP_MIRROR_ROOT.upstream + relativePath;
        if (!SHIPPING_MODULES.has(relativePath) || manifest.mirrored[upstream] !== gitBlobSha(bytes) ||
            isDeniedMirrorPath(manifest, upstream)) {
          return { errors: [{ text: `Desktop mirror module has no runtime approval: ${upstream}` }] };
        }
        const { code } = applyBrandRewrites(source, upstream, {
          fileRewrites: manifest.brandRewrites?.[upstream],
          patternRules,
        });
        return { contents: code, loader, resolveDir: dirname(path) };
      });
    },
  };
}
