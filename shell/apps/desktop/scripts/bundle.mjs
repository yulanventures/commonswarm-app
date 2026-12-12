import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { build } from "esbuild";
import { desktopOverlay } from "./upstream-overlay.mjs";

const [desktopRoot, desktopVersion] = process.argv.slice(2);
const distDir = join(desktopRoot, "dist");
const repoRoot = resolve(desktopRoot, "../../..");

const buildVersions = {
  __COSWARM_VERSION__: JSON.stringify(desktopVersion),
  __CS_BUNDLED_CLI_VERSION__: JSON.stringify(JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8")).version),
};

const overlay = desktopOverlay(join(repoRoot, "shell"));
await build({
  absWorkingDir: desktopRoot,
  bundle: true,
  format: "esm",
  platform: "node",
  target: "node22",
  external: ["node:*", "electron"],
  banner: {
    js: 'import { createRequire as createDesktopRequire } from "node:module"; const require = createDesktopRequire(import.meta.url);',
  },
  define: buildVersions,
  outfile: join(distDir, "electron-main.js"),
  entryPoints: ["src/upstream-shims/main.ts"],
  plugins: [overlay],
  sourcemap: false,
});
await build({
  absWorkingDir: desktopRoot,
  bundle: true,
  format: "cjs",
  platform: "node",
  target: "node22",
  external: ["electron"],
  outfile: join(distDir, "preload-entry.cjs"),
  entryPoints: ["src/preload-entry.cjs"],
  plugins: [overlay],
  sourcemap: false,
});

// Bundle the embedded host worker (broker + bridge) into a single self-contained ESM file
// with all third-party runtime dependencies (e.g. `@supabase/supabase-js`) inlined and zero
// sourcemaps, so packaged `.app` bundles never depend on monorepo `node_modules/`.
await build({
  absWorkingDir: repoRoot,
  bundle: true,
  format: "esm",
  platform: "node",
  target: "node22",
  external: ["node:*"],
  banner: {
    js: 'import { createRequire as createWorkerRequire } from "node:module"; const require = createWorkerRequire(import.meta.url);',
  },
  define: {
    __CS_BUNDLED_EMBEDDED_WORKER__: "true",
    ...buildVersions,
  },
  outfile: join(distDir, "embedded-host-worker.js"),
  entryPoints: ["src/host/cli/embedded-worker-entry.ts"],
  plugins: [overlay],
  sourcemap: false,
});
