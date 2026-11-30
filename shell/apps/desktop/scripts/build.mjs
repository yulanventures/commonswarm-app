/**
 * Reproducible desktop main-process build script for `shell/apps/desktop`.
 *
 * Compiles `src/*.ts` via `tsc -p tsconfig.build.json` into `dist/`, copies the sandboxed
 * CommonJS preload entrypoint to `dist/preload-entry.cjs`, and emits `dist/electron-entry.js`
 * matching `package.json`'s `"main"` field with zero sourcemaps.
 *
 * In a real packaged Electron runtime (`process.versions.electron` truthy), `dist/electron-entry.js`
 * synchronously registers the privileged `app://` scheme before `app.whenReady()` and launches
 * `launchElectronDesktop()` without relying on `process.argv[1]` (which is absent in packaged apps).
 */
import { execFileSync } from "node:child_process";
import { copyFile, mkdir, rm, stat, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const DESKTOP_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const MAIN_WRAPPER = `import { createRequire } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = resolve(fileURLToPath(new URL(".", import.meta.url)));
export const PACKAGED_WEB_DIST_DIR = resolve(here, "web-dist");
export const PACKAGED_PRELOAD_PATH = resolve(here, "preload-entry.cjs");

const isElectronRuntime =
  typeof process !== "undefined" &&
  Boolean(process.versions && process.versions.electron) &&
  process.env.CS_DESKTOP_NO_AUTO_LAUNCH !== "1";

let syncElectron = null;
if (isElectronRuntime) {
  process.env.CS_DESKTOP_LOADED_VIA_WRAPPER = "1";
  const req = createRequire(import.meta.url);
  syncElectron = req("electron");
  if (syncElectron?.protocol?.registerSchemesAsPrivileged) {
    syncElectron.protocol.registerSchemesAsPrivileged([
      {
        scheme: "app",
        privileges: {
          standard: true,
          secure: true,
          supportFetchAPI: true,
          corsEnabled: true,
        },
      },
    ]);
  }
}

export async function launchElectronDesktop(options = {}) {
  const mod = await import("./shell/apps/desktop/src/electron-entry.js");
  return mod.launchElectronDesktop({
    webDistDir: PACKAGED_WEB_DIST_DIR,
    preloadPath: PACKAGED_PRELOAD_PATH,
    ...options,
  });
}

if (isElectronRuntime) {
  launchElectronDesktop({
    ...(syncElectron ? { loadElectron: async () => syncElectron } : {}),
  }).catch((err) => {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(\`CommonSwarm Desktop launch failed: \${msg}\\n\`);
    syncElectron?.app?.exit?.(1);
    process.exitCode = 1;
  });
}
`;

export async function buildDesktopMain(options = {}) {
  const desktopRoot = options.desktopRoot ?? DESKTOP_ROOT;
  const distDir = join(desktopRoot, "dist");
  await rm(distDir, { recursive: true, force: true });
  await mkdir(distDir, { recursive: true });

  const tscBin = resolve(desktopRoot, "node_modules/.bin/tsc");
  execFileSync(tscBin, ["-p", join(desktopRoot, "tsconfig.build.json")], {
    cwd: desktopRoot,
    stdio: "pipe",
    ...(options.env ? { env: options.env } : {}),
  });

  await copyFile(join(desktopRoot, "src/preload-entry.cjs"), join(distDir, "preload-entry.cjs"));
  await writeFile(join(distDir, "electron-entry.js"), MAIN_WRAPPER, "utf8");

  const mainStat = await stat(join(distDir, "electron-entry.js"));
  const preloadStat = await stat(join(distDir, "preload-entry.cjs"));
  if (!mainStat.isFile() || !preloadStat.isFile()) {
    throw new Error("Desktop build did not emit dist/electron-entry.js and dist/preload-entry.cjs.");
  }

  return {
    distDir,
    mainEntryPath: join(distDir, "electron-entry.js"),
    preloadPath: join(distDir, "preload-entry.cjs"),
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const result = await buildDesktopMain();
  console.log(`Built CommonSwarm desktop main entry: ${result.mainEntryPath}`);
}
