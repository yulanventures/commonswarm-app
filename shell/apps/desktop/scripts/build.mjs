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
export const PACKAGED_PUBLIC_CONFIG_PATH = resolve(here, "public-config.json");
export const PACKAGED_WORKER_PATH = resolve(here, "embedded-host-worker.js");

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
    publicConfigPath: PACKAGED_PUBLIC_CONFIG_PATH,
    workerEntryPath: PACKAGED_WORKER_PATH,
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

const WORKER_WRAPPER = `import { runEmbeddedHostWorker } from "./src/host/cli/embedded-worker.js";

runEmbeddedHostWorker().catch((err) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(\`CommonSwarm embedded host worker failed: \${msg}\\n\`);
  process.exit(1);
});
`;

const JWT_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

function parseValidatedHttpsOrigin(label, raw) {
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`${label} must be a valid URL when bundled into CommonSwarm Desktop.`);
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`${label} must use https:// when bundled into CommonSwarm Desktop.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not embed credentials when bundled into CommonSwarm Desktop.`);
  }
  if (raw.includes("?") || raw.includes("#") || parsed.search || parsed.hash) {
    throw new Error(`${label} must not include query parameters or fragments when bundled into CommonSwarm Desktop.`);
  }
  if (parsed.pathname !== "/") {
    throw new Error(`${label} must be a bare origin without a path when bundled into CommonSwarm Desktop.`);
  }
  return parsed.origin;
}

export function validateBundledPublicConfigObject(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Bundled public-config.json must be a JSON object.");
  }
  const anonKey = typeof raw.anonKey === "string" ? raw.anonKey.trim() : "";
  if (!anonKey || !JWT_RE.test(anonKey)) {
    throw new Error("PUBLIC_SUPABASE_ANON_KEY must be a valid public JWT.");
  }
  const parts = anonKey.split(".");
  const padded = parts[1].replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(parts[1].length / 4) * 4, "=");
  let payload;
  try {
    payload = JSON.parse(Buffer.from(padded, "base64").toString("utf8"));
  } catch {
    throw new Error("PUBLIC_SUPABASE_ANON_KEY JWT payload could not be parsed.");
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("PUBLIC_SUPABASE_ANON_KEY JWT payload must be a JSON object.");
  }
  if (payload.role === "service_role") {
    throw new Error("Refusing to bundle a service_role JWT into CommonSwarm Desktop.");
  }
  if (payload.role !== "anon") {
    throw new Error("Refusing to bundle a non-anon JWT into CommonSwarm Desktop.");
  }
  if (typeof raw.apiUrl !== "string" || typeof raw.mcpOrigin !== "string") {
    throw new Error("Bundled public-config.json requires string apiUrl and mcpOrigin.");
  }
  const apiUrl = parseValidatedHttpsOrigin("PUBLIC_SUPABASE_URL", raw.apiUrl.trim());
  const mcpOrigin = parseValidatedHttpsOrigin("PUBLIC_MCP_ORIGIN", raw.mcpOrigin.trim());
  return { apiUrl, anonKey, mcpOrigin };
}

function resolveValidatedPublicConfigForBundle(env = process.env) {
  const anonKey = (env.PUBLIC_SUPABASE_ANON_KEY ?? env.VITE_PUBLIC_SUPABASE_ANON_KEY ?? "").trim();
  if (!anonKey) return null;

  const rawApiUrl = (env.PUBLIC_SUPABASE_URL ?? env.VITE_PUBLIC_SUPABASE_URL ?? "https://api.commonswarm.com").trim();
  const rawMcpOrigin = (env.PUBLIC_MCP_ORIGIN ?? env.VITE_PUBLIC_MCP_ORIGIN ?? "https://mcp.commonswarm.com").trim();
  return validateBundledPublicConfigObject({
    apiUrl: rawApiUrl,
    anonKey,
    mcpOrigin: rawMcpOrigin,
  });
}

export async function buildDesktopMain(options = {}) {
  const desktopRoot = options.desktopRoot ?? DESKTOP_ROOT;
  const distDir = join(desktopRoot, "dist");
  const buildEnv = options.env ?? process.env;
  const requirePublicConfig = options.requirePublicConfig === true;
  const bundledPublicConfig = resolveValidatedPublicConfigForBundle(buildEnv);
  if (requirePublicConfig && !bundledPublicConfig) {
    throw new Error(
      "Packaged CommonSwarm Desktop builds require PUBLIC_SUPABASE_ANON_KEY (role: anon) so dist/public-config.json is bundled into app.asar.",
    );
  }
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
  await writeFile(join(distDir, "embedded-host-worker.js"), WORKER_WRAPPER, "utf8");
  let publicConfigPath = null;
  if (bundledPublicConfig) {
    publicConfigPath = join(distDir, "public-config.json");
    await writeFile(publicConfigPath, `${JSON.stringify(bundledPublicConfig, null, 2)}\n`, "utf8");
  }

  const mainStat = await stat(join(distDir, "electron-entry.js"));
  const preloadStat = await stat(join(distDir, "preload-entry.cjs"));
  const workerStat = await stat(join(distDir, "embedded-host-worker.js"));
  if (!mainStat.isFile() || !preloadStat.isFile() || !workerStat.isFile()) {
    throw new Error("Desktop build did not emit dist/electron-entry.js, dist/preload-entry.cjs, and dist/embedded-host-worker.js.");
  }
  if (requirePublicConfig) {
    const publicConfigStat = publicConfigPath ? await stat(publicConfigPath).catch(() => null) : null;
    if (!publicConfigStat || !publicConfigStat.isFile()) {
      throw new Error("Desktop build did not emit required dist/public-config.json.");
    }
  }

  return {
    distDir,
    mainEntryPath: join(distDir, "electron-entry.js"),
    preloadPath: join(distDir, "preload-entry.cjs"),
    workerEntryPath: join(distDir, "embedded-host-worker.js"),
    publicConfigPath,
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const result = await buildDesktopMain();
  console.log(`Built CommonSwarm desktop main entry: ${result.mainEntryPath}`);
}
