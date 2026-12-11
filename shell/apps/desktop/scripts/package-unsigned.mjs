/**
 * Reproducible unsigned desktop build & package assembly pipeline for `shell/apps/desktop`.
 *
 * 1. Builds `@commonswarm/shell-web` (or copies an existing clean `web/dist`) into `dist/web-dist/`.
 * 2. Compiles `@commonswarm/shell-desktop` via `scripts/build.mjs` (`dist/electron-entry.js` + `dist/preload-entry.cjs`).
 * 3. Validates `buildElectronBuilderConfig({ CS_DESKTOP_SIGN: "0" })` (unsigned local defaults).
 * 4. Modes:
 *    - `--electron-builder` (production unsigned artifact build on a host with `electron` + `electron-builder`):
 *      invokes `electron-builder --config electron-builder.config.mjs --dir` (or `--linux`/`--mac`),
 *      which builds the genuine unsigned Electron artifact (`resources/app.asar`) and automatically
 *      triggers `scripts/after-pack.mjs` (ASAR + unpacked audit).
 *    - Default (CI/lightweight check without downloading Electron binaries):
 *      stages the exact app payload, packs `resources/app.asar`, and runs `auditPackedDesktopBundle()`.
 */
import { execFileSync } from "node:child_process";
import { cp, mkdir, readFile, rm, stat } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildElectronBuilderConfig } from "../electron-builder.config.mjs";
import { auditPackedDesktopBundle } from "./after-pack.mjs";
import { packDirectoryToAsar } from "./asar-util.mjs";
import { buildDesktopMain } from "./build.mjs";
import { buildDesktopRenderer, stageDesktopRenderer } from "./web-renderer.mjs";
import { stageBundledCliArtifact } from "./stage-cli.mjs";
import { stageBundledEngineArtifact } from "./stage-engine.mjs";

const DESKTOP_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

export async function assembleUnsignedDesktopPackage(options = {}) {
  const desktopRoot = options.desktopRoot ?? DESKTOP_ROOT;
  const webDistSource = options.webDistSource ?? null;
  const releaseOutDir = options.outDir ?? join(desktopRoot, "build/release/unsigned-stage");

  // Compile desktop main entry (`dist/electron-entry.js`) and preload (`dist/preload-entry.cjs`).
  // Real Electron packaging (`--electron-builder`) MUST fail closed unless a validated role=anon
  // `dist/public-config.json` is bundled into `app.asar` so the packaged app cannot crash on boot.
  const requirePublicConfig = options.requirePublicConfig ?? Boolean(options.useElectronBuilder);
  const built = await buildDesktopMain({
    desktopRoot,
    requirePublicConfig,
    ...(options.env ? { env: options.env } : {}),
  });
  if (requirePublicConfig && !built.publicConfigPath) {
    throw new Error(
      "Packaged CommonSwarm Desktop builds require dist/public-config.json (set PUBLIC_SUPABASE_ANON_KEY with role=anon).",
    );
  }

  // Ensure web renderer bundle is built unless caller provided an already-built webDistSource.
  const hasPrebuiltWeb = webDistSource && await stat(join(webDistSource, "index.html")).then((s) => s.isFile()).catch(() => false);
  if (!hasPrebuiltWeb) {
    if (webDistSource) throw new Error("The provided Desktop renderer is missing index.html.");
    buildDesktopRenderer(options.env ?? process.env);
  }

  // Copy built renderer bundle cleanly into `shell/apps/desktop/dist/web-dist/`.
  const webDistTarget = join(built.distDir, "web-dist");
  await stageDesktopRenderer(webDistTarget, webDistSource);

  // 3. Optionally verify & stage a pinned local engine artifact into extraResources/engine.
  const engineDir =
    options.engineDir ?? (typeof process.env.CS_DESKTOP_ENGINE_DIR === "string" ? process.env.CS_DESKTOP_ENGINE_DIR.trim() : "");
  let stagedEngine = null;
  let stagedEngineDir = null;
  if (engineDir) {
    stagedEngineDir = join(releaseOutDir, "staged-engine");
    stagedEngine = await stageBundledEngineArtifact({
      engineDir: resolve(engineDir),
      targetDir: stagedEngineDir,
      ...(options.enginePinPath ? { enginePinPath: options.enginePinPath } : {}),
    });
  }

  // 3b. Optionally verify & stage the single-file cswarm CLI into extraResources/cli.
  const cliDir =
    options.cliDir ?? (typeof process.env.CS_DESKTOP_CLI_DIR === "string" ? process.env.CS_DESKTOP_CLI_DIR.trim() : "");
  let stagedCli = null;
  let stagedCliDir = null;
  if (cliDir) {
    stagedCliDir = join(releaseOutDir, "staged-cli");
    stagedCli = await stageBundledCliArtifact({
      cliDir: resolve(cliDir),
      targetDir: stagedCliDir,
    });
  }

  // 4. Validate unsigned electron-builder config.
  const config = buildElectronBuilderConfig({
    ...process.env,
    CS_DESKTOP_SIGN: "0",
    ...(stagedEngineDir ? { CS_DESKTOP_STAGED_ENGINE_DIR: stagedEngineDir } : {}),
    ...(stagedCliDir ? { CS_DESKTOP_STAGED_CLI_DIR: stagedCliDir } : {}),
  });
  if (config.mac.identity !== null || config.dmg.sign !== false || config.publish !== null) {
    throw new Error("Unsigned desktop packaging config violated unsigned/no-publish defaults.");
  }

  const pkgJson = JSON.parse(await readFile(join(desktopRoot, "package.json"), "utf8"));
  const declaredMain = join(desktopRoot, pkgJson.main);
  const declaredMainStat = await stat(declaredMain).catch(() => null);
  if (!declaredMainStat || !declaredMainStat.isFile()) {
    throw new Error(`Declared package.json main entry does not exist: ${pkgJson.main}`);
  }

  // 4a. Genuine `electron-builder` production unsigned packaging path.
  if (options.useElectronBuilder) {
    const ebBin = options.electronBuilderBin ?? process.env.ELECTRON_BUILDER_BIN ?? "electron-builder";
    const ebArgs = [
      "--config",
      join(desktopRoot, "electron-builder.config.mjs"),
      ...(options.platformFlag ? [options.platformFlag] : []),
      ...(options.dirOnly ? ["--dir"] : []),
      ...(options.electronVersion ? [`-c.electronVersion=${options.electronVersion}`] : []),
      ...(options.outDir ? [`-c.directories.output=${options.outDir}`] : []),
    ];
    execFileSync(ebBin, ebArgs, {
      cwd: desktopRoot,
      stdio: "inherit",
      env: {
        ...process.env,
        CS_DESKTOP_SIGN: "0",
        CS_DESKTOP_NOTARIZE: "0",
        ...(requirePublicConfig ? { CS_DESKTOP_REQUIRE_PUBLIC_CONFIG: "1" } : {}),
        ...(stagedEngineDir ? { CS_DESKTOP_STAGED_ENGINE_DIR: stagedEngineDir } : {}),
        ...(stagedCliDir ? { CS_DESKTOP_STAGED_CLI_DIR: stagedCliDir } : {}),
      },
    });
    return {
      mode: "electron-builder",
      config,
      stagedEngine,
      stagedCli,
      outputDir: options.outDir ?? join(desktopRoot, config.directories.output),
    };
  }

  // 4b. Lightweight staging + ASAR verification (no 120 MB Electron binary download required).
  const appPayloadDir = join(releaseOutDir, "app-payload");
  const packedDir = join(releaseOutDir, "packed");
  const packedResourcesDir = join(packedDir, "resources");
  await rm(appPayloadDir, { recursive: true, force: true });
  await rm(packedDir, { recursive: true, force: true });
  await mkdir(appPayloadDir, { recursive: true });
  await mkdir(packedResourcesDir, { recursive: true });

  await cp(join(desktopRoot, "package.json"), join(appPayloadDir, "package.json"));
  await cp(built.distDir, join(appPayloadDir, "dist"), { recursive: true });

  const asarPath = join(packedResourcesDir, "app.asar");
  const asarStats = await packDirectoryToAsar(appPayloadDir, asarPath);

  if (stagedEngineDir) {
    await cp(stagedEngineDir, join(packedResourcesDir, "engine"), { recursive: true });
  }
  if (stagedCliDir) {
    await cp(stagedCliDir, join(packedResourcesDir, "cli"), { recursive: true });
  }

  // 5. Run the real `afterPack` security audit on the assembled `packed/` directory (including `app.asar` and `resources/engine`).
  const audit = await auditPackedDesktopBundle(packedDir, {
    requirePublicConfig,
    requireRuntimeEntries: true,
  });

  return {
    mode: "stage-asar",
    config,
    mainEntryPath: join(appPayloadDir, pkgJson.main),
    preloadPath: join(appPayloadDir, "dist/preload-entry.cjs"),
    workerEntryPath: join(appPayloadDir, "dist/embedded-host-worker.js"),
    webDistDir: join(appPayloadDir, "dist/web-dist"),
    stagedEngine,
    stagedCli,
    asarPath,
    asarStats,
    audit,
    releaseOutDir,
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const useElectronBuilder = argv.includes("--electron-builder");
  const requirePublicConfig = argv.includes("--require-public-config") || useElectronBuilder;
  const dirOnly = argv.includes("--dir");
  const platformFlag = argv.includes("--linux") ? "--linux" : argv.includes("--mac") ? "--mac" : undefined;
  const evIdx = argv.indexOf("--electron-version");
  const electronVersion = evIdx >= 0 ? argv[evIdx + 1] : undefined;
  const engIdx = argv.indexOf("--engine-dir");
  const engineDir = engIdx >= 0 ? argv[engIdx + 1] : undefined;
  const cliIdx = argv.indexOf("--cli-dir");
  const cliDir = cliIdx >= 0 ? argv[cliIdx + 1] : undefined;

  const result = await assembleUnsignedDesktopPackage({
    useElectronBuilder,
    requirePublicConfig,
    dirOnly,
    platformFlag,
    electronVersion,
    ...(engineDir ? { engineDir } : {}),
    ...(cliDir ? { cliDir } : {}),
  });
  if (result.mode === "electron-builder") {
    console.log(`Built genuine unsigned Electron artifact via electron-builder in ${result.outputDir}`);
  } else {
    console.log(
      `Assembled unsigned desktop package: ${result.asarPath} (${result.asarStats.fileCount} files, ${result.asarStats.byteLength} bytes, audited ${result.audit.scannedFiles} files across ${result.audit.asarArchivesAudited} ASAR archive).`,
    );
  }
}
