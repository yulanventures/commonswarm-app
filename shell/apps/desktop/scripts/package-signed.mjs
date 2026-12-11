/**
 * Fail-closed signed + notarized macOS desktop release wrapper for `shell/apps/desktop`.
 *
 * Security invariants:
 * - Requires `darwin` host, `CS_DESKTOP_SIGN=1`, and `CS_DESKTOP_NOTARIZE=1`.
 * - Validates `buildElectronBuilderConfig(env)` (requires `CSC_NAME` or `CSC_LINK`+`CSC_KEY_PASSWORD`,
 *   hardened runtime, signed DMG, `afterSign`, and `publish === null`).
 * - Validates Apple notarization credentials (`APPLE_API_KEY` + `APPLE_API_KEY_ID` + `APPLE_API_ISSUER`,
 *   or `APPLE_ID` + `APPLE_APP_SPECIFIC_PASSWORD` + `APPLE_TEAM_ID`) with zero partial configs.
 * - Uses an allowlisted public-only environment for web & main-process compilation (zero signing or
 *   notarization credentials exposed to Vite/TypeScript builds).
 * - Scopes signing/notarization credentials strictly to `electron-builder` and pipes+redacts both
 *   stdout and stderr before emitting or throwing.
 */
import { spawnSync } from "node:child_process";
import { stat } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildElectronBuilderConfig } from "../electron-builder.config.mjs";
import { buildDesktopMain } from "./build.mjs";
import { buildDesktopRenderer, stageDesktopRenderer } from "./web-renderer.mjs";
import { stageBundledCliArtifact } from "./stage-cli.mjs";
import { stageBundledEngineArtifact } from "./stage-engine.mjs";

const DESKTOP_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const COMPILE_ENV_EXACT_KEYS = new Set([
  "PATH",
  "HOME",
  "TMPDIR",
  "TEMP",
  "TMP",
  "LANG",
  "LC_ALL",
  "NODE_OPTIONS",
  "PNPM_HOME",
  "COREPACK_HOME",
]);

const SIGNING_ENV_KEYS = [
  "CSC_NAME",
  "CSC_LINK",
  "CSC_KEY_PASSWORD",
  "APPLE_API_KEY",
  "APPLE_API_KEY_ID",
  "APPLE_API_ISSUER",
  "APPLE_ID",
  "APPLE_APP_SPECIFIC_PASSWORD",
  "APPLE_TEAM_ID",
];

export function redactSecrets(message, secrets) {
  let safe = String(message ?? "");
  const sorted = [...new Set(secrets)]
    .filter((secret) => typeof secret === "string" && secret.length > 0)
    .sort((a, b) => b.length - a.length);
  for (const secret of sorted) {
    if (safe.includes(secret)) {
      safe = safe.replaceAll(secret, "[REDACTED]");
    }
  }
  return safe;
}

/**
 * Build a minimal public-only environment for renderer and main-process compilation.
 * Never carries signing certificates, Apple credentials, or arbitrary ambient secrets.
 */
export function buildPublicCompileEnv(env = process.env) {
  const out = {};
  for (const [key, value] of Object.entries(env)) {
    if (typeof value !== "string") continue;
    if (
      COMPILE_ENV_EXACT_KEYS.has(key) ||
      key.startsWith("PUBLIC_") ||
      key.startsWith("VITE_PUBLIC_")
    ) {
      out[key] = value;
    }
  }
  return out;
}

/**
 * Scope signing and notarization credentials strictly to the final `electron-builder` invocation.
 * Explicitly strips `NODE_OPTIONS` so ambient Node preloads cannot execute inside the signer.
 */
export function buildSigningEnv(env = process.env, compileEnv = buildPublicCompileEnv(env)) {
  const out = {
    ...compileEnv,
    CS_DESKTOP_SIGN: "1",
    CS_DESKTOP_NOTARIZE: "1",
  };
  delete out.NODE_OPTIONS;
  for (const key of SIGNING_ENV_KEYS) {
    if (typeof env[key] === "string" && env[key].trim().length > 0) {
      out[key] = env[key];
    }
  }
  return out;
}

export function validateSignedMacReleaseEnv(env = process.env, platform = process.platform) {
  if (platform !== "darwin") {
    throw new Error(`Signed macOS desktop builds require darwin host (got ${platform}).`);
  }
  if (env.CS_DESKTOP_SIGN !== "1") {
    throw new Error("Signed macOS release requires explicit CS_DESKTOP_SIGN=1.");
  }
  if (env.CS_DESKTOP_NOTARIZE !== "1") {
    throw new Error("Signed macOS release requires explicit CS_DESKTOP_NOTARIZE=1.");
  }

  const config = buildElectronBuilderConfig(env);
  if (config.publish !== null || config.mac.hardenedRuntime !== true || config.dmg.sign !== true) {
    throw new Error("Signed macOS release config violated hardenedRuntime/signed-DMG/no-publish invariants.");
  }

  const apiKey = typeof env.APPLE_API_KEY === "string" ? env.APPLE_API_KEY.trim() : "";
  const apiKeyId = typeof env.APPLE_API_KEY_ID === "string" ? env.APPLE_API_KEY_ID.trim() : "";
  const apiIssuer = typeof env.APPLE_API_ISSUER === "string" ? env.APPLE_API_ISSUER.trim() : "";

  const appleId = typeof env.APPLE_ID === "string" ? env.APPLE_ID.trim() : "";
  const applePassword =
    typeof env.APPLE_APP_SPECIFIC_PASSWORD === "string" ? env.APPLE_APP_SPECIFIC_PASSWORD.trim() : "";
  const teamId = typeof env.APPLE_TEAM_ID === "string" ? env.APPLE_TEAM_ID.trim() : "";

  let notarizeMode;
  if (apiKey || apiKeyId || apiIssuer) {
    if (!apiKey || !apiKeyId || !apiIssuer) {
      throw new Error(
        "CS_DESKTOP_NOTARIZE=1 API key mode requires APPLE_API_KEY, APPLE_API_KEY_ID, and APPLE_API_ISSUER.",
      );
    }
    notarizeMode = "api-key";
  } else if (appleId && applePassword && teamId) {
    notarizeMode = "apple-id";
  } else {
    throw new Error(
      "CS_DESKTOP_NOTARIZE=1 requires either (APPLE_API_KEY, APPLE_API_KEY_ID, APPLE_API_ISSUER) or (APPLE_ID, APPLE_APP_SPECIFIC_PASSWORD, APPLE_TEAM_ID).",
    );
  }

  const secretsToRedact = [
    env.CSC_LINK,
    env.CSC_KEY_PASSWORD,
    apiKey,
    apiKeyId,
    apiIssuer,
    applePassword,
  ].filter((v) => typeof v === "string" && v.trim().length > 0);

  return {
    config,
    notarizeMode,
    secretsToRedact,
  };
}

export async function assembleSignedMacDesktopPackage(options = {}) {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const desktopRoot = options.desktopRoot ?? DESKTOP_ROOT;
  const webDistSource = options.webDistSource ?? null;
  const stdoutSink = options.stdout ?? process.stdout;
  const stderrSink = options.stderr ?? process.stderr;
  const validated = validateSignedMacReleaseEnv(env, platform);
  const compileEnv = buildPublicCompileEnv(env);
  const signingEnv = buildSigningEnv(env, compileEnv);

  try {
    const hasPrebuiltWeb = webDistSource && await stat(join(webDistSource, "index.html"))
      .then((s) => s.isFile())
      .catch(() => false);
    if (!hasPrebuiltWeb) {
      await (options.buildWeb ?? buildDesktopRenderer)(compileEnv);
    }

    const requirePublicConfig = options.requirePublicConfig ?? true;
    const buildMain =
      options.buildMain ?? ((opts) => buildDesktopMain(opts));
    const built = await buildMain({ desktopRoot, env: compileEnv, requirePublicConfig });
    if (requirePublicConfig && !built.publicConfigPath) {
      throw new Error(
        "Signed CommonSwarm Desktop builds require dist/public-config.json (set PUBLIC_SUPABASE_ANON_KEY with role=anon).",
      );
    }
    const webDistTarget = join(built.distDir, "web-dist");
    await stageDesktopRenderer(webDistTarget, webDistSource);

    const engineDir =
      options.engineDir ?? (typeof env.CS_DESKTOP_ENGINE_DIR === "string" ? env.CS_DESKTOP_ENGINE_DIR.trim() : "");
    let stagedEngineDir = null;
    if (engineDir) {
      stagedEngineDir = join(options.outDir ?? join(desktopRoot, validated.config.directories.output), "staged-engine");
      await stageBundledEngineArtifact({
        engineDir: resolve(engineDir),
        targetDir: stagedEngineDir,
        ...(options.enginePinPath ? { enginePinPath: options.enginePinPath } : {}),
      });
    }

    const cliDir =
      options.cliDir ?? (typeof env.CS_DESKTOP_CLI_DIR === "string" ? env.CS_DESKTOP_CLI_DIR.trim() : "");
    let stagedCliDir = null;
    if (cliDir) {
      stagedCliDir = join(options.outDir ?? join(desktopRoot, validated.config.directories.output), "staged-cli");
      await stageBundledCliArtifact({
        cliDir: resolve(cliDir),
        targetDir: stagedCliDir,
      });
    }

    const effectiveSigningEnv = {
      ...signingEnv,
      ...(requirePublicConfig ? { CS_DESKTOP_REQUIRE_PUBLIC_CONFIG: "1" } : {}),
      ...(stagedEngineDir ? { CS_DESKTOP_STAGED_ENGINE_DIR: stagedEngineDir } : {}),
      ...(stagedCliDir ? { CS_DESKTOP_STAGED_CLI_DIR: stagedCliDir } : {}),
    };

    const ebBin = options.electronBuilderBin ?? env.ELECTRON_BUILDER_BIN ?? "electron-builder";
    const ebArgs = options.electronBuilderArgs ?? [
      "--config",
      join(desktopRoot, "electron-builder.config.mjs"),
      "--mac",
      ...(options.electronVersion ? [`-c.electronVersion=${options.electronVersion}`] : []),
      ...(options.outDir ? [`-c.directories.output=${options.outDir}`] : []),
    ];

    const runBuilder =
      options.execBuilder ??
      ((bin, args, runEnv) => {
        const res = spawnSync(bin, args, {
          cwd: desktopRoot,
          stdio: ["ignore", "pipe", "pipe"],
          encoding: "utf8",
          env: runEnv,
        });
        const safeOut = redactSecrets(res.stdout ?? "", validated.secretsToRedact);
        const safeErr = redactSecrets(res.stderr ?? "", validated.secretsToRedact);
        if (safeOut.length > 0) stdoutSink.write(safeOut);
        if (safeErr.length > 0) stderrSink.write(safeErr);
        if (res.error) {
          throw res.error;
        }
        if (res.status !== 0) {
          throw new Error(
            `electron-builder exited with status ${res.status}${safeErr ? `: ${safeErr.trim()}` : ""}`,
          );
        }
      });

    await runBuilder(ebBin, ebArgs, effectiveSigningEnv);
    return {
      mode: "signed-mac",
      notarizeMode: validated.notarizeMode,
      outputDir: options.outDir ?? join(desktopRoot, validated.config.directories.output),
    };
  } catch (error) {
    const rawMsg = error instanceof Error ? error.message : String(error);
    throw new Error(redactSecrets(rawMsg, validated.secretsToRedact));
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const result = await assembleSignedMacDesktopPackage();
  console.log(`Built signed & notarized macOS desktop artifact (${result.notarizeMode}) in ${result.outputDir}`);
}
