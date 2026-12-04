/**
 * Signing-ready macOS notarization `afterSign` hook for `shell/apps/desktop`.
 *
 * Strictly opt-in (`CS_DESKTOP_NOTARIZE=1` on `darwin` builds only):
 * - Unsigned local builds exit cleanly as a no-op with zero network calls or spend.
 * - When enabled, validates credentials fail-closed (Apple ID or App Store Connect API key),
 *   verifies the `.app` bundle path stays confined inside `context.appOutDir`, and redacts
 *   all secret environment values from any thrown error message.
 */
import { lstat, realpath } from "node:fs/promises";
import { basename, join, sep } from "node:path";

function redactSecrets(message, secrets) {
  let safe = String(message ?? "Notarization failed.");
  for (const secret of secrets) {
    if (typeof secret === "string" && secret.length >= 4 && safe.includes(secret)) {
      safe = safe.replaceAll(secret, "[REDACTED]");
    }
  }
  return safe;
}

export async function resolveNotarizeConfig(context, env = process.env) {
  if (!context || context.electronPlatformName !== "darwin") {
    return { skipped: true, reason: "non_darwin" };
  }
  if (env.CS_DESKTOP_NOTARIZE !== "1") {
    return { skipped: true, reason: "notarization_disabled" };
  }

  if (typeof context.appOutDir !== "string" || context.appOutDir.length === 0) {
    throw new Error("Notarization requires context.appOutDir.");
  }
  const productFilename = context.packager?.appInfo?.productFilename;
  if (
    typeof productFilename !== "string" ||
    productFilename.length === 0 ||
    basename(productFilename) !== productFilename ||
    productFilename.includes("..") ||
    productFilename.includes("/") ||
    productFilename.includes("\\")
  ) {
    throw new Error("Notarization refused invalid productFilename.");
  }

  const canonicalOutDir = await realpath(context.appOutDir);
  const candidateAppPath = join(canonicalOutDir, `${productFilename}.app`);
  const appStat = await lstat(candidateAppPath).catch(() => null);
  if (!appStat || appStat.isSymbolicLink() || !appStat.isDirectory()) {
    throw new Error(`Notarization target .app bundle not found inside appOutDir: ${productFilename}.app`);
  }
  const canonicalAppPath = await realpath(candidateAppPath);
  if (!canonicalAppPath.startsWith(`${canonicalOutDir}${sep}`)) {
    throw new Error("Notarization target .app bundle escapes appOutDir.");
  }

  const apiKey = typeof env.APPLE_API_KEY === "string" ? env.APPLE_API_KEY.trim() : "";
  const apiKeyId = typeof env.APPLE_API_KEY_ID === "string" ? env.APPLE_API_KEY_ID.trim() : "";
  const apiIssuer = typeof env.APPLE_API_ISSUER === "string" ? env.APPLE_API_ISSUER.trim() : "";
  if (apiKey || apiKeyId || apiIssuer) {
    if (!apiKey || !apiKeyId || !apiIssuer) {
      throw new Error(
        "CS_DESKTOP_NOTARIZE=1 API key mode requires APPLE_API_KEY, APPLE_API_KEY_ID, and APPLE_API_ISSUER.",
      );
    }
    return {
      skipped: false,
      appPath: canonicalAppPath,
      options: {
        appPath: canonicalAppPath,
        appleApiKey: apiKey,
        appleApiKeyId: apiKeyId,
        appleApiIssuer: apiIssuer,
      },
      secretsToRedact: [apiKey, apiKeyId, apiIssuer],
    };
  }

  const appleId = typeof env.APPLE_ID === "string" ? env.APPLE_ID.trim() : "";
  const applePassword =
    typeof env.APPLE_APP_SPECIFIC_PASSWORD === "string" ? env.APPLE_APP_SPECIFIC_PASSWORD.trim() : "";
  const teamId = typeof env.APPLE_TEAM_ID === "string" ? env.APPLE_TEAM_ID.trim() : "";
  if (!appleId || !applePassword || !teamId) {
    throw new Error(
      "CS_DESKTOP_NOTARIZE=1 requires either (APPLE_ID, APPLE_APP_SPECIFIC_PASSWORD, APPLE_TEAM_ID) or (APPLE_API_KEY, APPLE_API_KEY_ID, APPLE_API_ISSUER).",
    );
  }

  return {
    skipped: false,
    appPath: canonicalAppPath,
    options: {
      appPath: canonicalAppPath,
      appleId,
      appleIdPassword: applePassword,
      teamId,
    },
    secretsToRedact: [applePassword],
  };
}

export async function runNotarizeHook(context, deps = {}) {
  const env = deps.env ?? process.env;
  const resolved = await resolveNotarizeConfig(context, env);
  if (resolved.skipped) {
    return resolved;
  }

  try {
    let notarizeFn = deps.notarizeFn;
    if (!notarizeFn) {
      const mod = await import("@electron/notarize");
      notarizeFn = mod.notarize;
    }
    await notarizeFn(resolved.options);
    return { skipped: false, notarized: true, appPath: resolved.appPath };
  } catch (error) {
    const rawMsg = error instanceof Error ? error.message : String(error);
    throw new Error(redactSecrets(rawMsg, resolved.secretsToRedact));
  }
}

export default async function afterSign(context) {
  await runNotarizeHook(context);
}
