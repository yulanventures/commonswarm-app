/**
 * CommonSwarm Desktop (`shell/apps/desktop`) Electron packaging configuration.
 *
 * Defaults to UNSIGNED local macOS/Linux builds (zero credentials, zero spend, zero auto-publish).
 * Opt-in signing (`CS_DESKTOP_SIGN=1`) and notarization (`CS_DESKTOP_NOTARIZE=1`) fail closed
 * unless explicit operator environment variables are supplied at release time.
 */

export const FORBIDDEN_PACK_GLOBS = Object.freeze([
  "!dist/**/*.test.*",
  "!**/*.map",
  "!**/.env",
  "!**/.env.*",
  "!**/*.p12",
  "!**/*.pfx",
  "!**/*.key",
  "!**/*.pem",
  "!**/*.mobileprovision",
]);

/**
 * Build a validated electron-builder configuration object from explicit environment inputs.
 * Never embeds hardcoded signing identities, Apple IDs, Team IDs, or publish tokens.
 */
export function buildElectronBuilderConfig(env = process.env) {
  const signingEnabled = env.CS_DESKTOP_SIGN === "1";

  if (signingEnabled) {
    const cscName = typeof env.CSC_NAME === "string" ? env.CSC_NAME.trim() : "";
    const cscLink = typeof env.CSC_LINK === "string" ? env.CSC_LINK.trim() : "";
    const cscKeyPassword = typeof env.CSC_KEY_PASSWORD === "string" ? env.CSC_KEY_PASSWORD.trim() : "";
    if (!cscName && !cscLink) {
      throw new Error("CS_DESKTOP_SIGN=1 requires CSC_NAME or CSC_LINK signing identity.");
    }
    if (cscLink && !cscKeyPassword) {
      throw new Error("CS_DESKTOP_SIGN=1 with CSC_LINK requires CSC_KEY_PASSWORD.");
    }
  }

  const stagedCliDir = typeof env.CS_DESKTOP_STAGED_CLI_DIR === "string" ? env.CS_DESKTOP_STAGED_CLI_DIR.trim() : "";

  return {
    appId: "com.commonswarm.desktop",
    productName: "CommonSwarm",
    copyright: "Copyright CommonSwarm",
    asar: true,
    publish: null,
    directories: {
      buildResources: "packaging",
      output: "build/release",
    },
    files: [
      "dist/**/*",
      "package.json",
      ...FORBIDDEN_PACK_GLOBS,
    ],
    ...(stagedCliDir
      ? {
          extraResources: [
            {
              from: stagedCliDir,
              to: "cli",
            },
          ],
        }
      : {}),
    protocols: [
      {
        name: "CommonSwarm",
        schemes: ["commonswarm"],
      },
    ],
    afterPack: "scripts/after-pack.mjs",
    ...(signingEnabled ? { afterSign: "scripts/notarize.mjs" } : {}),
    mac: {
      category: "public.app-category.productivity",
      entitlements: "packaging/entitlements.mac.plist",
      entitlementsInherit: "packaging/entitlements.mac.plist",
      ...(signingEnabled
        ? {
            hardenedRuntime: true,
            gatekeeperAssess: false,
            ...(env.CSC_NAME ? { identity: env.CSC_NAME.trim() } : {}),
          }
        : {
            identity: null,
            hardenedRuntime: false,
            gatekeeperAssess: false,
            notarize: false,
          }),
      target: [
        {
          target: "dmg",
          arch: ["arm64", "x64"],
        },
        {
          target: "zip",
          arch: ["arm64", "x64"],
        },
      ],
    },
    dmg: {
      sign: signingEnabled,
    },
    linux: {
      executableName: "commonswarm",
      category: "Network",
      desktop: {
        entry: {
          Name: "CommonSwarm",
          MimeType: "x-scheme-handler/commonswarm;",
        },
      },
      target: [
        {
          target: "AppImage",
          arch: ["x64", "arm64"],
        },
        {
          target: "tar.gz",
          arch: ["x64", "arm64"],
        },
      ],
    },
  };
}

export default buildElectronBuilderConfig(process.env);
