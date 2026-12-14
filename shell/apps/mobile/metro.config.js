import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { getDefaultConfig } from "expo/metro-config";
import { withUniwindConfig } from "uniwind/metro";
import { createMobileOverlay } from "./metro/upstream-overlay.mjs";

const projectRoot = dirname(fileURLToPath(import.meta.url));
const shellRoot = resolve(projectRoot, "..", "..");
const repoRoot = resolve(shellRoot, "..");

const overlay = createMobileOverlay(shellRoot);

// Pin all `effect` / `effect/*` imports across workspace packages to mobile's single `effect` copy.
const effectRoot = resolve(projectRoot, "node_modules/effect");
const effectPkg = JSON.parse(readFileSync(resolve(effectRoot, "package.json"), "utf8"));
const effectExports = new Map();
for (const [key, target] of Object.entries(effectPkg.exports ?? {})) {
  if (typeof target !== "string" || !target.startsWith("./")) continue;
  const spec = key === "." ? "effect" : `effect/${key.slice(2)}`;
  effectExports.set(spec, resolve(effectRoot, target.slice(2)));
}

const config = getDefaultConfig(projectRoot);
config.watchFolders = [shellRoot, repoRoot];
config.resolver.nodeModulesPaths = [
  resolve(projectRoot, "node_modules"),
  resolve(shellRoot, "node_modules"),
  resolve(repoRoot, "node_modules"),
];

const upstreamResolveRequest = config.resolver.resolveRequest;
config.resolver.resolveRequest = (context, moduleName, platform) => {
  const resolveDefault = (name) =>
    upstreamResolveRequest
      ? upstreamResolveRequest(context, name, platform)
      : context.resolveRequest(context, name, platform);

  const effectTarget = effectExports.get(moduleName);
  if (effectTarget) {
    return {
      type: "sourceFile",
      filePath: effectTarget,
    };
  }

  if (moduleName.startsWith("@pierre/diffs/utils/")) {
    return resolveDefault("@pierre/diffs");
  }

  const overlaid = overlay.resolveMobileModule(moduleName, context.originModulePath, platform);
  if (overlaid) {
    return {
      type: "sourceFile",
      filePath: overlaid.filePath,
    };
  }

  try {
    return resolveDefault(moduleName);
  } catch (error) {
    // Shared Node ESM TypeScript sources (e.g. src/protocol/*.ts) import sibling TS files
    // with `.js` extensions per TypeScript NodeNext rules; remap missing relative `.js` -> `.ts`/`.tsx`.
    if ((moduleName.startsWith("./") || moduleName.startsWith("../")) && moduleName.endsWith(".js")) {
      const stem = moduleName.slice(0, -3);
      for (const ext of [".ts", ".tsx"]) {
        try {
          return resolveDefault(`${stem}${ext}`);
        } catch {
          // Try next TypeScript extension before rethrowing the original resolution error.
        }
      }
    }
    throw error;
  }
};

const uniwindConfig = withUniwindConfig(config, {
  cssEntryFile: "./global.css",
  dtsFile: "./src/uniwind-types.d.ts",
  polyfills: { rem: 14 },
});

// Expo's supervising worker delegates transform() but supplies its own getCacheKey().
// Include the overlay in Metro's global key so warm builds pick up manifest-only changes.
uniwindConfig.cacheVersion = `${uniwindConfig.cacheVersion ?? "1"}-commonswarm-${overlay.cacheKeySalt}`;

uniwindConfig.transformer = {
  ...uniwindConfig.transformer,
  commonswarmInnerTransformerPath: uniwindConfig.transformerPath,
};
uniwindConfig.transformerPath = resolve(projectRoot, "metro/brand-transformer.cjs");

export default uniwindConfig;
