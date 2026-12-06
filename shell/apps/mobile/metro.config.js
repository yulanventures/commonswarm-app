import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { getDefaultConfig } from "expo/metro-config";
import { withUniwindConfig } from "uniwind/metro";

const projectRoot = dirname(fileURLToPath(import.meta.url));
const shellRoot = resolve(projectRoot, "..", "..");
const repoRoot = resolve(shellRoot, "..");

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

export default withUniwindConfig(config, {
  cssEntryFile: "./global.css",
  dtsFile: "./src/uniwind-types.d.ts",
  polyfills: { rem: 14 },
});
