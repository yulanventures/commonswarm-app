import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { getDefaultConfig } from "expo/metro-config";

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

export default config;
