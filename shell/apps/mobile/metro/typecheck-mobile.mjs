#!/usr/bin/env node
/**
 * Strict TypeScript checker for CommonSwarm Mobile (`index.ts`, `src/**`, `modules/**`).
 *
 * Generates `node_modules/.cache/tsconfig.stock.json` mapping `effect@4.2.0`,
 * `UPSTREAM_MIRROR.json#stockWorkspaceExports`, `moduleShims`, and mobile optional module shims
 * so CommonSwarm's authored files and shims are typechecked against real upstream types without
 * committing upstream scope strings into `tsconfig.json`.
 */
import { createRequire } from "node:module";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { loadMirrorManifest, localPathFor } from "../../../scripts/upstream-mirror.mjs";
import { MOBILE_OPTIONAL_MODULE_SHIMS } from "./upstream-overlay.mjs";

const mobileRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const shellRoot = resolve(mobileRoot, "..", "..");
const cacheDir = resolve(mobileRoot, "node_modules/.cache");
mkdirSync(cacheDir, { recursive: true });

const require = createRequire(resolve(mobileRoot, "package.json"));
const ts = require("typescript");

const manifest = loadMirrorManifest(shellRoot);
const prefix = ["@t3", "tools/"].join("");
const relFromCache = (absPath) => {
  const rel = relative(cacheDir, absPath).replaceAll("\\", "/");
  return rel.startsWith(".") ? rel : `./${rel}`;
};

const paths = {
  "~upstream/*": [relFromCache(resolve(mobileRoot, "upstream/src/*"))],
};

for (const [spec, upstream] of Object.entries(manifest.stockWorkspaceExports ?? {})) {
  const targets = ["shims", "local"].map((kind) =>
    relFromCache(resolve(shellRoot, localPathFor(manifest, upstream, kind))),
  );
  paths[spec] = targets;
  paths[spec.replace(prefix, "@stock/")] = targets;
}

for (const [spec, shim] of Object.entries(manifest.moduleShims ?? {})) {
  paths[spec] = [relFromCache(resolve(shellRoot, shim.local))];
}

for (const [spec, local] of Object.entries(MOBILE_OPTIONAL_MODULE_SHIMS)) {
  paths[spec] = [relFromCache(resolve(shellRoot, local))];
}

const effectPkg = JSON.parse(readFileSync(resolve(mobileRoot, "node_modules/effect/package.json"), "utf8"));
for (const [key, target] of Object.entries(effectPkg.exports ?? {})) {
  if (typeof target !== "string" || !target.startsWith("./dist/")) continue;
  const spec = key === "." ? "effect" : `effect/${key.slice(2)}`;
  paths[spec] = [relFromCache(resolve(mobileRoot, "node_modules/effect", target.slice(2).replace(/\.js$/, ".d.ts")))];
}

for (const deep of ["types", "utils/getFiletypeFromFileName", "utils/parsePatchFiles"]) {
  paths[`@pierre/diffs/${deep}`] = [relFromCache(resolve(mobileRoot, "node_modules/@pierre/diffs/dist/index.d.ts"))];
}

const generatedConfig = {
  extends: "../../tsconfig.json",
  compilerOptions: {
    paths,
    rootDirs: [
      relFromCache(resolve(mobileRoot, "src/upstream-shims")),
      relFromCache(resolve(mobileRoot, "upstream/src")),
    ],
  },
  include: [
    relFromCache(resolve(mobileRoot, "index.ts")),
    relFromCache(resolve(mobileRoot, "src/**/*.ts")),
    relFromCache(resolve(mobileRoot, "src/**/*.tsx")),
    relFromCache(resolve(mobileRoot, "modules/**/*.ts")),
  ],
  exclude: [
    relFromCache(resolve(mobileRoot, "upstream/**")),
  ],
};

const outPath = resolve(cacheDir, "tsconfig.stock.json");
writeFileSync(outPath, `${JSON.stringify(generatedConfig, null, 2)}\n`);

const parsed = ts.getParsedCommandLineOfConfigFile(outPath, { noEmit: true }, {
  ...ts.sys,
  onUnRecoverableConfigFileDiagnostic(diag) {
    throw new Error(ts.flattenDiagnosticMessageText(diag.messageText, "\n"));
  },
});

if (!parsed) {
  throw new Error(`Failed to parse ${outPath}`);
}

const program = ts.createProgram({
  rootNames: parsed.fileNames,
  options: parsed.options,
});

const mobileRootPrefix = mobileRoot + sep;
const upstreamMirrorDir = resolve(mobileRoot, "upstream") + sep;
const allDiagnostics = ts.getPreEmitDiagnostics(program);
const authoredDiagnostics = allDiagnostics.filter((diag) => {
  if (!diag.file) return true;
  const filePath = resolve(diag.file.fileName);
  return filePath.startsWith(mobileRootPrefix) && !filePath.startsWith(upstreamMirrorDir);
});

if (authoredDiagnostics.length > 0) {
  const formatted = ts.formatDiagnosticsWithColorAndContext(authoredDiagnostics, {
    getCurrentDirectory: () => mobileRoot,
    getCanonicalFileName: (f) => f,
    getNewLine: () => "\n",
  });
  process.stderr.write(formatted);
  process.exit(1);
}

console.log(`mobile typecheck passed (${parsed.fileNames.length} authored files, 0 errors)`);
