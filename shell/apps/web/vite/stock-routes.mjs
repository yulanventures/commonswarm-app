import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { Generator, getConfig } from "@tanstack/router-generator";
import { physical, rootRoute } from "@tanstack/virtual-file-routes";
import { browserImports } from "../../../scripts/web-source-security.mjs";
import { loadMirrorManifest, localPathFor } from "../../../scripts/upstream-mirror.mjs";

const web = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const shell = resolve(web, "../..");
const stock = "./upstream/src/routes";
const company = "./src/company-routes";
const generated = "./src/upstream-shims/routeTree.gen.ts";

export const stockRouterOptions = {
  routesDirectory: ".",
  generatedRouteTree: generated,
  virtualRouteConfig: rootRoute(`${stock}/__root.tsx`, [physical("", stock), physical("", company)]),
  autoCodeSplitting: true,
};

function routeInventory() {
  const ids = new Set(["__root__"]);
  const urls = new Map();
  const bytes = new Map();
  for (const dir of [stock, company]) {
    for (const entry of readdirSync(resolve(web, dir), { recursive: true, withFileTypes: true })) {
      if (!entry.isFile() || entry.name.startsWith("-") || !/\.tsx?$/.test(entry.name)) continue;
      const full = resolve(entry.parentPath, entry.name);
      const source = readFileSync(full);
      bytes.set(full, createHash("sha256").update(source).digest("hex"));
      if (full === resolve(web, stock, "__root.tsx")) continue;
      const id = /createFileRoute\(\s*["']([^"']+)["']\s*,?\s*\)/.exec(source.toString())?.[1];
      if (!id || ids.has(id)) throw new Error(`Missing or duplicate route ID in ${relative(web, full)}`);
      ids.add(id);
      if (id.split("/").at(-1)?.startsWith("_")) continue;
      const url = id.split("/")
        .filter((part) => part && !part.startsWith("_"))
        .map((part) => part.startsWith("$") && part !== "$" ? ":param" : part)
        .join("/");
      const previous = urls.get(url);
      // Only the layout and its own index may intentionally share a public URL.
      if (previous && previous !== id + "/" && id !== previous + "/") {
        throw new Error(`Duplicate route URL in ${relative(web, full)} (${previous}, ${id})`);
      }
      urls.set(url, id);
    }
  }
  return bytes;
}

export async function generateStockRoutes() {
  const before = routeInventory();
  const config = getConfig(stockRouterOptions, web);
  await new Generator({ config, root: web }).run();
  const after = routeInventory();
  for (const [file, hash] of before) {
    if (after.get(file) !== hash) throw new Error(`Route generation modified ${relative(web, file)}`);
  }
  const tree = readFileSync(resolve(web, generated), "utf8");
  if ([...tree.matchAll(/import .* as rootRouteImport /g)].length !== 1) throw new Error("Expected one generated root route");
}

function generateStockTypeConfig() {
  const manifest = loadMirrorManifest(shell);
  const prefix = ["@t3", "tools/"].join("");
  const paths = { "~/*": ["./src/upstream-shims/*", "./upstream/src/*"], "~upstream/*": ["./upstream/src/*"] };
  for (const [spec, upstream] of Object.entries(manifest.stockWorkspaceExports)) {
    const targets = ["shims", "local"].map((kind) => `./${relative(web, resolve(shell, localPathFor(manifest, upstream, kind)))}`);
    paths[spec] = targets;
    paths[spec.replace(prefix, "@stock/")] = targets;
  }
  for (const [spec, shim] of Object.entries(manifest.moduleShims)) paths[spec] = [`./${relative(web, resolve(shell, shim.local))}`];
  paths["#company"] = ["./node_modules/.cache/company-types/entry.d.ts"];
  const effect = JSON.parse(readFileSync(resolve(web, "node_modules/stock-effect/package.json"), "utf8"));
  for (const [key, target] of Object.entries(effect.exports)) {
    if (typeof target !== "string" || !target.startsWith("./dist/")) continue;
    const spec = key === "." ? "effect" : `effect/${key.slice(2)}`;
    paths[spec] = [`./node_modules/stock-effect/${target.slice(2).replace(/\.js$/, ".d.ts")}`];
  }
  for (const deep of ["types", "utils/getFiletypeFromFileName", "utils/parsePatchFiles"]) {
    paths[`@pierre/diffs/${deep}`] = ["./node_modules/@pierre/diffs/dist/index.d.ts"];
  }
  const imports = new Set();
  for (const upstream of Object.keys(manifest.mirrored)) {
    if (upstream.startsWith("apps/mobile/") || !/\.tsx?$/.test(upstream)) continue;
    const source = readFileSync(resolve(shell, localPathFor(manifest, upstream)), "utf8");
    for (const specifier of browserImports(source)) {
      if (/^[@a-z]/.test(specifier) && !paths[specifier] && !specifier.startsWith("effect/")) imports.add(specifier);
    }
  }
  const options = { moduleResolution: ts.ModuleResolutionKind.Bundler, resolveJsonModule: true };
  const from = resolve(web, "src/upstream-shims/stock-entry.tsx");
  const cache = ts.createModuleResolutionCache(web, (file) => file, options);
  for (const specifier of imports) {
    const resolved = ts.resolveModuleName(specifier, from, options, ts.sys, cache).resolvedModule;
    if (resolved && resolved.resolvedFileName.includes("/node_modules/")) {
      paths[specifier] = [`./${relative(web, resolved.resolvedFileName)}`];
    }
  }
  const config = {
    extends: "./tsconfig.stock.json",
    compilerOptions: { paths },
  };
  writeFileSync(resolve(web, "tsconfig.stock.generated.json"), `${JSON.stringify(config, null, 2)}\n`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await generateStockRoutes();
  generateStockTypeConfig();
  // Check the implementation in its own program, then emit just its React entry contract.
  execFileSync(process.execPath, [resolve(web, "node_modules/typescript/bin/tsc"), "-p", "tsconfig.company.json"], { cwd: web, stdio: "inherit" });
  const entry = resolve(web, "src/company/entry.tsx");
  const declaration = ts.transpileDeclaration(readFileSync(entry, "utf8"), {
    fileName: entry,
    compilerOptions: { jsx: ts.JsxEmit.ReactJSX },
    reportDiagnostics: true,
  });
  if (declaration.diagnostics?.length) {
    throw new Error(declaration.diagnostics.map((d) => ts.flattenDiagnosticMessageText(d.messageText, "\n")).join("\n"));
  }
  const out = resolve(web, "node_modules/.cache/company-types");
  mkdirSync(out, { recursive: true });
  writeFileSync(resolve(out, "entry.d.ts"), declaration.outputText);
}
