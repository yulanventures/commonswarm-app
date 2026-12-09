/**
 * Fail-closed static runtime import auditor for packaged CommonSwarm Desktop (`shell/apps/desktop`).
 *
 * Parses every emitted JavaScript file under `dist/` (excluding the Vite browser bundle under
 * `dist/web-dist/**`) using the TypeScript AST parser and verifies that EVERY static import,
 * re-export, string-literal dynamic import, and CommonJS `require` / `createRequire` call
 * resolves strictly inside the packaged app (Node built-ins, `electron` strictly in main/preload,
 * existing relative files in the archive, or packages actually bundled inside the archive's own
 * `node_modules/`).
 *
 * Prevents packaged `.app` builds from silently depending on monorepo `node_modules/` that do not
 * exist at `/Applications/CommonSwarm.app`.
 */
import { lstat, readdir, readFile } from "node:fs/promises";
import { createRequire, isBuiltin } from "node:module";
import { dirname, extname, join, posix as posixPath, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { desktopSourceViolations, isDeniedDesktopImport } from "../../../scripts/desktop-source-security.mjs";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const DESKTOP_PACKAGE_JSON = resolve(SCRIPT_DIR, "../package.json");
const requireFromDesktop = createRequire(DESKTOP_PACKAGE_JSON);
const ts = requireFromDesktop("typescript");

export const REQUIRED_DESKTOP_RUNTIME_ENTRIES = Object.freeze([
  "package.json",
  "dist/electron-entry.js",
  "dist/electron-main.js",
  "dist/preload-entry.cjs",
  "dist/embedded-host-worker.js",
]);

const ELECTRON_ALLOWED_FILES = new Set([
  "dist/electron-entry.js",
  "dist/electron-main.js",
  "dist/preload-entry.cjs",
]);

const JS_EXTS = new Set([".js", ".mjs", ".cjs"]);

export function isAuditedDesktopRuntimeJsPath(relPath) {
  const normalized = relPath.replaceAll("\\", "/");
  if (!normalized.startsWith("dist/")) return false;
  if (normalized.startsWith("dist/web-dist/")) return false;
  return JS_EXTS.has(extname(normalized).toLowerCase());
}

function getStaticStringLiteral(node) {
  if (!node) return null;
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return node.text;
  }
  return null;
}

function isCreateRequireCall(node) {
  if (!node || !ts.isCallExpression(node)) return false;
  const expr = node.expression;
  if (ts.isIdentifier(expr) && expr.text === "createRequire") return true;
  if (ts.isPropertyAccessExpression(expr) && expr.name.text === "createRequire") return true;
  return false;
}

/**
 * Extract all static module specifiers from a JavaScript file via the TypeScript AST.
 */
export function extractStaticModuleSpecifiers(filePath, sourceText) {
  const sf = ts.createSourceFile(filePath, sourceText, ts.ScriptTarget.Latest, false, ts.ScriptKind.JS);
  const specifiers = [];
  const createRequireAliases = new Set();

  function collectAliases(node) {
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      isCreateRequireCall(node.initializer)
    ) {
      createRequireAliases.add(node.name.text);
    }
    ts.forEachChild(node, collectAliases);
  }
  collectAliases(sf);

  function visit(node) {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
      const spec = getStaticStringLiteral(node.moduleSpecifier);
      if (spec !== null) specifiers.push(spec);
    } else if (ts.isCallExpression(node)) {
      const expr = node.expression;
      if (expr.kind === ts.SyntaxKind.ImportKeyword && node.arguments.length >= 1) {
        const spec = getStaticStringLiteral(node.arguments[0]);
        if (spec !== null) specifiers.push(spec);
      } else if (isCreateRequireCall(expr) && node.arguments.length === 1) {
        // Handle immediate `createRequire(import.meta.url)("pkg")`
        const spec = getStaticStringLiteral(node.arguments[0]);
        if (spec !== null) specifiers.push(spec);
      } else if (
        ts.isIdentifier(expr) &&
        (expr.text === "require" || createRequireAliases.has(expr.text)) &&
        node.arguments.length === 1
      ) {
        const spec = getStaticStringLiteral(node.arguments[0]);
        if (spec !== null) specifiers.push(spec);
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);

  return specifiers;
}

function extractBarePackageName(specifier) {
  if (specifier.startsWith("@")) {
    const parts = specifier.split("/");
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : specifier;
  }
  return specifier.split("/", 1)[0];
}

function relativeTargetExists(fromFile, specifier, allFilePaths) {
  const fromDir = posixPath.dirname(fromFile);
  const joined = posixPath.normalize(posixPath.join(fromDir, specifier));
  if (joined === ".." || joined.startsWith("../") || joined.startsWith("/")) {
    return { ok: false, escaped: true };
  }
  if (allFilePaths.has(joined)) {
    return { ok: true, escaped: false };
  }
  if (fromFile.endsWith(".cjs")) {
    for (const candidate of [`${joined}.cjs`, `${joined}.js`, `${joined}/index.cjs`, `${joined}/index.js`]) {
      if (allFilePaths.has(candidate)) {
        return { ok: true, escaped: false };
      }
    }
  }
  return { ok: false, escaped: false };
}

/**
 * Audit an in-memory map of desktop runtime JS files against the exact set of files in the package.
 * Returns `{ ok, auditedJsFiles, violations }`.
 */
export function auditDesktopRuntimeFiles(allFilePaths, runtimeJsContents, options = {}) {
  const violations = [];
  const requireRuntimeEntries = options.requireRuntimeEntries === true;

  if (requireRuntimeEntries) {
    for (const requiredEntry of REQUIRED_DESKTOP_RUNTIME_ENTRIES) {
      if (!allFilePaths.has(requiredEntry)) {
        violations.push(`missing_runtime_entry:${requiredEntry}`);
      }
    }
  }

  let auditedJsFiles = 0;
  for (const [rawPath, sourceText] of runtimeJsContents.entries()) {
    const filePath = rawPath.replaceAll("\\", "/");
    if (!isAuditedDesktopRuntimeJsPath(filePath)) continue;
    auditedJsFiles += 1;
    for (const problem of desktopSourceViolations(sourceText)) violations.push(`desktop_source:${filePath}:${problem}`);

    const specifiers = extractStaticModuleSpecifiers(filePath, sourceText);
    for (const spec of specifiers) {
      if (isDeniedDesktopImport(spec)) {
        violations.push(`forbidden_runtime_import:${filePath}`);
        continue;
      }
      if (spec.startsWith("./") || spec.startsWith("../")) {
        const res = relativeTargetExists(filePath, spec, allFilePaths);
        if (res.escaped) {
          violations.push(`relative_import_escape:${filePath}:${spec}`);
        } else if (!res.ok) {
          violations.push(`missing_relative_import:${filePath}:${spec}`);
        }
        continue;
      }

      if (spec.startsWith("/") || spec.startsWith("file:")) {
        violations.push(`absolute_runtime_import:${filePath}:${spec}`);
        continue;
      }

      if (spec === "electron") {
        if (!ELECTRON_ALLOWED_FILES.has(filePath)) {
          violations.push(`forbidden_electron_import:${filePath}`);
        }
        continue;
      }

      if (isBuiltin(spec)) {
        continue;
      }

      const pkgName = extractBarePackageName(spec);
      if (!allFilePaths.has(`node_modules/${pkgName}/package.json`)) {
        violations.push(`unresolved_bare_import:${filePath}:${spec}`);
      }
    }
  }

  return {
    ok: violations.length === 0,
    auditedJsFiles,
    violations,
  };
}

/**
 * Audit a built `shell/apps/desktop` directory (`package.json` + `dist/**`) on disk.
 */
export async function auditDesktopDistDirectory(desktopRoot, options = {}) {
  const allFilePaths = new Set();
  const runtimeJsContents = new Map();

  const pkgStat = await lstat(join(desktopRoot, "package.json")).catch(() => null);
  if (pkgStat && pkgStat.isFile()) {
    allFilePaths.add("package.json");
  }

  const distDir = join(desktopRoot, "dist");
  async function walk(currentDir) {
    const entries = await readdir(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = join(currentDir, entry.name);
      const relPath = relative(desktopRoot, fullPath).replaceAll("\\", "/");
      const st = await lstat(fullPath);
      if (st.isDirectory()) {
        if (relPath === "dist/web-dist") continue;
        await walk(fullPath);
        continue;
      }
      if (!st.isFile()) continue;
      allFilePaths.add(relPath);
      if (isAuditedDesktopRuntimeJsPath(relPath)) {
        runtimeJsContents.set(relPath, await readFile(fullPath, "utf8"));
      }
    }
  }
  await walk(distDir);

  const result = auditDesktopRuntimeFiles(allFilePaths, runtimeJsContents, {
    requireRuntimeEntries: options.requireRuntimeEntries ?? true,
  });
  if (!result.ok) {
    throw new Error(`Desktop runtime import audit failed: ${result.violations.join(", ")}`);
  }
  return result;
}
