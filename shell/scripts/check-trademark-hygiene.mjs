#!/usr/bin/env node
/**
 * CI-enforced MIT / TRADEMARK.md, zero-Clerk, zero-relay, and zero-service-role hygiene guard
 * for the isolated `shell/` workspace (shell architecture specification §2.2 & §3).
 */
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DESKTOP_MIRROR_ROOT, FIXED_MIRROR_ROOTS } from "./upstream-mirror.mjs";
import { isDeniedBrowserUrl } from "./web-source-security.mjs";
export { FIXED_MIRROR_ROOTS };

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_SHELL_ROOT = resolve(SCRIPT_DIR, "..");

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "dist-capture", "dist-stock", "build", ".expo", ".turbo", "coverage"]);

/** Narrow allowlist for factual provenance/license notices and this guard script itself. */
const ALLOWLISTED_FILES = new Set([
  "THIRD_PARTY_NOTICES.md",
  "UPSTREAM_PIN.json",
  "UPSTREAM_MIRROR.json",
  "scripts/check-trademark-hygiene.mjs",
  "tests/trademark-hygiene.test.mjs",
]);

/** Single reviewed plain-text open-source attribution constant file. */
const ATTRIBUTION_FILE = "packages/contracts/src/attribution.ts";

/** Mandatory plain-text non-affiliation disclaimer required inside ATTRIBUTION_FILE. */
const REQUIRED_DISCLAIMER = "not affiliated with, endorsed by, or maintained by T3 Tools, Inc.";

/** Patterns forbidden in ALL non-allowlisted shell files (including tests & manifests). */
const FORBIDDEN_PATTERNS = [
  { name: "T3 Code brand", re: /\bT3\s+Code\b/i },
  { name: "T3 Connect brand", re: /\bT3\s+Connect\b/i },
  { name: "T3 Tools brand", re: /\bT3\s+Tools\b/i },
  { name: "T3Wordmark symbol", re: /\bT3Wordmark\b/ },
  { name: "t3code identifier", re: /\bt3code\b/i },
  { name: "t3.codes domain", re: /\bt3\.codes\b/i },
  { name: "t3.tools domain", re: /\bt3\.tools\b/i },
  { name: "@t3tools scope", re: /@t3tools\//i },
  { name: "com.t3tools bundle id", re: /\bcom\.t3tools\b/i },
  { name: "T3CODE_ env prefix", re: /\bT3CODE_/ },
  { name: "t3code:// scheme", re: /t3code:\/\//i },
  { name: "@clerk dependency", re: /@clerk\//i },
  { name: "managedRelay symbol", re: /\bmanagedRelay\w*\b/ },
  { name: "t3ConnectState symbol", re: /\bt3ConnectState\b/ },
];

/**
 * Provenance documents may name the upstream project and its repository in plain text, and
 * nothing else from the list above. A fork has to be able to say what it is a fork of.
 */
const PROVENANCE_NAME_RULES = new Set(["T3 Code brand", "t3code identifier"]);
export function isProvenanceDocument(rel) {
  return rel === "style.md" || (rel.startsWith("docs/") && rel.endsWith(".md"));
}

/**
 * Byte-identical upstream files keep upstream's own comments, env-name references, and import
 * specifiers, so the project name, repository slug, companion tunnel name, package scope, and
 * upstream env prefix are expected there. Everything else (Clerk, managedRelay, wordmarks,
 * domains, URL schemes, bundle IDs) stays strictly forbidden even in mirrors, and what reaches
 * users is checked again in the built output (and in generated runtime modules, which receive
 * ZERO exemptions).
 */
const MIRROR_SOURCE_RULES = new Set([
  "T3 Code brand",
  "T3 Connect brand",
  "T3 Tools brand",
  "t3code identifier",
  "@t3tools scope",
  "T3CODE_ env prefix",
  "T3Wordmark symbol",
  "managedRelay symbol",
  "t3ConnectState symbol",
]);

const DESKTOP_MIRROR_SOURCE_RULES = new Set([...MIRROR_SOURCE_RULES, "com.t3tools bundle id"]);

/**
 * The fixed mirror roots. They are fixed here and never read from the manifest, so a manifest edit
 * cannot move or widen the exemption.
 */
export const MIRROR_LOCAL_ROOT = FIXED_MIRROR_ROOTS[0].local;
export const MIRROR_UPSTREAM_ROOT = FIXED_MIRROR_ROOTS[0].upstream;

function gitBlobSha(bytes) {
  return createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
}

/** Upstream path to recorded blob id for every declared mirrored or wrapped file, or an empty map. */
function loadDeclaredMirrorBlobs(shellRoot) {
  try {
    const manifest = JSON.parse(readFileSync(join(shellRoot, "UPSTREAM_MIRROR.json"), "utf8"));
    const blobs = new Map();
    const mirrored = manifest?.mirrored;
    if (mirrored && typeof mirrored === "object" && !Array.isArray(mirrored)) {
      for (const [upstreamPath, blob] of Object.entries(mirrored)) {
        if (typeof blob === "string" && /^[0-9a-f]{40}$/.test(blob)) {
          blobs.set(upstreamPath, blob);
        }
      }
    }
    const wrapped = manifest?.wrapped;
    if (wrapped && typeof wrapped === "object" && !Array.isArray(wrapped)) {
      for (const [upstreamPath, entry] of Object.entries(wrapped)) {
        const blob = entry?.upstreamBlob;
        if (typeof blob === "string" && /^[0-9a-f]{40}$/.test(blob)) {
          blobs.set(upstreamPath, blob);
        }
      }
    }
    return blobs;
  } catch {
    return new Map();
  }
}

/**
 * A file earns the mirror exemption only if it sits under one of the fixed roots, is declared in
 * the manifest, and its bytes hash to the recorded upstream blob. An edited or undeclared file
 * under any root is scanned with the full rule set.
 */
function isVerifiedMirrorFile(rel, bytes, declaredBlobs) {
  const shippingCopy = "apps/web/src/upstream-shipping/";
  if (rel.startsWith(shippingCopy)) rel = MIRROR_LOCAL_ROOT + rel.slice(shippingCopy.length);
  const matchedRoot = FIXED_MIRROR_ROOTS.find((root) => rel.startsWith(root.local));
  if (!matchedRoot) return false;
  const upstreamPath = matchedRoot.upstream + rel.slice(matchedRoot.local.length);
  const recorded = declaredBlobs.get(upstreamPath);
  return recorded !== undefined && recorded === gitBlobSha(bytes);
}

/** Patterns forbidden EVEN inside the attribution file (no logos, domains, Clerk, or schemes). */
const ATTRIBUTION_FORBIDDEN_PATTERNS = [
  { name: "T3Wordmark symbol", re: /\bT3Wordmark\b/ },
  { name: "t3.codes domain", re: /\bt3\.codes\b/i },
  { name: "t3.tools domain", re: /\bt3\.tools\b/i },
  { name: "@t3tools scope", re: /@t3tools\//i },
  { name: "com.t3tools bundle id", re: /\bcom\.t3tools\b/i },
  { name: "t3code:// scheme", re: /t3code:\/\//i },
  { name: "@clerk dependency", re: /@clerk\//i },
  { name: "inline SVG/logo in attribution", re: /<svg\b/i },
];

/** Service-role JWT markers forbidden everywhere in shipped client code. */
const SERVICE_ROLE_PATTERNS = [
  { name: "base64url service_role JWT claim", re: /InNlcnZpY2Vfcm9sZSI|c2VydmljZV9yb2xl/ },
  { name: "literal service_role JWT payload", re: /"role"\s*:\s*"service_role"/ },
];

/**
 * Only these `site/` modules are exported by `scripts/export-oss-stage.mjs` into the public
 * `commonswarm-app` repository. Any other relative import into `site/` breaks the public OSS build
 * and is refused here.
 */
const ALLOWED_OSS_SITE_IMPORTS = new Set([
  "site/src/lib/brain-links.ts",
  "site/src/lib/member-invite.ts",
  "site/src/lib/todo-offer-terms.ts",
]);
const CODE_FILE_RE = /\.(?:[cm]?[jt]sx?)$/;
const RELATIVE_IMPORT_RE = /(?:from\s+|import\s*\(\s*|import\s+|require\s*\(\s*)["'](\.\.[^"']+)["']/g;

function extractSiteImportTarget(absRoot, fullPath, specifier) {
  const repoRoot = resolve(absRoot, "..");
  const resolved = resolve(dirname(fullPath), specifier);
  const repoRel = relative(repoRoot, resolved).replaceAll("\\", "/");
  if (repoRel.startsWith("site/")) return repoRel;
  const fallback = specifier.match(/(?:^|\/)\.\.\/(?:\.\.\/)*(site\/[^"']+)$/);
  return fallback ? fallback[1] : null;
}

const JWT_CANDIDATE_RE = /[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{3,}/g;

function hasServiceRoleJwt(line) {
  for (const match of line.matchAll(JWT_CANDIDATE_RE)) {
    const payloadPart = match[0].split(".")[1];
    try {
      const parsed = JSON.parse(Buffer.from(payloadPart, "base64url").toString("utf8"));
      if (parsed && typeof parsed === "object" && parsed.role === "service_role") {
        return true;
      }
    } catch {
      // Not a JSON JWT payload.
    }
  }
  return false;
}

function walkFiles(rootDir, currentDir = rootDir, out = []) {
  for (const entry of readdirSync(currentDir)) {
    if (SKIP_DIRS.has(entry)) continue;
    const fullPath = join(currentDir, entry);
    const st = statSync(fullPath);
    if (st.isDirectory()) {
      walkFiles(rootDir, fullPath, out);
    } else if (st.isFile()) {
      out.push(fullPath);
    }
  }
  return out;
}

function isLikelyText(buf) {
  const limit = Math.min(buf.length, 4096);
  for (let i = 0; i < limit; i += 1) {
    if (buf[i] === 0) return false;
  }
  return true;
}

/**
 * Audit a shell workspace root for MIT/trademark hygiene, zero Clerk/relay deps,
 * and zero service_role markers.
 *
 * @param {string} [rootDir]
 * @returns {{ ok: boolean; scannedFiles: number; violations: Array<{ file: string; rule: string; line?: number }> }}
 */
export function checkShellTrademarkHygiene(rootDir = DEFAULT_SHELL_ROOT) {
  const absRoot = resolve(rootDir);
  const files = walkFiles(absRoot);
  const declaredMirrorBlobs = loadDeclaredMirrorBlobs(absRoot);
  const violations = [];
  let sawAttribution = false;
  let sawNotices = false;
  let sawPin = false;

  for (const fullPath of files) {
    const rel = relative(absRoot, fullPath).replaceAll("\\", "/");
    if (rel === "THIRD_PARTY_NOTICES.md") sawNotices = true;
    if (rel === "UPSTREAM_PIN.json") sawPin = true;
    if (rel === ATTRIBUTION_FILE) sawAttribution = true;

    const raw = readFileSync(fullPath);
    if (!isLikelyText(raw)) continue;
    const text = raw.toString("utf8");

    // Check package.json manifests explicitly for forbidden scopes/dependencies
    if (rel === "package.json" || rel.endsWith("/package.json")) {
      try {
        const pkg = JSON.parse(text);
        for (const section of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) {
          const deps = pkg[section];
          if (!deps || typeof deps !== "object") continue;
          for (const depName of Object.keys(deps)) {
            if (depName.startsWith("@clerk/") || depName.startsWith("@t3tools/")) {
              violations.push({ file: rel, rule: `forbidden dependency ${depName} in ${section}` });
            }
          }
        }
      } catch {
        violations.push({ file: rel, rule: "invalid JSON in package.json" });
      }
    }

    if (ALLOWLISTED_FILES.has(rel) || rel === "apps/web/tsconfig.stock.generated.json") continue;

    // Service-role markers are forbidden across all non-test client sources
    const lines = text.split(/\r?\n/);
    if (CODE_FILE_RE.test(rel)) {
      for (let i = 0; i < lines.length; i += 1) {
        for (const match of lines[i].matchAll(RELATIVE_IMPORT_RE)) {
          const siteTarget = extractSiteImportTarget(absRoot, fullPath, match[1]);
          if (siteTarget !== null && !ALLOWED_OSS_SITE_IMPORTS.has(siteTarget)) {
            violations.push({
              file: rel,
              rule: `forbidden non-OSS site/ import (${siteTarget})`,
              line: i + 1,
            });
          }
        }
      }
    }
    if (!rel.startsWith("tests/")) {
      for (let i = 0; i < lines.length; i += 1) {
        if (hasServiceRoleJwt(lines[i])) {
          violations.push({ file: rel, rule: "embedded service_role JWT", line: i + 1 });
          continue;
        }
        for (const rule of SERVICE_ROLE_PATTERNS) {
          if (rule.re.test(lines[i])) {
            violations.push({ file: rel, rule: rule.name, line: i + 1 });
          }
        }
      }
    }

    if (rel === ATTRIBUTION_FILE) {
      if (!text.includes(REQUIRED_DISCLAIMER)) {
        violations.push({ file: rel, rule: "attribution file missing mandatory non-affiliation disclaimer" });
      }
      for (let i = 0; i < lines.length; i += 1) {
        for (const rule of ATTRIBUTION_FORBIDDEN_PATTERNS) {
          if (rule.re.test(lines[i])) {
            violations.push({ file: rel, rule: rule.name, line: i + 1 });
          }
        }
      }
      continue;
    }

    const permitted = isVerifiedMirrorFile(rel, raw, declaredMirrorBlobs)
      ? (rel.startsWith(DESKTOP_MIRROR_ROOT.local) ? DESKTOP_MIRROR_SOURCE_RULES : MIRROR_SOURCE_RULES)
      : isProvenanceDocument(rel)
        ? PROVENANCE_NAME_RULES
        : null;
    for (let i = 0; i < lines.length; i += 1) {
      for (const rule of FORBIDDEN_PATTERNS) {
        if (permitted?.has(rule.name)) continue;
        if (permitted && rule.name === "t3code:// scheme" && /^\s*\/\//.test(lines[i])) continue;
        if (rel === "packages/upstream-orchestration/src/shims/client-runtime/relay/index.ts" &&
            rule.name === "managedRelay symbol" &&
            (lines[i] === "export { disabledAccountChanges as managedRelayAccountChanges, disconnectedSession as managedRelaySessionAtom };" ||
             lines[i] === 'export { disabledRelayLayer } from "./managedRelay.ts";')) continue;
        if (rel === "apps/web/src/upstream-shims/components/T3Wordmark.tsx" &&
            rule.name === "T3Wordmark symbol" && lines[i] === "export { CommonSwarmWordmark as T3Wordmark };") continue;
        if (rule.re.test(lines[i])) {
          violations.push({ file: rel, rule: rule.name, line: i + 1 });
        }
      }
    }
  }

  if (!sawNotices) violations.push({ file: "THIRD_PARTY_NOTICES.md", rule: "missing required THIRD_PARTY_NOTICES.md" });
  if (!sawPin) violations.push({ file: "UPSTREAM_PIN.json", rule: "missing required UPSTREAM_PIN.json" });
  if (!sawAttribution) violations.push({ file: ATTRIBUTION_FILE, rule: "missing required attribution constant" });

  return { ok: violations.length === 0, scannedFiles: files.length, violations };
}

/**
 * Bare upstream CLI command/package patterns forbidden in built web/desktop output.
 * Tuned to catch user-facing CLI copy (`npx t3`, `t3@`, backticked/quoted CLI names,
 * and CLI action messages) without false-positiving on internal identifiers such as
 * `t3-code-direct`, `/.well-known/t3/`, `primarySource:"t3"`, or CSS `t3-thread-find`.
 */
const BUILT_OUTPUT_CLI_PATTERNS = [
  { name: "npx t3 CLI command", re: /\bnpx\s+t3\b/i },
  { name: "t3@ package reference", re: /\bt3@/ },
  {
    name: "backticked t3 CLI copy",
    re: /(?:\\`t3\\`|["'][^"'`\r\n]*`t3`[^"'`\r\n]*["']|[A-Za-z](?<!\b(?:return|case|throw|yield|await|in|of|else|do|typeof|void|delete|new))\s+`t3`(?=[\s.,;:!?)"]|$))/,
  },
  {
    name: "bare t3 CLI copy",
    re: /\b(?:Could not (?:install|remove|add) t3\b|Another t3 at\b|(?:restart|Stop|installed) t3\b|t3 (?:command|update|pair|auth|browser|triage)\b)/,
  },
];

/**
 * Audit a built web bundle: the files users actually download.
 *
 * The only upstream names allowed in built output are the exact attribution strings shown in
 * Settings. Anything else means a mirrored file leaked an upstream runtime string that needs a
 * `brandRewrites` entry in UPSTREAM_MIRROR.json.
 *
 * @param {string} distDir
 * @param {readonly string[]} allowedStrings exact attribution strings to ignore
 * @returns {{ ok: boolean; scannedFiles: number; violations: Array<{ file: string; rule: string; index?: number; credential?: boolean }> }}
 */
export function checkBuiltOutputHygiene(distDir, allowedStrings = []) {
  const absDist = resolve(distDir);
  const violations = [];
  let scannedFiles = 0;
  const builtNames = new Set(walkFiles(absDist).map((file) => file.split(/[\\/]/).pop()));
  for (const fullPath of walkFiles(absDist)) {
    const raw = readFileSync(fullPath);
    if (!isLikelyText(raw)) continue;
    scannedFiles += 1;
    const rawText = raw.toString("utf8");
    const rel = relative(absDist, fullPath).replaceAll("\\", "/");

    // No finding ever carries text from the scanned file. A file that trips a brand rule can
    // also hold a credential, so quoting any match could print secret bytes into a build log.
    // Findings carry the file, the rule and, for locating a brand match, its string index in the
    // text after attribution strings were removed. It is not a position in the file's bytes.

    // Credentials first, on the untouched text, including the decoded-JWT check.
    if (hasServiceRoleJwt(rawText)) {
      violations.push({ file: rel, rule: "embedded service_role JWT", credential: true });
    }
    for (const rule of SERVICE_ROLE_PATTERNS) {
      if (rule.re.test(rawText)) violations.push({ file: rel, rule: rule.name, credential: true });
    }

    if (isDeniedBrowserUrl(rawText)) violations.push({ file: rel, rule: "denied upstream service URL" });
    let text = rawText;
    for (const allowed of allowedStrings) text = text.split(allowed).join("");
    for (const rule of FORBIDDEN_PATTERNS) {
      const match = rule.re.exec(text);
      if (match) violations.push({ file: rel, rule: rule.name, index: match.index });
    }
    for (const rule of BUILT_OUTPUT_CLI_PATTERNS) {
      const match = rule.re.exec(text);
      if (match) violations.push({ file: rel, rule: rule.name, index: match.index });
    }
    if (rel.endsWith(".css")) {
      // Same walk as the release validator: every url() must be inline data or a built file.
      // A url() nested inside a data URI reads as a missing asset there and refuses the release.
      for (const match of text.matchAll(/url\(\s*["']?([^"')\s]+)["']?\s*\)/gi)) {
        const ref = match[1].trim();
        if (/^(?:data:|blob:|#)/i.test(ref)) continue;
        const name = ref.split(/[?#]/)[0].split("/").pop();
        if (!builtNames.has(name)) {
          violations.push({ file: rel, rule: "CSS url() with no matching built file", index: match.index });
        }
      }
    }
    if (rel.endsWith(".html") && /capture/i.test(rel)) {
      violations.push({ file: rel, rule: "capture harness in a release build" });
    }
  }
  return { ok: violations.length === 0, scannedFiles, violations };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const targetDir = process.argv[2] ? resolve(process.argv[2]) : DEFAULT_SHELL_ROOT;
  const result = checkShellTrademarkHygiene(targetDir);
  if (!result.ok) {
    console.error(`shell trademark/hygiene check FAILED (${result.violations.length} violation(s)):`);
    for (const v of result.violations) {
      console.error(`  - ${v.file}${v.line ? `:${v.line}` : ""}: ${v.rule}`);
    }
    process.exit(1);
  }
  console.log(`shell trademark/hygiene check PASSED (${result.scannedFiles} files scanned, 0 violations).`);
}
