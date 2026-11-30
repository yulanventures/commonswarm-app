#!/usr/bin/env node
/**
 * CI-enforced MIT / TRADEMARK.md, zero-Clerk, zero-relay, and zero-service-role hygiene guard
 * for the isolated `shell/` workspace (shell architecture specification §2.2 & §3).
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_SHELL_ROOT = resolve(SCRIPT_DIR, "..");

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".expo", ".turbo", "coverage"]);

/** Narrow allowlist for factual provenance/license notices and this guard script itself. */
const ALLOWLISTED_FILES = new Set([
  "THIRD_PARTY_NOTICES.md",
  "UPSTREAM_PIN.json",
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

    if (ALLOWLISTED_FILES.has(rel)) continue;

    // Service-role markers are forbidden across all non-test client sources
    const lines = text.split(/\r?\n/);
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

    for (let i = 0; i < lines.length; i += 1) {
      for (const rule of FORBIDDEN_PATTERNS) {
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
