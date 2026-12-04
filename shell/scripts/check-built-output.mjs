#!/usr/bin/env node
/**
 * Runs after every web build (`apps/web` build script). Fails the build if the output carries
 * an upstream name outside the attribution text, a service-role marker, or the capture harness.
 *
 *   node scripts/check-built-output.mjs <distDir>
 */
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { checkBuiltOutputHygiene } from "./check-trademark-hygiene.mjs";

const SHELL_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** The attribution strings, read from the one reviewed source file so they cannot drift. */
export function attributionStrings(shellRoot = SHELL_ROOT) {
  const source = readFileSync(join(shellRoot, "packages/contracts/src/attribution.ts"), "utf8");
  const strings = [...source.matchAll(/:\s*\n?\s*"((?:[^"\\]|\\.)*)"/g)].map((m) => JSON.parse(`"${m[1]}"`));
  if (strings.length < 4) throw new Error("Could not read attribution strings from attribution.ts");
  return strings.sort((a, b) => b.length - a.length);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const distDir = resolve(process.argv[2] ?? "dist");
  const result = checkBuiltOutputHygiene(distDir, attributionStrings());
  if (!result.ok) {
    console.error(`built output check FAILED (${result.violations.length}):`);
    // File, rule and string index only. Never text from the scanned file: it may hold a credential.
    for (const v of result.violations) {
      console.error(`  - ${v.file}: ${v.rule}${typeof v.index === "number" ? ` (index ${v.index})` : ""}`);
    }
    process.exit(1);
  }
  console.log(`built output check PASSED (${result.scannedFiles} files, no upstream names outside attribution).`);
}
