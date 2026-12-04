#!/usr/bin/env node
/**
 * Generates `packages/ui/src/tokens.css` from the token tables in `shell/style.md`.
 *
 * Every style.md token becomes a `--cs-*` custom property with the exact value from the table.
 * The `cs-` prefix keeps them apart from the Tailwind and upstream variable names that the theme
 * sheet assigns from them (style.md's `--color-accent` is amber; upstream's `accent` is a hover fill).
 *
 *   node scripts/build-style-tokens.mjs           write the file
 *   node scripts/build-style-tokens.mjs --check   fail if the file is out of date
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SHELL_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const STYLE_SOURCE = join(SHELL_ROOT, "style.md");
export const TOKENS_OUTPUT = join(SHELL_ROOT, "packages/ui/src/tokens.css");

const unquote = (cell) => cell.trim().replace(/^`|`$/g, "");

/** Parse style.md into an ordered list of `{ name, value }` custom properties. */
export function parseStyleTokens(markdown) {
  const tokens = [];
  const push = (name, value) => {
    if (tokens.some((t) => t.name === name)) throw new Error(`style.md defines ${name} twice`);
    tokens.push({ name, value });
  };

  for (const line of markdown.split("\n")) {
    const row = /^\|\s*`(--[^`]+)`\s*\|\s*(`[^`]+`)\s*\|/.exec(line);
    if (row) {
      const names = row[1].split("/").map((part) => part.trim());
      const values = unquote(row[2]).split(" / ").map((part) => part.trim());
      const stem = names[0].replace(/^--/, "");
      if (stem.startsWith("text-")) {
        // `10px / 1.3` is a size and its line height.
        if (names.length !== 1 || values.length !== 2) throw new Error(`Unexpected text token row: ${line}`);
        push(`--cs-${stem}`, values[0]);
        push(`--cs-${stem}--line-height`, values[1]);
      } else if (names.length === 1) {
        push(`--cs-${stem}`, unquote(row[2]));
      } else {
        // `--spacing-row-sm / md / lg / xl` shares its prefix across the listed suffixes.
        if (names.length !== values.length) throw new Error(`Uneven compound token row: ${line}`);
        const prefix = stem.slice(0, stem.lastIndexOf("-") + 1);
        names.forEach((part, i) => push(`--cs-${i === 0 ? stem : prefix + part}`, values[i]));
      }
      continue;
    }
    const avatar = /^-\s*([A-Za-z-]+):\s*bg\s*`(#[0-9A-Fa-f]{6})`\s*\/\s*ink\s*`(#[0-9A-Fa-f]{6})`/.exec(line);
    if (avatar) {
      const hue = avatar[1].toLowerCase();
      push(`--cs-avatar-${hue}-bg`, avatar[2]);
      push(`--cs-avatar-${hue}-ink`, avatar[3]);
    }
  }
  if (tokens.length < 100) throw new Error(`style.md parsed to only ${tokens.length} tokens; table format changed?`);
  return tokens;
}

export function renderTokensCss(tokens) {
  const body = tokens.map((t) => `  ${t.name}: ${t.value};`).join("\n");
  return `/*\n * GENERATED from shell/style.md by scripts/build-style-tokens.mjs. Do not edit.\n * Change style.md, then run: node scripts/build-style-tokens.mjs\n */\n:root {\n${body}\n}\n`;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const css = renderTokensCss(parseStyleTokens(readFileSync(STYLE_SOURCE, "utf8")));
  if (process.argv.includes("--check")) {
    if (readFileSync(TOKENS_OUTPUT, "utf8") !== css) {
      console.error("packages/ui/src/tokens.css is out of date with style.md. Run: node scripts/build-style-tokens.mjs");
      process.exit(1);
    }
    console.log("style tokens ok");
  } else {
    writeFileSync(TOKENS_OUTPUT, css);
    console.log(`wrote ${TOKENS_OUTPUT}`);
  }
}
