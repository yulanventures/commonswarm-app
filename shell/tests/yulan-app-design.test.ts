/**
 * Unified Yulan App Design (PR 1) Verification Suite:
 * 1. Dark-default + first-class Light appearance persistence & DOM synchronization (`appearance.ts`).
 * 2. Canonical Yulan v2 palette (`yulan-palette.css`) + non-colour style tokens (`yulan-tokens-style.css`,
 *    zero raw hex colours) + `index.html` release-validator `<html lang="en">` preservation.
 * 3. APP-UI-SPEC surface alignment across `theme.css`, `waiting.css`, `kit/button.tsx`, and
 *    `SettingsView.tsx` (obsidian gradient primary pill + keycap, porcelain secondary, 36px r=12
 *    dashed utility, lime attention-only `needs-you`/halo/badges, 28px ceramic cards, recessed
 *    segmented controls & inputs, semantic dot-grid & 45° hatch textures, zero-slash mono).
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";
import {
  APP_THEME_STORAGE_KEY,
  DEFAULT_APP_THEME,
  applyAppTheme,
  normalizeAppTheme,
  readStoredAppTheme,
  setAppTheme,
} from "../apps/web/src/theme/appearance.ts";

const SHELL_ROOT = resolve(import.meta.dirname, "..");

test("appearance helper defaults to dark, supports first-class light, and tolerates blocked storage", () => {
  assert.equal(DEFAULT_APP_THEME, "dark");
  assert.equal(normalizeAppTheme(null), "dark");
  assert.equal(normalizeAppTheme("invalid"), "dark");
  assert.equal(normalizeAppTheme("light"), "light");
  assert.equal(normalizeAppTheme("dark"), "dark");

  const store = new Map<string, string>();
  const mockStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => {
      store.set(k, v);
    },
  };
  const attrs = new Map<string, string>();
  const classes = new Set<string>();
  const mockRoot = {
    setAttribute: (k: string, v: string) => {
      attrs.set(k, v);
    },
    classList: {
      add: (...names: string[]) => names.forEach((n) => classes.add(n)),
      remove: (...names: string[]) => names.forEach((n) => classes.delete(n)),
    } as DOMTokenList,
  };

  assert.equal(readStoredAppTheme(mockStorage), "dark");

  applyAppTheme("dark", mockRoot);
  assert.equal(attrs.get("data-surface"), "app");
  assert.equal(attrs.get("data-theme"), "dark");
  assert.equal(classes.has("dark"), true);

  setAppTheme("light", { storage: mockStorage, root: mockRoot });
  assert.equal(store.get(APP_THEME_STORAGE_KEY), "light");
  assert.equal(readStoredAppTheme(mockStorage), "light");
  assert.equal(attrs.get("data-theme"), "light");
  assert.equal(classes.has("dark"), false);

  // Blocked storage fails open without throwing.
  const throwingStorage = {
    getItem: () => {
      throw new Error("SecurityError");
    },
    setItem: () => {
      throw new Error("QuotaExceededError");
    },
  };
  assert.equal(readStoredAppTheme(throwingStorage), "dark");
  assert.equal(setAppTheme("dark", { storage: throwingStorage, root: mockRoot }), "dark");
  assert.equal(attrs.get("data-theme"), "dark");
  assert.equal(classes.has("dark"), true);
});

test("yulan-palette.css and yulan-tokens-style.css preserve canonical v2 tokens with zero invented hexes", () => {
  const paletteCss = readFileSync(join(SHELL_ROOT, "packages/ui/src/yulan-palette.css"), "utf8");
  const tokensStyleCss = readFileSync(join(SHELL_ROOT, "packages/ui/src/yulan-tokens-style.css"), "utf8");
  const indexCss = readFileSync(join(SHELL_ROOT, "apps/web/src/styles/index.css"), "utf8");
  const indexHtml = readFileSync(join(SHELL_ROOT, "apps/web/index.html"), "utf8");

  // Official palette anchors + both light & dark semantic scopes.
  assert.match(paletteCss, /--yv-lime-400:\s*#d6f25c;/);
  assert.match(paletteCss, /--yv-lime-ink:\s*#151b0a;/);
  assert.match(paletteCss, /--yv-gray-950:\s*#0b0c0f;/);
  assert.match(paletteCss, /--yv-gray-50:\s*#fafbfd;/);
  assert.match(paletteCss, /\[data-theme="light"\]/);
  assert.match(paletteCss, /\[data-theme="dark"\]/);

  // Non-colour token stylesheet must NEVER hardcode raw hex colours.
  const strippedComments = tokensStyleCss.replace(/\/\*[\s\S]*?\*\//g, "");
  assert.doesNotMatch(strippedComments, /#[0-9a-fA-F]{3,8}\b/, "yulan-tokens-style.css must reference --yv-* only");

  // Required APP-UI-SPEC primitives exist.
  for (const token of [
    "--app-obsidian-fill",
    "--app-porcelain-fill",
    "--app-lime-pill-fill",
    "--app-halo-focus",
    "--app-halo-ring",
    "--app-r-2xl: 28px",
    "--app-r-md: 12px",
    ".app-btn--primary",
    ".app-btn--secondary",
    ".app-btn--tertiary",
    ".app-keycap",
    ".app-pill-wait",
    ".app-card",
    ".app-card--attention",
    ".app-seg",
    ".app-texture-dotgrid",
    ".app-texture-hatch",
    'font-feature-settings: "zero" 1',
    "font-variant-numeric: tabular-nums",
  ]) {
    assert.ok(tokensStyleCss.includes(token), `expected ${token} in yulan-tokens-style.css`);
  }

  // Load order: tokens.css -> yulan-palette.css -> yulan-tokens-style.css -> theme.css.
  const idxTokens = indexCss.indexOf("tokens.css");
  const idxPalette = indexCss.indexOf("yulan-palette.css");
  const idxStyle = indexCss.indexOf("yulan-tokens-style.css");
  const idxTheme = indexCss.indexOf("./theme.css");
  assert.ok(idxTokens > 0 && idxPalette > idxTokens && idxStyle > idxPalette && idxTheme > idxStyle);

  // Release validator pins exact `<html lang="en">` tag in index.html.
  assert.match(indexHtml, /<html lang="en">/);
});
