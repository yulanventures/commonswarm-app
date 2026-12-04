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

test("Calm modern-minimalist surface alignment across theme.css, waiting.css, Button kit, and SettingsView", () => {
  const themeCss = readFileSync(join(SHELL_ROOT, "apps/web/src/styles/theme.css"), "utf8");
  const waitingCss = readFileSync(join(SHELL_ROOT, "apps/web/src/styles/waiting.css"), "utf8");
  const buttonTsx = readFileSync(join(SHELL_ROOT, "apps/web/src/kit/button.tsx"), "utf8");
  const settingsTsx = readFileSync(join(SHELL_ROOT, "apps/web/src/settings/SettingsView.tsx"), "utf8");

  // First-class light mode mapping + dark-default surfaces.
  assert.match(themeCss, /:root\[data-theme="light"\]/);
  // Primary and secondary buttons use calm flat surfaces (zero obsidian/porcelain 3D bevels).
  assert.match(themeCss, /\[data-slot="button"\]\[data-tone="primary"\][\s\S]*box-shadow:\s*none/);
  assert.match(themeCss, /\[data-slot="button"\]\[data-tone="secondary"\][\s\S]*box-shadow:\s*none/);
  assert.doesNotMatch(themeCss, /var\(--app-obsidian-fill\)/);
  assert.doesNotMatch(themeCss, /var\(--app-porcelain-fill\)/);
  // Dashed utility button uses calm 8px control radius.
  assert.match(themeCss, /\[data-slot="button"\]\[data-tone="dashed"\][\s\S]*border-radius:\s*var\(--cs-radius-control\)/);
  // Calm 12px flat bordered cards (no 28px ceramic bevels or dot-matrix/hatch textures).
  assert.match(themeCss, /\[data-slot="card"\][\s\S]*border-radius:\s*var\(--cs-radius-card\)/);
  assert.match(themeCss, /\[data-slot="card"\][\s\S]*box-shadow:\s*none/);
  assert.doesNotMatch(themeCss, /repeating-linear-gradient/);
  assert.doesNotMatch(waitingCss, /radial-gradient/);
  // Lime attention pills for Waiting on you / needs-you badges remain preserved.
  assert.match(themeCss, /\[data-slot="count-badge"\]\[data-tone="needs-you"\][\s\S]*background:\s*var\(--app-lime-pill-fill\)/);
  // Waiting tabs and cards use calm flat borders without heavy inset/halo drop shadows.
  assert.match(waitingCss, /\[data-slot="waiting-tabs"\][\s\S]*box-shadow:\s*none/);
  assert.match(waitingCss, /\[data-slot="waiting-card"\][\s\S]*border-radius:\s*var\(--cs-radius-card\)/);
  // Button uses calm control radius + dashed tone + optional embedded keycap; SettingsView exposes Dark | Light.
  assert.match(buttonTsx, /rounded-control/);
  assert.match(buttonTsx, /"dashed"/);
  assert.match(buttonTsx, /data-slot="keycap"/);
  assert.match(settingsTsx, /data-settings-theme=""/);
  assert.match(settingsTsx, /data-theme-choice="dark"/);
  assert.match(settingsTsx, /data-theme-choice="light"/);

  // Wrapped inner inputs and non-control focus targets suppress global :focus-visible box-shadow
  // so no square lime box paints inside rounded outer focus containers (composer, inputs, palette).
  const chatCss = readFileSync(join(SHELL_ROOT, "apps/web/src/styles/chat.css"), "utf8");
  const agentDmCss = readFileSync(join(SHELL_ROOT, "apps/web/src/styles/agent-dm.css"), "utf8");
  const paletteCss = readFileSync(join(SHELL_ROOT, "apps/web/src/styles/palette.css"), "utf8");
  const detailPaneCss = readFileSync(join(SHELL_ROOT, "apps/web/src/styles/detail-pane.css"), "utf8");
  const listsCss = readFileSync(join(SHELL_ROOT, "apps/web/src/styles/lists.css"), "utf8");

  assert.match(chatCss, /\[data-slot="composer-input"\]:focus-visible\s*\{[^}]*box-shadow:\s*none;/);
  assert.match(agentDmCss, /\[data-slot="agent-composer-wrap"\]\s+\[data-slot="composer-input"\]:focus-visible\s*\{[^}]*box-shadow:\s*none;/);
  assert.match(themeCss, /\[data-slot="input-control"\]\s+\[data-slot="input"\]:focus-visible\s*\{[^}]*box-shadow:\s*none;/);
  assert.match(paletteCss, /\[data-slot="palette-input"\]:focus-visible\s*\{[^}]*box-shadow:\s*none;/);
  assert.match(detailPaneCss, /\[data-detail-pane-resize\]:focus-visible\s*\{[^}]*box-shadow:\s*none;/);
  assert.match(listsCss, /\[data-stage-title\]:focus-visible\s*\{[^}]*box-shadow:\s*none;/);
});
