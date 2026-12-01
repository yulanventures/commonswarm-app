#!/usr/bin/env node
/**
 * Real-browser captures and token audit for the web shell.
 *
 * Loads the capture build (`SHELL_CAPTURE=1 pnpm --filter @commonswarm/shell-web exec vite build`)
 * in Chromium straight from disk, under the Content-Security-Policy baked into the built HTML.
 * No dev server and no network: every request outside the build directory is refused and
 * counted as a failure, and so is every CSP violation and console error.
 *
 * For each state and viewport it writes a PNG, then audits the rendered page: every computed
 * colour, radius, font size, font family and shadow must be a style.md token. Anything else
 * is a default that leaked through, and is listed with the element that carries it.
 *
 *   node scripts/capture-screens.mjs --out <dir> [--states a,b] [--viewports desktop,laptop,phone] [--no-audit]
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, extname, join, normalize, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { parseStyleTokens, STYLE_SOURCE } from "./build-style-tokens.mjs";

const SHELL_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const DIST = join(SHELL_ROOT, "apps/web/dist-capture");
const ORIGIN = "http://shell.capture";

export const VIEWPORTS = {
  desktop: { width: 1440, height: 900, deviceScaleFactor: 1, isMobile: false, hasTouch: false },
  laptop: { width: 1280, height: 800, deviceScaleFactor: 1, isMobile: false, hasTouch: false },
  phone: { width: 390, height: 844, deviceScaleFactor: 2, isMobile: true, hasTouch: true },
};

/** States, with an optional step that opens an overlay before the capture. */
export const STATES = {
  auth: {},
  "auth-error": {},
  workspace: {},
  thread: {},
  dm: {},
  "empty-channel": {},
  "composer-typed": { state: "workspace", prepare: async (page) => {
    const field = page.getByRole("combobox", { name: "Message #launch-plan" });
    await field.click();
    await field.pressSequentially("Approved. Run it at 22:10 and post the lock graph here when it finishes.");
  } },
  "send-failed": { state: "workspace", query: "send=fail", prepare: async (page, viewport) => {
    const field = page.getByRole("combobox", { name: "Message #launch-plan" });
    await field.click();
    await field.pressSequentially("Approved. Run it at 22:10.");
    if (viewport.isMobile) await page.getByRole("button", { name: "Send" }).tap();
    else await page.keyboard.press("Enter");
    await page.getByRole("alert").filter({ hasText: "Not sent" }).waitFor();
  } },
  "mention-menu": { state: "workspace", prepare: async (page, viewport) => {
    const field = page.getByRole("combobox", { name: "Message #launch-plan" });
    if (viewport.isMobile) await page.getByRole("button", { name: "Mention someone" }).tap();
    else {
      await field.click();
      await field.pressSequentially("Thanks @");
    }
    await page.getByRole("listbox", { name: "People and agents" }).waitFor();
  } },
  // Two people share a name: each row carries its label, so either can be picked.
  "mention-shared": { state: "workspace", prepare: async (page) => {
    const field = page.getByRole("combobox", { name: "Message #launch-plan" });
    await field.click();
    await field.pressSequentially("@sam");
    await page.getByRole("listbox", { name: "People and agents" }).getByRole("option").nth(1).waitFor();
  } },
  // The bare shared name is not sent, and the composer says why.
  "mention-refused": { state: "workspace", prepare: async (page, viewport) => {
    const field = page.getByRole("combobox", { name: "Message #launch-plan" });
    await field.click();
    await field.pressSequentially("@Sam Ortiz can you look at the lock graph?");
    if (viewport.isMobile) await page.getByRole("button", { name: "Send" }).tap();
    else await page.keyboard.press("Enter");
    await page.getByRole("alert").filter({ hasText: "more than one" }).waitFor();
  } },
  "message-hover": { state: "workspace", only: ["desktop", "laptop"], prepare: async (page) => {
    await page.locator('[data-slot="message"]').filter({ hasText: "UPDATE invoices" }).hover();
  } },
  waiting: {},
  agents: {},
  brain: {},
  files: {},
  "files-failed": {},
  invitations: {},
  settings: {},
  reconnecting: {},
  kit: { fullPage: true },
  "new-channel": { state: "workspace", prepare: async (page, viewport) => {
    if (viewport.isMobile) await page.getByRole("button", { name: "Open navigation" }).tap();
    await page.getByRole("button", { name: "New channel" }).click();
    await page.getByRole("dialog").waitFor();
    await page.getByLabel("Name").fill("pricing-page");
  } },
  "account-menu": { state: "workspace", prepare: async (page, viewport) => {
    if (viewport.isMobile) await page.getByRole("button", { name: "Open navigation" }).tap();
    await page.getByRole("button", { name: /^Account:/ }).click();
    await page.getByRole("menu").waitFor();
  } },
  palette: { state: "workspace", prepare: async (page) => {
    await page.keyboard.press("Control+k");
    await page.getByRole("dialog").waitFor();
  } },
  drawer: { state: "workspace", only: ["phone"], prepare: async (page) => {
    await page.getByRole("button", { name: "Open navigation" }).tap();
    await page.getByRole("navigation", { name: "Workspace", exact: true }).waitFor();
  } },
  "focus-ring": { state: "auth", prepare: async (page) => {
    await page.keyboard.press("Tab");
  } },
};

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".json": "application/json",
  ".png": "image/png",
};

function parseArgs(argv) {
  const args = { out: "", states: Object.keys(STATES), viewports: Object.keys(VIEWPORTS), audit: true };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--out") args.out = resolve(argv[(i += 1)] ?? "");
    else if (argv[i] === "--states") args.states = (argv[(i += 1)] ?? "").split(",").filter(Boolean);
    else if (argv[i] === "--viewports") args.viewports = (argv[(i += 1)] ?? "").split(",").filter(Boolean);
    else if (argv[i] === "--no-audit") args.audit = false;
    else throw new Error(`Unknown argument: ${argv[i]}`);
  }
  if (!args.out) throw new Error("capture-screens needs --out <dir>");
  return args;
}

/** Allowed values, straight from style.md. */
export function tokenAllowlist() {
  const tokens = parseStyleTokens(readFileSync(STYLE_SOURCE, "utf8"));
  const colors = new Set();
  const radii = new Set(["0px"]);
  const sizes = new Set();
  const shadows = [];
  for (const { name, value } of tokens) {
    if (/^#[0-9a-f]{6}$/i.test(value)) {
      const n = Number.parseInt(value.slice(1), 16);
      colors.add(`${(n >> 16) & 255},${(n >> 8) & 255},${n & 255}`);
    } else if (name.startsWith("--cs-radius-")) radii.add(value);
    else if (name.startsWith("--cs-text-") && !name.endsWith("--line-height")) sizes.add(value);
    else if (name.startsWith("--cs-shadow-")) shadows.push(value);
  }
  return { colors: [...colors], radii: [...radii], sizes: [...sizes], shadows };
}

/** Runs in the page. Returns every computed value that is not a style.md token. */
function auditPage(allow) {
  const colors = new Set(allow.colors);
  const radii = new Set(allow.radii);
  const sizes = new Set(allow.sizes);
  // A shadow is identified by its offset and blur: "0 30px 80px rgba(...)" -> "0 30 80".
  const geometry = (shadow) => [...shadow.replace(/rgba?\([^)]*\)|oklab\([^)]*\)|color\([^)]*\)/g, "").matchAll(/(-?[\d.]+)(?:px)?/g)].slice(0, 3).map((m) => String(Number(m[1]))).join(" ");
  const shadowBlurs = allow.shadows.map(geometry);
  const findings = new Map();
  const describe = (el) => {
    const slot = el.getAttribute("data-slot");
    const cls = (typeof el.className === "string" ? el.className : "").split(/\s+/).filter(Boolean).slice(0, 3).join(".");
    return `${el.tagName.toLowerCase()}${slot ? `[data-slot=${slot}]` : ""}${cls ? `.${cls}` : ""}`;
  };
  const note = (kind, value, el) => {
    const key = `${kind}: ${value}`;
    const entry = findings.get(key) ?? { kind, value, count: 0, sample: describe(el) };
    entry.count += 1;
    findings.set(key, entry);
  };
  const rgbOf = (value) => {
    const m = /rgba?\(\s*(\d+)[,\s]+(\d+)[,\s]+(\d+)(?:[,\s/]+([\d.]+%?))?\s*\)/.exec(value);
    if (m) return { key: `${m[1]},${m[2]},${m[3]}`, alpha: m[4] === undefined ? 1 : Number.parseFloat(m[4]) };
    const s = /color\(srgb\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)(?:\s*\/\s*([\d.]+))?\)/.exec(value);
    if (s) {
      const c = (x) => Math.round(Number.parseFloat(x) * 255);
      return { key: `${c(s[1])},${c(s[2])},${c(s[3])}`, alpha: s[4] === undefined ? 1 : Number.parseFloat(s[4]) };
    }
    return null;
  };
  const checkColor = (kind, value, el) => {
    if (!value || value === "transparent" || value === "currentcolor") return;
    const parsed = rgbOf(value);
    if (!parsed) return note(kind, value, el);
    if (parsed.alpha === 0) return;
    // A token colour at reduced opacity is still that token (scrims, disabled states).
    if (!colors.has(parsed.key)) note(kind, value, el);
  };

  for (const el of document.querySelectorAll("body *")) {
    if (el.closest("svg") && el.tagName.toLowerCase() !== "svg") continue;
    const box = el.getBoundingClientRect();
    if (box.width === 0 || box.height === 0) continue;
    const cs = getComputedStyle(el);
    if (cs.visibility === "hidden" || cs.display === "none" || Number.parseFloat(cs.opacity) === 0) continue;
    if (el.closest(".sr-only, .cs-sr-only")) continue;

    const hasText = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim().length > 0);
    if (hasText) {
      checkColor("text colour", cs.color, el);
      if (!sizes.has(cs.fontSize)) note("font size", cs.fontSize, el);
      const family = cs.fontFamily.split(",")[0].trim().replace(/["']/g, "");
      if (family !== "Inter" && family !== "JetBrains Mono") note("font family", family, el);
    }
    checkColor("background", cs.backgroundColor, el);
    if (cs.backgroundImage !== "none") note("background image", cs.backgroundImage.slice(0, 60), el);
    for (const side of ["Top", "Right", "Bottom", "Left"]) {
      if (Number.parseFloat(cs[`border${side}Width`]) > 0 && cs[`border${side}Style`] !== "none") {
        checkColor("border colour", cs[`border${side}Color`], el);
      }
    }
    for (const corner of ["TopLeft", "TopRight", "BottomRight", "BottomLeft"]) {
      const r = cs[`border${corner}Radius`].split(" ")[0];
      const px = Number.parseFloat(r);
      // Pills, circles and percentage radii are the `full` token; small one-off radii are edge markers.
      if (radii.has(r) || px >= 999 || r.endsWith("%")) continue;
      // An inner radius one pixel inside a bordered token radius is that token.
      if (radii.has(`${px + 1}px`)) continue;
      if (px <= 3) continue;
      note("radius", r, el);
    }
    if (cs.boxShadow !== "none") {
      const layers = cs.boxShadow.split(/,(?![^(]*\))/).map((layer) => geometry(layer.replace(/\binset\b/, "")));
      const real = layers.filter((b) => b !== "0 0 0");
      if (real.some((b) => !shadowBlurs.includes(b))) note("shadow", cs.boxShadow.slice(0, 80), el);
    }
    if (cs.backdropFilter && cs.backdropFilter !== "none" && !/^blur\(0px\)( saturate\(1\))?$/.test(cs.backdropFilter)) {
      note("backdrop filter", cs.backdropFilter, el);
    }
  }
  // style.md: 44px minimum touch targets on phone widths. Upstream buttons widen their hit area
  // with an absolutely positioned ::after, so that box counts too.
  if (allow.touch) {
    const px = (v) => (v.endsWith("px") ? Number.parseFloat(v) : 0);
    for (const el of document.querySelectorAll('button, a[href], input, select, textarea, [role="button"], [role="menuitem"], [role="menuitemradio"], [role="tab"]')) {
      // Links and chips set inside a sentence are exempt, as in WCAG 2.5.8: a line of prose
      // cannot hold a 44px target.
      if (el.closest(".chat-markdown") && getComputedStyle(el).display.startsWith("inline")) continue;
      // A kit input's target is its bordered control, which wraps the input element.
      const box = (el.closest('[data-slot="input-control"]') ?? el).getBoundingClientRect();
      if (box.width === 0 || box.height === 0) continue;
      const cs = getComputedStyle(el);
      if (cs.visibility === "hidden" || cs.pointerEvents === "none" || el.disabled || el.closest("[inert]")) continue;
      const vw = window.innerWidth, vh = window.innerHeight;
      if (box.right <= 0 || box.bottom <= 0 || box.left >= vw || box.top >= vh) continue;
      const after = getComputedStyle(el, "::after");
      const extended = after.content !== "none" && after.position === "absolute";
      const width = Math.max(box.width, extended ? Math.max(px(after.minWidth), px(after.width)) : 0);
      const height = Math.max(box.height, extended ? Math.max(px(after.minHeight), px(after.height)) : 0);
      if (width < 43.5 || height < 43.5) note("touch target", `${Math.round(width)}x${Math.round(height)}`, el);
    }
  }
  return [...findings.values()].sort((a, b) => b.count - a.count);
}

/**
 * The upstream sidebar is kept for its behaviour, so prove the behaviour: dragging its edge
 * resizes it, and the width survives a reload.
 */
async function proveSidebarResize(page) {
  const container = page.locator('[data-slot="sidebar-container"]');
  const before = (await container.boundingBox()).width;
  const rail = await page.locator('[data-slot="sidebar-rail"]').boundingBox();
  const x = rail.x + rail.width / 2;
  const y = rail.y + rail.height / 2;
  await page.mouse.move(x, y);
  await page.mouse.down();
  await page.mouse.move(x + 40, y, { steps: 4 });
  await page.mouse.move(x + 80, y, { steps: 4 });
  await page.mouse.up();
  await page.waitForTimeout(200);
  const dragged = (await container.boundingBox()).width;
  await page.reload();
  await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });
  const reloaded = (await container.boundingBox()).width;
  const ok = Math.abs(before - 336) <= 1 && dragged - before >= 70 && Math.abs(reloaded - dragged) <= 1;
  return { ok, before, dragged, reloaded };
}

/**
 * What covers the timeline and the read report. On a phone a thread is laid over the timeline,
 * and so is the navigation drawer: a channel message that arrives under either has not been
 * read. A thread beside the timeline hides nothing.
 */
async function proveThreadCover(page, covers) {
  const claims = [];
  const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
  const readReports = () => page.evaluate(() => window.__captureReadReports ?? 0);
  const settle = (ms = 200) => page.waitForTimeout(ms);
  if (!covers) {
    expect((await readReports()) > 0, "a thread beside the timeline does not stop the read report");
    return claims;
  }
  // The place was read before the thread was opened over it; what matters is what happens after.
  const underThread = await readReports();
  await page.evaluate(() => window.__captureIncoming("Arrived under the thread."));
  await settle();
  expect((await readReports()) === underThread, "a message that arrives under an open thread is not reported read");
  await page.getByRole("button", { name: "Back to messages" }).click();
  await settle();
  expect((await readReports()) > underThread, "closing the thread reports what arrived under it read");

  const underDrawer = await readReports();
  await page.getByRole("button", { name: "Open navigation" }).tap();
  await page.getByRole("navigation", { name: "Workspace", exact: true }).waitFor();
  await page.evaluate(() => window.__captureIncoming("Arrived under the drawer."));
  await settle();
  expect((await readReports()) === underDrawer, "a message that arrives under the open navigation drawer is not reported read");
  await page.keyboard.press("Escape");
  await page.getByRole("navigation", { name: "Workspace", exact: true }).waitFor({ state: "hidden" });
  await settle(400);
  await page.locator('[data-slot="timeline-scroller"]').tap({ position: { x: 24, y: 24 } });
  await settle();
  expect((await readReports()) > underDrawer, "once the drawer has closed, the reader's next touch reports it read");
  return claims;
}

/**
 * Chat behaviour, exercised rather than looked at, on a harness that follows the live controller
 * (sends resolve later, a feed empties before it loads, an older page is put on top).
 * Returns every claim checked and whether it held.
 */
async function proveChat(page) {
  const claims = [];
  const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
  const field = page.getByRole("combobox", { name: "Message #launch-plan" });
  const rows = page.locator('[data-slot="timeline-rows"] [data-slot="message"]');
  const scroller = page.locator('[data-slot="timeline-scroller"]');
  const pill = page.getByRole("button", { name: "New messages" });
  const atEnd = () => scroller.evaluate((el) => el.scrollHeight - el.scrollTop - el.clientHeight < 4);
  const top = () => scroller.evaluate((el) => el.scrollTop);
  const settle = (ms = 220) => page.waitForTimeout(ms);

  const readReports = () => page.evaluate(() => window.__captureReadReports ?? 0);

  expect(await atEnd(), "a place opens at its newest message");
  expect((await readReports()) > 0, "opening a place at its newest message reports it read");

  // A dialog over the timeline: what arrives under it is not read until it closes and the reader moves.
  const underDialog = await readReports();
  await page.keyboard.press("Control+k");
  await page.getByRole("dialog").waitFor();
  await page.evaluate(() => window.__captureIncoming("Arrived under the palette."));
  await settle();
  expect((await readReports()) === underDialog, "a message that arrives under an open dialog is not reported read");
  await page.keyboard.press("Escape");
  await page.getByRole("dialog").waitFor({ state: "hidden" });
  await settle(400);
  await scroller.hover();
  await page.mouse.move(700, 400);
  await settle();
  expect((await readReports()) > underDialog, "once the dialog has closed, the reader's next move reports it read");

  // Mentions: the list, the pick, and what is drawn once it is sent.
  const menu = page.getByRole("listbox", { name: "People and agents" });
  await field.click();
  await field.pressSequentially("@bu");
  expect(await menu.isVisible(), "typing an at sign and a few letters opens the list of people and agents");
  expect(((await menu.getByRole("option").first().innerText()) ?? "").includes("Builder"), "a name that begins with what was typed comes first");
  const beforeMention = await rows.count();
  await page.keyboard.press("Enter");
  await settle();
  expect((await rows.count()) === beforeMention, "Return with the list open picks a name and does not send");
  expect((await field.inputValue()) === "@Builder ", "a pick writes the name and one space");
  expect(!(await menu.isVisible()), "the list closes after a pick");
  await field.pressSequentially("check the lock graph, not @nobody");
  await page.keyboard.press("Enter");
  await settle();
  expect((await rows.count()) === beforeMention + 1, "with the list closed, Return sends");
  const mentioned = rows.last();
  expect((await mentioned.locator('[data-slot="mention"]').count()) === 1, "a sent mention is drawn once, and a word that names nobody is not drawn");
  expect((await mentioned.locator('[data-slot="mention"]').innerText()) === "@Builder", "the chip is the name as written");
  expect((await mentioned.locator('[data-slot="mention"][data-viewer]').count()) === 1, "a mention of the reader's own agent is marked as theirs");
  expect((await page.locator('[data-slot="mention"]:not([data-viewer])').count()) >= 1, "a mention of someone else is drawn without that mark");
  await field.pressSequentially("@de");
  expect(await menu.isVisible(), "the list opens for the next at sign");
  await page.keyboard.press("Escape");
  await settle(80);
  expect(!(await menu.isVisible()) && (await field.inputValue()) === "@de", "Escape closes the list and leaves the text");
  await field.fill("");
  await field.pressSequentially("@");
  expect(await menu.isVisible(), "after Escape, a new at sign opens the list again");
  // The list belongs to typing: it is not there when focus is elsewhere, or on arriving at a draft.
  await page.locator('[data-slot="timeline-scroller"]').click({ position: { x: 30, y: 30 } });
  await settle(80);
  expect(!(await menu.isVisible()) && (await field.inputValue()) === "@", "the list closes when focus leaves the field, and the text stays");
  await page.locator("[data-nav-row]", { hasText: "design-review" }).click();
  await settle(300);
  await page.locator("[data-nav-row]", { hasText: "launch-plan" }).click();
  await settle(300);
  expect((await field.inputValue()) === "@" && !(await menu.isVisible()), "arriving at a place whose draft ends in an at sign does not open the list");
  await field.click();
  await settle(80);
  expect(await menu.isVisible(), "the list opens again once the field has focus");

  // Two people who share a name: the list tells them apart, and the bare name is not sent.
  await field.fill("");
  await field.pressSequentially("@sam");
  const shared = await menu.getByRole("option").allInnerTexts();
  expect(shared.length === 2 && new Set(shared).size === 2 && shared.every((row) => /Sam Ortiz · [0-9a-f]{8}/.test(row)), "two people who share a name are each offered with a label");
  await field.fill("");
  await field.pressSequentially("@Sam Ortiz are you there?");
  const beforeRefused = await rows.count();
  await page.keyboard.press("Enter");
  await settle();
  const reason = page.getByRole("alert");
  expect((await rows.count()) === beforeRefused, "a name two people share is not sent");
  expect(((await reason.innerText()) ?? "") === "More than one here is named @Sam Ortiz. Pick one from the list.", "the composer says which name and what to do");
  expect((await field.inputValue()) === "@Sam Ortiz are you there?", "the text is still in the field");
  const reasonBox = await reason.boundingBox();
  const barBox = await page.locator('[data-slot="composer-bar"]').boundingBox();
  expect(reasonBox && barBox && reasonBox.x + reasonBox.width <= barBox.x + barBox.width + 1, "the reason fits inside the composer and is not cut off");
  await field.fill("");
  await field.pressSequentially("@sam");
  await page.keyboard.press("Enter");
  await field.pressSequentially("are you there?");
  await page.keyboard.press("Enter");
  await settle();
  expect((await rows.count()) === beforeRefused + 1, "picked from the list by label, the same message sends");
  expect((await rows.last().locator('[data-slot="mention"]').count()) === 1, "and the label is drawn as the mention");
  await field.fill("");
  expect((await page.locator('[data-slot="message"] code [data-slot="mention"], [data-slot="message"] a [data-slot="mention"]').count()) === 0, "no mention is drawn inside code or a link");

  // Sending.
  const before = await rows.count();
  await field.click();
  await field.pressSequentially("Line one");
  await page.keyboard.press("Shift+Enter");
  await field.pressSequentially("with **bold** and <script>alert(1)</script>");
  expect((await rows.count()) === before, "Shift+Return does not send");
  expect((await field.inputValue()).includes("\n"), "Shift+Return adds a line");
  await page.keyboard.press("Enter");
  await settle();
  expect((await rows.count()) === before + 1, "Return sends one message");
  expect((await field.inputValue()) === "", "the field clears once the message is sent");
  const sent = rows.last();
  expect((await sent.locator("br").count()) === 1, "a line break typed in the composer shows as a line break");
  expect((await sent.locator("strong").filter({ hasText: /^bold$/ }).count()) === 1, "sent markdown renders");
  expect((await sent.locator("script").count()) === 0, "a script tag in a message is not an element");
  expect(await atEnd(), "the timeline follows a message you send");
  await field.pressSequentially("   ");
  await page.keyboard.press("Enter");
  await settle();
  expect((await rows.count()) === before + 1, "a blank message is not sent");
  await field.fill("");

  // Scrolled up: a new message does not move the reader; a pill offers the jump.
  await scroller.hover();
  await page.mouse.wheel(0, -900);
  await settle(120);
  const held = await top();
  const reportsWhileUp = await readReports();
  await page.evaluate(() => window.__captureIncoming("Lock graph looks flat."));
  await settle(120);
  expect(Math.abs((await top()) - held) < 2, "a new message does not move a reader who scrolled up");
  expect(await pill.isVisible(), "a new message below is announced");
  expect((await readReports()) === reportsWhileUp, "a message that arrives below a reader who scrolled up is not reported read");
  await pill.click();
  await settle(120);
  expect(await atEnd(), "the pill jumps to the newest message");
  expect((await readReports()) > reportsWhileUp, "coming back to the newest message reports it read");
  expect(!(await pill.isVisible()), "the pill goes once the reader is at the end");

  // Earlier messages: the older page goes on top and the reader stays on the same message.
  await scroller.evaluate((el) => { el.scrollTop = 0; });
  await settle(120);
  const anchor = rows.filter({ hasText: "Launch checklist is in the Brain" }).first();
  const anchorTop = (await anchor.boundingBox()).y;
  const countBefore = await rows.count();
  await page.getByRole("button", { name: "Earlier messages" }).click();
  await settle(400);
  expect((await rows.count()) === countBefore + 5, "Earlier messages adds the older page");
  expect((await rows.first().innerText()).includes("Billing migration plan is drafted"), "the older page is on top, oldest first");
  const moved = await anchor.boundingBox();
  expect(moved !== null && Math.abs(moved.y - anchorTop) < 3, "the message being read stays where it was when older ones load");
  expect((await page.getByRole("button", { name: "Earlier messages" }).count()) === 0, "the button goes when there is no older page");
  expect(!(await pill.isVisible()), "loading older messages is not announced as new messages");

  // Thread, while the channel is scrolled up: a reply belongs to the thread only.
  await page.getByRole("button", { name: /^3 replies/ }).click();
  const thread = page.getByRole("complementary", { name: "Thread" });
  expect(await thread.isVisible(), "the reply line opens the thread");
  // A table in the narrow thread rail fits by wrapping, or scrolls sideways; it is never cut off.
  const tableFits = await thread.locator(".chat-markdown-table-container").first().evaluate((el) => {
    if (el.scrollWidth - el.clientWidth <= 1) return true;
    el.scrollLeft = 12;
    return el.scrollLeft > 0;
  });
  expect(tableFits, "a table in the thread rail fits or scrolls, and is not cut off");
  const channelTop = await top();
  const reply = thread.getByRole("combobox", { name: "Reply in thread" });
  await reply.click();
  await reply.pressSequentially("Batching it now.");
  await page.keyboard.press("Enter");
  await settle();
  expect((await thread.getByText("Batching it now.").count()) === 1, "a reply appears in the thread");
  expect((await thread.getByText("4 replies").count()) === 1, "the thread counts the new reply");
  expect((await page.getByRole("button", { name: /^4 replies/ }).count()) === 1, "the root's reply line counts it before the server's count catches up");
  expect((await rows.filter({ hasText: "Batching it now." }).count()) === 0, "a reply does not appear in the channel");
  expect(!(await pill.isVisible()), "a thread reply is not announced as a new channel message");
  expect(Math.abs((await top()) - channelTop) < 2, "a thread reply does not move the channel");
  await thread.getByRole("button", { name: "Close thread" }).click();
  expect(!(await thread.isVisible()), "the thread closes");

  // Drafts and place switches. The harness empties a feed, then loads it 120ms later.
  await scroller.evaluate((el) => { el.scrollTop = el.scrollHeight; });
  await settle(120);
  await field.click();
  await field.pressSequentially("half a thought");
  await page.locator("[data-nav-row]", { hasText: "design-review" }).click();
  await settle(300);
  expect((await page.locator('[data-slot="timeline-empty"]').innerText()).includes("design-review"), "an empty place shows its name");
  expect((await page.getByRole("combobox", { name: "Message #design-review" }).inputValue()) === "", "a draft does not follow you to another place");
  await page.locator("[data-nav-row]", { hasText: "launch-plan" }).click();
  await settle(300);
  expect((await field.inputValue()) === "half a thought", "a draft is still there when you come back");
  expect((await page.locator('[data-slot="timeline-scroller"]').count()) === 1, "switching places leaves one timeline, not one per visit");
  expect((await rows.filter({ hasText: "Launch checklist is in the Brain" }).count()) === 1, "coming back shows each message once");
  expect(await atEnd(), "a place left at its end opens at its newest message, even though its messages load after the switch");
  expect(!(await pill.isVisible()), "messages loading after a switch are not announced as new");
  await field.fill("");
  return claims;
}

/** A send that fails keeps the text and says so. Runs on its own page load with `send=fail`. */
async function proveFailedSend(browser, viewport, route) {
  const context = await browser.newContext({ viewport: { width: viewport.width, height: viewport.height }, colorScheme: "dark", reducedMotion: "reduce" });
  const page = await context.newPage();
  await page.route("**/*", route);
  await page.goto(`${ORIGIN}/capture.html?state=workspace&send=fail`);
  await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });
  const claims = [];
  const rows = page.locator('[data-slot="timeline-rows"] [data-slot="message"]');
  const field = page.getByRole("combobox", { name: "Message #launch-plan" });
  const before = await rows.count();
  await field.click();
  await field.pressSequentially("Do not lose this.");
  await page.keyboard.press("Enter");
  await page.waitForTimeout(300);
  claims.push({ ok: (await rows.count()) === before, claim: "a failed send adds no message" });
  claims.push({ ok: (await field.inputValue()) === "Do not lose this.", claim: "a failed send keeps the text in the field" });
  claims.push({ ok: (await page.getByRole("alert").filter({ hasText: "Not sent" }).count()) === 1, claim: "a failed send says it was not sent" });
  await field.pressSequentially(" Still here.");
  claims.push({ ok: (await page.getByRole("alert").filter({ hasText: "Not sent" }).count()) === 0, claim: "the notice clears when you keep typing" });
  await context.close();
  return claims;
}

/** Serves the capture build from disk and refuses, and records, anything else. */
function serveBuild(problems) {
  return async (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== ORIGIN) {
      problems.push(`network request left the build: ${url.origin}${url.pathname}`);
      return route.abort();
    }
    const file = normalize(join(DIST, decodeURIComponent(url.pathname)));
    if (!file.startsWith(DIST) || !existsSync(file)) return route.fulfill({ status: 404, body: "not found" });
    return route.fulfill({ status: 200, contentType: MIME[extname(file)] ?? "application/octet-stream", body: readFileSync(file) });
  };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!existsSync(join(DIST, "capture.html"))) {
    throw new Error(`No capture build at ${DIST}. Run: SHELL_CAPTURE=1 pnpm --filter @commonswarm/shell-web exec vite build`);
  }
  mkdirSync(args.out, { recursive: true });
  const allow = tokenAllowlist();
  const browser = await chromium.launch();
  const report = [];
  let failed = false;

  for (const viewportName of args.viewports) {
    const viewport = VIEWPORTS[viewportName];
    if (!viewport) throw new Error(`Unknown viewport: ${viewportName}`);
    for (const stateName of args.states) {
      const spec = STATES[stateName];
      if (!spec) throw new Error(`Unknown state: ${stateName}`);
      if (spec.only && !spec.only.includes(viewportName)) continue;

      const context = await browser.newContext({
        viewport: { width: viewport.width, height: viewport.height },
        deviceScaleFactor: viewport.deviceScaleFactor,
        isMobile: viewport.isMobile,
        hasTouch: viewport.hasTouch,
        colorScheme: "dark",
        reducedMotion: "reduce",
      });
      const page = await context.newPage();
      const problems = [];
      await page.route("**/*", serveBuild(problems));
      page.on("console", (msg) => {
        if (msg.type() === "error") problems.push(`console error: ${msg.text().slice(0, 300)}`);
      });
      page.on("pageerror", (err) => problems.push(`page error: ${String(err).slice(0, 300)}`));
      await page.addInitScript(() => {
        window.__cspViolations = [];
        document.addEventListener("securitypolicyviolation", (e) => {
          window.__cspViolations.push(`${e.violatedDirective} blocked ${e.blockedURI || "inline"} (${e.sourceFile ?? ""}:${e.lineNumber ?? ""})`);
        });
      });

      await page.goto(`${ORIGIN}/capture.html?state=${spec.state ?? stateName}${spec.query ? `&${spec.query}` : ""}`);
      await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });
      if (spec.prepare) await spec.prepare(page, viewport);
      await page.waitForTimeout(250);

      const file = join(args.out, `${stateName}-${viewportName}.png`);
      await page.screenshot({ path: file, fullPage: Boolean(spec.fullPage) });
      for (const v of await page.evaluate(() => window.__cspViolations)) problems.push(`CSP violation: ${v}`);
      const leaks = args.audit ? await page.evaluate(auditPage, { ...allow, touch: viewport.hasTouch }) : [];
      if (stateName === "workspace" && viewportName === "desktop") {
        const claims = [...(await proveChat(page)), ...(await proveFailedSend(browser, viewport, serveBuild(problems)))];
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    chat behaviour: ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`chat behaviour: ${claim}`);
        writeFileSync(join(args.out, "chat-behaviour.json"), `${JSON.stringify(claims, null, 2)}\n`);
      }
      if (stateName === "dm") {
        // A direct message carries no mentions, so it offers no way to write one.
        const offered = await page.getByRole("button", { name: "Mention someone" }).count();
        if (offered !== 0) problems.push("a direct message offers the mention button");
        if ((await page.getByRole("combobox").count()) !== 0) problems.push("a direct message's composer is a mention combobox");
      }
      if (stateName === "thread" && viewportName !== "laptop") {
        const claims = await proveThreadCover(page, viewportName === "phone");
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    thread and read report: ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`thread and read report: ${claim}`);
      }
      if (stateName === "workspace" && !viewport.isMobile) {
        const resize = await proveSidebarResize(page);
        console.log(`    sidebar resize: ${resize.before}px -> ${resize.dragged}px, after reload ${resize.reloaded}px ${resize.ok ? "ok" : "FAILED"}`);
        if (!resize.ok) problems.push(`sidebar resize did not hold: ${JSON.stringify(resize)}`);
      }
      if (problems.length > 0 || leaks.length > 0) failed = true;
      report.push({ state: stateName, viewport: viewportName, file, problems, leaks });
      const status = problems.length + leaks.length === 0 ? "ok" : `${problems.length} problem(s), ${leaks.length} token leak(s)`;
      console.log(`${stateName.padEnd(14)} ${viewportName.padEnd(8)} ${status}`);
      for (const p of problems) console.log(`    ! ${p}`);
      for (const l of leaks.slice(0, 12)) console.log(`    ~ ${l.kind}: ${l.value}  x${l.count}  ${l.sample}`);
      await context.close();
    }
  }
  await browser.close();
  writeFileSync(join(args.out, "report.json"), `${JSON.stringify(report, null, 2)}\n`);
  console.log(failed ? "\ncapture FAILED: see problems and token leaks above" : "\ncapture ok: no CSP violations, no off-token values");
  process.exit(failed ? 1 : 0);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err);
    process.exit(2);
  });
}
