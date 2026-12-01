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
/** The moment the seeded workspace is set at (`apps/web/src/capture/seed.ts`). */
const SEED_NOW = "2026-11-30T17:42:00.000Z";

/** Open an agent's menu on the Agents page and pick one of its items. */
async function pickAgentAction(page, agent, item, viewport) {
  const actions = page.getByRole("button", { name: `Actions for ${agent}` });
  if (viewport?.isMobile) await actions.tap();
  else await actions.click();
  const entry = page.getByRole("menuitem", { name: item, exact: true });
  await entry.waitFor();
  if (viewport?.isMobile) await entry.tap();
  else await entry.click();
}

/** Open the removal question for an agent and wait for where the asking stands. */
const askRemoval = (agent, scope) => async (page, viewport) => {
  await page.locator('[data-slot="agent-row"]').first().waitFor();
  await pickAgentAction(page, agent, "Remove", viewport);
  await page.locator(`[data-agent-removal="${scope}"]`).waitFor();
};
const agentRows = async (page) => {
  await page.locator('[data-slot="agent-row"]').first().waitFor();
};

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
  agents: { prepare: async (page) => {
    await page.locator('[data-slot="agent-row"]').first().waitFor();
  } },
  // Renaming happens in the row: the name becomes a field.
  // The row's menu: the two things someone who may manage an agent can do to it.
  "agents-menu": { state: "agents", prepare: async (page, viewport) => {
    const actions = page.getByRole("button", { name: "Actions for Builder" });
    if (viewport.isMobile) await actions.tap();
    else await actions.click();
    await page.getByRole("menuitem", { name: "Remove", exact: true }).waitFor();
  } },
  "agents-rename": { state: "agents", prepare: async (page, viewport) => {
    await pickAgentAction(page, "Builder", "Rename", viewport);
    await page.getByRole("textbox", { name: "Name for Builder" }).waitFor();
  } },
  // The removal question, for each thing the server can answer.
  "agents-remove-workspace": { state: "agents", prepare: askRemoval("Reviewer", "workspace") },
  "agents-remove-local": { state: "agents", prepare: askRemoval("Scout", "workspace") },
  "agents-remove-permanent": { state: "agents", prepare: askRemoval("Builder", "permanent") },
  "agents-remove-asking": { state: "agents", query: "scope=slow", prepare: askRemoval("Reviewer", "asking") },
  "agents-remove-check-failed": { state: "agents", query: "scope=fail", prepare: askRemoval("Reviewer", "failed") },
  "agents-remove-none": { state: "agents", query: "scope=none", only: ["desktop"], prepare: askRemoval("Reviewer", "none") },
  // The server refused the removal.
  "agents-remove-refused": { state: "agents", query: "remove=refused", prepare: async (page, viewport) => {
    await askRemoval("Reviewer", "workspace")(page, viewport);
    const remove = page.locator("[data-remove-agent]");
    if (viewport.isMobile) await remove.tap();
    else await remove.click();
    await page.locator('[data-slot="removal-failed"]').waitFor();
  } },
  // Claims only: a lost answer, a removal that takes a while, and a late answer to an earlier question.
  "agents-remove-lost": { state: "agents", query: "remove=lost", only: ["desktop"], prepare: agentRows },
  "agents-remove-slow": { state: "agents", query: "remove=slow", only: ["desktop"], prepare: agentRows },
  "agents-remove-late": { state: "agents", query: "scope=slow-first", only: ["desktop"], prepare: agentRows },
  // The person switches account with the question open, in the same workspace.
  "agents-remove-switch": { state: "agents", only: ["desktop"], prepare: askRemoval("Builder", "permanent") },
  // The server refused the name, and its sentence is under the field.
  "agents-rename-refused": { state: "agents", prepare: async (page, viewport) => {
    await pickAgentAction(page, "Builder", "Rename", viewport);
    const field = page.getByRole("textbox", { name: "Name for Builder" });
    await field.fill("scout");
    if (viewport.isMobile) await page.getByRole("button", { name: "Save" }).tap();
    else await page.keyboard.press("Enter");
    await page.locator('[data-slot="agent-rename-failed"]').waitFor();
  } },
  // The answer to a rename was lost: the list is read again and the name on the row settles it.
  "agents-rename-lost": { state: "agents", query: "rename=lost", only: ["desktop"], prepare: async (page) => {
    await page.locator('[data-slot="agent-row"]').first().waitFor();
  } },
  "agents-member": { prepare: async (page) => {
    await page.locator('[data-slot="agent-row"]').first().waitFor();
  } },
  "agents-partial": { prepare: async (page) => {
    await page.locator('[data-slot="agent-row"]').first().waitFor();
  } },
  "agents-status-failed": { prepare: async (page) => {
    await page.locator('[data-slot="agents-notice"]').waitFor();
  } },
  // The timer, run forward thirty-one seconds, on a page that does not show what agents are doing…
  "tick-channels": { state: "workspace", only: ["desktop"], fakeTimers: true, prepare: async (page) => {
    await page.clock.runFor(31_000);
  } },
  // …and on the page that does.
  "tick-agents": { state: "agents", only: ["desktop"], fakeTimers: true, prepare: async (page) => {
    await page.clock.runFor(31_000);
  } },
  // The person leaves the Agents page while the timer's people read is still out. What runs
  // after that read must not ask for the overview: it is no longer on screen.
  "tick-leave": { state: "agents", query: "people=slow", only: ["desktop"], fakeTimers: true, prepare: async (page) => {
    await page.clock.runFor(31_000);
    await page.locator("[data-nav-row]", { hasText: "Brain" }).first().click();
    await page.clock.runFor(5_000);
  } },
  "agents-failed": {},
  "agents-people-failed": { prepare: async (page) => {
    await page.locator('[data-slot="agent-row"]').first().waitFor();
  } },
  "agents-loading": { only: ["desktop"] },
  // Only the clock moves: the claims advance it and read the rows again.
  "agents-aging": { state: "agents", only: ["desktop"], prepare: async (page) => {
    await page.locator('[data-slot="agent-row"]').first().waitFor();
  } },
  "agents-none": {},
  brain: {},
  files: {},
  "files-failed": {},
  "todos-refused": {},
  "todos-failed": {},
  invitations: { prepare: async (page) => {
    await page.locator("[data-review-invitation]").waitFor();
  } },
  // The review as it opens: nothing chosen, Join not offered yet.
  "invitation-review": { state: "invitations", prepare: async (page) => {
    await page.locator("[data-review-invitation]").click();
    await page.getByRole("dialog").getByText("Who is here").waitFor();
  } },
  // An access and the tick chosen: Join is offered.
  "invitation-chosen": { state: "invitations", prepare: async (page) => {
    await page.locator("[data-review-invitation]").click();
    const dialog = page.getByRole("dialog");
    await dialog.getByText("Who is here").waitFor();
    await dialog.getByRole("radio", { name: /Reader/ }).check();
    await dialog.getByRole("checkbox", { name: "I'm joining as myself." }).check();
  } },
  "invitation-decline": { state: "invitations", prepare: async (page) => {
    await page.locator('[data-invitation="open"]').getByRole("button", { name: "Decline", exact: true }).click();
    await page.getByRole("button", { name: "Keep" }).waitFor();
  } },
  "invitation-joined": { state: "invitations", prepare: async (page) => {
    await page.locator("[data-review-invitation]").click();
    const dialog = page.getByRole("dialog");
    await dialog.getByText("Who is here").waitFor();
    await dialog.getByRole("radio", { name: /Editor/ }).check();
    await dialog.getByRole("checkbox", { name: "I'm joining as myself." }).check();
    await dialog.getByRole("button", { name: "Join Pinecrest" }).click();
    await page.getByRole("button", { name: "Open Pinecrest", exact: true }).waitFor();
  } },
  // The workspace changed after the review: the join is refused and the review starts again.
  "invitation-changed": { state: "invitations", query: "invite=changed", prepare: async (page) => {
    await page.locator("[data-review-invitation]").click();
    const dialog = page.getByRole("dialog");
    await dialog.getByText("Who is here").waitFor();
    await dialog.getByRole("radio", { name: /Reader/ }).check();
    await dialog.getByRole("checkbox", { name: "I'm joining as myself." }).check();
    await dialog.getByRole("button", { name: "Join Pinecrest" }).click();
    await dialog.getByRole("button", { name: "Review again" }).waitFor();
  } },
  // The join's result could not be read: the review stays, and the same request can be checked.
  "invitation-unknown": { state: "invitations", query: "invite=unknown", prepare: async (page) => {
    await page.locator("[data-review-invitation]").click();
    const dialog = page.getByRole("dialog");
    await dialog.getByText("Who is here").waitFor();
    await dialog.getByRole("radio", { name: /Reader/ }).check();
    await dialog.getByRole("checkbox", { name: "I'm joining as myself." }).check();
    await dialog.getByRole("button", { name: "Join Pinecrest" }).click();
    await dialog.getByRole("button", { name: "Check again" }).waitFor();
  } },
  // A join that is out: the choices are held and the review cannot be closed until it answers.
  "invitation-joining": { state: "invitations", query: "invite=slow", prepare: async (page) => {
    await page.locator("[data-review-invitation]").click();
    const dialog = page.getByRole("dialog");
    await dialog.getByText("Who is here").waitFor();
    await dialog.getByRole("radio", { name: /Reader/ }).check();
    await dialog.getByRole("checkbox", { name: "I'm joining as myself." }).check();
    await dialog.getByRole("button", { name: "Join Pinecrest", exact: true }).click();
  } },
  "invitations-failed": { state: "invitations", query: "invite=listfail", prepare: async (page) => {
    await page.getByRole("button", { name: "Try again" }).waitFor();
  } },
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
 * Reviewing an invitation, on the real controller and client over a scripted server that judges
 * each request with the server's own parser and decision function (capture/invitations.ts).
 * `step` says where the page already is: the list, or one of the scripted outcomes.
 */
async function proveInvitations(page, step) {
  const claims = [];
  const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
  const settle = (ms = 200) => page.waitForTimeout(ms);
  const sent = (action) => page.evaluate((wanted) => (window.__captureInvitationRequests ?? []).filter((r) => r.action === wanted), action);
  const facts = await page.evaluate(() => window.__captureInvitationFacts);
  const reviewButton = page.locator("[data-review-invitation]");
  const dialog = page.getByRole("dialog");
  const join = dialog.getByRole("button", { name: "Join Pinecrest", exact: true });
  const reader = dialog.getByRole("radio", { name: /Reader/ });
  const editor = dialog.getByRole("radio", { name: /Editor/ });
  const tick = dialog.getByRole("checkbox", { name: "I'm joining as myself." });
  const badge = page.locator("[data-nav-row]", { hasText: "Invitations" }).locator('[data-slot="count-badge"]');
  const nothingChosen = async () => !(await reader.isChecked()) && !(await editor.isChecked()) && !(await tick.isChecked());
  const focusOnReview = () => reviewButton.evaluate((el) => el === document.activeElement);

  if (step === "joining") {
    // The page is in the review with a join out that takes a while.
    const notNow = dialog.getByRole("button", { name: "Not now" });
    expect(await notNow.isDisabled(), "while a join is out, Not now is not offered");
    expect((await reader.isDisabled()) && (await editor.isDisabled()) && (await tick.isDisabled()), "while a join is out, the access and the tick cannot be changed");
    await page.keyboard.press("Escape");
    await settle(150);
    expect(await dialog.isVisible(), "Escape does not close the review while a join is out");
    await page.getByRole("button", { name: "Open Pinecrest", exact: true }).waitFor();
    expect(!(await dialog.isVisible()), "when the join lands the review closes by itself");
    expect(((await page.locator('[data-invitation="joined"]').innerText()) ?? "").includes("You joined Pinecrest."), "and the page says the workspace was joined");
    expect((await page.evaluate(() => window.__captureWorkspaceReloads ?? 0)) >= 1, "and the list of workspaces is read again");
    return claims;
  }
  if (step === "unknown") {
    // The page is in the review with the join's result lost once.
    expect(((await dialog.getByRole("alert").innerText()) ?? "") === "The join result is unknown. Retry to check the same request.", "a join whose result could not be read says so, and the review stays open");
    expect((await reader.isChecked()) && (await tick.isChecked()), "what was chosen is still chosen");
    expect((await reader.isDisabled()) && (await editor.isDisabled()) && (await tick.isDisabled()), "and cannot be changed: checking again sends the request that was made, so the screen must not show another access");
    await dialog.getByRole("button", { name: "Check again" }).click();
    await page.getByRole("button", { name: "Open Pinecrest", exact: true }).waitFor();
    const accepts = await sent("accept");
    expect(accepts.length === 2 && accepts[0].id === accepts[1].id, "checking again asks for the same request, never a second join");
    expect(JSON.stringify(accepts[0].command) === JSON.stringify(accepts[1].command), "with the same consent and the same access");
    return claims;
  }
  if (step === "changed") {
    // The workspace changed after the review; the join was refused.
    expect(((await dialog.getByRole("alert").innerText()) ?? "") === "The workspace changed. Review the invitation again.", "a join on a review that no longer holds is refused, and says why");
    expect((await sent("accept")).length === 1 && (await page.getByRole("button", { name: "Open Pinecrest", exact: true }).count()) === 0, "nothing was joined");
    await dialog.getByRole("button", { name: "Review again" }).click();
    await dialog.getByText("Who is here").waitFor();
    expect(await nothingChosen(), "the new review starts with nothing chosen");
    expect(await join.isDisabled(), "and Join is not offered until the person chooses again");
    return claims;
  }
  if (step === "decline") {
    // The page is at "Decline Pinecrest?".
    const row = page.locator('[data-invitation="open"]');
    expect(((await row.innerText()) ?? "").includes("Decline Pinecrest?") && (await sent("decline")).length === 0, "Decline asks once, in place, and sends nothing yet");
    await row.getByRole("button", { name: "Keep" }).click();
    expect((await reviewButton.isVisible()) && (await sent("decline")).length === 0, "Keep puts the invitation back and sends nothing");
    await row.getByRole("button", { name: "Decline", exact: true }).click();
    await row.getByRole("button", { name: "Decline", exact: true }).click();
    await row.waitFor({ state: "detached" });
    const declines = await sent("decline");
    expect(declines.length === 1 && declines[0].command.invitation.source === "delegated", "the second press sends one decline, for that invitation");
    expect((await badge.count()) === 0, "the navigation no longer counts it");
    return claims;
  }

  // The list.
  await reviewButton.waitFor();
  expect((await badge.count()) === 1 && ((await badge.innerText()) ?? "").includes("1 pending"), "the navigation counts the invitation waiting");
  await reviewButton.click();
  await dialog.getByText("Who is here").waitFor();
  expect(await nothingChosen(), "nothing is chosen when the review opens");
  expect(await join.isDisabled(), "Join is not offered before an access and the tick");
  expect((await dialog.locator('[data-slot="disclosure"]').innerText()) === facts.disclosure, "the server's disclosure is shown exactly as sent");
  expect(((await dialog.innerText()) ?? "").includes("What stays private: your other workspaces."), "what stays private is said");
  await tick.check();
  expect(await join.isDisabled(), "the tick alone does not offer Join");
  await tick.uncheck();
  await reader.check();
  expect(await join.isDisabled(), "an access alone does not offer Join");
  await tick.check();
  expect(await join.isEnabled(), "an access and the tick together offer Join");
  await dialog.getByRole("button", { name: "Not now" }).click();
  await dialog.waitFor({ state: "hidden" });
  await settle(120);
  expect((await sent("accept")).length === 0, "Not now sends no join");
  expect(await focusOnReview(), "Not now returns focus to Review");
  await reviewButton.click();
  await dialog.getByText("Who is here").waitFor();
  expect((await nothingChosen()) && (await join.isDisabled()), "nothing is chosen when the review is opened again");
  await page.keyboard.press("Escape");
  await dialog.waitFor({ state: "hidden" });
  await settle(120);
  expect(await focusOnReview(), "Escape closes the review and returns focus to Review");

  await reviewButton.click();
  await dialog.getByText("Who is here").waitFor();
  await editor.check();
  await tick.check();
  await join.click();
  await page.getByRole("button", { name: "Open Pinecrest", exact: true }).waitFor();
  const accepts = await sent("accept");
  expect(
    accepts.length === 1 && accepts[0].command.content_role === "editor" && accepts[0].command.consent_version === facts.consentVersion && /^[0-9a-f]{64}$/.test(accepts[0].command.preview_digest),
    "Join sends one request, with the access chosen, the consent version and the digest that was reviewed",
  );
  expect(((await page.locator('[data-invitation="joined"]').innerText()) ?? "").includes("You joined Pinecrest."), "the page says the workspace was joined");
  expect((await page.evaluate(() => window.__captureWorkspaceReloads ?? 0)) >= 1, "the list of workspaces is read again");
  await settle(300);
  expect((await badge.count()) === 0, "the navigation no longer counts the invitation");
  await page.getByRole("button", { name: "Open Pinecrest", exact: true }).click();
  expect((await page.evaluate(() => window.__captureOpenedWorkspace)) === facts.workspaceId, "Open goes to the workspace that was joined");
  return claims;
}

/**
 * What covers the timeline and the read report. On a phone a thread is laid over the timeline,
 * and so is the navigation drawer: a channel message that arrives under either has not been
 * read. A thread beside the timeline hides nothing.
 */
/**
 * The Agents page, on the app's own parser, grouping and status mapping. The words on a row are
 * the shared status function's, for facts set against a clock held at the seed's moment.
 */
async function proveAgents(page, step) {
  const claims = [];
  const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
  const settle = (ms = 250) => page.waitForTimeout(ms);
  const rows = () =>
    page.locator('[data-slot="agent-row"]').evaluateAll((items) =>
      items.map((row) => ({
        owner: row.closest('[data-slot="agent-group"]')?.querySelector('[data-slot="agent-owner-name"]')?.textContent ?? "",
        name: row.querySelector('[data-slot="agent-name"]')?.textContent ?? "",
        doing: row.querySelector('[data-slot="agent-doing"]')?.textContent ?? "",
        line: row.querySelector('[data-slot="agent-status"]')?.textContent ?? "",
        shape: row.querySelector('[data-slot="seat-indicator"]')?.getAttribute("data-shape") ?? "",
        attention: row.hasAttribute("data-attention"),
        manage: row.querySelector("[data-agent-actions]") !== null,
      })),
    );
  const row = async (name) => (await rows()).find((r) => r.name === name) ?? { line: "(no row)", doing: "", shape: "", owner: "", attention: false, rename: false };
  const sent = () => page.evaluate(() => window.__captureRenameRequests ?? []);
  const reads = () => page.evaluate(() => window.__capturePeopleReads ?? 0);
  const navWorking = async () => (await page.locator("[data-nav-row]", { hasText: "Agents" }).first().innerText()).replace(/\s+/g, " ").trim();
  const field = page.getByRole("textbox", { name: "Name for Builder" });

  if (step === "member") {
    const all = await rows();
    expect(all.filter((r) => r.manage).map((r) => r.name).join(",") === "Builder,Ops", "a plain member is offered Rename and Remove only on their own agents, as the server allows");
    return claims;
  }

  if (step === "people-failed") {
    const all = await rows();
    expect(all.length === 7 && all.map((r) => r.name).join(",") === "Builder,Notetaker,Ops,Reviewer,Runner,Scout,Scribe", "when the people did not load, every agent is still listed, in name order");
    expect((await page.locator('[data-slot="agent-owner"]').count()) === 0 && !(await page.locator('[data-slot="agents"]').innerText()).includes("Owner unavailable"), "under no one: nothing is said about owners, and nobody is called unavailable");
    expect(all.filter((r) => r.manage).map((r) => r.name).join(",") === "Builder,Ops", "with no role known, the actions are offered only on the reader's own agents");
    expect((await row("Builder")).line === "Working · 38 min", "what the agents are doing is still shown");
    return claims;
  }

  if (step === "loading") {
    const text = await page.locator("body").innerText();
    expect(!text.includes("No agents here yet"), "until a workspace's agents have been read, the page does not say there are none");
    expect(!text.includes("did not load") && (await page.locator('[data-slot="agent-row"]').count()) === 0, "and it does not say the read failed, or show a row");
    return claims;
  }

  if (step === "aging") {
    // Nothing new arrives; only the clock moves. Five minutes on, a listener last heard from
    // half a minute before the capture's moment is no longer verified.
    expect((await row("Scout")).line === "Listening · verified just now" && (await row("Scout")).shape === "dot", "at the seeded moment the listener is verified");
    await page.clock.setFixedTime(new Date(Date.parse(SEED_NOW) + 5 * 60_000));
    await page.waitForTimeout(6000);
    const later = await row("Scout");
    expect(later.shape === "ring" && later.line.startsWith("Not listening"), `with no new read, the rows are said again against the clock: the filled dot is gone (${later.line})`);
    expect((await row("Builder")).shape === "ring", "and working is no longer shown as verified");
    return claims;
  }

  if (step === "partial") {
    const all = await rows();
    expect(all.at(-1)?.name === "Courier" && all.at(-1)?.owner === "Owner unavailable", "an agent whose owner is not among the members is still listed, last, under Owner unavailable");
    expect((await row("Scout")).line === "Status unavailable" && (await row("Scout")).shape === "ring", "an agent the overview does not describe reads Status unavailable, with a ring");
    expect((await row("Runner")).line === "Status unavailable", "a state word this build does not know reads Status unavailable, not idle and not working");
    expect((await row("Courier")).line === "Status unavailable", "an agent with no live facts reads Status unavailable");
    expect((await row("Builder")).line === "Working · 38 min", "the agents the overview does describe keep their state");
    return claims;
  }

  if (step === "status-failed") {
    const all = await rows();
    expect(all.length === 7, "when the live status did not load, every agent is still listed");
    expect(all.every((r) => r.line === "" && r.shape === "ring" && !r.attention), "and no row claims a state: no words, no dot, no fault");
    expect((await page.locator('[data-slot="agents-notice"]').innerText()).startsWith("Live status did not load"), "the page says once that the live status did not load");
    expect(!/\d/.test(await navWorking()), "and the navigation shows no working count");
    await page.locator('[data-slot="agents-notice"]').getByRole("button", { name: "Try again" }).click();
    await settle(400);
    expect((await page.locator('[data-slot="agents-notice"]').count()) === 0 && (await row("Builder")).line === "Working · 38 min", "Try again reads it, and the rows say what the agents are doing");
    return claims;
  }

  if (step === "lost") {
    await pickAgentAction(page, "Builder", "Rename");
    await field.fill("Foreman");
    await page.keyboard.press("Enter");
    await settle(600);
    const asked = await sent();
    expect(asked.length === 1 && asked[0].answer === "lost", "one rename was sent and its answer was lost");
    expect((await row("Foreman")).owner === "Maya Okafor" && (await page.getByRole("textbox").count()) === 0, "after a lost answer the list is read again, the row shows the new name and the field closes");
    return claims;
  }

  // The list.
  const all = await rows();
  expect(all.map((r) => r.owner).filter((owner, i, list) => list.indexOf(owner) === i).join(" | ") === "Maya Okafor | Dev Raman | Priya Nair", "agents are grouped by owner: the reader first, then the others by name");
  expect((await page.locator('[data-slot="agent-group"]').first().locator('[data-slot="agent-owner-you"]').innerText()) === "You", "the reader's own group says You");
  expect(all.map((r) => r.name).join(",") === "Builder,Ops,Reviewer,Runner,Scribe,Notetaker,Scout", "within a group, agents are in name order");
  const builder = await row("Builder");
  expect(builder.line === "Working · 38 min" && builder.shape === "dot", "working with a listener verified a minute ago: Working and the time, with a filled dot");
  expect(builder.doing === "Batch the invoice backfill and rerun the dry run", "the to-do it holds in Doing is shown when the reader may see it");
  const scribe = await row("Scribe");
  expect(scribe.line === "Working · 9 min ago" && scribe.shape === "ring", "working with no verified listener: a ring, never a filled dot");
  expect(scribe.doing === "", "a to-do the reader may not see shows no title and nothing in its place");
  const ops = await row("Ops");
  expect(ops.line === "Key ended" && ops.shape === "diamond" && ops.attention, "a key that ended is a fault: said in words, with a diamond");
  const reviewer = await row("Reviewer");
  expect(reviewer.line === "Waiting since 17:30 · 2 unseen" && reviewer.shape === "diamond", "messages waiting for an agent are said with their count and since when");
  expect((await row("Runner")).line === "Not listening · last active 3 h ago", "connected with no listener heard from: Not listening and when it was last active");
  expect((await row("Notetaker")).line === "Turn-only, checks when opened · 2 h ago", "a hosted agent says it checks when opened");
  const scout = await row("Scout");
  expect(scout.line === "Listening · verified just now" && scout.shape === "dot", "idle with a verified listener: Listening, with a filled dot");
  expect(/\b2\b/.test(await navWorking()), "the navigation counts the agents the server says are working (2)");
  expect(all.every((r) => r.manage), "an owner of the workspace is offered the actions on every agent");
  await page.getByRole("button", { name: "Actions for Builder" }).click();
  await page.getByRole("menuitem").first().waitFor();
  expect((await page.getByRole("menuitem").allInnerTexts()).join(",") === "Rename,Remove", "the menu holds two things: Rename and Remove");
  await page.keyboard.press("Escape");
  await settle(150);
  expect((await page.evaluate(() => (window.__captureScopeReads ?? []).length + (window.__captureRemovals ?? []).length)) === 0, "opening the menu asks the server nothing and removes nothing");
  expect((await reads()) >= 1, "opening the Agents page reads the agents again, without waiting for the timer");
  expect((await page.evaluate(() => window.__captureOverviewReads ?? 0)) >= 1, "and reads what they are doing again");

  // Rename: in the row, judged by the server.
  const rename = page.getByRole("button", { name: "Actions for Builder" });
  await pickAgentAction(page, "Builder", "Rename");
  await settle(120);
  expect((await field.inputValue()) === "Builder" && (await field.evaluate((el) => el === document.activeElement)), "Rename turns the name into a focused field holding the name");
  await page.keyboard.press("Escape");
  await settle(120);
  expect((await page.getByRole("textbox").count()) === 0 && (await sent()).length === 0, "Escape closes the field and sends nothing");
  expect(await rename.evaluate((el) => el === document.activeElement), "and focus returns to the button that opened the menu");

  await pickAgentAction(page, "Builder", "Rename");
  await page.keyboard.press("Enter");
  await settle(200);
  expect((await sent()).length === 0 && (await page.getByRole("textbox").count()) === 0, "saving the same name sends nothing");

  await pickAgentAction(page, "Builder", "Rename");
  await field.fill("scout");
  await page.keyboard.press("Enter");
  await page.locator('[data-slot="agent-rename-failed"]').waitFor();
  const taken = await page.evaluate(() => window.__captureRenameFacts?.taken);
  expect((await page.locator('[data-slot="agent-rename-failed"]').innerText()) === taken, "a name another agent uses is refused in the server's own sentence");
  expect((await field.inputValue()) === "scout" && (await field.isEnabled()), "the field keeps what was typed, so it can be changed");
  expect((await rows()).length === 7 && (await sent()).at(-1)?.answer === "refused", "and nothing changed: the list still has its seven rows");

  const readsBefore = await reads();
  await field.fill("  Foreman  ");
  await page.keyboard.press("Enter");
  await settle(500);
  const asked = await sent();
  expect(asked.at(-1)?.principalId === "a-builder" && asked.at(-1)?.name === "Foreman" && asked.at(-1)?.answer === "accepted", "the name is sent trimmed, once, for that agent");
  expect((await row("Foreman")).line === "Working · 38 min" && (await page.getByRole("textbox").count()) === 0, "once accepted, the row shows the new name with its state and the field closes");
  expect((await reads()) > readsBefore, "and the agents are read again");
  return claims;
}

/**
 * Removing an agent. The scripted server answers the scope read by the server's own rule and
 * records the command the real controller would send for the scope it is given. Each step
 * starts where its state's `prepare` left the page.
 */
async function proveRemoval(page, step) {
  const claims = [];
  const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
  const settle = (ms = 250) => page.waitForTimeout(ms);
  const dialog = page.getByRole("dialog");
  const removeButton = page.locator("[data-remove-agent]");
  const cancel = dialog.getByRole("button", { name: "Cancel", exact: true });
  const scopeReads = () => page.evaluate(() => window.__captureScopeReads ?? []);
  const removals = () => page.evaluate(() => window.__captureRemovals ?? []);
  const names = () => page.locator('[data-slot="agent-name"]').allInnerTexts();
  const where = () => page.locator("[data-agent-removal]").getAttribute("data-agent-removal");
  const facts = (kind) => page.locator(`[data-slot="removal-facts"] [data-fact="${kind}"]`).allInnerTexts();
  const title = () => dialog.getByRole("heading").innerText();
  const focusIs = (locator) => locator.evaluate((el) => el === document.activeElement);

  if (step === "workspace") {
    expect((await title()) === "Remove Reviewer from Northwind?", "a hosted agent leaves this workspace only, and the title says from where");
    expect((await facts("ends")).join("|") === "It loses access to this workspace now." && (await facts("stays")).join("|") === "Its app connection and its other workspaces are not touched.|Its messages stay.", "the facts say what ends and what is not touched: for a hosted agent, its app connection, not a key it does not have");
    await page.keyboard.press("Control+k");
    await settle();
    expect((await page.locator('[aria-label="Command palette"]').count()) === 0 && (await page.locator("[data-agent-removal]").count()) === 1, "the palette shortcut does not open over the question");
    expect((await removeButton.innerText()) === "Remove from workspace", "the button says what it does");
    const opensOn = await page.evaluate(() => {
      const el = document.activeElement;
      const order = [...document.querySelectorAll('[role="dialog"] button')].map((button) => button.textContent?.trim()).join(" > ");
      return `${el?.tagName.toLowerCase()} "${el?.textContent?.trim().slice(0, 30)}" (buttons in order: ${order})`;
    });
    expect(await focusIs(cancel), `focus opens on Cancel, not on the button that removes (it is on ${opensOn})`);
    expect(!/add it back|\(removed\)/i.test(await dialog.innerText()), "nothing is promised that this app cannot do");
    expect((await scopeReads()).join(",") === "a-reviewer" && (await removals()).length === 0, "the server was asked once, about this agent, and nothing has been sent");
    await page.keyboard.press("Escape");
    await settle();
    expect((await dialog.count()) === 0 && (await removals()).length === 0, "Escape closes the question and removes nothing");
    expect(await focusIs(page.getByRole("button", { name: "Actions for Reviewer" })), "and focus returns to the button that opened the menu");
    await pickAgentAction(page, "Reviewer", "Remove");
    await page.locator('[data-agent-removal="workspace"]').waitFor();
    expect((await scopeReads()).join(",") === "a-reviewer,a-reviewer", "the server is asked again every time the question is opened");
    const readsBefore = await page.evaluate(() => window.__capturePeopleReads ?? 0);
    await removeButton.click();
    await dialog.waitFor({ state: "detached" });
    await settle(300);
    const sent = await removals();
    expect(sent.length === 1 && sent[0].principalId === "a-reviewer" && sent[0].kind === "remove_agent_from_workspace", "under the workspace wording the command is the one that can only take it out of this workspace");
    expect(!(await names()).includes("Reviewer") && (await names()).length === 6, "the agent's row is gone and the others are as they were");
    expect((await page.evaluate(() => window.__capturePeopleReads ?? 0)) > readsBefore, "and the agents are read again");
    const focused = await page.evaluate(() => {
      const el = document.activeElement;
      return el ? `${el.tagName.toLowerCase()}${el.getAttribute("data-slot") ? `[data-slot=${el.getAttribute("data-slot")}]` : ""}${el.getAttribute("aria-label") ? `[aria-label=${el.getAttribute("aria-label")}]` : ""}` : "nothing";
    });
    expect(focused === "button[data-slot=menu-trigger][aria-label=Actions for Builder]", `the row focus came from is gone, so focus goes to the top of the list, not to nowhere (focus is on ${focused})`);
    return claims;
  }

  if (step === "switch") {
    expect((await title()) === "Permanently remove Builder?" && (await removeButton.isEnabled()), "the question is open, with its answer, ready to be pressed");
    await page.evaluate(() => window.__captureSwitchAccount());
    await settle(400);
    expect((await page.locator("[data-agent-removal]").count()) === 0, "switching account closes the question: it does not carry over to another account in the same workspace");
    expect((await removals()).length === 0, "and nothing was sent");
    expect((await page.getByRole("textbox").count()) === 0 && (await names()).includes("Builder"), "the page is the new account's own: the agent is still listed and nothing is half done");
    return claims;
  }

  if (step === "local") {
    expect((await title()) === "Remove Scout from Northwind?", "a local agent first connected elsewhere leaves this workspace only");
    expect((await facts("stays")).join("|") === "Its key and its other workspaces are not touched.|Its messages stay.", "for a local agent what is not touched is its key");
    await removeButton.click();
    await dialog.waitFor({ state: "detached" });
    const sent = await removals();
    expect(sent.length === 1 && sent[0].principalId === "a-scout" && sent[0].kind === "remove_agent_from_workspace", "and the command is the workspace one");
    return claims;
  }

  if (step === "permanent") {
    expect((await title()) === "Permanently remove Builder?", "a local agent first connected here is ended everywhere, and the title says permanently");
    expect((await facts("ends")).join("|") === "It loses access now, in every workspace it is connected to.|Its identity, keys and connections end for good. This cannot be undone.", "the facts name every workspace and say it cannot be undone");
    expect((await removeButton.innerText()) === "Permanently remove" && (await removeButton.getAttribute("data-remove-agent")) === "permanent", "the button says permanently");
    expect(await focusIs(cancel), "focus opens on Cancel");
    expect((await removals()).length === 0, "nothing is sent until the button is pressed");
    await removeButton.click();
    await dialog.waitFor({ state: "detached" });
    const sent = await removals();
    expect(sent.length === 1 && sent[0].principalId === "a-builder" && sent[0].kind === "revoke_agent_principal", "only under the permanent wording is the permanent command sent");
    expect(!(await names()).includes("Builder"), "and the agent's row is gone");
    return claims;
  }

  if (step === "asking") {
    expect((await page.locator('[data-slot="removal-note"]').innerText()) === "Checking what removing it would do", "while the server is being asked, the question says so");
    expect((await removeButton.count()) === 0 && (await dialog.getByRole("button").allInnerTexts()).join(",") === "Cancel", "and there is no button that removes");
    await page.locator('[data-agent-removal="workspace"]').waitFor({ timeout: 6000 });
    expect((await removeButton.innerText()) === "Remove from workspace", "once the server answers, the button is the one for its answer");
    return claims;
  }

  if (step === "check-failed") {
    expect((await page.locator('[data-slot="removal-note"]').innerText()) === "Could not check what removing it would do.", "a read that failed is said as that");
    expect((await removeButton.count()) === 0, "with no answer there is no button that removes");
    await dialog.getByRole("button", { name: "Check again", exact: true }).click();
    await page.locator('[data-agent-removal="workspace"]').waitFor();
    expect((await scopeReads()).length === 2 && (await removals()).length === 0, "Check again asks the server again, and sends no removal");
    return claims;
  }

  if (step === "none") {
    expect((await page.locator('[data-slot="removal-note"]').innerText()) === "This agent cannot be removed from here.", "when the server says no, the question says so");
    expect((await dialog.getByRole("button").allInnerTexts()).join(",") === "Cancel", "with nothing to press: the server's no is not offered again as a retry");
    return claims;
  }

  if (step === "refused") {
    expect((await page.locator('[data-slot="removal-failed"]').innerText()) === "The server refused to remove this agent. Nothing changed.", "a refusal is said as the server's refusal");
    expect((await dialog.count()) === 1 && (await names()).includes("Reviewer"), "the question stays open and the agent is still listed");
    await removeButton.click();
    await settle(400);
    const twice = await removals();
    expect(twice.length === 2 && twice[0].commandId === twice[1].commandId, "pressing again in the same question sends the same request id");
    await cancel.click();
    await settle();
    await pickAgentAction(page, "Reviewer", "Remove");
    await page.locator('[data-agent-removal="workspace"]').waitFor();
    await removeButton.click();
    await settle(400);
    const thrice = await removals();
    expect(thrice.length === 3 && thrice[2].commandId !== thrice[0].commandId, "a new opening of the question has a new request id");
    return claims;
  }

  if (step === "lost") {
    await pickAgentAction(page, "Reviewer", "Remove");
    await page.locator('[data-agent-removal="workspace"]').waitFor();
    await removeButton.click();
    await dialog.waitFor({ state: "detached", timeout: 6000 });
    const sent = await removals();
    expect(sent.length === 1 && sent[0].answer === "lost", "one removal was sent and its answer was lost");
    expect(!(await names()).includes("Reviewer"), "the roster is read again, and the agent that is gone from it was removed: the question closes");
    return claims;
  }

  if (step === "slow") {
    await pickAgentAction(page, "Reviewer", "Remove");
    await page.locator('[data-agent-removal="workspace"]').waitFor();
    await removeButton.click();
    await settle(200);
    expect((await cancel.isDisabled()) && (await removeButton.isDisabled()), "while a removal is out, neither button can be pressed");
    await page.keyboard.press("Escape");
    await settle(200);
    expect((await dialog.count()) === 1, "and Escape does not close the question");
    await page.keyboard.press("Control+k");
    await settle(200);
    expect((await page.locator('[aria-label="Command palette"]').count()) === 0 && (await page.locator("[data-agent-removal]").count()) === 1, "nor does the palette shortcut open a way out over it");
    await dialog.waitFor({ state: "detached", timeout: 6000 });
    expect((await removals()).length === 1 && !(await names()).includes("Reviewer"), "it closes when the answer arrives, with one removal sent");
    return claims;
  }

  // "late": Builder's answer (permanent) takes three seconds. The question is closed and
  // Reviewer's is opened before it arrives.
  await pickAgentAction(page, "Builder", "Remove");
  await page.locator('[data-agent-removal="asking"]').waitFor();
  await cancel.click();
  await settle();
  await pickAgentAction(page, "Reviewer", "Remove");
  await page.locator('[data-agent-removal="workspace"]').waitFor();
  await settle(3600);
  expect((await scopeReads()).join(",") === "a-builder,a-reviewer", "two questions were opened: Builder's, then Reviewer's");
  expect((await where()) === "workspace" && (await title()) === "Remove Reviewer from Northwind?", "the late answer to the first question does not reword the second");
  await removeButton.click();
  await dialog.waitFor({ state: "detached" });
  const sent = await removals();
  expect(sent.length === 1 && sent[0].principalId === "a-reviewer" && sent[0].kind === "remove_agent_from_workspace", "and the command sent is the second question's own");
  expect((await names()).includes("Builder"), "the first agent is untouched");
  return claims;
}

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
        locale: "en-US",
        timezoneId: "UTC",
      });
      const page = await context.newPage();
      // The seed's moment. Dates read this; timers keep running. A state that proves the timer
      // takes the page's timers too, and runs them forward itself.
      if (spec.fakeTimers) await page.clock.install({ time: new Date(SEED_NOW) });
      else await page.clock.setFixedTime(new Date(SEED_NOW));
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
      if (spec.fakeTimers) await page.clock.runFor(1000);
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
      if (spec.fakeTimers) {
        // Thirty-one seconds of the timer have run. People and agents are read again everywhere
        // (a newcomer can be mentioned); what the agents are doing only on the page that shows it.
        const seen = await page.evaluate(() => ({ people: window.__capturePeopleReads ?? 0, overview: window.__captureOverviewReads ?? 0, retries: window.__captureRetries ?? [] }));
        const count = (await page.locator("[data-nav-row]", { hasText: "Agents" }).first().innerText()).replace(/\s+/g, " ").trim();
        if (seen.people < 1) problems.push(`timer: people and agents were not read again (${JSON.stringify(seen)})`);
        // The retry of failed lists runs after an await, so it never asks for the overview, on any page.
        if (!seen.retries.length || !seen.retries.every((except) => except.includes("overview"))) problems.push(`timer: a retry of failed lists did not leave the overview alone (${JSON.stringify(seen.retries)})`);
        if (stateName === "tick-channels") {
          if (seen.overview !== 0) problems.push(`timer: what agents are doing was read ${seen.overview} time(s) off the Agents page`);
          if (/\d/.test(count)) problems.push(`timer: the navigation shows a working count off the Agents page ("${count}")`);
        } else if (stateName === "tick-agents") {
          if (seen.overview < 2) problems.push(`timer: on the Agents page what agents are doing was read ${seen.overview} time(s); expected on open and on the timer`);
          if (!/\b2\b/.test(count)) problems.push(`timer: the navigation does not show the working count on the Agents page ("${count}")`);
        } else {
          // Left the Agents page with the people read still out: one read on open, one on the
          // tick while it was open, and none after.
          if (seen.overview !== 2) problems.push(`timer: after leaving the Agents page mid-read, what agents are doing was read ${seen.overview} time(s); expected 2`);
          if (/\d/.test(count)) problems.push(`timer: the navigation still shows a working count after leaving the Agents page ("${count}")`);
        }
        console.log(`    timer (${stateName}): people ${seen.people}, overview ${seen.overview}, retries ${JSON.stringify(seen.retries)}, nav "${count}"`);
      }
      const agentsStep = { agents: "list", "agents-member": "member", "agents-partial": "partial", "agents-status-failed": "status-failed", "agents-rename-lost": "lost", "agents-people-failed": "people-failed", "agents-loading": "loading", "agents-aging": "aging" }[stateName];
      if (agentsStep && viewportName === "desktop") {
        const claims = await proveAgents(page, agentsStep);
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    agents (${agentsStep}): ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`agents: ${claim}`);
      }
      const removalStep = { "agents-remove-workspace": "workspace", "agents-remove-local": "local", "agents-remove-permanent": "permanent", "agents-remove-asking": "asking", "agents-remove-check-failed": "check-failed", "agents-remove-none": "none", "agents-remove-refused": "refused", "agents-remove-lost": "lost", "agents-remove-slow": "slow", "agents-remove-late": "late", "agents-remove-switch": "switch" }[stateName];
      if (removalStep && viewportName === "desktop") {
        const claims = await proveRemoval(page, removalStep);
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    removal (${removalStep}): ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`removal: ${claim}`);
      }
      if (stateName === "agents-rename" && viewportName === "phone") {
        // On a phone there is no Escape: Cancel closes the field and sends nothing.
        await page.getByRole("button", { name: "Cancel" }).tap();
        await page.waitForTimeout(150);
        if ((await page.getByRole("textbox").count()) !== 0) problems.push("agents: Cancel does not close the rename field on a phone");
        if ((await page.evaluate(() => (window.__captureRenameRequests ?? []).length)) !== 0) problems.push("agents: Cancel sent a rename");
      }
      const invitationStep = { invitations: "list", "invitation-unknown": "unknown", "invitation-changed": "changed", "invitation-decline": "decline", "invitation-joining": "joining" }[stateName];
      if (invitationStep && viewportName === "desktop") {
        const claims = await proveInvitations(page, invitationStep);
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    invitation review (${invitationStep}): ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`invitation review: ${claim}`);
      }
      if (stateName === "invitation-review" && viewportName === "phone") {
        // On a phone the whole card is the target: the input lies over all of it, so a tap far
        // from the mark, over the sentence, still chooses it.
        const dialog = page.getByRole("dialog");
        const readerCard = dialog.getByRole("radio", { name: /Reader/ });
        const cardBox = await readerCard.boundingBox();
        if (!cardBox || cardBox.width < 200 || cardBox.height < 44) problems.push(`invitation review: the access card's target is ${cardBox?.width}x${cardBox?.height}`);
        await readerCard.tap({ position: { x: Math.round((cardBox?.width ?? 240) * 0.7), y: Math.round((cardBox?.height ?? 44) * 0.7) } });
        if (!(await readerCard.isChecked())) problems.push("invitation review: a tap on an access card's sentence does not choose it");
        const tickBox = dialog.getByRole("checkbox", { name: "I'm joining as myself." });
        const lineBox = await tickBox.boundingBox();
        await tickBox.tap({ position: { x: Math.round((lineBox?.width ?? 200) * 0.5), y: Math.round((lineBox?.height ?? 44) / 2) } });
        if (!(await tickBox.isChecked())) problems.push("invitation review: a tap on the consent line does not tick it");
        if (!(await dialog.getByRole("button", { name: "Join Pinecrest", exact: true }).isEnabled())) problems.push("invitation review: Join is not offered after both taps");
      }
      if (stateName === "mention-menu" && viewportName === "phone") {
        // Picking by tap, at phone width: the name is written and nothing is sent.
        const rowsBefore = await page.locator('[data-slot="timeline-rows"] [data-slot="message"]').count();
        await page.getByRole("listbox", { name: "People and agents" }).getByRole("option").filter({ hasText: "Builder" }).tap();
        await page.waitForTimeout(150);
        const field = page.getByRole("combobox", { name: "Message #launch-plan" });
        if ((await field.inputValue()) !== "@Builder ") problems.push(`mentions: a tap on a name does not write it (field is ${JSON.stringify(await field.inputValue())})`);
        if ((await page.locator('[data-slot="timeline-rows"] [data-slot="message"]').count()) !== rowsBefore) problems.push("mentions: a tap on a name sent a message");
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
