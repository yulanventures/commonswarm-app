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
import assert from "node:assert/strict";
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

const agentTools = (step) => async (page, viewport) => {
  const click = locator => viewport.isMobile ? locator.tap() : locator.click();
  const icon = page.getByRole("img", { name: "CommonSwarm tools on", exact: true });
  const bell = page.getByRole("img", { name: "Wakes on your messages", exact: true });
  await icon.waitFor();
  assert.equal(await icon.count(), 1);
  assert.equal(await bell.count(), step === "pending" ? 1 : 0);
  if (step === "on") return;
  const actions = page.getByRole("button", { name: "Actions for Builder" });
  const item = page.getByRole("menuitemcheckbox", { name: "CommonSwarm tools", exact: true });
  const wake = page.getByRole("menuitemcheckbox", { name: "Wake on my messages", exact: true });
  await click(actions);
  await item.waitFor();
  assert.equal(await item.isChecked(), true);
  assert.equal(await wake.isChecked(), step === "pending");
  if (step === "menu") return;
  await click(wake);
  await wake.waitFor({ state: "hidden" });
  if (step === "pending") {
    await page.getByText("Couldn't change wakes. Try again.", { exact: true }).waitFor();
  }
  await bell.waitFor();
  assert.equal(await icon.count(), 1);
  if (step === "wake-on") return;
  await click(actions);
  await item.waitFor();
  assert.equal(await item.isChecked(), true);
  assert.equal(await wake.isChecked(), true);
  if (step === "wake-menu") return;
  await click(item);
  await page.getByText("Couldn't reach CommonSwarm to revoke the key. Tools are off on this Mac; it will retry.", { exact: true }).waitFor();
  assert.equal(await icon.count(), 0);
  assert.equal(await bell.count(), 0);
};

/** Open the removal question for an agent and wait for where the asking stands. */
const askRemoval = (agent, scope) => async (page, viewport) => {
  await page.locator('[data-slot="agent-row"]').first().waitFor();
  await pickAgentAction(page, agent, "Remove", viewport);
  await page.locator(`[data-agent-removal="${scope}"]`).waitFor();
};
// Open Lists & docs access from the to-do page's notice, and choose a role when one is given.
const openListsAccess = (button, role = null) => async (page, viewport) => {
  const open = page.getByRole("button", { name: button, exact: true });
  await open.waitFor();
  if (viewport?.isMobile) await open.tap();
  else await open.click();
  await page.locator("[data-lists-access]").waitFor();
  if (role) await page.locator(`[data-slot="lists-access-role"] input[value="${role}"]`).check();
  await page.waitForTimeout(200);
};
const agentRows = async (page) => {
  await page.locator('[data-slot="agent-row"]').first().waitFor();
};

/**
 * Answers the app's own update probe (a fetch of its page) with a page whose assets differ from
 * the running ones, as a new release would. `served.mode` can change between probes: "new" (a
 * build named by `served.tag`), "same" (the running page), "fail" (500), "wall" (not the app).
 * Every probe's URL is recorded so a claim can see it carried no query.
 */
async function answerUpdateProbe(page, served) {
  const running = readFileSync(join(DIST, "capture.html"), "utf8");
  await page.evaluate(() => { window.__captureUpdateProbes = []; });
  await page.route("**/capture.html*", async (route) => {
    const request = route.request();
    if (request.resourceType() !== "fetch") return route.fallback();
    const url = request.url();
    await page.evaluate((u) => window.__captureUpdateProbes.push(u), url).catch(() => {});
    if (served.mode === "fail") return route.fulfill({ status: 500, body: "error" });
    if (served.mode === "wall") return route.fulfill({ status: 200, contentType: "text/html", body: "<!doctype html><html><body><form>Sign in</form></body></html>" });
    const body = served.mode === "same" ? running : running.replace(/(assets\/[A-Za-z0-9_.-]+?)-([A-Za-z0-9_-]+)\.(js|css)/g, `$1-${served.tag}$2.$3`);
    return route.fulfill({ status: 200, contentType: "text/html", body });
  });
}
const probeNow = (page) => page.evaluate(() => window.dispatchEvent(new Event("focus")));

const newAgent = (step) => async (page) => {
  const dialog = page.getByRole("dialog", { name: "New agent" });
  const button = (name) => dialog.getByRole("button", { name, exact: true });
  const create = button("Create agent");
  await dialog.waitFor();
  const lists = await page.evaluate(() => window.__captureNewAgent.lists);
  assert.deepEqual(lists, [{ context: { loginId: "local", workspaceId: "workspace", viewGeneration: 1 }, refresh: true }]);
  assert.ok(await create.isDisabled());
  if (step === "checking") return dialog.getByText("Checking…").first().waitFor();
  await dialog.getByLabel("Name", { exact: true }).fill("Reviewer");
  if (step === "fallback") {
    await dialog.getByRole("radiogroup", { name: "Agent CLI" }).waitFor();
    if (await dialog.getByRole("alert").count()) throw new Error("Fallback showed a list error");
  } else if (step === "installing") {
    await button("Install").click();
    await dialog.getByText("Downloading. 42%").waitFor();
  } else if (step === "signing-in" || step === "api-key") {
    await button("Sign in").click();
    await button(step === "api-key" ? "Save" : "Open browser").waitFor();
  } else if (step === "more-open") {
    await button("More").click();
    await button("Choose folder").click();
    await dialog.getByText("Website").waitFor();
  } else if (step === "not-ready-error") {
    await create.click();
    await dialog.getByRole("alert").waitFor();
    await button("Sign in").nth(1).waitFor();
    assert.equal(await dialog.getByRole("alert").textContent(), "Codex isn’t ready.");
  }
  if (["codex-ready", "more-open", "fallback"].includes(step)) {
    const name = step === "fallback" ? "Claude Code" : "Codex";
    if (!await dialog.getByRole("radio", { name, checked: true }).count() || !await create.isEnabled()) {
      throw new Error("Expected a selected provider and an enabled Create agent");
    }
  } else if (await create.isEnabled()) throw new Error("Create agent enabled without readiness");
};

export const STATES = {
  ...Object.fromEntries([
    "checking", "none-ready", "codex-ready", "installing", "signing-in",
    "api-key", "more-open", "not-ready-error", "fallback",
  ].map((step) => [`new-agent-${step}`, { prepare: newAgent(step) }])),
  auth: {},
  "auth-error": {},
  workspace: {},
  "channel-lead-picker": { state: "workspace", prepare: async (page) => {
    const trigger = page.getByRole("button", { name: /^Channel lead,/ });
    await trigger.click();
    await page.getByRole("dialog", { name: "Channel lead" }).getByRole("button", { name: "Builder", exact: true }).click();
    await page.getByRole("dialog", { name: "Channel lead" }).waitFor({ state: "hidden" });
    await trigger.click();
    const selected = page.getByRole("dialog", { name: "Channel lead" }).getByRole("button", { name: "Builder", exact: true });
    await selected.waitFor();
    assert.equal(await selected.getAttribute("aria-pressed"), "true");
    assert.ok(await page.getByRole("button", { name: "Ops · Not in channel" }).isDisabled());
  } },
  "waiting-reassign-picker": { state: "waiting", prepare: async (page) => {
    const cardAction = (id) => page.locator(`[data-waiting-todo-id="${id}"]`).getByRole("button", { name: "Reassign", exact: true });
    await cardAction("t1").click();
    const approver = page.getByRole("combobox", { name: "Approver" });
    await approver.waitFor();
    assert.equal(await approver.locator('option[value^="agent:"], option[value=""]').count(), 0);
    await page.keyboard.press("Escape");
    await page.getByRole("dialog", { name: "Reassign to-do" }).waitFor({ state: "hidden" });
    assert.ok(await cardAction("t1").evaluate((button) => button === document.activeElement));
    await cardAction("t2").click();
    await page.getByRole("combobox", { name: "Assignee" }).selectOption("agent:a-builder");
    await page.getByRole("button", { name: "Reassign & start" }).click();
    await page.getByRole("tab", { name: /All to-dos/ }).click();
    const row = page.locator('[data-todo-id="t2"]');
    assert.match(await row.innerText(), /Doing/);
    await row.getByRole("button", { name: "Reassign" }).click();
    await page.getByRole("combobox", { name: "Assignee" }).waitFor();
    await page.keyboard.press("Escape");
    await page.getByRole("tab", { name: /Needs you/ }).click();
    await cardAction("t3").click();
    await page.getByRole("combobox", { name: "Assignee" }).selectOption("agent:a-builder");
    const queue = page.getByRole("button", { name: "Queue", exact: true });
    await queue.waitFor();
    assert.ok(await queue.evaluate((button) => {
      const { x, y, width, height } = button.getBoundingClientRect();
      return button.contains(document.elementFromPoint(x + width / 2, y + height / 2));
    }), "Both assignment actions are visible inside the popover");
  } },
  "unread-channel": {},
  "scrolled-up": { state: "workspace", prepare: async (page) => {
    const scroller = page.locator('[data-slot="timeline-scroller"]');
    await scroller.evaluate((el) => { el.scrollTop = 0; });
    await page.getByRole("button", { name: "Jump to newest" }).waitFor({ timeout: 5000 });
  } },
  thread: {},
  "thread-scrolled": { state: "thread-long", prepare: async (page) => {
    const scroller = page.locator('[data-slot="thread-scroller"]');
    await scroller.waitFor();
    await scroller.evaluate((el) => { el.scrollTop = 0; });
    await page.locator('[data-slot="thread-panel"]').getByRole("button", { name: "Jump to newest" }).waitFor({ timeout: 5000 });
  } },
  // A new release is live while the app is open.
  "update-available": { state: "workspace", prepare: async (page) => {
    await answerUpdateProbe(page, { mode: "new", tag: "B" });
    await probeNow(page);
    await page.locator('[data-slot="update-notice"]').waitFor({ timeout: 5000 });
  } },
  // The thread dragged wider, as the person sees it after a drag.
  "thread-wide": { state: "thread", only: ["desktop", "laptop"], prepare: async (page) => {
    const edge = await page.locator('[data-slot="thread-resize"]').boundingBox();
    const x = edge.x + edge.width / 2;
    const y = edge.y + edge.height / 2;
    await page.mouse.move(x, y);
    await page.mouse.down();
    await page.mouse.move(x - 120, y, { steps: 4 });
    await page.mouse.move(x - 220, y, { steps: 4 });
    await page.mouse.up();
    await page.mouse.move(x - 400, y + 200);
    await page.waitForTimeout(200);
  } },
  // The edge as the pointer finds it: it takes the accent.
  "thread-edge": { state: "thread", only: ["desktop"], prepare: async (page) => {
    const edge = await page.locator('[data-slot="thread-resize"]').boundingBox();
    await page.mouse.move(edge.x + edge.width / 2, edge.y + edge.height / 2);
    await page.waitForTimeout(250);
  } },
  dm: {},
  "agent-dm": {},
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
  "waiting-detail": {},
  "waiting-detail-wide": { state: "waiting-detail", only: ["desktop", "laptop"], prepare: async (page) => {
    const edge = await page.locator('[data-slot="waiting-detail-resize"]').boundingBox();
    const x = edge.x + edge.width / 2;
    const y = edge.y + edge.height / 2;
    await page.mouse.move(x, y);
    await page.mouse.down();
    await page.mouse.move(x - 100, y, { steps: 4 });
    await page.mouse.move(x - 180, y, { steps: 4 });
    await page.mouse.up();
    await page.mouse.move(x - 360, y + 200);
    await page.waitForTimeout(200);
  } },
  "waiting-all-todos": { state: "waiting", prepare: async (page, viewport) => {
    const tab = page.getByRole("tab", { name: /All to-dos/ });
    if (viewport.isMobile) await tab.tap();
    else await tab.click();
    await page.locator('[data-slot="todo-rows"]').first().waitFor();
  } },
  "waiting-new-dialog": { state: "waiting", prepare: async (page, viewport) => {
    const button = page.getByRole("button", { name: "New to-do" });
    if (viewport.isMobile) await button.tap();
    else await button.click();
    await page.getByRole("dialog").waitFor();
  } },
  "waiting-empty": {},
  "waiting-questions-refused": {},
  agents: { prepare: async (page) => {
    await page.locator('[data-slot="agent-row"]').first().waitFor();
  } },
  "agents-wake-on": { state: "agents", query: "tools=on", prepare: agentTools("wake-on") },
  "agents-wake-menu": { state: "agents", query: "tools=on", prepare: agentTools("wake-menu") },
  "agents-tools-on": { state: "agents", query: "tools=on", prepare: agentTools("on") },
  "agents-tools-menu": { state: "agents", query: "tools=on", prepare: agentTools("menu") },
  "agents-tools-pending": { state: "agents", query: "tools=pending", prepare: agentTools("pending") },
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
  // The answer is lost and the removal did not happen. The roster's next answer has no row for
  // the agent (the read is cut short), or still shows it.
  "agents-remove-lost-missing": { state: "agents", query: "remove=lost-missing", only: ["desktop"], prepare: agentRows },
  "agents-remove-lost-still": { state: "agents", query: "remove=lost-still", only: ["desktop"], prepare: agentRows },
  // A permanent removal: the roster is no proof of it, whatever it shows.
  "agents-remove-already": { state: "agents", query: "remove=already", prepare: async (page, viewport) => {
    await askRemoval("Builder", "permanent")(page, viewport);
    const remove = page.locator("[data-remove-agent]");
    if (viewport.isMobile) await remove.tap();
    else await remove.click();
    await page.locator('[data-slot="removal-failed"]').waitFor();
  } },
  "agents-remove-lost-permanent": { state: "agents", query: "remove=lost", only: ["desktop"], prepare: askRemoval("Builder", "permanent") },
  // The last agent's question, with the list going empty under it; and a question nobody pressed.
  "agents-remove-last": { state: "agents-one", query: "remove=lost-missing", only: ["desktop"], prepare: askRemoval("Reviewer", "workspace") },
  "agents-remove-unpressed": { state: "agents", only: ["desktop"], prepare: askRemoval("Reviewer", "workspace") },
  // After an answer nobody could read, the second press is refused. What may be said then.
  "agents-remove-lost-refused": { state: "agents", query: "remove=lost-refused", only: ["desktop"], prepare: askRemoval("Reviewer", "workspace") },
  "agents-remove-lost-refused-missing": { state: "agents", query: "remove=lost-refused-missing", only: ["desktop"], prepare: askRemoval("Reviewer", "workspace") },
  "agents-remove-lost-refused-still": { state: "agents", query: "remove=lost-refused-still", only: ["desktop"], prepare: askRemoval("Reviewer", "workspace") },
  "agents-remove-lost-refused-permanent": { state: "agents", query: "remove=lost-refused-still", only: ["desktop"], prepare: askRemoval("Builder", "permanent") },
  // The ordinary case of removing a workspace's only agent.
  "agents-remove-only": { state: "agents-one", only: ["desktop"], prepare: askRemoval("Reviewer", "workspace") },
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
  // The timer, run forward thirty-one seconds, on Channels (which now carries live agent status)…
  "tick-channels": { state: "workspace", only: ["desktop"], fakeTimers: true, prepare: async (page) => {
    await page.clock.runFor(31_000);
  } },
  // Bounded age on visibility return, failed refresh invalidation, and recovery without stale Doing title.
  "status-freshness": { state: "workspace", only: ["desktop"], prepare: async (page) => {
    await page.locator('[data-slot="agent-status-inline"]').first().waitFor();
  } },
  // …on a page that does not show what agents are doing…
  "tick-brain": { state: "brain", only: ["desktop"], fakeTimers: true, prepare: async (page) => {
    await page.clock.runFor(31_000);
  } },
  // …and on the Agents page.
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
  // Lists & docs access, from a refused to-do list.
  "todos-closed": {},
  "todos-closed-member": { only: ["desktop"] },
  "todos-closed-role-unknown": { only: ["desktop"] },
  "todos-closed-archived": { only: ["desktop"] },
  "lists-access-confirm": { state: "todos-refused", prepare: openListsAccess("Confirm my access") },
  "lists-access-chosen": { state: "todos-refused", prepare: openListsAccess("Confirm my access", "editor") },
  "lists-access-turn-on": { state: "todos-closed", prepare: openListsAccess("Turn on Lists & docs", "editor") },
  "lists-access-refused": { state: "todos-refused-member", query: "access=refused", prepare: openListsAccess("Confirm my access", "reader") },
  "lists-access-lost": { state: "todos-refused", query: "access=lost", only: ["desktop"], prepare: openListsAccess("Confirm my access", "editor") },
  "lists-access-lost-not": { state: "todos-refused", query: "access=lost-not", only: ["desktop"], prepare: openListsAccess("Confirm my access", "editor") },
  "lists-access-lost-refused": { state: "todos-refused", query: "access=lost-refused", only: ["desktop"], prepare: openListsAccess("Confirm my access", "editor") },
  "lists-access-slow": { state: "todos-refused", query: "access=slow", only: ["desktop"], prepare: openListsAccess("Confirm my access", "reader") },
  "lists-access-switch": { state: "todos-refused", only: ["desktop"], prepare: openListsAccess("Confirm my access", "editor") },
  "lists-access-turn-on-refused": { state: "todos-closed", query: "access=refused", only: ["desktop"], prepare: openListsAccess("Turn on Lists & docs", "editor") },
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
  files: { prepare: async (page) => {
    await page.locator('[data-slot="file-row"]').first().waitFor();
  } },
  "files-empty": {},
  "files-loading": { only: ["desktop"] },
  "files-failed": {},
  "files-preview": { state: "files", prepare: async (page, viewport) => {
    const previewBtn = page.getByRole("button", { name: "Preview billing-lock-graph.png", exact: true });
    await previewBtn.waitFor();
    if (viewport.isMobile) await previewBtn.tap();
    else await previewBtn.click();
    await page.locator('[data-lightbox] [data-slot="lightbox-img"]').waitFor();
    await page.waitForTimeout(150);
  } },
  "files-confirm-remove": { state: "files", prepare: async (page, viewport) => {
    const removeBtn = page.getByRole("button", { name: "Remove architecture-diagram.svg", exact: true });
    await removeBtn.waitFor();
    if (viewport.isMobile) await removeBtn.tap();
    else await removeBtn.click();
    await page.locator('[data-slot="file-confirm"]').waitFor();
  } },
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
  "settings-confirm-signout": { state: "settings", prepare: async (page, viewport) => {
    const btn = page.locator("[data-settings-signout-all]");
    await btn.waitFor();
    if (viewport.isMobile) await btn.tap();
    else await btn.click();
    await page.locator('[data-slot="settings-confirm"]').waitFor();
  } },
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
  "reaction-picker": { state: "workspace", prepare: async (page, viewport) => {
    const target = page.locator('[data-slot="timeline-rows"] [data-slot="message"][data-signal-id="s6"]');
    await target.scrollIntoViewIfNeeded();
    if (!viewport.hasTouch) await target.hover();
    const trigger = target.locator('[data-slot="message-actions"] button[aria-label="Add reaction"]');
    if (viewport.hasTouch) await trigger.tap();
    else await trigger.click();
    await page.locator('[data-slot="reaction-picker"]').waitFor();
  } },
  palette: { state: "workspace", prepare: async (page) => {
    await page.keyboard.press("Control+k");
    await page.getByRole("dialog").waitFor();
  } },
  "palette-filtered": { state: "workspace", prepare: async (page) => {
    await page.keyboard.press("Control+k");
    await page.getByRole("dialog").waitFor();
    await page.locator('[data-slot="palette-input"]').fill("billing");
    await page.waitForTimeout(100);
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
      if (family !== "Outfit" && family !== "JetBrains Mono") note("font family", family, el);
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
      // A kit input's target is its bordered control, which wraps the input element. A radio or a
      // checkbox inside a label is pressed through the whole label, so the label is its target.
      const label = el.matches('input[type="radio"], input[type="checkbox"]') ? el.closest("label") : null;
      const box = (el.closest('[data-slot="input-control"]') ?? label ?? el).getBoundingClientRect();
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
 * The update notice: shown for a different served build only, quiet while someone types, held by
 * Not now for that build, back for a later one, silent on a failed probe or a page that is not the
 * app, and a probe that carries no query.
 */
async function proveUpdate(page) {
  const claims = [];
  const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
  const notice = page.locator('[data-slot="update-notice"]');
  const shown = async () => (await notice.count()) === 1;
  const settle = () => page.waitForTimeout(250);
  const served = { mode: "same", tag: "B" };
  await answerUpdateProbe(page, served);
  await probeNow(page);
  await settle();
  expect(!(await shown()), "the same build served: no notice");
  for (const mode of ["fail", "wall"]) {
    served.mode = mode;
    await probeNow(page);
    await settle();
    expect(!(await shown()), `a ${mode === "fail" ? "failed probe" : "page that is not the app"} teaches nothing: no notice`);
  }
  // Someone is typing when the release lands.
  const composer = page.getByRole("combobox").first();
  await composer.click();
  await page.keyboard.type("Half a sentence");
  served.mode = "new";
  await probeNow(page);
  await notice.waitFor({ timeout: 5000 }).catch(() => {});
  expect(await shown(), "a different served build shows the notice");
  expect((await notice.innerText()).includes("CommonSwarm was updated"), "in the old app's words: updated");
  const focusKept = await composer.evaluate((el) => el === document.activeElement || el.contains(document.activeElement));
  await page.keyboard.type(" and the rest");
  const text = await composer.inputValue();
  const where = await page.evaluate(() => `${document.activeElement?.tagName}${document.activeElement?.getAttribute("aria-label") ? `[${document.activeElement.getAttribute("aria-label")}]` : ""}`);
  expect(focusKept && /Half a sentence and the rest/.test(text), `it takes no focus: typing carries on into the composer (focus kept ${focusKept}, on ${where}, text "${text.slice(0, 60)}")`);
  const probes = await page.evaluate(() => window.__captureUpdateProbes);
  expect(probes.length > 0 && probes.every((u) => !new URL(u).search), "the probe fetches the page's path with no query");
  await notice.getByRole("button", { name: "Not now", exact: true }).click();
  await settle();
  expect(!(await shown()), "Not now hides it");
  await probeNow(page);
  await settle();
  expect(!(await shown()), "and the same release does not ask again");
  served.tag = "C";
  await probeNow(page);
  await notice.waitFor({ timeout: 5000 }).catch(() => {});
  expect(await shown(), "a later release asks again");
  served.mode = "same";
  await probeNow(page);
  await settle();
  expect(!(await shown()), "a rollback to the running build hides it");
  served.mode = "new";
  served.tag = "D";
  await probeNow(page);
  await notice.waitFor({ timeout: 5000 }).catch(() => {});
  await page.evaluate(() => { window.__captureBeforeReload = true; });
  await Promise.all([page.waitForEvent("load", { timeout: 10000 }).catch(() => {}), notice.getByRole("button", { name: "Update", exact: true }).click()]);
  expect(await page.evaluate(() => window.__captureBeforeReload !== true), "Update reloads the page");
  return claims;
}

/**
 * The thread's left edge resizes it, by pointer and by key, keeps the width across a reload, never
 * squeezes the messages under 360px, and goes back to the default on a double-click.
 */
async function proveThreadResize(page) {
  const claims = [];
  const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
  const panel = page.locator('[data-slot="thread-panel"]');
  const handle = page.getByRole("separator", { name: "Resize thread" });
  const width = async () => Math.round((await panel.boundingBox()).width);
  const feed = async () => Math.round((await panel.evaluate((el) => el.parentElement.getBoundingClientRect().width)) - (await width()));
  const drag = async (dx) => {
    const box = await handle.boundingBox();
    const x = box.x + box.width / 2;
    const y = box.y + box.height / 2;
    await page.mouse.move(x, y);
    await page.mouse.down();
    await page.mouse.move(x + dx / 2, y, { steps: 4 });
    await page.mouse.move(x + dx, y, { steps: 4 });
    await page.mouse.up();
    await page.waitForTimeout(200);
  };
  const reload = async () => {
    await page.reload();
    await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });
    await panel.waitFor();
  };
  expect((await width()) === 300, "a thread opens at the default 300px");
  const found = (await handle.count()) === 1;
  expect(found && (await handle.getAttribute("tabindex")) === "0", "its left edge is a focusable separator named Resize thread");
  if (!found) return claims;
  await drag(-200);
  const dragged = await width();
  expect(Math.abs(dragged - 500) <= 2, `dragging the edge 200px left makes it 200px wider (${dragged}px)`);
  expect(Number(await handle.getAttribute("aria-valuenow")) === dragged, "the separator reports the width");
  await reload();
  expect(Math.abs((await width()) - dragged) <= 1, "the width is kept across a reload");
  // In a window where the messages, not the 720px measure, set the limit.
  const wide = page.viewportSize();
  await page.setViewportSize({ width: 1100, height: wide.height });
  await page.waitForTimeout(150);
  await drag(-2000);
  const limited = await width();
  const reported = Number(await handle.getAttribute("aria-valuenow"));
  expect((await feed()) >= 359 && (await feed()) <= 361 && reported === limited, `dragged as far as it goes, it stops where the messages keep 360px, and that is the width it reports (${limited}px shown, ${reported}px reported, messages ${await feed()}px)`);
  await page.setViewportSize(wide);
  await page.waitForTimeout(150);
  await drag(-2000);
  const widest = await width();
  expect(widest === 720 && (await feed()) >= 360, `with room, it stops at 720px (${widest}px, messages ${await feed()}px)`);
  // The window made narrower afterwards: the thread gives way, the messages keep 360px.
  const size = page.viewportSize();
  await page.setViewportSize({ width: 1000, height: size.height });
  await page.waitForTimeout(150);
  const squeezed = await feed();
  expect(squeezed >= 359, `a narrower window keeps the messages at 360px or more (${squeezed}px)`);
  await page.setViewportSize(size);
  await page.waitForTimeout(150);
  await handle.focus();
  await page.keyboard.press("Home");
  await page.waitForTimeout(100);
  const home = await width();
  expect(home === 300, `Home makes it the narrowest (${home}px)`);
  await page.keyboard.press("ArrowLeft");
  await page.waitForTimeout(100);
  const once = await width();
  // Two presses in one turn of the page's event loop, as a held key can arrive, with no render
  // between them: each press still counts.
  await handle.evaluate((el) => {
    for (let i = 0; i < 2; i += 1) el.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
  });
  await page.waitForTimeout(100);
  const thrice = await width();
  expect(once === 316 && thrice === 348, `each left arrow makes it 16px wider, also pressed back to back (${once}px, ${thrice}px)`);
  await page.keyboard.press("ArrowRight");
  await page.waitForTimeout(100);
  const back = await width();
  expect(back === 332, `a right arrow makes it 16px narrower (${back}px)`);
  await page.keyboard.press("End");
  await page.waitForTimeout(100);
  expect((await width()) === widest, "End makes it as wide as it goes");
  await handle.dblclick();
  await page.waitForTimeout(200);
  expect((await width()) === 300, "a double-click puts it back to the default");
  await reload();
  expect((await width()) === 300, "and the default is what comes back after a reload");
  return claims;
}

/**
 * The Waiting on you To-do detail rail uses the same shared DetailPane primitive: opens at its
 * 360px default, drags wider and narrower (down to 300px), updates live ARIA bounds across window
 * resizes without crushing the center column or overflowing horizontally, supports keyboard
 * resizing, tolerates malformed localStorage values, and double-click resets back to 360px.
 */
async function proveWaitingDetailResize(page) {
  const claims = [];
  const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
  const panel = page.locator('[data-slot="waiting-detail"]');
  const handle = page.getByRole("separator", { name: "Resize to-do detail" });
  const width = async () => Math.round((await panel.boundingBox()).width);
  const sibling = async () => Math.round((await panel.evaluate((el) => el.parentElement.getBoundingClientRect().width)) - (await width()));
  const hasHorizontalOverflow = async () =>
    page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1);
  const drag = async (dx) => {
    const box = await handle.boundingBox();
    const x = box.x + box.width / 2;
    const y = box.y + box.height / 2;
    await page.mouse.move(x, y);
    await page.mouse.down();
    await page.mouse.move(x + dx / 2, y, { steps: 4 });
    await page.mouse.move(x + dx, y, { steps: 4 });
    await page.mouse.up();
    await page.waitForTimeout(200);
  };
  const reload = async () => {
    await page.reload();
    await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });
    await panel.waitFor();
  };

  expect((await width()) === 360, `to-do detail opens at its 360px default (${await width()}px)`);
  const found = (await handle.count()) === 1;
  expect(
    found &&
      (await handle.getAttribute("tabindex")) === "0" &&
      (await handle.getAttribute("aria-orientation")) === "vertical" &&
      Number(await handle.getAttribute("aria-valuemin")) === 300 &&
      Number(await handle.getAttribute("aria-valuenow")) === 360,
    "left edge is an accessible vertical separator reporting initial 360px width",
  );
  if (!found) return claims;

  // Drag wider (+140px -> 500px), persist across reload.
  await drag(-140);
  const widened = await width();
  expect(Math.abs(widened - 500) <= 2, `dragging left 140px widens to-do detail to ~500px (${widened}px)`);
  expect(Number(await handle.getAttribute("aria-valuenow")) === widened, "aria-valuenow tracks dragged width");
  expect(!(await hasHorizontalOverflow()), "widened to-do detail never overflows horizontally");
  await reload();
  expect(Math.abs((await width()) - widened) <= 1, "widened to-do detail persists across reload");

  // Drag narrower below the 360px default down to 300px, and confirm narrower width persists too.
  await drag(400);
  const narrowed = await width();
  expect(narrowed === 300, `dragging right clamps cleanly at 300px min (${narrowed}px)`);
  await reload();
  expect((await width()) === 300, "narrower-than-default width (300px) persists across reload");

  // Responsive viewport clamping: shrinking to laptop width updates aria-valuemax and keeps sibling >= 360px.
  const desktopSize = page.viewportSize();
  await page.setViewportSize({ width: 1024, height: desktopSize.height });
  await page.waitForTimeout(150);
  await drag(-1200);
  const laptopMax = await width();
  const laptopSibling = await sibling();
  const laptopMaxAria = Number(await handle.getAttribute("aria-valuemax"));
  expect(
    laptopSibling >= 359 && laptopMaxAria === laptopMax && !(await hasHorizontalOverflow()),
    `on 1024px laptop, detail clamps to ${laptopMax}px with live aria-valuemax=${laptopMaxAria} and sibling=${laptopSibling}px`,
  );
  await page.setViewportSize(desktopSize);
  await page.waitForTimeout(150);

  // Keyboard resizing: Home -> 300, ArrowLeft x3 -> 348, ArrowRight -> 332, End -> 720.
  await handle.focus();
  await page.keyboard.press("Home");
  await page.waitForTimeout(100);
  expect((await width()) === 300, `Home narrows to-do detail to 300px (${await width()}px)`);
  await page.keyboard.press("ArrowLeft");
  await handle.evaluate((el) => {
    for (let i = 0; i < 2; i += 1) el.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
  });
  await page.waitForTimeout(100);
  expect((await width()) === 348, `three ArrowLeft steps widen to 348px (${await width()}px)`);
  await page.keyboard.press("ArrowRight");
  await page.waitForTimeout(100);
  expect((await width()) === 332, `ArrowRight narrows back to 332px (${await width()}px)`);
  await page.keyboard.press("End");
  await page.waitForTimeout(100);
  expect((await width()) === 720, `End widens to-do detail to 720px max (${await width()}px)`);

  // Double-click resets to the 360px default (NOT 300px) and survives reload.
  await handle.dblclick();
  await page.waitForTimeout(200);
  expect((await width()) === 360, `double-click resets to-do detail to 360px default (${await width()}px)`);
  await reload();
  expect((await width()) === 360, "360px default survives reload after double-click reset");

  // Malformed localStorage value falls back cleanly to 360px default.
  await page.evaluate(() => {
    window.localStorage.setItem("commonswarm:shell:v1:waiting-detail-width", "not-a-number");
  });
  await reload();
  expect((await width()) === 360, "malformed localStorage width falls back safely to 360px default");
  await page.evaluate(() => {
    window.localStorage.removeItem("commonswarm:shell:v1:waiting-detail-width");
  });
  return claims;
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
    expect((await page.locator("[data-add-agent-open]").count()) === 0, "Add agent is not offered until the workspace's lists have been read");
    return claims;
  }

  if (step === "aging") {
    // At the seeded moment, the overview is fresh and listeners are verified.
    expect((await row("Scout")).line === "Listening · verified just now" && (await row("Scout")).shape === "dot", "at the seeded moment the listener is verified");
    expect((await row("Builder")).doing === "Batch the invoice backfill and rerun the dry run", "Builder initially shows its visible Doing title");
    // Five minutes on with NO new overview read: bounded overview age expires cached status and Doing titles.
    await page.clock.setFixedTime(new Date(Date.parse(SEED_NOW) + 5 * 60_000));
    await page.waitForTimeout(6000);
    const expiredBuilder = await row("Builder");
    expect(expiredBuilder.line === "" && expiredBuilder.doing === "" && expiredBuilder.shape === "ring", "past the bounded overview age with no fresh read, Working and cached Doing title expire");
    expect((await row("Scout")).line === "" && (await row("Scout")).shape === "ring", "and idle Listening also expires without a fresh read");
    // A fresh overview read arrives at +5 min carrying the same stale listener timestamps: wake-lease aging applies truthfully.
    await page.evaluate(async () => {
      window.__captureOverviewScript = { mode: "refresh" };
      await window.__captureRefreshOverview?.();
    });
    await settle(150);
    const later = await row("Scout");
    expect(later.shape === "ring" && later.line.startsWith("Not listening"), `once a fresh overview arrives with stale listener timestamps, the filled dot is gone (${later.line})`);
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

  const outcomes = () => page.evaluate(() => window.__captureRemovalOutcomes ?? []);

  if (step === "lost") {
    await pickAgentAction(page, "Reviewer", "Remove");
    await page.locator('[data-agent-removal="workspace"]').waitFor();
    await removeButton.click();
    await dialog.waitFor({ state: "detached", timeout: 6000 });
    const sent = await removals();
    expect(sent.length === 1 && sent[0].answer === "lost", "one removal was sent and its answer was lost");
    expect((await outcomes()).join(",") === "a-reviewer", "the roster is asked what became of that agent");
    await settle(300);
    expect(!(await names()).includes("Reviewer"), "its row is there marked removed, so it was removed: the question closes and the list follows");
    return claims;
  }

  if (step === "already") {
    // Someone else took the agent out of this workspace only; the permanent command was refused.
    expect((await page.locator('[data-slot="removal-failed"]').innerText()) === "The server says this agent is already removed here. It did not confirm ending it everywhere.", "a permanent removal refused as already removed says what the server said, and that ending it everywhere was not confirmed");
    expect((await outcomes()).length === 0, "the roster is not asked: for a permanent removal it proves nothing");
    await page.evaluate(() => window.__captureRefreshPeople());
    await settle(400);
    expect(!(await names()).includes("Builder"), "the agent is off the list here, taken out of this workspace by someone else");
    expect((await page.locator("[data-agent-removal]").count()) === 1 && (await title()) === "Permanently remove Builder?", "the question does not close as if the agent had been ended everywhere: it stays, with what the server said");
    return claims;
  }

  if (step === "lost-permanent") {
    await removeButton.click();
    await page.locator('[data-slot="removal-failed"], [data-slot="agents"]:not(:has(~ * [data-agent-removal]))').first().waitFor({ timeout: 6000 }).catch(() => {});
    await settle(600);
    expect((await page.locator("[data-agent-removal]").count()) === 1 && (await page.locator('[data-slot="removal-failed"]').innerText().catch(() => "")) === "The removal could not be confirmed.", "after a lost answer a permanent question stays open");
    expect((await outcomes()).length === 0, "and the roster is not asked, because a row marked removed would not mean ended everywhere");
    const first = (await removals())[0];
    if ((await removeButton.count()) === 0) return claims;
    expect((await removeButton.innerText()) === "Check again", "the button offers to check again");
    await removeButton.click();
    await dialog.waitFor({ state: "detached", timeout: 6000 }).catch(() => {});
    const all = await removals();
    expect(all.length === 2 && all[1].commandId === first.commandId && all[1].answer === "accepted" && (await page.locator("[data-agent-removal]").count()) === 0, "Check again sends the same request, and the question closes on the server's own answer");
    return claims;
  }

  if (step === "last") {
    // The workspace's only agent. The answer is lost and the removal did not happen; then the
    // list is read again and comes back empty.
    await removeButton.click();
    await page.locator('[data-slot="removal-failed"]').waitFor({ timeout: 6000 }).catch(() => {});
    await page.evaluate(() => window.__captureRefreshPeople());
    await settle(500);
    expect((await page.locator('[data-slot="stage-notice"] h3').innerText().catch(() => "")) === "No agents here yet", "the list is empty now");
    expect((await page.locator("[data-agent-removal]").count()) === 1 && (await page.locator('[data-slot="removal-failed"]').innerText().catch(() => "")) === "The removal could not be confirmed.", "the pressed question is still there over the empty page: it does not vanish with the last row to come back later");
    return claims;
  }

  if (step === "only") {
    await removeButton.click();
    await dialog.waitFor({ state: "detached", timeout: 6000 }).catch(() => {});
    await settle(400);
    const sent = await removals();
    expect(sent.length === 1 && sent[0].answer === "accepted" && (await page.locator("[data-agent-removal]").count()) === 0, "removing the only agent closes the question on the server's answer");
    expect((await page.locator('[data-slot="stage-notice"] h3').innerText().catch(() => "")) === "No agents here yet" && (await page.locator("[data-add-agent-open]").count()) === 0, "the empty directory has no standalone agent setup");
    return claims;
  }

  if (step.startsWith("lost-refused")) {
    const failed = () => page.locator('[data-slot="removal-failed"]').innerText().catch(() => "");
    const open = () => page.locator("[data-agent-removal]").count();
    const STILL_HERE = "The server refused this request. The agent is in this workspace now.";
    const saysNothingChanged = async () => /nothing (changed|was removed)/i.test(await failed());
    const UNCONFIRMED = "The removal could not be confirmed.";
    await removeButton.click();
    await page.locator('[data-slot="removal-failed"]').waitFor({ timeout: 6000 }).catch(() => {});
    await settle(400);
    expect((await open()) === 1 && (await failed()) === UNCONFIRMED && (await removeButton.innerText()) === "Check again", "the first answer is lost: the question says the removal could not be confirmed, and offers to check again");
    await removeButton.click();
    // It settles one way or the other; the claims say which it must be.
    await settle(900);
    const sent = await removals();
    expect(sent.length === 2 && sent[1].answer === "refused" && sent[1].commandId === sent[0].commandId, "the second press sends the same request, and the server refuses it");
    if (step === "lost-refused") {
      // The first request had removed the agent. The roster could not be read then; it can now.
      expect((await outcomes()).length === 2, "the roster is asked again after the refusal");
      expect((await open()) === 0 && !(await names()).includes("Reviewer"), "its row is there marked removed: the question closes, and nothing says that nothing changed");
      return claims;
    }
    if (step === "lost-refused-missing") {
      expect((await outcomes()).length === 2, "the roster is asked again after the refusal");
      expect((await open()) === 1 && (await failed()) === UNCONFIRMED && (await removeButton.innerText()) === "Check again", "the roster has no row for the agent, so the refusal is not said as nothing changed: the outcome is still not known");
      return claims;
    }
    if (step === "lost-refused-still") {
      expect((await outcomes()).length === 2, "the roster is asked again after the refusal");
      // A live row says the agent is here now. It does not say what the first request did: it
      // may have removed the agent, and someone may have added it back since.
      expect((await open()) === 1 && (await failed()) === STILL_HERE && !(await saysNothingChanged()), "the agent's row is live: the question says the request was refused and that the agent is in the workspace now, not that nothing changed");
      await removeButton.click();
      await settle(900);
      expect((await removals()).length === 3 && (await outcomes()).length === 3 && (await failed()) === STILL_HERE && !(await saysNothingChanged()), "a third press is settled the same way: the doubt about the first request lasts as long as the question");
      return claims;
    }
    // Permanent: there is no read that could prove nothing changed.
    expect((await outcomes()).length === 0, "the roster is not asked about a permanent removal");
    expect((await open()) === 1 && (await failed()) === UNCONFIRMED && (await removeButton.innerText()) === "Check again", "after an answer nobody could read, a refusal is not said as nothing changed: the outcome is still not known");
    return claims;
  }

  if (step === "unpressed") {
    expect((await removeButton.isEnabled()) && (await removals()).length === 0, "a question is open and nobody has pressed it");
    await page.evaluate(() => window.__captureDropAgent("a-reviewer"));
    await settle(400);
    expect((await page.locator("[data-agent-removal]").count()) === 0 && (await removals()).length === 0, "someone else removes the agent: the unpressed question goes with its row, and nothing is sent");
    return claims;
  }

  if (step === "lost-missing" || step === "lost-still") {
    // The answer is lost and the removal did not happen.
    await pickAgentAction(page, "Reviewer", "Remove");
    await page.locator('[data-agent-removal="workspace"]').waitFor();
    await removeButton.click();
    // It settles one way or the other; the claims say which it must be.
    await page.locator('[data-slot="removal-failed"], [data-slot="agents"]:not(:has(~ * [data-agent-removal]))').first().waitFor({ timeout: 6000 }).catch(() => {});
    await settle(600);
    expect((await outcomes()).join(",") === "a-reviewer", "the roster is asked what became of that agent");
    expect((await page.locator("[data-agent-removal]").count()) === 1 && (await page.locator('[data-slot="removal-failed"]').innerText().catch(() => "")) === "The removal could not be confirmed.", "its row is not there marked removed, so the question stays open and says the removal could not be confirmed");
    // The agents are read again, as the timer does. In one of the two cases that answer has no row for the agent.
    await page.evaluate(() => window.__captureRefreshPeople());
    await settle(400);
    expect((await page.locator("[data-agent-removal]").count()) === 1, "a roster that no longer lists the agent is not taken for a removal: the question is still open");
    const first = (await removals())[0];
    if ((await removeButton.count()) === 0) return claims;
    expect((await removeButton.innerText()) === "Check again", "the button offers to check again");
    await removeButton.click();
    await settle(600);
    const all = await removals();
    expect(all.length === 2 && all[1].commandId === first.commandId, "and it sends the same request, under the same id");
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

/**
 * Lists & docs access from a refused to-do list. Each step starts where its state's `prepare` left
 * the page. The scripted server records every confirmation sent and every read-back.
 */
async function proveLists(page, step) {
  const claims = [];
  const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
  const settle = (ms = 300) => page.waitForTimeout(ms);
  const sends = () => page.evaluate(() => window.__captureAccessSends ?? []);
  const readBacks = () => page.evaluate(() => window.__captureAccessReads ?? 0);
  const title = () => page.locator('[data-slot="stage-notice"] h3').innerText().catch(() => "");
  const offered = (name) => page.getByRole("button", { name, exact: true }).count();
  const dialog = page.locator("[data-lists-access]");
  const send = page.locator("[data-lists-access-send]");
  const cancel = page.getByRole("dialog").getByRole("button", { name: "Cancel", exact: true });
  const failed = () => page.locator('[data-slot="lists-access-failed"]').innerText().catch(() => "");
  const choose = (role) => page.locator(`[data-slot="lists-access-role"] input[value="${role}"]`).check();
  const closed = async () => { await dialog.waitFor({ state: "detached", timeout: 6000 }).catch(() => {}); return (await dialog.count()) === 0; };

  if (step === "refused-page") {
    expect((await title()) === "Your access to Lists & docs is not confirmed for this workspace" && (await offered("Confirm my access")) === 1, "a to-do list refused for an unconfirmed access says so, and offers to confirm it");
    return claims;
  }
  if (step === "closed") {
    expect((await title()) === "Lists & docs is not open to you in this workspace", "the read's other refusal says only what is true of every case it covers, not 'no longer a member'");
    expect((await offered("Turn on Lists & docs")) === 1 && (await offered("Confirm my access")) === 0, "the owner is offered to turn Lists & docs on");
    return claims;
  }
  if (step === "closed-member" || step === "closed-role-unknown" || step === "closed-archived") {
    const why = { "closed-member": "a member is offered nothing: only the owner can turn it on", "closed-role-unknown": "with the person's role not known, nothing is offered", "closed-archived": "in an archived workspace the owner is offered nothing: the command would only refuse" }[step];
    expect((await title()) === "Lists & docs is not open to you in this workspace" && (await offered("Turn on Lists & docs")) === 0 && (await offered("Confirm my access")) === 0, why);
    return claims;
  }
  if (step === "confirm") {
    expect((await page.getByRole("dialog").getByRole("heading").innerText()) === "Confirm your access to Lists & docs", "the dialog says what it does");
    expect((await page.locator('[data-slot="lists-access-setting"]').count()) === 0, "a person confirming their own access is not told about the workspace's setting: they are not setting it");
    expect((await page.locator('[data-slot="lists-access-role"] input:checked').count()) === 0 && (await send.isDisabled()) && (await send.innerText()) === "Turn on Lists & docs", "nothing is preselected, and nothing can be sent until a role is chosen");
    await choose("reader");
    await settle(150);
    expect((await send.innerText()) === "Turn on · My access: Reader" && (await send.isEnabled()), "the button names the access that will be sent, in the site's words");
    await send.click();
    expect(await closed(), "it closes when the server has committed it");
    await settle(500);
    const sent = await sends();
    expect(sent.length === 1 && sent[0].role === "reader" && sent[0].answer === "committed", "one confirmation was sent, for the role chosen");
    expect((await page.locator('[data-slot="stage-notice"]').count()) === 0, "and the to-do list is read again and shown");
    expect((await page.evaluate(() => document.activeElement?.hasAttribute("data-stage-title"))) === true, "the button that opened the dialog is gone, so focus is on the page's title");
    const retries = await page.evaluate(() => window.__captureRetries ?? []);
    expect(retries.length > 0 && retries.every((except) => except.includes("overview")), "reading the list again leaves what agents are doing alone, off the Agents page");
    return claims;
  }
  if (step === "refused") {
    await send.click();
    await page.locator('[data-slot="lists-access-failed"]').waitFor({ timeout: 6000 });
    expect((await failed()) === "Only the owner can use Lists & docs in this workspace. Nothing was changed." && (await dialog.count()) === 1, "a member refused because Lists & docs here is someone's 'Just me' is told so in the site's words, and the dialog stays open");
    expect(!/choose|option/i.test(await failed()), "it never asks for a choice this app does not offer");
    await send.click();
    await settle(400);
    const twice = await sends();
    expect(twice.length === 2 && twice[0].commandId === twice[1].commandId, "the same role pressed again is the same request");
    await choose("editor");
    await send.click();
    await settle(400);
    const third = (await sends()).at(-1);
    expect(third.role === "editor" && third.commandId !== twice[0].commandId, "another role is another request: the same id with another body would be refused");
    return claims;
  }
  if (step === "lost") {
    await send.click();
    expect(await closed(), "the first answer is lost; the to-do list reads back as a list, so it happened, and the dialog closes");
    expect((await readBacks()) === 1 && (await sends()).length === 1, "the list was read back once, and nothing was sent again");
    return claims;
  }
  if (step === "lost-not") {
    await send.click();
    await page.locator('[data-slot="lists-access-failed"]').waitFor({ timeout: 6000 });
    expect((await failed()) === "The result is unknown." && (await send.innerText()) === "Check again", "the list does not read back yet: the outcome is not known, and the dialog offers to check again");
    expect((await page.locator('[data-slot="lists-access-role"] input').evaluateAll((inputs) => inputs.every((input) => input.matches(":disabled")))) === true, "the choice is held while the outcome is not known");
    const first = (await sends())[0];
    await send.click();
    expect(await closed(), "Check again sends the request and it is committed");
    const all = await sends();
    expect(all.length === 2 && all[1].commandId === first.commandId && all[1].role === first.role, "with the same id and the same role");
    return claims;
  }
  if (step === "lost-refused") {
    await send.click();
    await page.locator('[data-slot="lists-access-failed"]').waitFor({ timeout: 6000 });
    await send.click();
    await settle(700);
    expect((await sends()).length === 2 && (await readBacks()) === 2, "the second press is refused, and the list is read back again");
    expect((await failed()) === "The server refused this request. Your access is not confirmed." && !/nothing was changed/i.test(await failed()), "after an outcome nobody knew, the refusal is said with what is true now, never 'Nothing was changed'");
    await send.click();
    await settle(700);
    expect((await sends()).length === 3 && (await failed()) === "The server refused this request. Your access is not confirmed.", "a third press is said the same way: the doubt about the first request lasts as long as the dialog is open");
    return claims;
  }
  if (step === "slow") {
    await send.click();
    await settle(200);
    expect((await cancel.isDisabled()) && (await send.isDisabled()), "while it is out, neither button can be pressed");
    await page.keyboard.press("Escape");
    await settle(200);
    expect((await dialog.count()) === 1, "and Escape does not close it");
    expect(await closed(), "it closes when the answer arrives");
    return claims;
  }
  if (step === "switch") {
    await page.evaluate(() => window.__captureSwitchAccount());
    await settle(400);
    expect((await dialog.count()) === 0 && (await sends()).length === 0, "a switch of account closes the dialog, and nothing was sent");
    return claims;
  }
  if (step === "turn-on") {
    expect((await page.getByRole("dialog").getByRole("heading").innerText()) === "Turn on Lists & docs", "the owner's dialog says what it does");
    const setting = page.locator('[data-slot="lists-access-setting"]');
    const settingBeforeRoles = await page.evaluate(() => {
      const note = document.querySelector('[data-slot="lists-access-setting"]');
      const roles = document.querySelector('[data-slot="lists-access-roles"]');
      return Boolean(note && roles && note.compareDocumentPosition(roles) & Node.DOCUMENT_POSITION_FOLLOWING);
    });
    expect((await setting.innerText()) === "This sets Lists & docs here for you and people you invite. It cannot be changed to Just me later." && settingBeforeRoles, "before anything is sent, the owner is told it sets Lists & docs here for good, apart from the choice of their own access");
    expect((await send.innerText()) === "Turn on for me and people I invite · My access: Editor", "the button names who it is for and the owner's own access");
    const choices = await page.locator('[data-slot="lists-access-role"] input').evaluateAll((inputs) => inputs.map((input) => input.value));
    expect(choices.join(",") === "reader,editor", "the only choice is the owner's own access: 'Just me' is not offered here");
    await send.click();
    expect(await closed(), "it closes when the server has committed it");
    await settle(500);
    const sent = await sends();
    expect(sent.length === 1 && sent[0].role === "editor" && (await page.locator('[data-slot="stage-notice"]').count()) === 0, "one request, and the to-do list is shown");
    expect((await page.evaluate(() => document.activeElement?.hasAttribute("data-stage-title"))) === true, "and focus is on the page's title");
    return claims;
  }
  if (step === "turn-on-refused") {
    await send.click();
    await page.locator('[data-slot="lists-access-failed"]').waitFor({ timeout: 6000 });
    expect((await failed()) === "Only the person who set up Lists & docs here can use it. Nothing was changed.", "an owner refused because Lists & docs here is someone's 'Just me' is told who can use it");
    return claims;
  }
  return claims;
}

/**
 * Waiting on you (Slice 3 Part 8): questions, approvals, offer safety gating, All to-dos tab,
 * detail rail, empty state, and Lists & docs independence.
 */
async function proveWaiting(page, step) {
  const claims = [];
  const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
  const settle = (ms = 200) => page.waitForTimeout(ms);

  if (step === "queue") {
    const askCards = page.locator('[data-ask-id]');
    const todoCards = page.locator('[data-waiting-todo-id]');
    const approvalCards = page.locator('[data-slot="waiting-card"][data-approval]');
    expect((await askCards.count()) === 2, "shows both seeded open questions");
    expect((await todoCards.count()) === 3, "shows all three seeded waiting to-dos");
    expect((await approvalCards.count()) === 2, "approval and request cards use the warm approval surface");
    expect((await page.getByRole("button", { name: "Review & decide", exact: true }).count()) === 1, "unsafe offer with prerequisite routes to Review & decide instead of inline Approve");

    // Clicking Review & decide opens the detail rail; Escape closes it.
    await page.getByRole("button", { name: "Review & decide", exact: true }).click();
    await page.locator('[data-slot="waiting-detail"]').waitFor({ timeout: 4000 });
    expect((await page.locator('[data-slot="waiting-detail"]').count()) === 1, "Review & decide opens the detail rail");
    await page.keyboard.press("Escape");
    await settle();
    expect((await page.locator('[data-slot="waiting-detail"]').count()) === 0, "Escape closes the detail rail");

    // Clicking a single-select choice row answers the question and decrements the count.
    const firstOption = page.locator('[data-slot="choice-row"]').first();
    await firstOption.click();
    await settle(250);
    expect((await askCards.count()) === 1, "answering a structured choice removes the question from the queue");
    const needsTabText = (await page.getByRole("tab", { name: /Needs you/ }).innerText()).replace(/\s+/g, " ").trim();
    expect(needsTabText.includes("4"), `Needs you tab badge decremented after answering (${needsTabText})`);

    // Keyboard arrow switches to All to-dos and shows dense open/closed list.
    const needsTab = page.getByRole("tab", { name: /Needs you/ });
    await needsTab.focus();
    await page.keyboard.press("ArrowRight");
    await settle();
    expect((await page.getByRole("tab", { name: /All to-dos/ }).getAttribute("aria-selected")) === "true", "ArrowRight moves selection to All to-dos");
    expect((await page.locator('[data-slot="todo-row"]').count()) >= 4, "All to-dos renders the dense hairline to-do list");
    return claims;
  }

  if (step === "detail") {
    const rail = page.locator('[data-slot="waiting-detail"]');
    expect((await rail.count()) === 1, "detail rail opens on waiting-detail");
    const hasNotes = (await rail.innerText()).includes("2.1M historical rows");
    expect(hasNotes, "detail rail shows full plain-text notes");
    expect((await rail.getByRole("button", { name: "Approve", exact: true }).count()) === 1, "detail rail exposes Approve once full terms are reviewed");
    return claims;
  }

  if (step === "empty") {
    const emptyText = (await page.locator('[data-slot="stage-notice"]').innerText()).replace(/\s+/g, " ").trim();
    expect(emptyText.includes("Nothing waiting on you"), `empty queue shows calm empty state (${emptyText})`);
    return claims;
  }

  if (step === "questions-refused") {
    expect((await page.locator('[data-ask-id]').count()) === 2, "open questions stay visible even when Lists & docs is unconfirmed");
    expect((await page.locator('[data-slot="waiting-lists-notice"] [data-slot="stage-notice"]').count()) === 1, "Lists & docs notice renders below open questions without hiding them");
    expect((await page.getByRole("button", { name: "Confirm my access", exact: true }).count()) === 1, "Lists & docs confirmation action remains reachable");
    return claims;
  }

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

/**
 * Slice 3 Part 10 browser proofs:
 * - Per-surface draft persistence across channels, DMs, threads, and page reload under `commonswarm:shell:v1:drafts:`
 * - Draft cleared on send (both UI and localStorage), preserved on failed send
 * - Cross-workspace and cross-account isolation (zero bleed)
 * - Single-account `signOut` deletes only that account's bucket; `signOutAll` sweeps every bucket
 * - Honest unread divider (rendered from authoritative cursor, never fabricated, clears on reply)
 * - Scrolled-up calm "Jump to newest" pill + live "New messages" / "New replies" upgrades across channels, DMs, and threads
 */
async function proveErgonomics(browser, viewport, route) {
  const claims = [];
  const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
  const settle = (page, ms = 220) => page.waitForTimeout(ms);
  const draftKeys = (page) =>
    page.evaluate(() => {
      const out = {};
      for (let i = 0; i < localStorage.length; i += 1) {
        const key = localStorage.key(i);
        if (key && key.startsWith("commonswarm:shell:v1:drafts:")) out[key] = localStorage.getItem(key);
      }
      return out;
    });

  const context = await browser.newContext({
    viewport: { width: viewport.width, height: viewport.height },
    colorScheme: "dark",
    reducedMotion: "reduce",
  });
  const page = await context.newPage();
  await page.route("**/*", route);
  await page.goto(`${ORIGIN}/capture.html?state=workspace`);
  await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });

  // 1. Per-surface draft persistence across channel, thread, DM, and page reload.
  const channelField = page.getByRole("combobox", { name: "Message #launch-plan" });
  await channelField.click();
  await channelField.fill("Channel draft survives reload");

  await page.getByRole("button", { name: /^3 replies/ }).click();
  const thread = page.getByRole("complementary", { name: "Thread" });
  const threadField = thread.getByRole("combobox", { name: "Reply in thread" });
  await threadField.click();
  await threadField.fill("Thread draft survives reload");
  await thread.getByRole("button", { name: "Close thread" }).click();

  await page.locator("[data-nav-row]", { hasText: "Dev Raman" }).click();
  await settle(page, 260);
  const dmField = page.getByLabel("Message Dev Raman");
  await dmField.click();
  await dmField.fill("DM draft survives reload");

  const storedBeforeReload = await draftKeys(page);
  const mayaKey = "commonswarm:shell:v1:drafts:capture:login-maya";
  expect(
    Object.keys(storedBeforeReload).length === 1 && Object.hasOwn(storedBeforeReload, mayaKey),
    "drafts persist strictly under commonswarm:shell:v1:drafts:<origin>:<loginId>",
  );

  await page.reload();
  await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });
  expect(
    (await channelField.inputValue()) === "Channel draft survives reload",
    "channel composer draft survives page reload",
  );
  await page.getByRole("button", { name: /^3 replies/ }).click();
  expect(
    (await threadField.inputValue()) === "Thread draft survives reload",
    "thread reply composer draft survives page reload",
  );
  await thread.getByRole("button", { name: "Close thread" }).click();
  await page.locator("[data-nav-row]", { hasText: "Dev Raman" }).click();
  await settle(page, 260);
  expect(
    (await dmField.inputValue()) === "DM draft survives reload",
    "DM composer draft survives page reload",
  );

  // 2. Sending clears both field and persisted entry cleanly.
  await page.locator("[data-nav-row]", { hasText: "launch-plan" }).click();
  await settle(page, 260);
  await channelField.click();
  await page.keyboard.press("Enter");
  await settle(page, 260);
  expect((await channelField.inputValue()) === "", "sending clears the channel field");
  const afterSendStorage = (await draftKeys(page))[mayaKey] ?? "";
  expect(!afterSendStorage.includes("Channel draft survives reload"), "sending removes the draft from localStorage");
  expect(afterSendStorage.includes("DM draft survives reload"), "sending in one surface leaves other surface drafts intact");

  // 3. Cross-workspace isolation.
  await channelField.fill("Northwind only draft");
  await page.evaluate(() => window.__captureSwitchWorkspace?.("ws-harbor"));
  await settle(page, 180);
  expect((await channelField.inputValue()) === "", "switching workspace isolates drafts with zero cross-workspace bleed");
  await channelField.fill("Harbor only draft");
  await page.evaluate(() => window.__captureSwitchWorkspace?.("ws-northwind"));
  await settle(page, 180);
  expect((await channelField.inputValue()) === "Northwind only draft", "returning to prior workspace restores only its own draft");

  // 4. Cross-account isolation, single-account signOut, and signOutAll erasure.
  await page.evaluate(() => window.__captureSwitchAccount?.());
  await settle(page, 180);
  expect((await channelField.inputValue()) === "", "switching account isolates drafts with zero cross-account bleed");
  await channelField.fill("Second account draft");
  const maya2Key = "commonswarm:shell:v1:drafts:capture:login-maya-2";
  const twoAccountKeys = await draftKeys(page);
  expect(
    Object.hasOwn(twoAccountKeys, mayaKey) && Object.hasOwn(twoAccountKeys, maya2Key),
    "each signed-in account gets its own isolated draft storage bucket",
  );
  await page.evaluate(() => window.__captureSignOut?.("login-maya-2"));
  await settle(page, 180);
  const afterSingleSignOut = await draftKeys(page);
  expect(
    !Object.hasOwn(afterSingleSignOut, maya2Key) && Object.hasOwn(afterSingleSignOut, mayaKey),
    "single-account signOut erases only the signed-out account's persisted drafts",
  );
  expect(
    (await channelField.inputValue()) === "Northwind only draft",
    "remaining signed-in account retains its own draft after another account signs out",
  );
  await page.evaluate(() => window.__captureSignOutAll?.());
  await settle(page, 180);
  expect(Object.keys(await draftKeys(page)).length === 0, "signOutAll sweeps every persisted draft key");

  // 5. Honest unread divider & Jump-to-newest in channels, DMs, and threads.
  await page.goto(`${ORIGIN}/capture.html?state=workspace`);
  await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });
  expect(
    (await page.locator('[data-slot="unread-divider"]').count()) === 0,
    "a read channel (unreadCount 0) never fabricates an unread divider",
  );
  const scroller = page.locator('[data-slot="timeline-scroller"]');
  await scroller.evaluate((el) => { el.scrollTop = 0; });
  await settle(page, 150);
  const jumpBtn = page.getByRole("button", { name: "Jump to newest" });
  expect(await jumpBtn.isVisible(), "scrolling up in history shows the calm Jump to newest pill");
  expect(
    (await jumpBtn.getAttribute("data-has-new")) === null,
    "Jump to newest stays calm (no new-message highlight) when no unseen arrivals exist",
  );
  await jumpBtn.focus();
  await page.keyboard.press("Enter");
  await settle(page, 150);
  const atBottomAfterKey = await scroller.evaluate((el) => el.scrollHeight - el.scrollTop - el.clientHeight < 4);
  expect(atBottomAfterKey && !(await jumpBtn.isVisible()), "Jump to newest works via keyboard Enter and hides at bottom");

  // Live arrival while scrolled up creates an honest unread divider right above the incoming message.
  await scroller.evaluate((el) => { el.scrollTop = 0; });
  await settle(page, 150);
  await page.evaluate(() => window.__captureIncoming?.("Arrived while scrolled up."));
  await settle(page, 150);
  const newMsgBtn = page.getByRole("button", { name: "New messages" });
  expect(
    (await newMsgBtn.isVisible()) && (await newMsgBtn.getAttribute("data-has-new")) !== null,
    "incoming message while scrolled up upgrades the pill to New messages",
  );
  expect(
    (await page.locator('[data-slot="unread-divider"]').count()) === 1,
    "incoming message while scrolled up places one New unread divider above it",
  );

  // DM with authoritative read cursor (`readThroughId: d2`, `unreadCount: 2`).
  await page.goto(`${ORIGIN}/capture.html?state=dm`);
  await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });
  expect(
    (await page.locator('[data-slot="unread-divider"]').count()) === 1,
    "a DM with an authoritative server read cursor renders its New unread divider",
  );
  const dmInput = page.getByLabel("Message Dev Raman");
  await dmInput.click();
  await dmInput.fill("Got it, watching now.");
  await page.keyboard.press("Enter");
  await settle(page, 220);
  expect(
    (await page.locator('[data-slot="unread-divider"]').count()) === 0,
    "replying in a DM clears the latched New unread divider cleanly",
  );

  // Thread panel: upward scroll shows calm Jump to newest; incoming thread reply stays anchored and upgrades to New replies + divider.
  await page.goto(`${ORIGIN}/capture.html?state=thread-long`);
  await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });
  const threadPanel = page.locator('[data-slot="thread-panel"]');
  const threadScroller = threadPanel.locator('[data-slot="thread-scroller"]');
  await threadScroller.evaluate((el) => { el.scrollTop = 0; });
  await settle(page, 150);
  const threadJump = threadPanel.getByRole("button", { name: "Jump to newest" });
  expect(await threadJump.isVisible(), "scrolling up in a long thread shows Jump to newest");
  const heldThreadTop = await threadScroller.evaluate((el) => el.scrollTop);
  await page.evaluate(() => window.__captureIncomingThreadReply?.("s2", "New reply while scrolled up in thread."));
  await settle(page, 180);
  const afterReplyTop = await threadScroller.evaluate((el) => el.scrollTop);
  const threadNewBtn = threadPanel.getByRole("button", { name: "New replies" });
  expect(Math.abs(afterReplyTop - heldThreadTop) < 2, "an incoming thread reply does not yank a reader who scrolled up");
  expect(await threadNewBtn.isVisible(), "an incoming thread reply while scrolled up upgrades the pill to New replies");
  expect(
    (await threadPanel.locator('[data-slot="unread-divider"]').count()) === 1,
    "an incoming thread reply while scrolled up inserts a New unread divider inside the thread",
  );
  await threadNewBtn.click();
  await settle(page, 150);
  const threadAtEnd = await threadScroller.evaluate((el) => el.scrollHeight - el.scrollTop - el.clientHeight < 4);
  expect(threadAtEnd && !(await threadNewBtn.isVisible()), "clicking New replies jumps the thread to the newest reply and hides the pill");

  await context.close();
  return claims;
}

/**
 * Slice 3 Part 11: Message reactions across channels, threads, and DMs — pill toggles, actor
 * tooltips, picker popover + keyboard grid navigation, inline `+` trigger, thread-root live sync,
 * and server limit refusal rollback.
 */
async function proveReactions(browser, viewport, route) {
  const claims = [];
  const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
  const settle = (page, ms = 160) => page.waitForTimeout(ms);
  const context = await browser.newContext({
    viewport: { width: viewport.width, height: viewport.height },
    colorScheme: "dark",
    reducedMotion: "reduce",
  });
  const page = await context.newPage();
  await page.clock.setFixedTime(new Date(SEED_NOW));
  await page.route("**/*", route);
  await page.goto(`${ORIGIN}/capture.html?state=workspace`);
  await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });

  // 1. Seeded reaction pills on channel messages reflect viewer ownership accurately.
  const s4b = page.locator('[data-slot="timeline-rows"] [data-slot="message"][data-signal-id="s4b"]');
  const s4bRocket = s4b.locator('[data-slot="reaction-pill"]').filter({ hasText: "🚀" });
  const s4bCheck = s4b.locator('[data-slot="reaction-pill"]').filter({ hasText: "✅" });
  expect(
    (await s4bRocket.getAttribute("aria-pressed")) === "true" && (await s4bRocket.innerText()).includes("2"),
    "viewer-owned reaction pill renders pressed with count 2",
  );
  expect(
    ((await s4bRocket.getAttribute("aria-label")) ?? "").includes("you and Dev Raman; remove yours"),
    "viewer-owned reaction pill accessible label puts you first and says remove yours",
  );
  expect(
    (await s4bCheck.getAttribute("aria-pressed")) === "false" && ((await s4bCheck.getAttribute("aria-label")) ?? "").includes("Reviewer; add yours"),
    "other-actor reaction pill renders unpressed with actor name and add yours",
  );

  // 2. Clicking a non-viewer pill (s6 👀 from Builder) adds viewer's reaction and clicking again removes it.
  const s6 = page.locator('[data-slot="timeline-rows"] [data-slot="message"][data-signal-id="s6"]');
  const s6Eyes = s6.locator('[data-slot="reaction-pill"]').filter({ hasText: "👀" });
  expect((await s6Eyes.getAttribute("aria-pressed")) === "false" && (await s6Eyes.innerText()).includes("1"), "agent seen-ack pill starts at count 1 unpressed");
  await s6Eyes.click();
  await settle(page);
  expect((await s6Eyes.getAttribute("aria-pressed")) === "true" && (await s6Eyes.innerText()).includes("2"), "clicking an existing pill adds viewer reaction and increments count");
  await s6Eyes.click();
  await settle(page);
  expect((await s6Eyes.getAttribute("aria-pressed")) === "false" && (await s6Eyes.innerText()).includes("1"), "clicking the same pill again removes viewer reaction and decrements count");

  // 3. Hover action bar opens the 12-emoji reaction picker, keeps row highlighted, supports keyboard arrow navigation + Escape focus return.
  const s7 = page.locator('[data-slot="timeline-rows"] [data-slot="message"][data-signal-id="s7"]');
  expect((await s7.locator('[data-slot="reaction-bar"]').count()) === 0, "a message without reactions renders no empty reaction bar");
  await s7.hover();
  const s7Add = s7.locator('[data-slot="message-actions"] button[aria-label="Add reaction"]');
  await s7Add.click();
  const picker = page.locator('[data-slot="reaction-picker"]');
  await picker.waitFor();
  expect((await picker.locator('[data-slot="reaction-option"]').count()) === 12, "reaction picker offers all 12 curated protocol emojis");
  expect((await s7.getAttribute("data-picker-open")) === "", "message row stays highlighted while its action-bar reaction picker is open");
  await settle(page, 80);
  await page.keyboard.press("ArrowRight");
  const afterRight = await page.evaluate(() => document.activeElement?.getAttribute("aria-label") ?? "");
  await page.keyboard.press("ArrowDown");
  const afterDown = await page.evaluate(() => document.activeElement?.getAttribute("aria-label") ?? "");
  await page.keyboard.press("End");
  const afterEnd = await page.evaluate(() => document.activeElement?.getAttribute("aria-label") ?? "");
  expect(
    afterRight.includes("Thumbs up") && afterDown.includes("Party popper") && afterEnd.includes("Hundred"),
    `keyboard arrow and End keys navigate the 6-column reaction grid (${afterRight} -> ${afterDown} -> ${afterEnd})`,
  );
  await page.keyboard.press("Escape");
  await picker.waitFor({ state: "hidden" });
  await settle(page, 80);
  const focusReturned = await s7Add.evaluate((el) => el === document.activeElement);
  expect(focusReturned, "Escape closes the reaction picker and returns focus to Add reaction");

  // 4. Selecting an emoji adds the first reaction bar + inline '+' trigger; removing all pills removes the bar.
  await s7Add.click();
  await picker.waitFor();
  await picker.getByRole("button", { name: /Fire/ }).click();
  await picker.waitFor({ state: "hidden" });
  await settle(page);
  const s7Fire = s7.locator('[data-slot="reaction-pill"]').filter({ hasText: "🔥" });
  expect((await s7Fire.count()) === 1 && (await s7Fire.getAttribute("aria-pressed")) === "true", "picking an emoji adds a pressed reaction pill");
  const s7InlineAdd = s7.locator('[data-slot="reaction-add"]');
  expect(await s7InlineAdd.isVisible(), "inline + reaction trigger appears beside existing pills");
  await s7InlineAdd.click();
  await picker.waitFor();
  expect((await picker.getByRole("button", { name: /Fire/ }).getAttribute("aria-pressed")) === "true", "picker marks already-reacted emojis as pressed");
  await picker.getByRole("button", { name: /Party popper/ }).click();
  await settle(page);
  expect((await s7.locator('[data-slot="reaction-pill"]').count()) === 2, "inline + trigger adds a second reaction cleanly");
  await s7.locator('[data-slot="reaction-pill"]').filter({ hasText: "🔥" }).click();
  await settle(page);
  await s7.locator('[data-slot="reaction-pill"]').filter({ hasText: "🎉" }).click();
  await settle(page);
  expect((await s7.locator('[data-slot="reaction-bar"]').count()) === 0, "removing the final reaction removes the reaction bar cleanly");

  // 5. Thread parity: root reactions sync between ThreadPanel and channel Timeline; replies accept reactions.
  await page.getByRole("button", { name: /^3 replies/ }).click();
  const thread = page.getByRole("complementary", { name: "Thread" });
  await thread.waitFor();
  const threadRoot = thread.locator('[data-slot="message"][data-signal-id="s2"]');
  const timelineRoot = page.locator('[data-slot="timeline-rows"] [data-slot="message"][data-signal-id="s2"]');
  const threadRootEyes = threadRoot.locator('[data-slot="reaction-pill"]').filter({ hasText: "👀" });
  expect((await threadRootEyes.getAttribute("aria-pressed")) === "true" && (await threadRootEyes.innerText()).includes("2"), "thread root renders seeded reactions inside ThreadPanel");
  await threadRootEyes.click();
  await settle(page);
  expect(
    (await threadRootEyes.innerText()).includes("1") &&
      (await timelineRoot.locator('[data-slot="reaction-pill"]').filter({ hasText: "👀" }).innerText()).includes("1"),
    "toggling a reaction on the thread root updates ThreadPanel and channel Timeline in lockstep",
  );
  const replyRow = thread.locator('[data-slot="message"][data-signal-id="r3"]');
  const replyThumb = replyRow.locator('[data-slot="reaction-pill"]').filter({ hasText: "👍" });
  expect((await replyThumb.count()) === 1 && (await replyThumb.getAttribute("aria-pressed")) === "false", "thread replies render their own reactions");
  await replyThumb.click();
  await settle(page);
  expect((await replyThumb.getAttribute("aria-pressed")) === "true" && (await replyThumb.innerText()).includes("2"), "toggling a reaction on a thread reply works inside ThreadPanel");
  await thread.getByRole("button", { name: "Close thread" }).click();

  // 6. Direct message parity: seeded reactions render and toggle cleanly in DMs.
  await page.locator("[data-nav-row]", { hasText: "Dev Raman" }).click();
  await settle(page, 260);
  const d3 = page.locator('[data-slot="timeline-rows"] [data-slot="message"][data-signal-id="d3"]');
  const d3Check = d3.locator('[data-slot="reaction-pill"]').filter({ hasText: "✅" });
  expect((await d3Check.count()) === 1 && (await d3Check.getAttribute("aria-pressed")) === "true", "direct message renders seeded reactions");
  await d3.locator('[data-slot="reaction-add"]').click();
  await picker.waitFor();
  await picker.getByRole("button", { name: /Rocket/ }).click();
  await settle(page);
  expect((await d3.locator('[data-slot="reaction-pill"]').filter({ hasText: "🚀" }).count()) === 1, "adding a reaction works inside direct messages");

  // 7. Server limit refusal rolls back the optimistic pill and shows inline alert without losing existing pills.
  await page.goto(`${ORIGIN}/capture.html?state=workspace&react=limit`);
  await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });
  const limitedRow = page.locator('[data-slot="timeline-rows"] [data-slot="message"][data-signal-id="s6"]');
  await limitedRow.locator('[data-slot="reaction-add"]').click();
  await picker.waitFor();
  await picker.getByRole("button", { name: /Rocket/ }).click();
  await settle(page);
  const errorAlert = limitedRow.locator('[data-slot="reaction-error"]');
  expect(
    (await errorAlert.isVisible()) && ((await errorAlert.innerText()) ?? "").includes("64 reactions"),
    "server reaction_limit_reached refusal renders inline alert with the server sentence",
  );
  expect(
    (await limitedRow.locator('[data-slot="reaction-pill"]').filter({ hasText: "🚀" }).count()) === 0 &&
      (await limitedRow.locator('[data-slot="reaction-pill"]').filter({ hasText: "👀" }).count()) === 1,
    "refused reaction rolls back cleanly while preserving existing reactions on the message",
  );

  await context.close();
  return claims;
}

/**
 * Interactive Chromium proofs for Slice 3 Part 12 (Workspace Files):
 * - Honest loading/empty/failure states, uploader resolution, version badge, untrusted-bytes warning.
 * - Strict raster-only inline preview (PNG opens lightbox; SVG and PDF never offer Preview).
 * - Safe signed-URL download through `loadAttachmentBlob`.
 * - Filter & Clear filter, calm inline Remove confirmation (Keep/Escape focus return + confirm),
 *   file upload (valid file added, disallowed extension refused), and hostile filename text escaping.
 */
async function proveFiles(browser, viewport, route) {
  const claims = [];
  const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
  const settle = (page, ms = 160) => page.waitForTimeout(ms);
  const context = await browser.newContext({
    viewport: { width: viewport.width, height: viewport.height },
    colorScheme: "dark",
    reducedMotion: "reduce",
  });
  const page = await context.newPage();
  await page.clock.setFixedTime(new Date(SEED_NOW));
  await page.route("**/*", route);
  await page.goto(`${ORIGIN}/capture.html?state=files`);
  await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });
  await page.locator('[data-slot="file-row"]').first().waitFor();

  // 1. Seeded files render newest first with resolved uploaders, version badges, and FILE_CONTENT_WARNING.
  const rows = page.locator('[data-slot="file-row"]');
  expect((await rows.count()) === 5, "all five seeded workspace files render");
  const firstText = await rows.first().innerText();
  expect(
    firstText.includes("billing-lock-graph.png") && firstText.includes("v2") && firstText.includes("Builder"),
    "newest file sorts first with version badge and resolved agent uploader name",
  );
  const pdfRow = rows.filter({ hasText: "december-launch-plan.pdf" });
  expect(
    (await pdfRow.innerText()).includes("Maya Okafor") && (await pdfRow.locator('[data-slot="file-version"]').count()) === 0,
    "v1 files omit redundant version badge and resolve human uploader displayName",
  );
  const warningText = await page.locator('[data-slot="files-warning"]').innerText();
  expect(warningText.includes("untrusted input"), "untrusted file content warning is shown whenever files are listed");

  // 2. Strict inline raster preview gate: PNG has Preview; SVG and PDF must NOT have Preview.
  expect(
    (await page.getByRole("button", { name: "Preview billing-lock-graph.png", exact: true }).count()) === 1,
    "PNG image within cap offers inline Preview button",
  );
  expect(
    (await page.getByRole("button", { name: "Preview architecture-diagram.svg", exact: true }).count()) === 0,
    "SVG file never offers inline Preview button",
  );
  expect(
    (await page.getByRole("button", { name: "Preview december-launch-plan.pdf", exact: true }).count()) === 0,
    "PDF file never offers inline Preview button",
  );

  // 3. Preview opens ImageLightbox with rendered PNG blob and closes on Escape.
  await page.getByRole("button", { name: "Preview billing-lock-graph.png", exact: true }).click();
  const lightboxImg = page.locator('[data-lightbox] [data-slot="lightbox-img"]');
  await lightboxImg.waitFor();
  await settle(page, 120);
  const imgNaturalWidth = await lightboxImg.evaluate((el) => el.naturalWidth);
  expect(imgNaturalWidth > 0, `ImageLightbox loads real PNG blob (naturalWidth=${imgNaturalWidth})`);
  await page.keyboard.press("Escape");
  await lightboxImg.waitFor({ state: "hidden" });

  // 4. Download routes through loadAttachmentBlob with fileId and currentVersion.
  await page.getByRole("button", { name: "Download december-launch-plan.pdf", exact: true }).click();
  await settle(page);
  const downloads = await page.evaluate(() => window.__captureFileDownloads ?? []);
  expect(
    downloads.some((d) => d.fileId === "f2222222-2222-4222-8222-222222222222" && d.versionN === 1),
    "Download button mints signed download via loadAttachmentBlob with fileId and versionN",
  );

  // 5. Filter narrows rows and Clear filter restores all 5.
  const filter = page.getByRole("searchbox", { name: "Filter files" });
  await filter.fill("svg");
  expect((await rows.count()) === 1, "filter matches by extension/MIME cleanly");
  expect((await page.locator('[data-slot="files-count"]').innerText()) === "1 of 5", "filtered count shows 1 of 5");
  await filter.fill("no-file-matches-this");
  await page.locator('[data-slot="files-no-matches"]').waitFor();
  await page.getByRole("button", { name: "Clear filter" }).click();
  expect((await rows.count()) === 5, "Clear filter restores full workspace file list");

  // 6. Calm inline Remove confirmation: Keep focus, Escape cancels & restores focus, confirm removes.
  const removeSvg = page.getByRole("button", { name: "Remove architecture-diagram.svg", exact: true });
  await removeSvg.click();
  await page.locator('[data-slot="file-confirm"]').waitFor();
  const keepFocused = await page.evaluate(() => document.activeElement?.textContent?.trim() === "Keep");
  expect(keepFocused, "opening Remove confirmation moves focus to Keep");
  await page.keyboard.press("Escape");
  await page.locator('[data-slot="file-confirm"]').waitFor({ state: "hidden" });
  await settle(page, 80);
  const returnedToRemove = await removeSvg.evaluate((el) => el === document.activeElement);
  expect(returnedToRemove, "Escape cancels removal without tombstoning and restores focus to Remove");
  expect((await page.evaluate(() => (window.__captureFileRemovals ?? []).length)) === 0, "cancelling removal sends no file_tombstone");

  await removeSvg.click();
  await page.locator('[data-file-confirm-remove]').click();
  await settle(page);
  expect((await rows.count()) === 4, "confirming Remove deletes the file from the list");
  expect(
    (await page.evaluate(() => window.__captureFileRemovals ?? [])).includes("f4444444-4444-4444-8444-444444444444"),
    "confirming Remove sends file_tombstone for the targeted fileId",
  );

  // 7. Upload: valid file is added; disallowed extension shows refusal alert and is not added.
  const fileInput = page.locator('input[type="file"]');
  await fileInput.setInputFiles({
    name: "release-notes.md",
    mimeType: "text/markdown",
    buffer: Buffer.from("# December release\n"),
  });
  await settle(page, 200);
  expect((await rows.filter({ hasText: "release-notes.md" }).count()) === 1, "uploading an allowed file adds it to the list");
  await fileInput.setInputFiles({
    name: "payload.exe",
    mimeType: "application/octet-stream",
    buffer: Buffer.from("MZ"),
  });
  await settle(page, 120);
  const alertText = await page.locator('[data-slot="files-feedback"][data-kind="error"]').innerText();
  expect(
    alertText.includes("does not use a file type") && (await rows.filter({ hasText: "payload.exe" }).count()) === 0,
    "disallowed file type is refused locally with clear alert copy",
  );

  // 8. Refresh button triggers refreshFiles cleanly.
  await page.locator('[data-files-refresh]').click();
  await settle(page);
  expect((await page.evaluate(() => window.__captureFileRefreshes ?? 0)) >= 1, "Refresh button triggers refreshFiles");

  // 9. Honest loading state: before listsLoaded, never claims "No files shared yet" or failure.
  const loadingPage = await context.newPage();
  await loadingPage.clock.setFixedTime(new Date(SEED_NOW));
  await loadingPage.route("**/*", route);
  await loadingPage.goto(`${ORIGIN}/capture.html?state=files-loading`);
  await loadingPage.waitForSelector("html[data-capture-ready]", { timeout: 15000 });
  const loadingBody = await loadingPage.locator('[data-slot="stage-body"]').innerText();
  expect(
    !loadingBody.includes("No files shared yet") && !loadingBody.includes("Files did not load"),
    "before listsLoaded, Files page never falsely claims empty or failed",
  );
  await loadingPage.close();

  // 10. Hostile filename renders strictly as DOM text, never HTML markup.
  const hostilePage = await context.newPage();
  await hostilePage.clock.setFixedTime(new Date(SEED_NOW));
  await hostilePage.route("**/*", route);
  await hostilePage.goto(`${ORIGIN}/capture.html?state=files-hostile`);
  await hostilePage.waitForSelector("html[data-capture-ready]", { timeout: 15000 });
  await hostilePage.locator('[data-slot="file-row"]').first().waitFor();
  const hostileMarkup = await hostilePage.locator('[data-hostile="true"]').count();
  const hostileText = await hostilePage.locator('[data-slot="file-row"]').first().innerText();
  expect(
    hostileMarkup === 0 && hostileText.includes('<em data-hostile="true">owned</em>.md'),
    "hostile HTML in filename renders strictly as text with zero injected elements",
  );
  await hostilePage.close();

  await context.close();
  return claims;
}

/**
 * Interactive Chromium proofs for Slice 3 Part 13 (Command Palette + Settings):
 * - Kit Dialog palette opens via Ctrl+K, renders grouped results, supports Arrow/Home/End/Enter/Escape,
 *   searches across channels/DMs/workspaces/agents/files/to-dos/sections, and switches workspace/section.
 * - Settings renders hairline account rows with Active badge, Switch, Add account triggers,
 *   Open Source Notices, and calm inline confirmation on Sign out / Sign out all (Keep focus + Escape restore).
 */
async function provePaletteAndSettings(browser, viewport, route) {
  const claims = [];
  const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
  const settle = (page, ms = 140) => page.waitForTimeout(ms);
  const context = await browser.newContext({
    viewport: { width: viewport.width, height: viewport.height },
    colorScheme: "dark",
    reducedMotion: "reduce",
  });

  // --- Command Palette ---
  const page = await context.newPage();
  await page.clock.setFixedTime(new Date(SEED_NOW));
  await page.route("**/*", route);
  await page.goto(`${ORIGIN}/capture.html?state=workspace`);
  await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });

  await page.keyboard.press("Control+k");
  const dialog = page.locator('[aria-label="Command palette"]');
  await dialog.waitFor();
  const input = dialog.locator('[data-slot="palette-input"]');
  const inputFocused = await input.evaluate((el) => el === document.activeElement);
  expect(inputFocused, "opening Command palette focuses the search combobox");

  const defaultGroups = await dialog.locator('[data-slot="palette-group-label"]').allInnerTexts();
  expect(
    defaultGroups.join(",") === "Channels,Direct messages,Workspaces,Sections",
    `default palette groups are Channels, Direct messages, Workspaces, Sections (got ${defaultGroups.join(",")})`,
  );

  const firstActiveId = await input.getAttribute("aria-activedescendant");
  await page.keyboard.press("ArrowDown");
  const secondActiveId = await input.getAttribute("aria-activedescendant");
  await page.keyboard.press("End");
  const lastActiveId = await input.getAttribute("aria-activedescendant");
  await page.keyboard.press("Home");
  const homeActiveId = await input.getAttribute("aria-activedescendant");
  expect(
    Boolean(firstActiveId) && firstActiveId !== secondActiveId && secondActiveId !== lastActiveId && homeActiveId === firstActiveId,
    "ArrowDown, End, and Home update aria-activedescendant across palette options",
  );

  // Cross-group search hits channel, file, and approval to-do.
  await input.fill("billing");
  const billingGroups = await dialog.locator('[data-slot="palette-group-label"]').allInnerTexts();
  expect(
    billingGroups.includes("Channels") && billingGroups.includes("Files") && billingGroups.includes("To-dos"),
    `searching 'billing' matches across Channels, Files, and To-dos (got ${billingGroups.join(",")})`,
  );

  // Empty result notice.
  await input.fill("zzzz-no-such-match");
  await dialog.locator('[data-slot="palette-empty"]').waitFor();
  expect((await dialog.locator('[data-slot="palette-item"]').count()) === 0, "unmatched query shows empty notice with zero items");

  // Selecting a file jumps cleanly to the Files section and closes the palette.
  await input.fill("billing-lock-graph");
  await settle(page, 60);
  await page.keyboard.press("Enter");
  await dialog.waitFor({ state: "hidden" });
  await page.locator('[data-slot="file-row"]').first().waitFor();
  expect((await page.locator("[data-stage-title]").innerText()).trim() === "Files", "selecting a file result jumps to Files");

  // Reopening starts with a cleared query; selecting another workspace switches active workspace.
  await page.keyboard.press("Control+k");
  await dialog.waitFor();
  expect((await input.inputValue()) === "", "reopening Command palette resets prior search query");
  await input.fill("Harbor Labs");
  await settle(page, 60);
  await page.keyboard.press("Enter");
  await dialog.waitFor({ state: "hidden" });
  expect(
    (await page.locator('[data-slot="nav-column"] h1').innerText()).trim() === "Harbor Labs",
    "selecting a workspace in Command palette switches the active workspace",
  );
  await page.close();

  // --- Settings ---
  const settingsPage = await context.newPage();
  await settingsPage.clock.setFixedTime(new Date(SEED_NOW));
  await settingsPage.route("**/*", route);
  await settingsPage.goto(`${ORIGIN}/capture.html?state=settings`);
  await settingsPage.waitForSelector("html[data-capture-ready]", { timeout: 15000 });

  const accountRows = settingsPage.locator('[data-slot="account-row"]');
  expect((await accountRows.count()) === 2, "Settings renders both signed-in accounts");
  expect(
    (await accountRows.first().locator('[data-slot="account-active"]').innerText()).trim() === "Active",
    "active account carries the Active badge",
  );

  // Sign out all opens calm inline confirmation focused on Keep; Escape cancels and restores focus.
  const signOutAllBtn = settingsPage.locator("[data-settings-signout-all]");
  await signOutAllBtn.click();
  await settingsPage.locator('[data-slot="settings-confirm"]').waitFor();
  const keepFocused = await settingsPage.evaluate(() => document.activeElement?.textContent?.trim() === "Keep");
  expect(keepFocused, "opening Sign out all confirmation moves focus to Keep");
  await settingsPage.keyboard.press("Escape");
  await settingsPage.locator('[data-slot="settings-confirm"]').waitFor({ state: "hidden" });
  await settle(settingsPage, 80);
  const restoredSignOutAll = await signOutAllBtn.evaluate((el) => el === document.activeElement);
  expect(restoredSignOutAll, "Escape cancels Sign out all without signing out and restores focus");
  expect((await accountRows.count()) === 2, "cancelling Sign out all keeps both accounts signed in");

  // Switching account makes the secondary account active.
  await settingsPage.locator("[data-account-switch]").first().click();
  await settle(settingsPage);
  const activeRowText = await settingsPage.locator('[data-slot="account-row"]').filter({ has: settingsPage.locator('[data-slot="account-active"]') }).innerText();
  expect(activeRowText.includes("Harbor Labs"), "clicking Switch activates the selected account");

  // Signing out one account uses inline confirmation, keeps the other account, and hides Sign out all.
  const signOutMaya = settingsPage.getByRole("button", { name: "Sign out Maya Okafor", exact: true });
  await signOutMaya.click();
  await settingsPage.locator("[data-account-confirm-signout]").click();
  await settle(settingsPage);
  expect((await accountRows.count()) === 1, "confirming per-account Sign out removes only that account");
  expect((await settingsPage.locator("[data-settings-signout-all]").count()) === 0, "Sign out all is hidden when only one account remains");

  // Add account triggers record providers cleanly.
  await settingsPage.getByRole("button", { name: "Add GitHub account" }).click();
  await settingsPage.getByRole("button", { name: "Add Google account" }).click();
  const providers = await settingsPage.evaluate(() => window.__captureAddAccountProviders ?? []);
  expect(providers.join(",") === "github,google", `Add account buttons invoke OAuth for github and google (got ${providers.join(",")})`);

  // Open Source Notices remain present and accurate.
  const noticeText = await settingsPage.locator('[data-slot="settings-notice-card"]').innerText();
  expect(noticeText.includes("independent product") && noticeText.includes("MIT"), "Open Source Notices render attribution and license cleanly");

  await settingsPage.close();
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
      // The capture origin is not a secure context, so the browser offers no clipboard here.
      // These states get a stand-in that takes the text after 300ms of the page's clock, so a
      // claim can tell "Copied" said before the clipboard took it from "Copied" said after.
      if (spec.clipboard) {
        await page.addInitScript(() => {
          let held = "";
          Object.defineProperty(navigator, "clipboard", {
            configurable: true,
            value: { writeText: (text) => new Promise((resolve) => setTimeout(() => { held = String(text); resolve(); }, 300)), readText: async () => held },
          });
        });
      }
      if (spec.fakeTimers || spec.clock) await page.clock.install({ time: new Date(SEED_NOW) });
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
      if (spec.fakeTimers || spec.clock) await page.clock.runFor(1000);
      await page.waitForSelector("html[data-capture-ready]", { timeout: 15000 });
      if (spec.prepare) await spec.prepare(page, viewport);
      await page.waitForTimeout(250);

      const file = join(args.out, `${stateName}-${viewportName}.png`);
      await page.screenshot({ path: file, fullPage: Boolean(spec.fullPage) });
      for (const v of await page.evaluate(() => window.__cspViolations)) problems.push(`CSP violation: ${v}`);
      const leaks = args.audit ? await page.evaluate(auditPage, { ...allow, touch: viewport.hasTouch }) : [];
      if (stateName === "new-agent-installing") {
        await page.evaluate(() => window.__captureNewAgent.finishInstall());
        await page.getByRole("radio", { name: "Codex", checked: true }).waitFor();
      }
      if (stateName === "new-agent-not-ready-error") {
        const lists = await page.evaluate(() => window.__captureNewAgent.lists);
        assert.deepEqual(lists[1], { ...lists[0], instanceId: "codex" });
        await page.getByRole("button", { name: "Sign in", exact: true }).nth(1).click();
        await page.getByRole("button", { name: "Open browser" }).click();
        await page.getByRole("radio", { name: "Claude Code", checked: true }).waitFor();
        await page.getByRole("button", { name: "Create agent" }).click();
        const launches = await page.evaluate(() => window.__captureNewAgent.launches);
        assert.deepEqual(launches.map((call) => call.provider), ["codex", "claudeAgent"]);
        assert.ok(launches.every((call) => call.operationId && !("model" in call) && call.effort === "medium"));
        assert.notEqual(launches[0].operationId, launches[1].operationId);
      }
      if (stateName === "new-agent-signing-in" || stateName === "new-agent-api-key") {
        if (stateName === "new-agent-api-key") {
          await page.getByLabel("API key").fill("capture-only");
          await page.getByRole("button", { name: "Save", exact: true }).click();
        } else {
          await page.getByRole("button", { name: "Open browser" }).click();
        }
        await page.getByRole("radio", { name: "Claude Code", checked: true }).waitFor();
        assert.equal(await page.evaluate(() => window.__captureNewAgent.lists[1]?.refresh), true);
        if (!await page.getByRole("button", { name: "Create agent" }).isEnabled()) {
          problems.push("New agent: sign-in did not enable creation");
        }
      }
      if (stateName === "workspace" && viewportName === "desktop") {
        const claims = [
          ...(await proveChat(page)),
          ...(await proveFailedSend(browser, viewport, serveBuild(problems))),
          ...(await proveErgonomics(browser, viewport, serveBuild(problems))),
          ...(await proveReactions(browser, viewport, serveBuild(problems))),
        ];
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    chat behaviour: ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`chat behaviour: ${claim}`);
        writeFileSync(join(args.out, "chat-behaviour.json"), `${JSON.stringify(claims, null, 2)}\n`);
      }
      if (stateName === "files" && viewportName === "desktop") {
        const claims = await proveFiles(browser, viewport, serveBuild(problems));
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    files behaviour: ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`files behaviour: ${claim}`);
      }
      if (stateName === "settings" && viewportName === "desktop") {
        const claims = await provePaletteAndSettings(browser, viewport, serveBuild(problems));
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    palette & settings behaviour: ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`palette & settings behaviour: ${claim}`);
      }
      if (spec.fakeTimers) {
        // Thirty-one seconds of the timer have run. People and agents are read again everywhere
        // (a newcomer can be mentioned); what the agents are doing only on the page that shows it.
        const seen = await page.evaluate(() => ({ people: window.__capturePeopleReads ?? 0, overview: window.__captureOverviewReads ?? 0, retries: window.__captureRetries ?? [] }));
        const count = (await page.locator("[data-nav-row]", { hasText: "Agents" }).first().innerText()).replace(/\s+/g, " ").trim();
        if (seen.people < 1) problems.push(`timer: people and agents were not read again (${JSON.stringify(seen)})`);
        // The retry of failed lists runs after an await, so it never asks for the overview, on any page.
        if (!seen.retries.length || !seen.retries.every((except) => except.includes("overview"))) problems.push(`timer: a retry of failed lists did not leave the overview alone (${JSON.stringify(seen.retries)})`);
        if (stateName === "tick-brain") {
          if (seen.overview !== 0) problems.push(`timer: what agents are doing was read ${seen.overview} time(s) on Brain`);
          if (/\d/.test(count)) problems.push(`timer: the navigation shows a working count on Brain ("${count}")`);
        } else if (stateName === "tick-channels") {
          if (seen.overview < 2) problems.push(`timer: on Channels what agents are doing was read ${seen.overview} time(s); expected on open and on the timer`);
          if (!/\b1\b/.test(count)) problems.push(`timer: the navigation does not show the working count on Channels ("${count}")`);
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
      if (stateName === "status-freshness" && viewportName === "desktop") {
        const claims = [];
        const expect = (ok, claim) => claims.push({ ok: Boolean(ok), claim });
        const navWorking = async () => (await page.locator("[data-nav-row]", { hasText: "Agents" }).first().innerText()).replace(/\s+/g, " ").trim();
        const builderInline = page.locator('[data-slot="agent-status-inline"][data-status="working"]');

        // 1. Fresh load: Builder shows Working inline + Doing title in tooltip + nav working count.
        const initialAria = await builderInline.first().getAttribute("aria-label");
        expect((await builderInline.count()) >= 1 && initialAria?.includes("Batch the invoice backfill and rerun the dry run"), "initial fresh overview shows Builder Working with its visible Doing title");
        expect(/\b1\b/.test(await navWorking()), "initial fresh overview shows working count in nav");

        // 2. Visibility return after > 90s while refreshOverview is still held pending:
        // stale Working and cached Doing title MUST disappear synchronously on visibility return.
        await page.evaluate(() => {
          window.__captureOverviewScript = { mode: "hold" };
        });
        await page.clock.setFixedTime(new Date(Date.parse(SEED_NOW) + 120_000));
        await page.evaluate(() => {
          document.dispatchEvent(new Event("visibilitychange"));
        });
        await page.waitForTimeout(150);
        expect((await builderInline.count()) === 0, "visibility return past bounded age clears Working inline badge before refresh resolves");
        expect((await page.locator('[data-slot="avatar-status"]').count()) === 0, "and clears avatar corner presence marks before refresh resolves");
        expect(!/\d/.test(await navWorking()), "and clears the sidebar working count before refresh resolves");

        // 3. Held refresh fails: overview stays invalidated, zero badges or cached Doing titles.
        await page.evaluate(() => {
          window.__captureOverviewScript?.resolveHeld?.("fail");
        });
        await page.waitForTimeout(150);
        expect((await builderInline.count()) === 0 && (await page.locator('[data-slot="avatar-status"]').count()) === 0, "failed refresh keeps overview invalidated with zero stale indicators");

        // 4. Recovery after Lists & docs access loss (doing.title: null): recovers Working WITHOUT prior cached Doing title.
        await page.evaluate(async () => {
          window.__captureOverviewScript = { mode: "refresh-no-title" };
          await window.__captureRefreshOverview?.();
        });
        await page.waitForTimeout(150);
        const recoveredAria = await builderInline.first().getAttribute("aria-label");
        expect((await builderInline.count()) >= 1 && recoveredAria?.startsWith("Working") && !recoveredAria.includes("Batch the invoice backfill"), `recovery restores Working without leaking prior Doing title (${recoveredAria})`);
        expect(/\b1\b/.test(await navWorking()), "and restores the sidebar working count on fresh recovery");

        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    status freshness: ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`status freshness: ${claim}`);
      }
      const agentsStep = { agents: "list", "agents-member": "member", "agents-partial": "partial", "agents-status-failed": "status-failed", "agents-rename-lost": "lost", "agents-people-failed": "people-failed", "agents-loading": "loading", "agents-aging": "aging" }[stateName];
      if (agentsStep && viewportName === "desktop") {
        const claims = await proveAgents(page, agentsStep);
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    agents (${agentsStep}): ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`agents: ${claim}`);
      }
      const listsStep = { "todos-refused": "refused-page", "todos-closed": "closed", "todos-closed-member": "closed-member", "todos-closed-role-unknown": "closed-role-unknown", "todos-closed-archived": "closed-archived", "lists-access-confirm": "confirm", "lists-access-refused": "refused", "lists-access-lost": "lost", "lists-access-lost-not": "lost-not", "lists-access-lost-refused": "lost-refused", "lists-access-slow": "slow", "lists-access-switch": "switch", "lists-access-turn-on": "turn-on", "lists-access-turn-on-refused": "turn-on-refused" }[stateName];
      if (listsStep && viewportName === "desktop") {
        const claims = await proveLists(page, listsStep);
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    lists & docs access (${listsStep}): ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`lists & docs access: ${claim}`);
      }
      const waitingStep = { waiting: "queue", "waiting-detail": "detail", "waiting-empty": "empty", "waiting-questions-refused": "questions-refused" }[stateName];
      if (waitingStep && viewportName === "desktop") {
        const claims = await proveWaiting(page, waitingStep);
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    waiting (${waitingStep}): ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`waiting: ${claim}`);
      }
      const removalStep = { "agents-remove-workspace": "workspace", "agents-remove-local": "local", "agents-remove-permanent": "permanent", "agents-remove-asking": "asking", "agents-remove-check-failed": "check-failed", "agents-remove-none": "none", "agents-remove-refused": "refused", "agents-remove-lost": "lost", "agents-remove-lost-missing": "lost-missing", "agents-remove-lost-still": "lost-still", "agents-remove-already": "already", "agents-remove-lost-permanent": "lost-permanent", "agents-remove-last": "last", "agents-remove-unpressed": "unpressed", "agents-remove-only": "only", "agents-remove-lost-refused": "lost-refused", "agents-remove-lost-refused-missing": "lost-refused-missing", "agents-remove-lost-refused-still": "lost-refused-still", "agents-remove-lost-refused-permanent": "lost-refused-permanent", "agents-remove-slow": "slow", "agents-remove-late": "late", "agents-remove-switch": "switch" }[stateName];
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
      if (stateName === "workspace" && viewportName === "desktop") {
        // Unified Agent Status Indicator carried through to channel chat avatars & names.
        const builderRow = page.locator('[data-slot="timeline-rows"] [data-slot="message"]').filter({ hasText: "Dry run finished" }).first();
        const reviewerRow = page.locator('[data-slot="timeline-rows"] [data-slot="message"]').filter({ hasText: "Reviewed the batched version" }).first();
        const humanRow = page.locator('[data-slot="timeline-rows"] [data-slot="message"]').filter({ hasText: "Launch checklist" }).first();
        if ((await builderRow.locator('[data-slot="presence"][data-status="working"][data-shape="dot"][data-pulse]').count()) !== 1) {
          problems.push("channel status: Builder avatar is missing the live working dot in channel chat");
        }
        if ((await builderRow.locator('[data-slot="agent-status-inline"][data-tone="working"]', { hasText: "Working" }).count()) !== 1) {
          problems.push("channel status: Builder name is missing the inline Working indicator in channel chat");
        }
        if ((await builderRow.locator('[data-slot="status-pill"]', { hasText: "Working" }).count()) !== 0) {
          problems.push("channel status: duplicate Working pill rendered beside live Working indicator");
        }
        if ((await reviewerRow.locator('[data-slot="presence"][data-status="needs-you"][data-shape="diamond"]').count()) !== 1) {
          problems.push("channel status: Reviewer avatar is missing the waiting diamond in channel chat");
        }
        if ((await reviewerRow.locator('[data-slot="agent-status-inline"][data-tone="needs-you"]', { hasText: "Waiting" }).count()) !== 1) {
          problems.push("channel status: Reviewer name is missing the inline Waiting indicator in channel chat");
        }
        if ((await humanRow.locator('[data-slot="presence"], [data-slot="agent-status-inline"]').count()) !== 0) {
          problems.push("channel status: human message row should not render agent status indicators");
        }
        const dmBuilder = page.locator('[data-slot="nav-column"] [data-nav-row]').filter({ hasText: "Builder" }).first();
        if ((await dmBuilder.locator('[data-slot="avatar"][data-shape="tile"] [data-slot="presence"][data-status="working"]').count()) !== 1) {
          problems.push("channel status: 1:1 agent DM in sidebar is missing tile avatar with live working indicator");
        }
      }
      if (stateName === "thread" && viewportName === "desktop") {
        const panel = page.locator('[data-slot="thread-panel"]');
        if ((await panel.locator('[data-slot="presence"][data-status="working"][data-shape="dot"]').count()) < 2) {
          problems.push("channel status: thread root and agent reply should carry live working status on avatars");
        }
        if ((await panel.locator('[data-slot="agent-status-inline"][data-tone="working"]', { hasText: "Working" }).count()) < 2) {
          problems.push("channel status: thread root and agent reply should carry inline Working status beside agent name");
        }
      }
      if (stateName === "agent-dm" && viewportName === "desktop") {
        const header = page.locator('[data-slot="stage-header"]');
        if ((await header.locator('[data-slot="avatar"][data-shape="tile"] [data-slot="presence"][data-status="working"]').count()) !== 1) {
          problems.push("channel status: Agent DM header is missing tile avatar with live working status");
        }
        if ((await header.locator('[data-slot="agent-status-inline"][data-tone="working"]', { hasText: "Working" }).count()) !== 1) {
          problems.push("channel status: Agent DM header is missing inline Working status beside title");
        }
      }
      if (stateName === "mention-menu" && viewportName === "desktop") {
        const menu = page.getByRole("listbox", { name: "People and agents" });
        const builderOpt = menu.getByRole("option").filter({ hasText: "Builder" });
        const opsOpt = menu.getByRole("option").filter({ hasText: "Ops" });
        if ((await builderOpt.locator('[data-slot="mention-status"][data-tone="working"]', { hasText: "Working" }).count()) !== 1) {
          problems.push("channel status: mention menu should show Working status for Builder");
        }
        if ((await opsOpt.locator('[data-slot="mention-status"][data-tone="needs-you"]', { hasText: "Offline" }).count()) !== 1) {
          problems.push("channel status: mention menu should show Offline status for Ops");
        }
      }
      if (stateName === "thread" && viewportName === "phone" && (await page.locator('[data-slot="thread-resize"]').isVisible())) {
        problems.push("thread resize: the drag edge shows on a phone, where the thread covers the stage");
      }
      if (stateName === "waiting-detail" && viewportName === "phone" && (await page.locator('[data-slot="waiting-detail-resize"]').isVisible())) {
        problems.push("waiting detail resize: the drag edge shows on a phone, where the detail covers the stage");
      }
      if (stateName === "waiting-detail" && viewportName === "desktop") {
        const claims = await proveWaitingDetailResize(page);
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    waiting detail resize: ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`waiting detail resize: ${claim}`);
      }
      if (stateName === "thread" && viewportName !== "laptop") {
        const claims = await proveThreadCover(page, viewportName === "phone");
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    thread and read report: ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`thread and read report: ${claim}`);
      }
      // After the read-report claims: this one reloads the page.
      if (stateName === "thread" && viewportName === "desktop") {
        const claims = await proveThreadResize(page);
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    thread resize: ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`thread resize: ${claim}`);
      }
      if (!stateName.startsWith("update-") && (await page.locator('[data-slot="update-notice"]').count()) !== 0) {
        problems.push("update notice: shown although the served build is the running one");
      }
      if (stateName === "update-available" && viewportName === "desktop") {
        const claims = await proveUpdate(page);
        // The proof's own failed probe (a 500 on purpose) makes the browser log a failed load.
        for (let i = problems.length - 1; i >= 0; i -= 1) {
          if (problems[i] === "console error: Failed to load resource: the server responded with a status of 500 (Internal Server Error)") problems.splice(i, 1);
        }
        const failed = claims.filter((c) => !c.ok).map((c) => c.claim);
        console.log(`    update notice: ${claims.length - failed.length} of ${claims.length} claims hold${failed.length ? `; FAILED: ${failed.join("; ")}` : ""}`);
        for (const claim of failed) problems.push(`update notice: ${claim}`);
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
