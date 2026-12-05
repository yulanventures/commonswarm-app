import assert from "node:assert/strict";
import { readFile, mkdir } from "node:fs/promises";
import { dirname, extname, resolve, sep } from "node:path";
import { chromium } from "playwright-core";
import type { AgentThreadStore } from "../../packages/session-client/src/index.ts";

export async function captureBoundComposer(store: AgentThreadStore, path: string, prepareRichTurn: () => void, file: string) {
  const build = resolve(import.meta.dirname, "../../apps/web/dist-capture");
  const browser = await chromium.launch();
  let unsubscribe = () => {};
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 920 }, colorScheme: "dark" });
    const errors: string[] = [];
    const externalOrigins = new Set<string>();
    page.on("pageerror", error => errors.push(error.message));
    await page.route("**/*", async route => {
      const url = new URL(route.request().url());
      const file = resolve(build, "." + url.pathname);
      if (url.origin !== "https://desktop.test") { externalOrigins.add(url.origin); return route.abort(); }
      if (!file.startsWith(build + sep)) return route.abort();
      const types: Record<string, string> = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2" };
      try { await route.fulfill({ body: await readFile(file), contentType: types[extname(file)] }); }
      catch { await route.fulfill({ status: 404, body: "" }); }
    });
    assert.equal(store.getSnapshot().nativeThreadSessionAvailable, true);
    await page.exposeFunction("threadRequest", (method: string, input: Record<string, unknown>) => store.nativeThreadRequest(method, input));
    await page.addInitScript({ content: `
      let snapshot = ${JSON.stringify(store.getSnapshot())};
      const listeners = new Set();
      window.threadCaptureStore = {
        getSnapshot: () => snapshot,
        subscribe(listener) { listeners.add(listener); return () => listeners.delete(listener); },
        isBoundThreadCurrent(binding) { return binding === snapshot.binding && snapshot.mode === "live_owner"; },
        nativeThreadRequest: window.threadRequest
      };
      window.receiveThread = next => {
        if (next.binding?.bindingId === snapshot.binding?.bindingId && next.binding?.bindingEpoch === snapshot.binding?.bindingEpoch)
          next.binding = snapshot.binding;
        snapshot = next;
        for (const listener of listeners) listener();
      };
    ` });
    await page.goto("https://desktop.test/capture.html?state=agent-thread-live");
    unsubscribe = store.subscribe(() => {
      void page.evaluate(state => (window as any).receiveThread(state), store.getSnapshot()).catch(() => {});
    });
    const field = page.getByTestId("composer-editor");
    const marker = "Hi from the desktop composer";
    await field.fill(marker);
    await page.getByRole("button", { name: "Submit message", exact: true }).click();
    await page.getByText(marker, { exact: true }).first().waitFor();
    await page.waitForFunction(() => document.querySelector('[data-testid="composer-editor"]')?.textContent === "");
    await page.getByRole("button", { name: "Stop generation" }).waitFor();
    await field.fill("A queued question");
    await page.getByRole("button", { name: "Queue message", exact: true }).click();
    const queue = page.locator('[data-slot="agent-queue-row"]').filter({ hasText: "A queued question" });
    await queue.getByRole("button", { name: "Edit" }).click();
    await page.getByRole("textbox", { name: "Edit queued turn" }).fill("An edited question");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    const edited = page.locator('[data-slot="agent-queue-row"]').filter({ hasText: "An edited question" });
    await edited.getByRole("button", { name: "Cancel", exact: true }).click();
    await edited.waitFor({ state: "detached" });
    await field.fill("Steering from the editor");
    await field.press("Control+Enter");
    await page.waitForFunction(() => document.querySelector('[data-testid="composer-editor"]')?.textContent === "");
    await page.getByRole("button", { name: "Stop generation" }).click();
    await page.getByRole("button", { name: "Submit message", exact: true }).waitFor();
    const permissions = page.getByRole("button", { name: /Permissions:/ });
    await permissions.click();
    await page.getByRole("menuitemradio", { name: "Ask permission" }).click();
    await page.getByRole("menuitemradio", { name: "Ask permission" }).waitFor({ state: "hidden" });
    await page.getByRole("button", { name: "Permissions: approval-required" }).waitFor();
    await permissions.click();
    await page.getByRole("menuitemradio", { name: "Full access" }).click();
    await page.getByRole("button", { name: "Permissions: full-access" }).waitFor();
    const modelMenu = page.getByRole("button", { name: "Model and execution settings" });
    for (const provider of ["claudeAgent", "codex"]) {
      await modelMenu.click();
      await page.getByRole("menuitem", { name: /^Provider/ }).hover();
      await page.getByRole("menuitemradio", { name: provider, exact: true }).click();
      await page.waitForFunction(id => (window as any).threadCaptureStore.getSnapshot().modelSelection?.provider === id, provider);
    }
    await modelMenu.click();
    await page.getByRole("menuitem", { name: /^Model/ }).hover();
    const enabledModels = page.getByRole("menuitemradio");
    const choice = enabledModels.first();
    const model = (await choice.innerText()).trim();
    await choice.click();
    await page.waitForFunction(name => (window as any).threadCaptureStore.getSnapshot().modelSelection?.model === name, model);
    assert.equal(await page.getByRole("button", { name: "Attach image" }).isDisabled(), true,
      "a native bound thread must not offer legacy uploads");
    assert.ok(store.getSnapshot().items.some(item => item.text === marker));
    prepareRichTurn();
    await field.fill("Create " + file + " and verify the contents.");
    await page.getByRole("button", { name: "Submit message", exact: true }).click();
    await page.locator(".native-thread-timeline").getByText("Added the session notes and verified their contents.", { exact: true }).last().waitFor();
    const timeline = page.locator(".native-thread-timeline");
    await timeline.getByRole("button", { name: new RegExp("cat " + file.replace(".", "\\.")) }).last().click();
    await timeline.locator("pre").filter({ hasText: "Keep the thread and its changes together." }).last().waitFor();
    await page.getByRole("tab", { name: "Diffs", exact: true }).click();
    const changed = page.locator(".native-thread-changes");
    await changed.getByText("Keep the thread and its changes together.", { exact: false }).last().waitFor();
    await page.getByRole("button", { name: "Split view" }).click();
    await page.getByRole("button", { name: "Split view", pressed: true }).waitFor();
    await page.getByRole("button", { name: "Split view" }).click();
    await page.locator(".native-thread-timeline").getByText("Added the session notes and verified their contents.", { exact: true }).last().scrollIntoViewIfNeeded();
    await page.evaluate(() => document.fonts.ready.then(() => {}));
    await mkdir(dirname(path), { recursive: true });
    const lines = await changed.locator("[data-line]").evaluateAll(nodes => nodes
      .filter(n => n.textContent?.includes("Session notes") || n.textContent?.includes("Keep the thread"))
      .map(n => n.getBoundingClientRect().top));
    assert.ok(lines.length >= 2 && new Set(lines).size >= 2, "diff lines must occupy distinct rows under the desktop CSP");
    await page.screenshot({ path });
    await page.getByRole("tab", { name: "Details", exact: true }).click();
    await page.getByRole("heading", { name: "Checkpoints" }).waitFor();
    await page.screenshot({ path: path.replace(/\.png$/, "-details.png") });
    assert.deepEqual(errors, []);
    assert.deepEqual([...externalOrigins], []);
  } finally { unsubscribe(); await browser.close(); }
}
