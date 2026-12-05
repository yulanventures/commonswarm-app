import assert from "node:assert/strict";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { extname, join, resolve, sep } from "node:path";
import { _electron } from "playwright-core";
import type { DesktopLocalHostStatusSnapshot } from "../../apps/web/src/agents/desktop-onboarding.ts";
import type { EngineTransport } from "../../../src/host/engine-adapter/client.ts";
import type { HostVcsRef } from "../../packages/session-client/src/index.ts";

/** Render production components in an isolated Electron window against the running engine. */
export async function captureLocalProjects(input: {
  refs(): Promise<readonly HostVcsRef[]>;
  executable: string; out: string; root: string; projectId: string; threadId: unknown;
  status: DesktopLocalHostStatusSnapshot; projectRoot: string;
  read: <T>(action: (transport: EngineTransport) => Promise<T>) => Promise<T>;
}) {
  const { root, out, status, projectId } = input;
  const entry = join(root, "capture.cjs");
  await writeFile(entry, `const { app, BrowserWindow } = require("electron");
    app.setPath("userData", ${JSON.stringify(join(root, "capture-user"))});
    let window;
    app.whenReady().then(() => { window = new BrowserWindow({ width: 1360, height: 1020, show: false,
      webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false } }); window.loadURL("about:blank"); });`);
  const app = await _electron.launch({ executablePath: input.executable, args: [entry], env: { PATH: process.env.PATH ?? "", HOME: root } });
  try {
    const page = await app.firstWindow({ timeout: 10_000 });
    page.setDefaultTimeout(10_000);
    page.on("pageerror", error => console.error("Project capture", error.message));
    const build = resolve(import.meta.dirname, "../../apps/web/dist-capture");
    await page.route("**/*", async route => {
      const url = new URL(route.request().url());
      const file = resolve(build, "." + url.pathname);
      if (url.origin !== "https://desktop.test" || !file.startsWith(build + sep)) return route.abort();
      const types: Record<string, string> = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2" };
      await route.fulfill({ body: await readFile(file), contentType: types[extname(file)] ?? "application/octet-stream" });
    });
    const launch = status.state === "running";
    const projects = launch ? await input.read(async transport => {
      const { readLocalEngineProjects } = await import("../../../src/host/engine-adapter/local-project.ts");
      return (await readLocalEngineProjects(transport)).filter(p => !p.archivedAt).map(p => ({
        title: p.workspaceRoot.split("/").at(-1), projectId: p.id, workspaceRoot: p.workspaceRoot, trackedFolders: [],
      }));
    }) : [];
    await page.exposeFunction("getRefs", async (cwd: string) => {
      assert.equal(cwd, input.projectRoot);
      return input.refs();
    });
    const device = { deviceId: status.deviceId, deviceGeneration: status.deviceGeneration, ownerUserId: status.ownerUserId,
      label: "This Mac", lastSeenAt: null, capabilities: { providers: ["codex", "antigravity"] } };
    const projection = launch && await input.read(transport => transport.call<{
      thread: { modelSelection: { instanceId: string; model: string }; runtimeMode: string }
    }>("orchestration.getThreadProjection", { threadId: input.threadId }));
    const selection = projection ? { provider: projection.thread.modelSelection.instanceId,
      model: projection.thread.modelSelection.model, runtimeMode: projection.thread.runtimeMode } : null;
    const state = { device, projects, hostOnline: launch, threads: [], modelSelection: selection };
    await page.addInitScript({ content: `window.localProjectsCapture = { ...${JSON.stringify({ device, state, status, projectId, launch })},
      store: { subscribe: () => () => {}, getSnapshot: () => window.localProjectsCapture.state, getRelayClient: () => ({getState: () => "connected"}), getSelectionGeneration: () => 1, listVcsRefs: cwd => window.getRefs(cwd) } };` });
    await page.goto("https://desktop.test/capture.html?state=local-projects-live&shell=desktop");
    await mkdir(out, { recursive: true });
    if (launch) {
      await page.getByRole("button", { name: "Projects", exact: true }).click();
      await page.getByRole("button", { name: "Close Field Notes" }).waitFor();
      await page.evaluate(async () => { await document.fonts.ready; });
      await page.screenshot({ path: join(out, "local-projects.png"), animations: "disabled" });
      await page.getByRole("button", { name: "New agent", exact: true }).click();
      await page.getByLabel("Agent name").fill("Release review");
      await page.getByLabel("Checkout").selectOption("worktree");
      await page.getByLabel("Branch name").fill("review/release");
      await page.getByRole("combobox", { name: "Base ref" }).selectOption("release");
      await page.getByLabel("Fetch and start from origin").uncheck();
    } else {
      await page.getByText("The local host is stopped.").waitFor();
      await page.getByRole("button", { name: "Connect this Mac" }).waitFor();
    }
    await page.evaluate(async () => { await document.fonts.ready; });
    await page.screenshot({ path: join(out, launch ? "worktree-launch.png" : "stopped-host.png"), animations: "disabled" });
  } finally { await app.close(); }
}
