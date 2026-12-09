import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { extname, join, resolve, sep } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { chromium, type Page } from "playwright-core";
import { VIEWPORT_COLLISION_AVOIDANCE } from "../apps/web/src/kit/overlay-config.ts";

const SHELL_ROOT = join(import.meta.dirname, "..");

interface BoxMetrics {
  readonly left: number;
  readonly top: number;
  readonly right: number;
  readonly bottom: number;
  readonly width: number;
  readonly height: number;
  readonly vw: number;
  readonly vh: number;
  readonly inBody: boolean;
}

async function readBoxMetrics(page: Page, selector: string): Promise<BoxMetrics> {
  return page.evaluate((sel) => {
    const el = document.querySelector(sel);
    if (!el) throw new Error(`Element not found: ${sel}`);
    const rect = el.getBoundingClientRect();
    return {
      left: rect.left,
      top: rect.top,
      right: rect.right,
      bottom: rect.bottom,
      width: rect.width,
      height: rect.height,
      vw: window.innerWidth,
      vh: window.innerHeight,
      inBody: el.parentElement !== null && document.body.contains(el),
    };
  }, selector);
}

function assertInsideViewport(label: string, box: BoxMetrics): void {
  const eps = 1;
  assert.ok(box.width > 0 && box.height > 0, `${label}: expected positive dimensions (${box.width}x${box.height})`);
  assert.ok(
    box.left >= -eps,
    `${label}: clipped on left (left=${box.left.toFixed(1)}, vw=${box.vw})`,
  );
  assert.ok(
    box.top >= -eps,
    `${label}: clipped on top (top=${box.top.toFixed(1)}, vh=${box.vh})`,
  );
  assert.ok(
    box.right <= box.vw + eps,
    `${label}: clipped on right (right=${box.right.toFixed(1)}, vw=${box.vw})`,
  );
  assert.ok(
    box.bottom <= box.vh + eps,
    `${label}: clipped on bottom (bottom=${box.bottom.toFixed(1)}, vh=${box.vh})`,
  );
}

test("kit overlay wrapper defaults use flip+shift viewport collision avoidance", () => {
  assert.deepEqual(VIEWPORT_COLLISION_AVOIDANCE, {
    side: "flip",
    align: "shift",
    fallbackAxisSide: "end",
  });
});

test("mounted Chromium verifies browser update notice, rail menus, and tall dialogs stay inside compact and resized viewports", async (t) => {
  const web = resolve(SHELL_ROOT, "apps/web");
  const outDir = mkdtempSync(join(tmpdir(), "cs-viewport-contain-"));
  t.after(() => rmSync(outDir, { recursive: true, force: true }));
  const fixture = `
    import "~/index.css";
    import "../styles/theme.css";
    import React, { useState } from "react";
    import { createRoot } from "react-dom/client";
    import {
      AlertDialog,
      AlertDialogClose,
      AlertDialogDescription,
      AlertDialogFooter,
      AlertDialogHeader,
      AlertDialogPopup,
      AlertDialogTitle,
      Button,
      CommandDialog,
      CommandDialogPopup,
      CommandPanel,
      Dialog,
      DialogFooter,
      DialogHeader,
      DialogPanel,
      DialogPopup,
      DialogTitle,
      Input,
      KitProvider,
      Popover,
      PopoverPopup,
      PopoverTrigger,
      TooltipProvider,
    } from ${JSON.stringify(join(SHELL_ROOT, "apps/web/src/kit/index.ts"))};
    import { WorkspaceRail } from ${JSON.stringify(join(SHELL_ROOT, "apps/web/src/shell/WorkspaceRail.tsx"))};
    import { BrowserUpdateNotice } from ${JSON.stringify(join(SHELL_ROOT, "apps/web/src/shell/BrowserUpdateNotice.tsx"))};

    const workspaces = Array.from({ length: 12 }, (_, idx) => ({
      workspaceId: \`ws-\${idx + 1}\`,
      name: \`Workspace \${idx + 1}\`,
      slug: \`workspace-\${idx + 1}\`,
      role: "owner",
      archivedAt: null,
      createdAt: "2026-01-01T00:00:00Z",
    }));

    const accounts = Array.from({ length: 14 }, (_, idx) => ({
      loginId: \`login-\${idx + 1}\`,
      userId: \`user-\${idx + 1}\`,
      label: \`Account \${idx + 1} (owner-\${idx + 1}@example.com)\`,
      email: \`owner-\${idx + 1}@example.com\`,
      addedAt: "2026-01-01T00:00:00Z",
      lastUsedAt: "2026-01-01T00:00:00Z",
    }));

    const actions = {
      selectWorkspace: () => {},
      selectSection: () => {},
      selectFeed: () => {},
      switchAccount: () => {},
      signOut: () => {},
      openPalette: () => {},
      createChannel: async () => {},
      openWorkspaceSettings: () => {},
      renameWorkspace: async () => {},
      archiveWorkspace: async () => {},
    };

    function Harness() {
      const [tallDialogOpen, setTallDialogOpen] = useState(false);
      const [tallAlertOpen, setTallAlertOpen] = useState(false);
      const [cmdOpen, setCmdOpen] = useState(false);
      return (
        <KitProvider>
            <TooltipProvider>
              <div
                data-testid="clipping-app-shell"
                style={{
                  display: "flex",
                  height: "100dvh",
                  width: "100vw",
                  overflow: "hidden",
                  transform: "translateZ(0)",
                }}
              >
                <div style={{ display: "flex", height: "100%", overflow: "hidden" }}>
                  <WorkspaceRail
                    workspaces={workspaces}
                    activeWorkspaceId="ws-1"
                    accounts={accounts}
                    activeAccount={accounts[0]}
                    actions={actions}
                  />
                </div>
                <main style={{ flex: 1, padding: 16, overflow: "hidden" }}>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                    <Button type="button" data-open-tall-dialog="" onClick={() => setTallDialogOpen(true)}>
                      Open tall dialog
                    </Button>
                    <Button type="button" data-open-tall-alert="" onClick={() => setTallAlertOpen(true)}>
                      Open tall alert
                    </Button>
                    <Button type="button" data-open-cmd="" onClick={() => setCmdOpen(true)}>
                      Open command
                    </Button>
                  </div>
                  <div
                    style={{
                      position: "fixed",
                      right: 120,
                      bottom: 28,
                    }}
                  >
                    <Popover>
                      <PopoverTrigger
                        render={<Button type="button" data-open-docked-model-picker="" />}
                      >
                        6 Astra Medium
                      </PopoverTrigger>
                      <PopoverPopup
                        side="top"
                        align="end"
                        collisionAvoidance={{ side: "shift", align: "shift" }}
                        padding="none"
                        data-docked-model-picker-popup=""
                      >
                        <div style={{ display: "flex", width: 552, height: 346 }}>
                          <div style={{ width: 360, padding: 12 }}>Model list column</div>
                          <div style={{ width: 192, padding: 12, borderLeft: "1px solid var(--cs-color-border)" }}>
                            Reasoning Effort column
                          </div>
                        </div>
                      </PopoverPopup>
                    </Popover>
                  </div>
                </main>
                <BrowserUpdateNotice />
              </div>

              <Dialog open={tallDialogOpen} onOpenChange={setTallDialogOpen}>
                <DialogPopup aria-label="Tall form dialog" data-tall-dialog="">
                  <DialogHeader>
                    <DialogTitle>Tall form dialog</DialogTitle>
                  </DialogHeader>
                  <DialogPanel>
                    <div style={{ display: "grid", gap: 12 }}>
                      {Array.from({ length: 18 }, (_, i) => (
                        <label key={i} style={{ display: "grid", gap: 4 }}>
                          <span>Field {i + 1}</span>
                          <Input defaultValue={\`Value \${i + 1}\`} />
                        </label>
                      ))}
                    </div>
                  </DialogPanel>
                  <DialogFooter>
                    <Button type="button" tone="quiet" onClick={() => setTallDialogOpen(false)}>
                      Cancel
                    </Button>
                    <Button type="button" tone="primary" data-tall-dialog-save="" onClick={() => setTallDialogOpen(false)}>
                      Save changes
                    </Button>
                  </DialogFooter>
                </DialogPopup>
              </Dialog>

              <AlertDialog open={tallAlertOpen} onOpenChange={setTallAlertOpen}>
                <AlertDialogPopup aria-label="Tall confirmation" data-tall-alert="">
                  <AlertDialogHeader>
                    <AlertDialogTitle>Confirm long action</AlertDialogTitle>
                    <AlertDialogDescription>
                      {Array.from({ length: 30 }, (_, i) =>
                        \`Line \${i + 1}: This confirmation explains every downstream impact in detail so it exceeds a short window height.\`
                      ).join(" ")}
                    </AlertDialogDescription>
                  </AlertDialogHeader>
                  <AlertDialogFooter>
                    <AlertDialogClose render={<Button tone="secondary" size="sm" type="button" />}>
                      Keep
                    </AlertDialogClose>
                    <Button type="button" tone="danger" size="sm" data-tall-alert-confirm="" onClick={() => setTallAlertOpen(false)}>
                      Confirm removal
                    </Button>
                  </AlertDialogFooter>
                </AlertDialogPopup>
              </AlertDialog>

              <CommandDialog open={cmdOpen} onOpenChange={setCmdOpen}>
                <CommandDialogPopup aria-label="Command palette" data-tall-cmd="">
                  <CommandPanel>
                    <div style={{ display: "grid", gap: 6, padding: 12, maxHeight: "100%", overflowY: "auto" }}>
                      {Array.from({ length: 30 }, (_, i) => (
                        <button key={i} type="button" style={{ textAlign: "left", padding: "6px 8px" }}>
                          Command item {i + 1}
                        </button>
                      ))}
                    </div>
                  </CommandPanel>
                </CommandDialogPopup>
              </CommandDialog>
            </TooltipProvider>
        </KitProvider>
      );
    }

    createRoot(document.getElementById("root")!).render(<Harness />);
  `;
  const requireWeb = createRequire(join(web, "package.json"));
  const { build } = await import(pathToFileURL(requireWeb.resolve("vite")).href);
  await build({
    root: web,
    configFile: join(web, "vite.config.ts"),
    base: "/",
    logLevel: "error",
    plugins: [{
      name: "viewport-test-entry",
      enforce: "pre",
      load(id: string) {
        if (id === join(web, "src/upstream-shims/stock-entry.tsx")) return fixture;
      },
    }],
    build: { outDir },
  });

  const browser = await chromium.launch({ headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1024, height: 640 } });
  const pageErrors: string[] = [];
  page.on("pageerror", (err) => pageErrors.push(err.message));

  await page.route("https://app.example/**", async (route) => {
    const asset = new URL(route.request().url()).pathname;
    if (asset === "/") {
      const index = readFileSync(join(outDir, "index.html"), "utf8");
      const body = route.request().isNavigationRequest()
        ? index
        : index.replace(/(\/assets\/)[^"]+\.js/, "$1new-build.js");
      await route.fulfill({ contentType: "text/html", body });
      return;
    }
    const target = resolve(outDir, "." + asset);
    if (!target.startsWith(outDir + sep)) return route.abort();
    const types: Record<string, string> = { ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2" };
    try {
      await route.fulfill({ body: readFileSync(target), contentType: types[extname(target)] });
    } catch {
      await route.fulfill({ status: 404 });
    }
  });
  await page.goto("https://app.example/");

  // 1. BrowserUpdateNotice is portaled to document.body and contained across desktop and compact viewports.
  await page.waitForSelector('[data-slot="update-notice"]', { timeout: 4000 }).catch(async (err) => {
    const diag = await page.evaluate(() => ({
      bodyChildren: Array.from(document.body.children).map((c) => `${c.tagName}:${c.getAttribute("data-slot") || c.id}`),
      statusText: Array.from(document.querySelectorAll('[role="status"]')).map((n) => n.textContent),
    }));
    throw new Error(`${err.message} | pageErrors=${JSON.stringify(pageErrors)} | diag=${JSON.stringify(diag)}`);
  });
  const noticeParentIsBody = await page.evaluate(() => {
    const el = document.querySelector('[data-slot="update-notice"]');
    return el?.parentElement === document.body;
  });
  assert.equal(noticeParentIsBody, true, "BrowserUpdateNotice must portal to document.body outside clipping/transformed ancestors");
  assertInsideViewport("BrowserUpdateNotice (1024x640)", await readBoxMetrics(page, '[data-slot="update-notice"]'));

  // 4. Rail workspace context menu on bottom visible tile + Account menu (14 accounts) at 820x520 and resized to 820x360.
  await page.setViewportSize({ width: 820, height: 520 });
  await page.waitForTimeout(80);
  const lastTile = page.locator('[data-slot="workspace-tile"]').last();
  await lastTile.scrollIntoViewIfNeeded();
  await lastTile.click({ button: "right" });
  await page.waitForSelector('[data-workspace-context-menu=""]');
  await page.waitForTimeout(80);
  assertInsideViewport("Rail workspace context menu (820x520)", await readBoxMetrics(page, '[data-workspace-context-menu=""]'));
  await page.keyboard.press("Escape");

  await page.locator('button[aria-label^="Account:"]').click();
  await page.waitForSelector('[data-slot="menu-popup"]');
  await page.waitForTimeout(80);
  assertInsideViewport("Rail account menu (820x520)", await readBoxMetrics(page, '[data-slot="menu-popup"]'));
  await page.setViewportSize({ width: 820, height: 360 });
  await page.waitForTimeout(120);
  assertInsideViewport("Rail account menu resized while open (820x360)", await readBoxMetrics(page, '[data-slot="menu-popup"]'));
  await page.keyboard.press("Escape");

  // 5. Tall DialogPopup at 820x520 and resized while open to 640x400: popup + Save button stay inside viewport, panel scrolls.
  await page.setViewportSize({ width: 820, height: 520 });
  await page.locator('[data-open-tall-dialog=""]').click();
  await page.waitForSelector('[data-tall-dialog=""]');
  await page.waitForTimeout(80);
  assertInsideViewport("Tall DialogPopup (820x520)", await readBoxMetrics(page, '[data-tall-dialog=""]'));
  assertInsideViewport("Tall DialogPopup Save button (820x520)", await readBoxMetrics(page, '[data-tall-dialog-save=""]'));

  const dialogScroll = await page.evaluate(() => {
    const vp = document.querySelector('[data-tall-dialog=""] [data-slot="scroll-area-viewport"]');
    if (!vp) return null;
    vp.scrollTop = vp.scrollHeight;
    return { scrollHeight: vp.scrollHeight, clientHeight: vp.clientHeight, scrollTop: vp.scrollTop };
  });
  assert.ok(dialogScroll && dialogScroll.scrollHeight > dialogScroll.clientHeight, "Tall DialogPanel must scroll internally");
  assert.ok(dialogScroll.scrollTop > 0, "Tall DialogPanel viewport must actually scroll down to bottom fields");

  await page.setViewportSize({ width: 640, height: 400 });
  await page.waitForTimeout(120);
  assertInsideViewport("Tall DialogPopup resized while open (640x400)", await readBoxMetrics(page, '[data-tall-dialog=""]'));
  assertInsideViewport("Tall DialogPopup Save button (640x400)", await readBoxMetrics(page, '[data-tall-dialog-save=""]'));
  await page.locator('[data-tall-dialog-save=""]').click();

  // 6. Tall AlertDialogPopup at 820x520: popup + Confirm button stay strictly inside viewport.
  await page.setViewportSize({ width: 820, height: 520 });
  await page.locator('[data-open-tall-alert=""]').click();
  await page.waitForSelector('[data-tall-alert=""]');
  await page.waitForTimeout(80);
  assertInsideViewport("Tall AlertDialogPopup (820x520)", await readBoxMetrics(page, '[data-tall-alert=""]'));
  assertInsideViewport("Tall AlertDialogPopup Confirm button (820x520)", await readBoxMetrics(page, '[data-tall-alert-confirm=""]'));
  await page.locator('[data-tall-alert-confirm=""]').click();

  // 7. CommandDialogPopup at 820x420 stays strictly inside viewport.
  await page.setViewportSize({ width: 820, height: 420 });
  await page.locator('[data-open-cmd=""]').click();
  await page.waitForSelector('[data-tall-cmd=""]');
  await page.waitForTimeout(80);
  assertInsideViewport("CommandDialogPopup (820x420)", await readBoxMetrics(page, '[data-tall-cmd=""]'));
  await page.keyboard.press("Escape");

  // Also verify BrowserUpdateNotice at narrow 520x420 viewport.
  await page.setViewportSize({ width: 520, height: 420 });
  await page.waitForTimeout(80);
  assertInsideViewport("BrowserUpdateNotice (520x420)", await readBoxMetrics(page, '[data-slot="update-notice"]'));

  // 8. Docked side="top" align="end" two-column model+effort popover must keep full width inside viewport at 1440x900 and 1280x800.
  for (const vp of [
    { width: 1440, height: 900 },
    { width: 1280, height: 800 },
  ]) {
    await page.setViewportSize(vp);
    await page.waitForTimeout(80);
    await page.locator('[data-open-docked-model-picker=""]').click();
    await page.waitForSelector('[data-docked-model-picker-popup=""]');
    await page.waitForTimeout(120);
    const box = await readBoxMetrics(page, '[data-docked-model-picker-popup=""]');
    assertInsideViewport(`Docked model+effort popover (${vp.width}x${vp.height})`, box);
    assert.ok(
      box.right <= box.vw - 8,
      `Docked model+effort popover (${vp.width}x${vp.height}) clipped near right edge: right=${box.right.toFixed(1)}, vw=${box.vw}`,
    );
    assert.ok(
      box.left >= 8,
      `Docked model+effort popover (${vp.width}x${vp.height}) clipped near left edge: left=${box.left.toFixed(1)}`,
    );
    assert.ok(
      box.width >= 540,
      `Docked model+effort popover (${vp.width}x${vp.height}) collapsed unexpectedly: width=${box.width.toFixed(1)}`,
    );
    await page.keyboard.press("Escape");
    await page.waitForTimeout(80);
  }

  assert.deepEqual(pageErrors, [], `unexpected browser page errors: ${pageErrors.join("; ")}`);
});
