import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import test from "node:test";
import { build as esbuild } from "esbuild";
import { chromium, type Page } from "playwright-core";
import { VIEWPORT_COLLISION_AVOIDANCE } from "../apps/web/src/kit/overlay-config.ts";

const SHELL_ROOT = join(import.meta.dirname, "..");

function findBuiltWebCss(): string {
  const assetsDir = join(SHELL_ROOT, "apps/web/dist/assets");
  const locate = () => {
    if (!existsSync(assetsDir)) return null;
    const match = readdirSync(assetsDir).find((file) => /^index-.*\.css$/.test(file));
    return match ? join(assetsDir, match) : null;
  };
  let found = locate();
  if (!found) {
    execFileSync("pnpm", ["--dir", SHELL_ROOT, "--filter", "@commonswarm/shell-web", "run", "build"], {
      stdio: "pipe",
    });
    found = locate();
  }
  assert.ok(found, "expected compiled web CSS bundle in shell/apps/web/dist/assets/");
  return readFileSync(found, "utf8");
}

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

test("mounted Chromium verifies Usage popup, Updater popup, UpdateNotice, rail menus, and tall dialogs stay inside compact and resized viewports", async (t) => {
  const builtCss = findBuiltWebCss();
  const workDir = mkdtempSync(join(tmpdir(), "cs-viewport-contain-"));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));

  const entryPath = join(workDir, "entry.tsx");
  writeFileSync(
    entryPath,
    `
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
      TooltipProvider,
    } from ${JSON.stringify(join(SHELL_ROOT, "apps/web/src/kit/index.ts"))};
    import { AppUpdatesProvider, ProviderUsageTarget } from ${JSON.stringify(join(SHELL_ROOT, "apps/web/src/shell/AppUpdatesContext.tsx"))};
    import { WorkspaceRail } from ${JSON.stringify(join(SHELL_ROOT, "apps/web/src/shell/WorkspaceRail.tsx"))};
    import { UpdateNotice } from ${JSON.stringify(join(SHELL_ROOT, "apps/web/src/shell/UpdateNotice.tsx"))};

    const nowIso = new Date(Date.now() + 3_600_000).toISOString();
    const usageRows = [
      {
        driver: "codex",
        installed: true,
        enabled: true,
        version: "0.42.0",
        latestVersion: "0.43.0",
        advisory: "behind_latest",
        updateStatus: "idle",
        meterStatus: "ok",
        windows: [
          { kind: "session", usedPercent: 34, resetsAt: nowIso },
          { kind: "weekly", usedPercent: 62, resetsAt: nowIso },
          { kind: "monthly", usedPercent: 48, resetsAt: nowIso },
        ],
      },
      {
        driver: "claudeAgent",
        installed: true,
        enabled: true,
        version: "2.1.0",
        latestVersion: "2.1.0",
        advisory: "current",
        updateStatus: "idle",
        meterStatus: "ok",
        windows: [
          { kind: "session", usedPercent: 71, resetsAt: nowIso },
          { kind: "weekly", usedPercent: 85, resetsAt: nowIso },
          { kind: "monthly", usedPercent: 55, resetsAt: nowIso },
        ],
      },
      {
        driver: "gemini",
        installed: true,
        enabled: true,
        version: "1.9.0",
        latestVersion: "1.9.1",
        advisory: "behind_latest",
        updateStatus: "idle",
        meterStatus: "ok",
        windows: [
          { kind: "session", usedPercent: 18, resetsAt: nowIso },
          { kind: "weekly", usedPercent: 44, resetsAt: nowIso },
        ],
      },
      {
        driver: "muse",
        installed: true,
        enabled: true,
        version: "0.9.4",
        latestVersion: "0.9.4",
        advisory: "current",
        updateStatus: "idle",
        meterStatus: "ok",
        windows: [
          { kind: "session", usedPercent: 22, resetsAt: nowIso },
          { kind: "weekly", usedPercent: 51, resetsAt: nowIso },
        ],
      },
    ];

    const bridgeOverride = {
      getAppInfo: async () => ({
        ok: true,
        data: {
          version: "0.3.18",
          platform: "darwin",
          arch: "arm64",
          isPackaged: true,
          engineBundled: true,
          engineCommit: "abc1234",
          runningUnderArm64Translation: false,
        },
      }),
      getUpdateState: async () => ({
        ok: true,
        data: {
          status: "available",
          currentVersion: "0.3.18",
          availableVersion: "0.3.19",
          downloadedVersion: null,
          downloadPercent: null,
          downloadUrl: "https://github.com/yulanventures/commonswarm-app/releases/tag/desktop-v0.3.19",
          nativeUpdaterSupported: true,
          canAutoInstall: true,
          errorContext: null,
          message: "Previous check timed out while contacting GitHub releases; click Update to retry.",
          checkedAt: nowIso,
          notAppliedVersion: null,
        },
      }),
      checkUpdates: async () => ({ ok: true, data: {} }),
      downloadUpdate: async () => ({ ok: true, data: {} }),
      installUpdate: async () => ({ ok: true, data: {} }),
      onUpdateStateChanged: () => () => {},
      onCheckForUpdatesRequested: () => () => {},
      readProviderUsage: async () => ({
        ok: true,
        data: usageRows,
      }),
    };

    const usageTarget = {
      context: { loginId: "login-1", workspaceId: "ws-1", viewGeneration: 1 },
      deviceId: "dev-1",
      deviceGeneration: 1,
      projectId: "proj-1",
    };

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
          <AppUpdatesProvider bridgeOverride={bridgeOverride} activeAccountLoginId="login-1" activeWorkspaceId="ws-1">
            <ProviderUsageTarget.Provider value={usageTarget}>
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
                </main>
                <UpdateNotice />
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
            </ProviderUsageTarget.Provider>
          </AppUpdatesProvider>
        </KitProvider>
      );
    }

    createRoot(document.getElementById("root")!).render(<Harness />);
    `,
    "utf8",
  );

  const mirrorRoot = resolve(SHELL_ROOT, "apps/web/upstream/src");
  const generatedRoot = resolve(SHELL_ROOT, "apps/web/src/upstream-generated");
  const shimRoot = resolve(SHELL_ROOT, "apps/web/src/upstream-shims");
  const probeOverlay = (base: string): string | null => {
    for (const ext of ["", ".ts", ".tsx", "/index.ts", "/index.tsx"]) {
      const candidate = base + ext;
      if (existsSync(candidate) && statSync(candidate).isFile()) return candidate;
    }
    return null;
  };
  const inside = (file: string, dir: string) => file.startsWith(dir + sep);

  const bundlePath = join(workDir, "bundle.js");
  await esbuild({
    entryPoints: [entryPath],
    bundle: true,
    format: "esm",
    platform: "browser",
    outfile: bundlePath,
    jsx: "automatic",
    tsconfig: join(SHELL_ROOT, "apps/web/tsconfig.json"),
    nodePaths: [join(SHELL_ROOT, "apps/web/node_modules"), join(SHELL_ROOT, "node_modules")],
    plugins: [
      {
        name: "commonswarm-upstream-overlay-test",
        setup(build) {
          build.onResolve({ filter: /\?worker$/ }, (args) => ({
            path: args.path,
            namespace: "vite-worker-stub",
          }));
          build.onLoad({ filter: /.*/, namespace: "vite-worker-stub" }, () => ({
            contents: "export default class WorkerStub { terminate() {} }",
            loader: "js",
          }));
          build.onResolve({ filter: /.*/ }, (args) => {
            if (args.path === "gt-react") {
              return { path: resolve(SHELL_ROOT, "apps/web/src/upstream-shims/_modules/gt-react.tsx") };
            }
            let overlayPath: string | null = null;
            if (args.path.startsWith("~/")) {
              overlayPath = args.path.slice(2);
            } else if (args.path.startsWith(".") && args.importer) {
              const owner = [mirrorRoot, generatedRoot, shimRoot].find((dir) => inside(args.importer, dir));
              if (owner) {
                const rel = relative(owner, resolve(dirname(args.importer), args.path));
                if (!rel.startsWith("..")) overlayPath = rel;
              }
            }
            if (overlayPath === null) return null;
            const resolved =
              probeOverlay(join(shimRoot, overlayPath)) ??
              probeOverlay(join(generatedRoot, overlayPath)) ??
              probeOverlay(join(mirrorRoot, overlayPath));
            return resolved ? { path: resolved } : null;
          });
        },
      },
    ],
    define: { "process.env.NODE_ENV": '"test"', "import.meta.env": "{}" },
  });

  const browser = await chromium.launch({ headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1024, height: 640 } });
  const pageErrors: string[] = [];
  page.on("pageerror", (err) => pageErrors.push(err.message));

  await page.setContent(`<!doctype html><html><head><style>${builtCss}</style></head><body><div id="root"></div></body></html>`);
  await page.addScriptTag({ path: bundlePath, type: "module" });
  await page.waitForSelector('button[aria-label="Provider usage"]');

  // 1. UpdateNotice is portaled to document.body and contained across desktop and compact viewports.
  await page.waitForSelector('[data-slot="update-notice"]', { timeout: 4000 }).catch(async (err) => {
    const diag = await page.evaluate(() => ({
      bodyChildren: Array.from(document.body.children).map((c) => `${c.tagName}:${c.getAttribute("data-slot") || c.id}`),
      statusText: Array.from(document.querySelectorAll('[role="status"]')).map((n) => n.textContent),
      updateBtn: document.querySelector('[data-slot="rail-update-button"]')?.getAttribute("data-update-status"),
    }));
    throw new Error(`${err.message} | pageErrors=${JSON.stringify(pageErrors)} | diag=${JSON.stringify(diag)}`);
  });
  const noticeParentIsBody = await page.evaluate(() => {
    const el = document.querySelector('[data-slot="update-notice"]');
    return el?.parentElement === document.body;
  });
  assert.equal(noticeParentIsBody, true, "UpdateNotice must portal to document.body outside clipping/transformed ancestors");
  assertInsideViewport("UpdateNotice (1024x640)", await readBoxMetrics(page, '[data-slot="update-notice"]'));

  // 2. Usage popup at 1024x640, then resized while open to 820x520 and 820x420.
  await page.locator('button[aria-label="Provider usage"]').click();
  await page.waitForSelector('[data-usage-popover=""]');
  await page.waitForTimeout(80);
  const usage1024 = await readBoxMetrics(page, '[data-usage-popover=""]');
  assertInsideViewport("Usage popup (1024x640)", usage1024);

  await page.setViewportSize({ width: 820, height: 520 });
  await page.waitForTimeout(120);
  const usage820 = await readBoxMetrics(page, '[data-usage-popover=""]');
  assertInsideViewport("Usage popup resized while open (820x520)", usage820);

  const usageScroll = await page.evaluate(() => {
    const vp = document.querySelector('[data-usage-popover=""] [data-slot="popover-viewport"]');
    if (!vp) return null;
    return { scrollHeight: vp.scrollHeight, clientHeight: vp.clientHeight };
  });
  assert.ok(usageScroll && usageScroll.scrollHeight > usageScroll.clientHeight, "Usage popup must scroll internally when taller than viewport");

  await page.setViewportSize({ width: 820, height: 420 });
  await page.waitForTimeout(120);
  assertInsideViewport("Usage popup resized while open (820x420)", await readBoxMetrics(page, '[data-usage-popover=""]'));

  // Close Usage popup and reopen directly at 820x520.
  await page.keyboard.press("Escape");
  await page.setViewportSize({ width: 820, height: 520 });
  await page.waitForTimeout(80);
  await page.locator('button[aria-label="Provider usage"]').click();
  await page.waitForSelector('[data-usage-popover=""]');
  await page.waitForTimeout(80);
  assertInsideViewport("Usage popup opened fresh (820x520)", await readBoxMetrics(page, '[data-usage-popover=""]'));
  await page.keyboard.press("Escape");

  // 3. Updater / Version popup at 820x520 and resized while open to 820x380.
  await page.locator('[data-slot="rail-update-button"]').click();
  await page.waitForSelector('[data-updates-popover=""]');
  await page.waitForTimeout(80);
  const updaterDataSlot = await page.evaluate(() =>
    document.querySelector('[data-updates-popover=""]')?.getAttribute("data-slot"),
  );
  assert.equal(updaterDataSlot, "popover-popup", "RailVersionUpdates must preserve data-slot='popover-popup'");
  assertInsideViewport("Updater popup (820x520)", await readBoxMetrics(page, '[data-updates-popover=""]'));

  await page.setViewportSize({ width: 820, height: 380 });
  await page.waitForTimeout(120);
  assertInsideViewport("Updater popup resized while open (820x380)", await readBoxMetrics(page, '[data-updates-popover=""]'));
  await page.keyboard.press("Escape");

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

  // Also verify UpdateNotice at narrow 520x420 viewport.
  await page.setViewportSize({ width: 520, height: 420 });
  await page.waitForTimeout(80);
  assertInsideViewport("UpdateNotice (520x420)", await readBoxMetrics(page, '[data-slot="update-notice"]'));

  assert.deepEqual(pageErrors, [], `unexpected browser page errors: ${pageErrors.join("; ")}`);
});
