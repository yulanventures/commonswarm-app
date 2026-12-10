import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { extname, join, resolve, sep } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { chromium } from "playwright-core";
import { generateStockRoutes } from "../apps/web/vite/stock-routes.mjs";

import { scrubAuthCallbackUrl } from "../packages/runtime/src/oauth-callback-url.ts";

test("desktop hash history keeps company navigation while OAuth callbacks are scrubbed", () => {
  const route = "app://commonswarm/#/company/files?sort=name";
  assert.deepEqual(scrubAuthCallbackUrl(route, true), { cleanUrl: route, hadAuthParams: false });
  const callback = "app://commonswarm/?code=example#/company/files?state=example&sort=name";
  assert.deepEqual(scrubAuthCallbackUrl(callback, true), { cleanUrl: route, hadAuthParams: true });
  assert.equal(
    scrubAuthCallbackUrl("app://commonswarm/#access_token=example", true).cleanUrl,
    "app://commonswarm/",
  );
  assert.equal(scrubAuthCallbackUrl(route).cleanUrl, "app://commonswarm/");
});

const web = resolve(import.meta.dirname, "../apps/web");
const requireWeb = createRequire(join(web, "package.json"));

test("company sources stay outside the legacy thread and settings graph", () => {
  const files = execFileSync(
    process.execPath,
    [requireWeb.resolve("typescript/bin/tsc"), "-p", "tsconfig.company.json", "--listFilesOnly"],
    { cwd: web, encoding: "utf8", maxBuffer: 8_000_000 },
  );
  assert.match(files, /\/company\/CompanyChat\.tsx/);
  assert.doesNotMatch(
    files,
    /\/apps\/web\/src\/(?:App\.tsx|agent-dm\/(?:AgentThreadView\.tsx|native\/)|settings\/native\/|native\/config-rpc-session\.ts|components\/LocalExecutionPane\.tsx)/,
  );
});

test("generated stock router renders company pages and discards view state on workspace switch", async (t) => {
  // Generation itself hashes both route directories and rejects collisions or changed sources.
  await generateStockRoutes();
  const outDir = await mkdtemp(join(tmpdir(), "company-routes-"));
  t.after(() => rm(outDir, { recursive: true, force: true }));
  const { build } = await import(pathToFileURL(requireWeb.resolve("vite")).href);
  await build({
    root: web,
    configFile: join(web, "vite.config.ts"),
    logLevel: "error",
    plugins: [
      {
        name: "company-route-fixture",
        enforce: "pre",
        transform(source: string, id: string) {
          if (id !== join(web, "src/upstream-shims/components/AppSidebarLayout.tsx")) return;
          // Chromium serves this fixture over HTTPS. Exercise the packaged branch.
          return source.replace('window.location.protocol !== "app:" || window.location.host !== "commonswarm"', "false");
        },
        load(id: string) {
          if (id === join(web, "src/upstream-shims/stock-entry.tsx")) {
            return `import ${JSON.stringify(join(web, "test/company/router.tsx"))};`;
          }
          if (id === join(web, "src/bootstrap.ts")) {
            return `export * from ${JSON.stringify(join(web, "test/company/bootstrap.ts"))};`;
          }
        },
      },
    ],
    build: { outDir },
  });

  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage();
  page.setDefaultTimeout(8_000);
  const errors: string[] = [];
  const outsideRequests: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  const types: Record<string, string> = {
    ".js": "text/javascript",
    ".css": "text/css",
    ".html": "text/html",
    ".woff2": "font/woff2",
  };
  await page.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== "https://company.test") {
      outsideRequests.push(url.href);
      return route.abort();
    }
    const file = route.request().isNavigationRequest()
      ? join(outDir, "index.html")
      : resolve(outDir, "." + url.pathname);
    if (!file.startsWith(outDir + sep)) return route.abort();
    try {
      await route.fulfill({ body: await readFile(file), contentType: types[extname(file)] });
    } catch {
      await route.fulfill({ status: 404 });
    }
  });

  for (const path of ["/company", "/company/obsolete", "/company/obsolete/detail"]) {
    await page.goto("https://company.test" + path);
    await page.waitForURL("**/company/channels");
    await page.locator('[data-slot="chat"]').waitFor();
  }
  await t.test("shared message rendering bounds untrusted markup, URLs and scoped actions", async () => {
    const setMessage = async (body: string, scope: "current" | "foreign" = "current", privateChannel = false) =>
      page.evaluate(({ body, scope, privateChannel }) => {
        (window as unknown as { setChannelMessage: (text: string, scope: string, privateChannel: boolean) => void })
          .setChannelMessage(body, scope, privateChannel);
      }, { body, scope, privateChannel });
    await page.evaluate(() => (window as unknown as { installExternalBridge: () => void }).installExternalBridge());
    const launches = () => page.evaluate(() => (window as unknown as { fixtureLaunches: string[] }).fixtureLaunches);
    const prose = "@Builder @Reviewer @Remote [[launch-plan]]";
    const markdown = [
      prose,
      '<svg id="raw-marker"><foreignObject></foreignObject></svg>',
      '<form name="raw-form"><input autofocus onfocus="void(0)"></form>',
      '<iframe src="https://outside.test/frame"></iframe>',
      '<math><mtext>math marker</mtext></math>',
      '<img src="https://outside.test/raw.png" onerror="void(0)" style="display:none">',
      '[script](javascript:void%280%29) [data](data:text/plain,hello) [vb](vbscript:sample)',
      '[local](file:///example.txt) [relative](//outside.test/path) [invalid](https://[)',
      '[app](mcp:fixture) [terminal](t3:terminal) [path](src/index.ts)',
      '[outside](https://outside.test/safe) [email](mailto:fixture@example.test)',
      '![remote](https://outside.test/image.png)',
      '```mermaid\ngraph LR; A --> B\n```',
      '```sh\necho fixture\n```',
      '$x^2$',
    ].join("\n\n");
    const message = page.locator('[data-slot="message-body"]').filter({ hasText: "@Remote" });
    for (const partial of [prose + "\n\n![remote](https://outside.test/image.png", markdown.slice(0, markdown.indexOf("onerror") + 6), markdown]) {
      await setMessage(partial);
      await message.waitFor();
      assert.equal(await message.locator("script, iframe, img, form, object, embed, math, [id^=raw-], [name], [onerror], [onfocus], [src], [srcset]").count(), 0);
      assert.deepEqual(await launches(), []);
    }
    assert.deepEqual(await message.locator("a").evaluateAll((anchors) => anchors.map((a) =>
      [a.getAttribute("href"), a.getAttribute("target"), a.getAttribute("rel")])), [
      ["https://outside.test/safe", "_blank", "noopener noreferrer"],
      ["mailto:fixture@example.test", "_blank", "noopener noreferrer"],
      ["https://outside.test/image.png", "_blank", "noopener noreferrer"],
    ]);
    assert.equal(await message.getByRole("button", { name: "Run in terminal" }).count(), 0);
    assert.equal(await message.locator('[style*="display:none"]').count(), 0);
    assert.equal(await message.locator('[data-slot="mention"]').count(), 2);
    assert.equal(await message.getByRole("button", { name: "launch-plan", exact: true }).count(), 1);
    await message.getByRole("link", { name: "outside", exact: true }).click();
    assert.deepEqual(await launches(), ["https://outside.test/safe"]);
    assert.equal(outsideRequests.some((url) => url.startsWith("https://outside.test/")), false);

    await setMessage(markdown, "foreign");
    assert.equal(await message.locator('[data-slot="mention"], [data-slot="brain-link"]').count(), 0);
    await page.locator('[data-slot="nav-column"]').getByRole("button", { name: /^hiring\b/ }).click();
    await setMessage(markdown, "current", true);
    assert.deepEqual(await message.locator('[data-slot="mention"]').allTextContents(), ["@Reviewer"]);
    await page.locator('[data-slot="nav-column"]').getByRole("button", { name: /^launch-plan\b/ }).click();

    const deep = "> ".repeat(100) + "[safe](https://outside.test/deep)";
    await setMessage(prose + "\n\n" + deep);
    assert.equal(await message.locator("blockquote, a").count(), 0);
    await setMessage(prose + " " + "😀".repeat(8_000));
    assert.ok(Buffer.byteLength(await message.textContent() ?? "") <= 24_003);
  });

  await t.test("stock editor pastes plain text and keeps a failed draft scoped to its channel", async () => {
    const editor = page.getByRole("textbox", { name: "Message #launch-plan" });
    await editor.fill("");
    // Insert through the editor's real input transaction. Mention search uses the current caret.
    await editor.fill("@Buil");
    await page.getByRole("option", { name: /Builder/ }).waitFor();
    await editor.press("Enter");
    assert.equal(await editor.innerText(), "@Builder ");
    await editor.fill("#launch");
    await page.getByRole("listbox", { name: "Brain topics" }).getByRole("option", { name: "launch-plan" }).waitFor();
    await editor.press("Tab");
    assert.equal(await editor.innerText(), "[[launch-plan]] ");
    await editor.fill("[[launch");
    await page.getByRole("listbox", { name: "Brain topics" }).getByRole("option", { name: "launch-plan" }).waitFor();
    await editor.press("Enter");
    assert.equal(await editor.innerText(), "[[launch-plan]] ");

    const paste = (text: string) => editor.evaluate((element, text) => {
      const clipboardData = new DataTransfer();
      clipboardData.setData("text/html", '<img src="https://outside.test/clipboard.png" onerror="void(0)"><a href="file:///example.txt">clipboard</a>');
      if (text) clipboardData.setData("text/plain", text);
      element.dispatchEvent(new ClipboardEvent("paste", { clipboardData, bubbles: true, cancelable: true }));
    }, text);
    await editor.fill("");
    await paste("");
    assert.equal((await editor.innerText()).trim(), "");
    await paste("clipboard plain text");
    assert.equal(await editor.innerText(), "clipboard plain text");
    assert.equal(await editor.locator("a, img").count(), 0);
    assert.equal(outsideRequests.some((url) => url.startsWith("https://outside.test/")), false);

    await editor.press("Enter");
    await page.locator("[data-composer-copy-debug-log]").waitFor();
    assert.equal(await editor.innerText(), "clipboard plain text");
    await page.locator('[data-slot="nav-column"]').getByRole("button", { name: /^general\b/ }).click();
    assert.equal((await page.getByRole("textbox", { name: "Message #general" }).innerText()).trim(), "");
    await page.locator('[data-slot="nav-column"]').getByRole("button", { name: /^launch-plan\b/ }).click();
    assert.equal(await editor.innerText(), "clipboard plain text");
  });

  await t.test("channel gallery previews admitted raster bytes and downloads through the attachment loader", async () => {
    await page.evaluate(() => (window as unknown as { showAttachments: () => void }).showAttachments());
    await page.getByRole("button", { name: "Preview pixel.png", exact: true }).click();
    const lightbox = page.getByRole("dialog", { name: "Image preview" });
    await lightbox.waitFor();
    await lightbox.getByRole("img").waitFor();
    const calls = () => page.evaluate(() =>
      (window as unknown as { attachmentReads: Array<{ fileId: string; purpose: string; forceFresh: boolean }> }).attachmentReads);
    assert.deepEqual(await calls(), [{ fileId: "fixture-png", purpose: "preview", forceFresh: false }]);
    const download = page.waitForEvent("download");
    await lightbox.getByRole("button", { name: "Download pixel.png" }).click();
    assert.equal((await download).suggestedFilename(), "pixel.png");
    assert.deepEqual((await calls()).at(-1), { fileId: "fixture-png", purpose: "download", forceFresh: true });
    await lightbox.getByRole("button", { name: "Close preview" }).click();
    await lightbox.waitFor({ state: "hidden" });
    assert.equal(await page.getByRole("button", { name: "Preview source.svg" }).count(), 0);
    assert.match(await page.locator('[data-slot="message-file-card"]').getAttribute("title") ?? "", /untrusted/i);
  });

  await t.test("stock palette jumps to company routes and refreshes workspace-scoped rows", async () => {
    const open = () => page.evaluate(() => (window as unknown as { openPalette: () => void }).openPalette());
    const dialog = page.getByTestId("command-palette");
    const find = (label: string) => dialog.getByText(label, { exact: true });
    await open();
    await find("launch-plan").waitFor();
    await find("billing-migration").click();
    await dialog.waitFor({ state: "hidden" });
    assert.equal((await page.locator("[data-stage-title]").innerText()).trim(), "billing-migration");

    await open();
    const input = dialog.locator("input").first();
    await input.fill("workspace member");
    await find("Workspace member").waitFor();
    await input.fill("group dm");
    await find("Operations group").click();
    await page.waitForURL("**/company/dms");
    await page.locator("[data-stage-title]", { hasText: "Operations group" }).waitFor();

    await open();
    await find("Harbor Labs").click();
    await dialog.waitFor({ state: "hidden" });
    await open();
    await find("Harbor channel").waitFor();
    assert.equal(await find("launch-plan").count(), 0);
    await find("Northwind").click();
    await dialog.waitFor({ state: "hidden" });
  });

  const matched = await page.evaluate(() => {
    const { matchRoute } = window as Window & { matchRoute: (path: string) => string };
    return [
      "/draft/example", "/engine/thread", "/settings/providers", "/settings/tools",
      "/settings/scheduled-tasks", "/settings/keybindings", "/settings/appearance", "/usage",
      "/settings/workspace", "/settings/accounts", "/settings/hosts", "/settings/local-providers", "/settings/control-keys", "/settings/debug",
    ].map(matchRoute);
  });
  assert.deepEqual(matched, [
    "/_chat/draft/$draftId",
    "/_chat/$environmentId/$threadId",
    "/_chat/settings/providers",
    "/_chat/settings/tools",
    "/_chat/settings/scheduled-tasks",
    "/_chat/settings/keybindings",
    "/_chat/settings/appearance",
    "/_chat/usage",
    "/_chat/settings/workspace",
    "/_chat/settings/accounts",
    "/_chat/settings/hosts",
    "/_chat/settings/local-providers",
    "/_chat/settings/control-keys",
    "/_chat/settings/debug",
  ]);
  await page.locator('[data-slot="nav-column"]').getByRole("button", { name: /^Operations group\b/ }).click();
  await page.locator('[data-slot="chat"]').first().waitFor();
  assert.equal((await page.locator("[data-stage-title]").innerText()).trim(), "Operations group");
  for (const [label, slot] of [
    ["Waiting on you", "waiting"],
    ["Agents", "agents"],
    ["Brain", "brain"],
    ["Files", "files"],
  ]) {
    await page.locator('[data-slot="nav-column"]').getByRole("button", { name: new RegExp(`^${label}\\b`) }).click();
    await page.locator(`[data-slot="${slot}"]`).first().waitFor();
  }
  assert.equal(await page.locator("body").getAttribute("data-memories-refreshed"), "true");
  assert.equal(await page.locator("body").getAttribute("data-files-refreshed"), "true");
  const filter = page.getByPlaceholder("Filter files…");
  await filter.fill("private filter");
  await page.locator('[data-slot="workspace-tile"][data-workspace-id="ws-harbor"]').click();
  await page.getByText("Other workspace file", { exact: true }).first().waitFor();
  assert.equal(await filter.inputValue(), "");

  // Populate all five stores, then exercise the workspace rail and sign-out.
  const populate = () => page.evaluate(() =>
    (window as Window & { populateStockStores: () => number[] }).populateStockStores());
  const counts = () => page.evaluate(() =>
    (window as Window & { inspectStockStores: () => number[] }).inspectStockStores());
  assert.deepEqual(await populate(), [1, 1, 1, 1, 1, 1]);
  await page.locator('[data-slot="workspace-tile"][data-workspace-id="ws-northwind"]').click();
  await page.waitForFunction(() =>
    (window as Window & { inspectStockStores: () => number[] }).inspectStockStores().every(count => count === 0));
  assert.deepEqual(await counts(), [0, 0, 0, 0, 0, 0]);

  await t.test("shell chrome geometry has zero raw selects, full stage width, unclipped composer, and macOS traffic-light clearance", async () => {
    await page.locator('[data-slot="nav-column"]').getByRole("button", { name: /^launch-plan\b/ }).click();
    await page.locator('[data-slot="composer"]').waitFor();

    const checkLayout = async (viewport: { width: number; height: number }, macosInset: boolean) => {
      await page.setViewportSize(viewport);
      const metrics = await page.evaluate((expectMacosInset) => {
        const selects = document.querySelectorAll("select").length;
        const rail = document.querySelector('[data-slot="workspace-rail"]')?.getBoundingClientRect();
        const nav = document.querySelector('[data-slot="nav-column"]')?.getBoundingClientRect();
        const stage = document.querySelector('[data-slot="stage-body"]')?.getBoundingClientRect();
        const header = document.querySelector('[data-slot="stage-header"]')?.getBoundingClientRect();
        const composer = document.querySelector('[data-slot="composer"]')?.getBoundingClientRect();
        const desktopHeader = document.querySelector('[data-slot="desktop-sidebar-header"]');
        const brandHeader = document.querySelector('[data-slot="sidebar-brand-header"]');
        const redundantHeading = document.querySelector('[data-slot="workspace-heading"]');
        const headerContainer = desktopHeader ?? document.querySelector('[data-slot="nav-column"] > header');
        const workspaceTitle = headerContainer?.querySelector('[data-workspace-title]')?.textContent?.trim() ?? null;
        const footerBrandMark = document.querySelector('[data-slot="nav-column"] [data-slot="sidebar-brand-mark"]');
        const desktopHeaderMinLeft = desktopHeader
          ? Math.min(
              ...Array.from(desktopHeader.querySelectorAll("button, h1, a, input")).map(
                (el) => el.getBoundingClientRect().left,
              ),
            )
          : null;
        const bg = getComputedStyle(document.body).backgroundColor;
        return {
          selects,
          railWidth: rail?.width ?? 0,
          navWidth: nav?.width ?? 0,
          stageLeft: stage?.left ?? 0,
          stageRight: stage?.right ?? 0,
          stageWidth: stage?.width ?? 0,
          stageBottom: stage?.bottom ?? 0,
          headerBottom: header?.bottom ?? 0,
          composerTop: composer?.top ?? 0,
          composerBottom: composer?.bottom ?? 0,
          composerHeight: composer?.height ?? 0,
          hasSidebarBrandHeader: Boolean(brandHeader),
          hasRedundantWorkspaceHeading: Boolean(redundantHeading),
          workspaceTitle,
          footerBrandHasSvg: Boolean(footerBrandMark?.querySelector("svg")),
          footerBrandText: footerBrandMark?.textContent?.trim() ?? "",
          desktopHeaderMinLeft,
          desktopChrome: document.documentElement.dataset.desktopChrome ?? null,
          expectMacosInset,
          bg,
        };
      }, macosInset);
      assert.equal(metrics.selects, 0, "main shell chrome must not render raw <select> controls");
      assert.equal(metrics.hasSidebarBrandHeader, false, "sidebar-brand-header must be removed");
      assert.equal(metrics.hasRedundantWorkspaceHeading, false, "redundant workspace-heading must be removed");
      assert.equal(metrics.workspaceTitle, "Northwind", "workspace title must sit directly in the header");
      assert.equal(metrics.footerBrandHasSvg, true, "lower-left sidebar footer must show subtle monochrome SwarmMark");
      assert.equal(metrics.footerBrandText, "", "lower-left sidebar footer mark must have no wordmark text");
      assert.ok(metrics.railWidth >= 48, `expected workspace rail >= 48px, got ${metrics.railWidth}`);
      assert.ok(metrics.navWidth >= 200, `expected nav column >= 200px, got ${metrics.navWidth}`);
      assert.ok(metrics.stageRight >= viewport.width - 2, `stage must fill right edge (${metrics.stageRight} vs ${viewport.width})`);
      assert.ok(
        metrics.stageWidth >= viewport.width - (metrics.railWidth + metrics.navWidth) - 8,
        `stage must fill remaining width (${metrics.stageWidth})`,
      );
      assert.ok(metrics.composerHeight >= 40, `composer must be visible (${metrics.composerHeight})`);
      assert.ok(metrics.composerTop >= metrics.headerBottom, `composer must sit below stage header`);
      assert.ok(
        metrics.composerBottom <= viewport.height + 1,
        `composer must not clip below viewport (${metrics.composerBottom} > ${viewport.height})`,
      );
      if (macosInset) {
        assert.equal(metrics.desktopChrome, "macos-inset");
        assert.ok(
          metrics.desktopHeaderMinLeft !== null && metrics.desktopHeaderMinLeft >= 78,
          `macOS sidebar header controls must clear traffic lights (>= 78px, got ${metrics.desktopHeaderMinLeft})`,
        );
      }
      return metrics;
    };

    // Explicitly verify both Dark and Light themes apply cleanly and change document background.
    await page.evaluate(() => {
      document.documentElement.setAttribute("data-theme", "dark");
    });
    await page.waitForFunction(() => getComputedStyle(document.body).backgroundColor === "rgb(11, 12, 15)");
    const darkMetrics = await checkLayout({ width: 1440, height: 900 }, false);
    assert.equal(darkMetrics.bg, "rgb(11, 12, 15)");
    await checkLayout({ width: 1280, height: 800 }, false);

    await page.evaluate(() => {
      document.documentElement.setAttribute("data-theme", "light");
    });
    await page.waitForFunction(() => getComputedStyle(document.body).backgroundColor === "rgb(250, 251, 253)");
    const lightBg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    assert.equal(lightBg, "rgb(250, 251, 253)");
    await page.evaluate(() => {
      document.documentElement.setAttribute("data-theme", "dark");
    });
    await page.waitForFunction(() => getComputedStyle(document.body).backgroundColor === "rgb(11, 12, 15)");

    // Verify macOS Desktop hiddenInset mode clears traffic lights (x: 0..78) with zero overlap.
    const macContext = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: "dark" });
    t.after(() => macContext.close());
    const macPage = await macContext.newPage();
    macPage.setDefaultTimeout(8_000);
    await macPage.addInitScript(`(() => {
      const unsub = () => () => {};
      const noop = () => Promise.resolve();
      const none = () => Promise.resolve(null);
      const empty = () => Promise.resolve([]);
      const no = () => Promise.resolve(false);
      Object.defineProperty(window, "desktopBridge", {
        configurable: true,
        value: {
          isCustomFrontend: () => false,
          connectConfig: null,
          getAppBranding: () => ({ baseName: "CommonSwarm", stageLabel: "Beta", displayName: "CommonSwarm" }),
          getRelayTelemetryEnabled: () => false,
          getPathForFile: () => "",
          getClientPlatform: () => "darwin",
          setNotificationBadge: noop,
          onNotificationBadgeClear: unsub,
          onTrackpadScrollBegin: unsub,
          onTrackpadScrollEnd: unsub,
          revealWindow: noop,
          getSystemLocale: () => "en-US",
          getPreferredSystemLanguages: () => ["en-US"],
          getLocalEnvironmentBootstraps: () => [],
          getLocalEnvironmentEnabled: () => false,
          getClientSettings: none,
          getConnectionCatalog: none,
          setConnectionCatalog: no,
          discoverSshHosts: empty,
          onSshPasswordPrompt: unsub,
          onSshPasswordPromptSettled: unsub,
          getAdvertisedEndpoints: empty,
          setTheme: noop,
          showContextMenu: none,
          openExternal: no,
          readMedia: none,
          openSystemSettings: no,
          checkSystemPermission: no,
          probeRemoteEditors: empty,
          onMenuAction: unsub,
          onSnapShotEvent: unsub,
          onQuitShortcut: unsub,
          getWindowFullscreenState: () => false,
          onWindowFullscreenStateChange: unsub,
          getWindowZoomFactor: () => 1,
          getUpdateState: () => Promise.resolve({
            enabled: true,
            status: "idle",
            currentVersion: "0.3.23",
            availableVersion: null,
            downloadedVersion: null,
            downloadPercent: null,
            checkedAt: null,
            message: null,
            errorContext: null,
            canRetry: false,
            releaseNotes: [],
            channel: "latest",
          }),
          setUpdateChannel: noop,
          checkForUpdate: noop,
          downloadUpdate: noop,
          installUpdate: noop,
          onUpdateState: unsub,
          cliCommand: { getState: () => Promise.resolve({ supported: false, installedPath: null, launcherPath: null, onPath: false }) },
          webLinks: { setReady: noop, onOpen: unsub },
          appActivation: { setReady: noop, complete: noop, onRequest: unsub },
        },
      });
    })();`);
    await macPage.route("**/*", async (route) => {
      const url = new URL(route.request().url());
      if (url.origin !== "https://company.test") return route.abort();
      const file = route.request().isNavigationRequest()
        ? join(outDir, "index.html")
        : resolve(outDir, "." + url.pathname);
      if (!file.startsWith(outDir + sep)) return route.abort();
      try {
        await route.fulfill({ body: await readFile(file), contentType: types[extname(file)] });
      } catch {
        await route.fulfill({ status: 404 });
      }
    });
    await macPage.goto("https://company.test/company/channels");
    await macPage.locator('[data-slot="composer"]').waitFor();
    for (const vp of [{ width: 1440, height: 900 }, { width: 1280, height: 800 }]) {
      await macPage.setViewportSize(vp);
      for (const sidebarWidth of [null, 296]) {
        const macMetrics = await macPage.evaluate((forcedWidth) => {
          const shell = document.querySelector('[data-app-shell]') as HTMLElement | null;
          if (shell && forcedWidth !== null) shell.style.setProperty("--sidebar-width", `${forcedWidth}px`);
          const header = document.querySelector('[data-slot="desktop-sidebar-header"]');
          const workspaceTitleEl = header?.querySelector('[data-workspace-title]') as HTMLElement | null;
          const footerBrandMark = document.querySelector('[data-slot="nav-column"] [data-slot="sidebar-brand-mark"]');
          const minLeft = header
            ? Math.min(
                ...Array.from(header.querySelectorAll("button, h1")).map(
                  (el) => el.getBoundingClientRect().left,
                ),
              )
            : 0;
          const stage = document.querySelector('[data-slot="stage-body"]')?.getBoundingClientRect();
          const composer = document.querySelector('[data-slot="composer"]')?.getBoundingClientRect();
          return {
            chrome: document.documentElement.dataset.desktopChrome,
            minLeft,
            hasSidebarBrandHeader: Boolean(document.querySelector('[data-slot="sidebar-brand-header"]')),
            hasRedundantWorkspaceHeading: Boolean(document.querySelector('[data-slot="workspace-heading"]')),
            workspaceTitle: workspaceTitleEl?.textContent?.trim() ?? null,
            workspaceTitleTruncated: workspaceTitleEl ? workspaceTitleEl.scrollWidth > workspaceTitleEl.clientWidth + 1 : true,
            footerBrandHasSvg: Boolean(footerBrandMark?.querySelector("svg")),
            footerBrandText: footerBrandMark?.textContent?.trim() ?? "",
            stageRight: stage?.right ?? 0,
            composerBottom: composer?.bottom ?? 0,
            composerHeight: composer?.height ?? 0,
            selects: document.querySelectorAll("select").length,
          };
        }, sidebarWidth);
        assert.equal(macMetrics.chrome, "macos-inset");
        assert.equal(macMetrics.selects, 0);
        assert.equal(macMetrics.hasSidebarBrandHeader, false, "macOS must not render sidebar-brand-header");
        assert.equal(macMetrics.hasRedundantWorkspaceHeading, false, "macOS must not render duplicate workspace-heading");
        assert.equal(macMetrics.workspaceTitle, "Northwind", "macOS desktop header must show active workspace title");
        assert.equal(
          macMetrics.workspaceTitleTruncated,
          false,
          `macOS workspace title must not truncate (sidebarWidth=${sidebarWidth ?? "default"})`,
        );
        assert.equal(macMetrics.footerBrandHasSvg, true, "macOS lower-left footer must render subtle SwarmMark");
        assert.equal(macMetrics.footerBrandText, "", "macOS lower-left footer mark must have no wordmark text");
        assert.ok(macMetrics.minLeft >= 78, `macOS inset controls must clear 78px traffic lights (got ${macMetrics.minLeft})`);
        assert.ok(macMetrics.stageRight >= vp.width - 2, `macOS stage must fill viewport width (${macMetrics.stageRight} vs ${vp.width})`);
        assert.ok(macMetrics.composerHeight >= 40 && macMetrics.composerBottom <= vp.height + 1, `macOS composer must not clip (${macMetrics.composerBottom} vs ${vp.height})`);
      }
    }
  });

  await t.test("host-bound agents across paired and unpaired hosts, Agents and People filter, and skeleton loading frame", async () => {
    await page.setViewportSize({ width: 1440, height: 900 });
    const nav = page.locator('[data-slot="nav-column"]');

    // Phase 1: When NO host is paired in this browser, all hosts still appear with Pair affordances
    // and ZERO relay WebSocket connection attempts occur.
    await page.evaluate(() => {
      (window as unknown as { setFixtureHostDirectory: (mode: boolean | string) => void }).setFixtureHostDirectory("unpaired-only");
    });
    await nav.locator('[data-slot="unpaired-host-row"]').first().waitFor();
    assert.equal(await nav.locator('[data-slot="unpaired-host-row"]').count(), 2);
    assert.equal(await nav.locator('[data-slot="remote-thread-row"]').count(), 0);
    const unpairedSocketAttempts = await page.evaluate(
      () => (window as unknown as { relaySocketAttempts: string[] }).relaySocketAttempts,
    );
    assert.deepEqual(unpairedSocketAttempts, [], "unpaired hosts must never open a relay WebSocket");

    // Phase 2: Mixed mode (Mac mini paired with 2 agents, MacBook Pro unpaired with 1 agent).
    await page.evaluate(() => {
      (window as unknown as { setFixtureHostDirectory: (mode: boolean | string) => void }).setFixtureHostDirectory("mixed");
    });

    // Both Builder and Ops on paired Mac mini appear under Agent threads, plus unpaired MacBook Pro with Pair pill.
    await nav.locator('[data-slot="remote-thread-row"]').first().waitFor();
    assert.equal(await nav.locator('[data-slot="remote-thread-row"]').count(), 2, "both bound agents on Mac mini must appear");
    const remoteTexts = await nav.locator('[data-slot="remote-thread-row"]').allInnerTexts();
    assert.ok(remoteTexts.some((text) => text.includes("Builder") && text.includes("Mac mini")));
    assert.ok(remoteTexts.some((text) => text.includes("Ops") && text.includes("Mac mini")));
    assert.equal(
      await nav.locator('[data-slot="remote-thread-row"][data-remote-host-id="22222222-2222-4222-8222-222222222222"]').count(),
      0,
      "unpaired MacBook Pro must never register as a remote stock thread",
    );

    const unpairedRow = nav.locator('[data-slot="unpaired-host-row"]');
    await unpairedRow.waitFor();
    const unpairedText = await unpairedRow.innerText();
    assert.match(unpairedText, /MacBook Pro/);
    assert.match(unpairedText, /Scout/);
    assert.match(unpairedText, /Pair/);

    // Agents and People rows show host name + presence (not generic External) for host-bound seats.
    const hostBadges = await nav.locator('[data-slot="sidebar-agent-host"]').evaluateAll((els) =>
      els.map((el) => ({
        host: el.getAttribute("data-agent-host-label"),
        presence: el.getAttribute("data-host-presence"),
        text: el.textContent?.trim(),
      })),
    );
    assert.equal(hostBadges.filter((b) => b.host === "Mac mini").length, 2);
    assert.equal(hostBadges.filter((b) => b.host === "MacBook Pro" && b.presence === "not_paired").length, 1);

    // Filter menu: open, filter by Mac mini, People, MCP, empty Unread + MacBook Pro, then Reset.
    const filterTrigger = nav.locator("[data-agents-people-filter-trigger]");
    await filterTrigger.click();
    const filterMenu = page.locator("[data-agents-people-filter-menu]");
    await filterMenu.waitFor();
    assert.ok((await filterMenu.innerText()).includes("Mac mini"));
    assert.ok((await filterMenu.innerText()).includes("MacBook Pro"));
    assert.ok((await filterMenu.innerText()).includes("MCP"));
    assert.ok((await filterMenu.innerText()).includes("External"));

    await filterMenu.locator('[data-filter-runtime="host:11111111-1111-4111-8111-111111111111"]').click();
    await nav.locator('[data-slot="agents-people-filter-bar"]').waitFor();
    assert.equal(await nav.locator('[data-slot="agents-people-filter-count"]').innerText(), "2");
    assert.equal(await nav.locator('[data-entity-kind]').count(), 2);

    await filterMenu.locator('[data-filter-kind="people"]').click();
    assert.equal(await nav.locator('[data-entity-kind="agent"]').count(), 0);
    assert.ok((await nav.locator('[data-entity-kind]').count()) >= 1);

    await filterMenu.locator('[data-filter-runtime="mcp"]').click();
    assert.equal(await nav.locator('[data-entity-kind="agent"]').count(), 1);
    assert.match(await nav.locator('[data-entity-kind="agent"]').innerText(), /Reviewer/);

    await filterMenu.locator('[data-filter-kind="unread"]').click();
    await filterMenu.locator('[data-filter-runtime="host:22222222-2222-4222-8222-222222222222"]').click();
    await page.keyboard.press("Escape");
    await filterMenu.waitFor({ state: "hidden" });
    await nav.locator('[data-slot="agents-people-filter-empty"]').waitFor();
    await nav.locator('[data-slot="agents-people-filter-empty"]').getByRole("button", { name: "Reset" }).click();
    await nav.locator('[data-slot="agents-people-filter-bar"]').waitFor({ state: "hidden" });

    // Synchronous cross-account fence inside the SAME workspace:
    // Select Account A's Mac mini filter, then synchronously switch to Account B in the same
    // workspaceId while Account B's directory RPC is held pending. On that very first synchronous
    // frame before async refresh completes, zero stale filter pill or host labels/rows may render.
    await filterTrigger.click();
    await filterMenu.locator('[data-filter-runtime="host:11111111-1111-4111-8111-111111111111"]').click();
    await page.keyboard.press("Escape");
    await nav.locator('[data-slot="agents-people-filter-bar"]').waitFor();
    const syncSwitchSnapshot = await page.evaluate(() => {
      const w = window as unknown as {
        switchFixtureAccountSameWorkspace: (opts?: { holdDirectory?: boolean }) => void;
      };
      w.switchFixtureAccountSameWorkspace({ holdDirectory: true });
      const navEl = document.querySelector('[data-slot="nav-column"]');
      const text = navEl?.textContent ?? "";
      return {
        filterBars: document.querySelectorAll('[data-slot="agents-people-filter-bar"]').length,
        remoteRows: document.querySelectorAll('[data-slot="remote-thread-row"]').length,
        unpairedRows: document.querySelectorAll('[data-slot="unpaired-host-row"]').length,
        hostBadges: document.querySelectorAll('[data-slot="sidebar-agent-host"]').length,
        hasMacMini: text.includes("Mac mini"),
        hasMacBook: text.includes("MacBook Pro"),
      };
    });
    assert.deepEqual(syncSwitchSnapshot, {
      filterBars: 0,
      remoteRows: 0,
      unpairedRows: 0,
      hostBadges: 0,
      hasMacMini: false,
      hasMacBook: false,
    });

    // Release Account B's directory RPC and verify Account B's own host appears cleanly with zero Account A bleed.
    await page.evaluate(() => {
      (window as unknown as { releaseFixtureDirectoryReads: () => void }).releaseFixtureDirectoryReads();
    });
    await nav.locator('[data-slot="unpaired-host-row"]', { hasText: "Linux Box" }).waitFor();
    assert.equal((await nav.innerText()).includes("Mac mini"), false);
    assert.equal((await nav.innerText()).includes("MacBook Pro"), false);

    // Same-login/same-workspace viewGeneration bump (no CompanyWorkspace remount):
    // Select Account B's Linux Box filter, bump viewGeneration synchronously while RPC is held,
    // and verify the filter pill and Linux Box rows vanish synchronously on that very first render frame.
    await nav.locator("[data-agents-people-filter-trigger]").click();
    await page.locator('[data-filter-runtime="host:33333333-3333-4333-8333-333333333333"]').click();
    await page.keyboard.press("Escape");
    await nav.locator('[data-slot="agents-people-filter-bar"]').waitFor();
    const syncGenSnapshot = await page.evaluate(() => {
      const w = window as unknown as {
        bumpFixtureViewGeneration: (opts?: { holdDirectory?: boolean }) => void;
      };
      w.bumpFixtureViewGeneration({ holdDirectory: true });
      const navEl = document.querySelector('[data-slot="nav-column"]');
      const text = navEl?.textContent ?? "";
      return {
        filterBars: document.querySelectorAll('[data-slot="agents-people-filter-bar"]').length,
        unpairedRows: document.querySelectorAll('[data-slot="unpaired-host-row"]').length,
        hostBadges: document.querySelectorAll('[data-slot="sidebar-agent-host"]').length,
        hasLinuxBox: text.includes("Linux Box"),
      };
    });
    assert.deepEqual(syncGenSnapshot, {
      filterBars: 0,
      unpairedRows: 0,
      hostBadges: 0,
      hasLinuxBox: false,
    });
    await page.evaluate(() => {
      (window as unknown as { releaseFixtureDirectoryReads: () => void }).releaseFixtureDirectoryReads();
      (window as unknown as { setFixtureHostDirectory: (mode: boolean | string) => void }).setFixtureHostDirectory("mixed");
    });
    await nav.locator('[data-slot="unpaired-host-row"]', { hasText: "MacBook Pro" }).waitFor();

    // Clicking unpaired host row navigates to /settings/hosts.
    await unpairedRow.click();
    await page.waitForURL("**/settings/hosts");
    await page.getByRole("heading", { name: "Hosts & devices" }).waitFor();

    // Return to channels and verify clicking an unpaired bound agent also navigates to /settings/hosts.
    await page.goto("https://company.test/company/channels");
    await page.evaluate(() => {
      (window as unknown as { setFixtureHostDirectory: (mode: boolean | string) => void }).setFixtureHostDirectory("mixed");
    });
    await nav.locator('[data-slot="unpaired-host-row"]').waitFor();
    await nav.locator('[data-entity-kind="agent"]', { hasText: "Scout" }).click();
    await page.waitForURL("**/settings/hosts");
    await page.getByRole("heading", { name: "Hosts & devices" }).waitFor();

    // Auto-pairing (pending) host shows quiet Connecting row with zero Pair pill.
    await page.goto("https://company.test/company/channels");
    await page.evaluate(() => {
      (window as unknown as { setFixtureHostDirectory: (mode: boolean | string) => void }).setFixtureHostDirectory("connecting");
    });
    const connectingRow = nav.locator('[data-slot="connecting-host-row"]');
    await connectingRow.waitFor();
    assert.equal(await nav.locator('[data-slot="unpaired-host-row"]').count(), 0);
    assert.match(await connectingRow.innerText(), /MacBook Pro/);
    assert.match(await connectingRow.innerText(), /Connecting/);
    assert.doesNotMatch(await connectingRow.innerText(), /\bPair\b/);

    // Instant skeleton loading frame replaces blank "Loading workspace..." notice.
    await page.evaluate(() => {
      (window as unknown as { setFixtureLoading: (loading: boolean) => void }).setFixtureLoading(true);
    });
    await page.locator('[data-slot="workspace-skeleton-shell"]').waitFor();
    assert.equal(await page.locator('[data-slot="nav-channels-skeleton"]').count(), 1);
    assert.equal(await page.locator('[data-slot="nav-agents-skeleton"]').count(), 1);
    assert.equal(await page.locator('[data-slot="stage-feed-skeleton"]').count(), 1);
    assert.equal(await page.getByText("Loading workspace...").count(), 0);
    await page.evaluate(() => {
      (window as unknown as { setFixtureLoading: (loading: boolean) => void }).setFixtureLoading(false);
      (window as unknown as { setFixtureHostDirectory: (mode: boolean | string) => void }).setFixtureHostDirectory(false);
    });
    await page.goto("https://company.test/company/channels");
    await page.locator('[data-slot="nav-column"]').waitFor();
  });

  await t.test("Agents and People + menu and Roster Add agent CTA open clean dialogs", async () => {
    const nav = page.locator('[data-slot="nav-column"]');
    const addBtn = nav.getByRole("button", { name: "Add agent or person" });
    await addBtn.click();
    await page.getByRole("menuitem", { name: "New agent" }).waitFor();
    await page.getByRole("menuitem", { name: "Add existing agent" }).waitFor();
    await page.getByRole("menuitem", { name: "Invite a person" }).waitFor();

    await page.getByRole("menuitem", { name: "Invite a person" }).click();
    const inviteDialog = page.locator('[data-slot="invite-person-dialog"]');
    await inviteDialog.waitFor();
    await inviteDialog.getByRole("button", { name: "Cancel" }).click();
    await inviteDialog.waitFor({ state: "hidden" });

    await addBtn.click();
    await page.getByRole("menuitem", { name: "Add existing agent" }).click();
    const existingDialog = page.getByRole("dialog", { name: "Add existing agent" });
    await existingDialog.waitFor();
    await page.keyboard.press("Escape");
    await existingDialog.waitFor({ state: "hidden" });

    await nav.getByRole("button", { name: "Agents", exact: true }).click();
    await page.waitForURL("**/company/roster");
    const rosterAddBtn = page.locator('[data-slot="agents-add-button"]');
    await rosterAddBtn.waitFor();
    await rosterAddBtn.click();
    const addAgentDialog = page.getByRole("dialog", { name: "Add an agent" });
    await addAgentDialog.waitFor();
    await page.keyboard.press("Escape");
    await addAgentDialog.waitFor({ state: "hidden" });
  });

  await page.locator('[data-slot="nav-column"]').getByRole("button", { name: "Settings", exact: true }).click();
  await page.getByRole("heading", { name: "Workspace", exact: true }).waitFor();
  await page.getByRole("textbox", { name: "Search settings" }).fill("pair");
  await page.getByRole("link", { name: "Hosts & devices" }).click();
  await page.getByRole("heading", { name: "Hosts & devices" }).waitFor();
  assert.equal(await page.locator('[data-slot="manual-remote-pairing"]').getAttribute("open"), null);

  await page.getByRole("textbox", { name: "Search settings" }).fill("telemetry");
  await page.getByRole("link", { name: "Debug", exact: true }).click();
  await page.getByRole("heading", { name: "Debug", exact: true }).waitFor();
  await page.locator('[data-slot="debug-connection-summary"]').waitFor();
  await page.locator('[data-slot="debug-hosts-table"]').waitFor();
  await page.locator('[data-slot="debug-events-list"]').waitFor();
  await page.getByRole("button", { name: "Copy diagnostics" }).waitFor();

  // Control keys view must redact foreign legacy installationKey snapshots and show owned ones.
  await page.evaluate(`(() => {
    window.__csTestLegacyKeyMode = "foreign";
    window.commonswarmDesktop = {
      getLocalHostStatus() {
        const owned = window.__csTestLegacyKeyMode === "owned";
        const ownerUserId = owned
          ? "U-MAYA"
          : "ffff2222-2222-4222-8222-222222222222";
        return Promise.resolve({
          ok: true,
          data: {
            mode: "embedded",
            state: "running",
            engineBundled: true,
            bundledEngineSha256: "abc123",
            appVersion: "0.3.26",
            deviceId: "11111111-1111-4111-8111-111111111111",
            deviceGeneration: 7,
            ownerUserId,
            engineReady: true,
            brokerReady: true,
            relayReady: true,
            upgradeApplied: false,
            errorCode: null,
            errorMessage: null,
            installationKey: {
              keyId: owned ? "inst-owned-legacy-key-1234" : "inst-foreign-legacy-key-9999",
              fingerprintSha256: "deadbeef".repeat(8),
            },
          },
        });
      },
      onLocalHostStatusChanged() { return () => {}; },
      detectLocalProviders() { return Promise.resolve({ ok: true, data: [] }); },
      setupLocalHost() { return Promise.resolve({ ok: false, error: { code: "unsupported", message: "stub" } }); },
      pairLocalHost() { return Promise.resolve({ ok: false, error: { code: "unsupported", message: "stub" } }); },
      launchNativeAgent() { return Promise.resolve({ ok: false, error: { code: "unsupported", message: "stub" } }); },
    };
  })()`);
  await page.getByRole("textbox", { name: "Search settings" }).fill("control");
  await page.getByRole("link", { name: "Control keys", exact: true }).click();
  await page.getByRole("heading", { name: "Control keys", exact: true }).waitFor();
  await page.getByText("Active client keys").waitFor();
  await page.waitForTimeout(150);
  const foreignControlKeysText = await page.getByRole("dialog", { name: "Settings" }).innerText();
  assert.equal(
    foreignControlKeysText.includes("inst-foreign-legacy-key-9999"),
    false,
    "Control keys view must never render foreign legacy installationKey.keyId",
  );
  assert.equal(
    foreignControlKeysText.includes("Installation key"),
    false,
    "Control keys view must hide Installation key card for foreign legacy snapshot",
  );

  await page.evaluate(() => {
    (window as unknown as Record<string, unknown>).__csTestLegacyKeyMode = "owned";
  });
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await page.getByText("inst-owned-legacy-key-1234").waitFor();
  await page.evaluate(() => {
    const w = window as unknown as Record<string, unknown>;
    delete w.commonswarmDesktop;
    delete w.__csTestLegacyKeyMode;
  });
  await page.getByRole("textbox", { name: "Search settings" }).fill("");

  await page.getByRole("link", { name: "Accounts", exact: true }).click();
  const settings = page.getByRole("dialog", { name: "Settings" });
  await settings.getByRole("heading", { name: "Accounts", exact: true }).waitFor();
  assert.deepEqual(await populate(), [1, 1, 1, 1, 1, 1]);
  await settings.getByRole("button", { name: "Sign out", exact: true }).first().click();
  await settings.getByRole("button", { name: "Confirm sign out", exact: true }).click();
  await page.getByRole("heading", { name: "Sign in", exact: true }).waitFor();
  await page.waitForFunction(() =>
    (window as Window & { inspectStockStores: () => number[] }).inspectStockStores().every(count => count === 0));
  assert.deepEqual(await counts(), [0, 0, 0, 0, 0, 0]);
  assert.equal(await page.evaluate(() => Object.values(window.localStorage).some(value => value.includes("scope-canary"))), false);
  assert.deepEqual(errors, []);
});
