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
    await page.getByRole("combobox", { name: "Channel" }).selectOption("ch-hiring");
    await setMessage(markdown, "current", true);
    assert.deepEqual(await message.locator('[data-slot="mention"]').allTextContents(), ["@Reviewer"]);
    await page.getByRole("combobox", { name: "Channel" }).selectOption("ch-launch");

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
    await page.getByRole("combobox", { name: "Channel" }).selectOption("ch-general");
    assert.equal((await page.getByRole("textbox", { name: "Message #general" }).innerText()).trim(), "");
    await page.getByRole("combobox", { name: "Channel" }).selectOption("ch-launch");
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
    assert.equal(await page.getByRole("combobox", { name: "Channel" }).inputValue(), "ch-billing");

    await open();
    const input = dialog.locator("input").first();
    await input.fill("workspace member");
    await find("Workspace member").waitFor();
    await input.fill("group dm");
    await find("Operations group").click();
    await page.waitForURL("**/company/dms");
    await page.locator('[aria-label="Direct message"] option[value="dm-group"]:checked').waitFor({ state: "attached" });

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
      "/settings/workspace", "/settings/accounts", "/settings/hosts", "/settings/control-keys",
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
    "/_chat/settings/control-keys",
  ]);
  for (const [label, slot] of [
    ["Direct messages", "chat"],
    ["To-dos", "waiting"],
    ["Roster", "agents"],
    ["Brain", "brain"],
    ["Files", "files"],
  ]) {
    await page.getByRole("link", { name: label, exact: true }).click();
    await page.locator(`[data-slot="${slot}"]`).first().waitFor();
    if (label === "Direct messages") {
      assert.ok(await page.getByRole("combobox", { name: "Direct message" }).inputValue());
    }
  }
  assert.equal(await page.locator("body").getAttribute("data-memories-refreshed"), "true");
  assert.equal(await page.locator("body").getAttribute("data-files-refreshed"), "true");
  const filter = page.getByPlaceholder("Filter files…");
  await filter.fill("private filter");
  await page.getByRole("combobox", { name: "Workspace" }).selectOption("ws-harbor");
  await page.getByText("Other workspace file", { exact: true }).first().waitFor();
  assert.equal(await filter.inputValue(), "");

  // Populate all five stores, then exercise the workspace selector and sign-out.
  const populate = () => page.evaluate(() =>
    (window as Window & { populateStockStores: () => number[] }).populateStockStores());
  const counts = () => page.evaluate(() =>
    (window as Window & { inspectStockStores: () => number[] }).inspectStockStores());
  assert.deepEqual(await populate(), [1, 1, 1, 1, 1, 1]);
  await page.getByRole("combobox", { name: "Workspace" }).selectOption("ws-northwind");
  await page.waitForFunction(() =>
    (window as Window & { inspectStockStores: () => number[] }).inspectStockStores().every(count => count === 0));
  assert.deepEqual(await counts(), [0, 0, 0, 0, 0, 0]);

  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("heading", { name: "Workspace", exact: true }).waitFor();
  await page.getByRole("textbox", { name: "Search settings" }).fill("pair");
  await page.getByRole("link", { name: "Hosts & pairing" }).click();
  await page.getByRole("heading", { name: "Hosts & pairing" }).waitFor();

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
