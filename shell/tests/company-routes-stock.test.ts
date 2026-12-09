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
  const previous = process.env.SHELL_STOCK_ENTRY;
  process.env.SHELL_STOCK_ENTRY = "1";
  try {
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
  } finally {
    if (previous === undefined) delete process.env.SHELL_STOCK_ENTRY;
    else process.env.SHELL_STOCK_ENTRY = previous;
  }

  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage();
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  const types: Record<string, string> = {
    ".js": "text/javascript",
    ".css": "text/css",
    ".html": "text/html",
    ".woff2": "font/woff2",
  };
  await page.route("**/*", async (route) => {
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

  for (const path of ["/company", "/company/obsolete", "/company/obsolete/detail"]) {
    await page.goto("https://company.test" + path);
    await page.waitForURL("**/company/channels");
    await page.locator('[data-slot="chat"]').waitFor();
  }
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
