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
    return ["/draft/example", "/engine/thread", "/settings/providers"].map(matchRoute);
  });
  assert.deepEqual(matched, [
    "/_chat/draft/$draftId",
    "/_chat/$environmentId/$threadId",
    "/_chat/settings/providers",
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

  // H1 regression: stock user-text stores stay strictly memory-only and reset across account/workspace switches.
  const isolation = await page.evaluate(() => {
    window.localStorage.clear();
    const { stockStores } = window as Window & {
      stockStores: {
        setStockDraftScope: (scope: string | undefined) => void;
        useComposerDraftStore: {
          getState: () => {
            setPrompt: (target: { kind: "thread"; environmentId: string; threadId: string }, prompt: string) => void;
            draftsByThreadKey: Record<string, { prompt?: string }>;
          };
        };
        usePromptStashStore: {
          getState: () => {
            entries: ReadonlyArray<{ id: string; prompt: string }>;
            stashEntry: (entry: {
              id: string;
              createdAt: string;
              prompt: string;
              attachments: [];
              droppedImageNames: [];
            }) => { full: boolean; written: boolean; durable: boolean };
          };
        };
        useSearchQueryHistoryStore: {
          getState: () => {
            queries: ReadonlyArray<string>;
            remember: (query: string) => void;
          };
        };
        usePullRequestReviewStore: {
          getState: () => {
            commentBodies: Record<string, string>;
            summaries: Record<string, string>;
            setCommentBody: (key: string, body: string) => void;
            setSummary: (key: string, body: string) => void;
          };
        };
        writeTriageOutbox: (envId: string, threadId: string) => number;
        readTriageOutboxCount: () => number;
      };
    };

    stockStores.setStockDraftScope("acct-a:ws-1:env-a");
    const stashed = stockStores.usePromptStashStore.getState().stashEntry({
      id: "stash-a",
      createdAt: "2026-12-08T00:00:00.000Z",
      prompt: "Account A secret prompt",
      attachments: [],
      droppedImageNames: [],
    });
    stockStores.useSearchQueryHistoryStore.getState().remember("secret query A");
    stockStores.usePullRequestReviewStore.getState().setCommentBody("pr-a", "Account A review note");
    stockStores.usePullRequestReviewStore.getState().setSummary("pr-a", "Account A summary");
    stockStores.useComposerDraftStore.getState().setPrompt(
      { kind: "thread", environmentId: "env-a", threadId: "thr-a" },
      "Account A draft text",
    );
    stockStores.writeTriageOutbox("env-a", "thr-a");

    const beforeSwitch = {
      stashed,
      stashCount: stockStores.usePromptStashStore.getState().entries.length,
      searchCount: stockStores.useSearchQueryHistoryStore.getState().queries.length,
      prBodyCount: Object.keys(stockStores.usePullRequestReviewStore.getState().commentBodies).length,
      prSummaryCount: Object.keys(stockStores.usePullRequestReviewStore.getState().summaries).length,
      draftCount: Object.keys(stockStores.useComposerDraftStore.getState().draftsByThreadKey).length,
      outboxCount: stockStores.readTriageOutboxCount(),
      localStorageKeys: Object.keys(window.localStorage),
    };

    stockStores.setStockDraftScope("acct-b:ws-2:env-b");
    const afterAccountSwitch = {
      stashEntries: stockStores.usePromptStashStore.getState().entries,
      searchQueries: stockStores.useSearchQueryHistoryStore.getState().queries,
      prCommentBodies: stockStores.usePullRequestReviewStore.getState().commentBodies,
      prSummaries: stockStores.usePullRequestReviewStore.getState().summaries,
      draftsByThreadKey: stockStores.useComposerDraftStore.getState().draftsByThreadKey,
      outboxCount: stockStores.readTriageOutboxCount(),
      localStorageKeys: Object.keys(window.localStorage),
    };

    stockStores.setStockDraftScope(undefined);
    return {
      beforeSwitch,
      afterAccountSwitch,
      finalLocalStorageKeys: Object.keys(window.localStorage),
    };
  });
  assert.deepEqual(isolation.beforeSwitch.stashed, { full: false, written: true, durable: true });
  assert.equal(isolation.beforeSwitch.stashCount, 1);
  assert.equal(isolation.beforeSwitch.searchCount, 1);
  assert.equal(isolation.beforeSwitch.prBodyCount, 1);
  assert.equal(isolation.beforeSwitch.prSummaryCount, 1);
  assert.equal(isolation.beforeSwitch.draftCount, 1);
  assert.equal(isolation.beforeSwitch.outboxCount, 1);
  assert.deepEqual(isolation.beforeSwitch.localStorageKeys, []);
  assert.deepEqual(isolation.afterAccountSwitch.stashEntries, []);
  assert.deepEqual(isolation.afterAccountSwitch.searchQueries, []);
  assert.deepEqual(isolation.afterAccountSwitch.prCommentBodies, {});
  assert.deepEqual(isolation.afterAccountSwitch.prSummaries, {});
  assert.deepEqual(isolation.afterAccountSwitch.draftsByThreadKey, {});
  assert.equal(isolation.afterAccountSwitch.outboxCount, 0);
  assert.deepEqual(isolation.afterAccountSwitch.localStorageKeys, []);
  assert.deepEqual(isolation.finalLocalStorageKeys, []);
  assert.deepEqual(errors, []);
});
