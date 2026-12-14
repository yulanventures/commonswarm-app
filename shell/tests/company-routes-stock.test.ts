import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { extname, join, resolve, sep } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { chromium } from "playwright-core";
import { generateStockRoutes } from "../apps/web/vite/stock-routes.mjs";

import { scrubAuthCallbackUrl } from "../packages/runtime/src/oauth-callback-url.ts";
import { encodeMemberInvite } from "../../site/src/lib/member-invite.ts";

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
  // Set CS_SHELL_SHOTS to a directory to keep screenshots of the real stock build, dark and light.
  const shotDir = process.env.CS_SHELL_SHOTS ? resolve(process.env.CS_SHELL_SHOTS) : null;
  if (shotDir) await mkdir(shotDir, { recursive: true });
  const shot = async (name: string) => {
    if (!shotDir) return;
    const was = await page.evaluate(() => ({
      theme: document.documentElement.getAttribute("data-theme"),
      dark: document.documentElement.classList.contains("dark"),
    }));
    const apply = (theme: string | null, dark: boolean) =>
      page.evaluate(([nextTheme, nextDark]) => {
        const root = document.documentElement;
        if (nextTheme === null) root.removeAttribute("data-theme");
        else root.setAttribute("data-theme", nextTheme as string);
        root.classList.toggle("dark", nextDark as boolean);
      }, [theme, dark] as const);
    // Let an opening dialog or menu finish fading in.
    await page.waitForTimeout(300);
    for (const theme of ["dark", "light"] as const) {
      await apply(theme, theme === "dark");
      // Colours ease from one theme to the other; a picture taken at once catches them halfway.
      await page.waitForTimeout(350);
      await page.screenshot({ path: join(shotDir, `${name}-${theme}.png`) });
    }
    await apply(was.theme, was.dark);
  };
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

  const builderPath = "/stock-d1111111-1111-4111-8111-111111111111-1-1/thr-mac-mini-builder";
  type ColdWindow = Window & {
    releasePin(): void;
    holdRefresh(outcome?: "keep" | "revoke" | "error" | "throw"): void;
    switchFixtureAccountSameWorkspace(options?: { readonly holdDirectory?: boolean }): void;
    observeFixtureDirectory(): Promise<void>;
    fixtureHostCount(): number;
    fixtureDirectoryReady: boolean;
    setBuilderActive(active: boolean): void;
    hasBuilderRelay(): boolean;
    refreshStarted: boolean;
    navigateTo(path: string): void;
    releaseFixtureDirectoryReads(): void;
    refreshFixtureDirectory(): void;
    failRelay(): void;
    connectBuilder(): void;
    allowBuilderRetry(): void;
    switchConnectionWorkspace(): void;
    changeLocalAssignment(): void;
    finishVerification(outcome: "ok" | "wrong" | "reassigned"): void;
    fixtureMenuCalls: string[][];
    relayPairingChecks: string[];
    releaseBindings(): void;
    registering: boolean;
    releasePool(): void;
    replacements: number;
  };
  await page.addInitScript(() => {
    if (!location.search.includes("cold=")) return;
    const w = window as ColdWindow;
    w.replacements = 0;
    const replace = history.replaceState.bind(history);
    history.replaceState = (state, title, url) => {
      if (url && new URL(url, location.href).pathname === "/company/channels") w.replacements++;
      replace(state, title, url);
    };
  });
  const replacements = () => page.evaluate(() => (window as ColdWindow).replacements);
  const activeBuilder = page.locator('[data-pending-thread][aria-current="page"]').filter({ hasText: "Builder" });
  const releaseDirectory = () => page.evaluate(() => (window as ColdWindow).releaseFixtureDirectoryReads());
  const connectBuilder = async () => {
    await page.waitForFunction(() => typeof (window as ColdWindow).connectBuilder === "function");
    await page.evaluate(() => (window as ColdWindow).connectBuilder());
    await activeBuilder.waitFor();
  };
  const openBuilder = async () => {
    await page.goto("https://company.test" + builderPath + "?cold=held");
    await page.locator('[data-slot="nav-column"]').waitFor();
    await releaseDirectory();
    await connectBuilder();
    return page.locator('[data-slot="sidebar-inset"]').elementHandle();
  };
  const refreshDirectory = async (outcome: "keep" | "revoke" | "error" | "throw" = "keep") => {
    await page.evaluate((result) => {
      const fixture = window as ColdWindow;
      fixture.holdRefresh(result);
      fixture.refreshFixtureDirectory();
    }, outcome);
    await page.waitForFunction(() => (window as ColdWindow).refreshStarted);
  };

  await t.test("directory refresh keeps the connected thread mounted", async () => {
    const thread = await openBuilder();
    await refreshDirectory();
    assert.equal(await thread.evaluate((node) => node.isConnected), true);
    assert.equal(await activeBuilder.isVisible(), true);
    assert.equal(await page.evaluate(() => (window as ColdWindow).hasBuilderRelay()), true);
    await releaseDirectory();
    await activeBuilder.locator('[data-agent-host-label="Studio"]').waitFor();
    assert.equal(await thread.evaluate((node) => node.isConnected), true);
    assert.equal(await page.evaluate(() => (window as ColdWindow).hasBuilderRelay()), true);
    assert.equal(await replacements(), 0);
  });

  for (const outcome of ["revoke", "error", "throw"] as const) {
    await t.test(`directory refresh closes the open thread only after settlement (${outcome})`, async () => {
      const thread = await openBuilder();
      await refreshDirectory(outcome);
      assert.equal(await thread.evaluate((node) => node.isConnected), true);
      assert.equal(await activeBuilder.isVisible(), true);
      assert.equal(await page.evaluate(() => (window as ColdWindow).hasBuilderRelay()), true);
      await releaseDirectory();
      await page.waitForURL("**/company/channels");
      assert.equal(await thread.evaluate((node) => node.isConnected), false);
      assert.equal(await activeBuilder.count(), 0);
      assert.equal(await page.evaluate(() => (window as ColdWindow).hasBuilderRelay()), false);
      assert.equal(await replacements(), 1);
    });
  }

  await t.test("directory refresh defers a cold link to a newly bound thread", async () => {
    await page.goto("https://company.test/company/channels?cold=unbound");
    await page.locator('[data-slot="chat"]').waitFor();
    await releaseDirectory();
    const scout = page.locator('[data-agent-host-label="MacBook Pro"]');
    await scout.waitFor();
    await refreshDirectory();
    await page.evaluate((path) => {
      const w = window as ColdWindow;
      w.replacements = 0;
      w.navigateTo(path);
    }, builderPath);
    await page.waitForFunction(() =>
      (window as ColdWindow).replacements > 0 || !document.querySelector('[data-slot="chat"]'));
    assert.equal(await replacements(), 0);
    assert.equal(await activeBuilder.count(), 0);
    assert.equal(await scout.isVisible(), true);
    await releaseDirectory();
    await connectBuilder();
    assert.equal(new URL(page.url()).pathname, builderPath);
    assert.equal(await replacements(), 0);
  });

  await t.test("directory refresh keeps the Settings Hosts list visible", async () => {
    await page.goto("https://company.test/settings/hosts?cold=unbound");
    await page.getByRole("heading", { name: "Hosts & devices" }).waitFor();
    await releaseDirectory();
    const hosts = page.locator('[data-slot="owner-host-row"]');
    await hosts.filter({ hasText: "Mac mini" }).waitFor();
    await page.evaluate(() => (window as ColdWindow).holdRefresh());
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await page.waitForFunction(() => (window as ColdWindow).refreshStarted);
    assert.equal(await hosts.filter({ hasText: "Mac mini" }).isVisible(), true);
    assert.equal(await hosts.count(), 2);
    await releaseDirectory();
    await hosts.filter({ hasText: "Studio" }).waitFor();
    assert.equal(await hosts.count(), 2);
  });

  await t.test("same-workspace account switch hides the prior account's host directory while held", async () => {
    await page.goto("https://company.test/settings/hosts?cold=unbound");
    await page.getByRole("heading", { name: "Hosts & devices" }).waitFor();
    await releaseDirectory();
    const hosts = page.locator('[data-slot="owner-host-row"]');
    await hosts.filter({ hasText: "Mac mini" }).waitFor();
    assert.equal(await hosts.count(), 2);
    await page.evaluate(() => (window as ColdWindow).observeFixtureDirectory());
    await page.waitForFunction(() => (window as ColdWindow).fixtureHostCount() === 2);

    await page.evaluate(() => {
      const w = window as ColdWindow;
      w.refreshStarted = false;
      w.switchFixtureAccountSameWorkspace({ holdDirectory: true });
    });
    await page.waitForFunction(() => (window as ColdWindow).refreshStarted);
    assert.equal(await hosts.count(), 0);
    assert.equal(await hosts.filter({ hasText: "Mac mini" }).count(), 0);
    assert.equal(await page.evaluate(() => (window as ColdWindow).hasBuilderRelay()), false);
    assert.equal(await page.evaluate(() => (window as ColdWindow).fixtureHostCount()), 0);

    await releaseDirectory();
    await hosts.filter({ hasText: "Linux Box" }).waitFor();
    assert.equal(await hosts.count(), 1);
    await page.waitForFunction(() => (window as ColdWindow).fixtureHostCount() === 1);
    assert.equal(await hosts.filter({ hasText: "Mac mini" }).count(), 0);
  });

  await t.test("a stale directory binding cannot connect until the roster admits it and is dropped on removal", async () => {
    await page.goto("https://company.test/company/channels?cold=stale");
    const row = page.locator("[data-pending-thread]", { hasText: "Builder" });
    await page.locator('[data-slot="nav-column"]').waitFor();
    await releaseDirectory();
    await page.waitForFunction(() => (window as ColdWindow).fixtureDirectoryReady);
    assert.equal(await row.count(), 0);
    assert.equal(await page.evaluate(() => (window as ColdWindow).hasBuilderRelay()), false);
    assert.equal(await page.evaluate(() => typeof (window as ColdWindow).connectBuilder), "undefined");
    await page.evaluate(() => (window as ColdWindow).setBuilderActive(true));
    await row.waitFor();
    await row.click();
    await row.getByText("Connecting", { exact: true }).waitFor();
    assert.equal(new URL(page.url()).pathname, "/company/channels");
    await connectBuilder();
    assert.equal(new URL(page.url()).pathname, builderPath);
    await page.evaluate(() => (window as ColdWindow).setBuilderActive(false));
    await page.waitForURL("**/company/channels");
    await page.waitForFunction(() => !(window as ColdWindow).hasBuilderRelay());
    assert.equal(await row.count(), 0);
  });

  await t.test("cold remote thread waits for scope, directory publication and relay registration", async () => {
    await page.goto("https://company.test" + builderPath + "?cold=remote");
    await page.locator('[data-slot="nav-column"]').waitFor();
    assert.equal(await replacements(), 0);
    await page.evaluate(() => (window as ColdWindow).releasePin());
    await releaseDirectory();
    await page.waitForFunction(() => typeof (window as ColdWindow).connectBuilder === "function");
    assert.equal(await replacements(), 0);
    assert.equal(await activeBuilder.count(), 0);
    await page.evaluate(() => (window as ColdWindow).connectBuilder());
    await activeBuilder.waitFor();
    assert.equal(new URL(page.url()).pathname, builderPath);
    assert.equal(await replacements(), 0);
  });

  await t.test("cold thread redirects when relay registration fails", async () => {
    await page.goto("https://company.test" + builderPath + "?cold=held");
    await page.locator('[data-slot="nav-column"]').waitFor();
    assert.equal(await replacements(), 0);
    await page.evaluate(() => (window as ColdWindow).releaseFixtureDirectoryReads());
    await page.waitForFunction(() => typeof (window as ColdWindow).failRelay === "function");
    await page.evaluate(() => (window as ColdWindow).failRelay());
    await page.waitForURL("**/company/channels");
    assert.equal(await replacements(), 1);
  });

  await t.test("cold missing thread redirects once after an empty registry is published", async () => {
    await page.goto("https://company.test/env-missing/thr-missing?cold=missing");
    await page.waitForURL("**/company/channels");
    assert.equal(await replacements(), 1);
  });

  await t.test("cold thread directory error, missing workspace and sign-out each redirect once", async () => {
    for (const query of ["cold=error", "cold=missing&empty=1", "cold=signed-out"]) {
      await page.goto("https://company.test" + builderPath + "?" + query);
      await page.waitForURL("**/company/channels");
      assert.equal(await replacements(), 1, query);
      if (query.includes("empty")) await page.getByRole("button", { name: "Create workspace", exact: true }).waitFor();
      if (query.includes("signed-out")) await page.getByRole("heading", { name: "Sign in", exact: true }).waitFor();
    }
  });

  await t.test("company and non-thread routes do not wait for the directory", async () => {
    await page.goto("https://company.test/company/roster?cold=held");
    await page.locator('[data-slot="nav-column"]').waitFor();
    assert.equal(new URL(page.url()).pathname, "/company/roster");
    await page.goto("https://company.test/issues?cold=held");
    await page.waitForURL("**/company/channels");
    assert.equal(await replacements(), 1);
  });

  await t.test("cold Desktop thread waits for local bindings and the matching pool registration", async () => {
    const path = "/env-builder/thr-mac-mini-builder";
    await page.goto("https://company.test" + path + "?cold=local");
    await page.locator('[data-slot="nav-column"]').waitFor();
    assert.equal(await page.locator('[data-pending-thread]').count(), 0, "desktop identity must settle before remote discovery");
    assert.equal(await replacements(), 0);
    await page.evaluate(() => (window as ColdWindow).releaseBindings());
    await page.waitForFunction(() => (window as ColdWindow).registering);
    assert.equal(await replacements(), 0);
    await page.evaluate(() => (window as ColdWindow).releasePool());
    await activeBuilder.waitFor();
    assert.equal(new URL(page.url()).pathname, path);
    assert.equal(await replacements(), 0);
  });

  const connection = page.locator("[data-agent-connection]");
  const builder = page.locator("[data-pending-thread]", { hasText: "Builder" });
  await t.test("an older installation with the same name stays in Settings with its agents and last contact", async () => {
    await page.goto("https://company.test/company/channels?cold=older-installation");
    await builder.waitFor();
    const nav = page.locator('[data-slot="nav-column"]');
    await nav.locator("[data-pending-thread]", { hasText: "Scout" }).waitFor();
    assert.doesNotMatch(await nav.innerText(), /Update host|Scribe|Older installation|MacBook Pro \(2\)/);
    await page.goto("https://company.test/settings/hosts?cold=older-installation");
    const older = page.locator("details").filter({ hasText: "Older installations" });
    await older.locator("summary").waitFor();
    assert.equal(await older.getAttribute("open"), null);
    assert.equal(await page.locator('[data-slot="owner-host-row"]', { hasText: "Scribe" }).count(), 0);
    await older.locator("summary").click();
    assert.match(await older.innerText(), /MacBook Pro[\s\S]*Last seen [^\n]*2025[\s\S]*Scribe/);
    assert.doesNotMatch(await older.innerText(), /No agents|Update host|44444444|thr-previous/);
    assert.doesNotMatch(await page.locator("body").innerText(), /Update host|Update CommonSwarm on/);
    await shot("previous-installation");
  });

  await t.test("an unavailable thread leaves its computer online and retries only the chosen thread", async () => {
    await page.goto("https://company.test/settings/hosts?cold=mixed-presence");
    const mini = page.locator('[data-slot="owner-host-row"]').filter({ hasText: "Mac mini" });
    await builder.getByText("Unavailable").waitFor({ state: "attached" });
    await mini.getByText("Online", { exact: true }).waitFor();
    assert.equal(await mini.getAttribute("data-presence"), "online");
    assert.doesNotMatch(await mini.innerText(), /Offline|Verify|Update host/);

    await page.goto("https://company.test/company/roster?cold=mixed-presence");
    const failedRow = page.locator('[data-slot="agent-row"]').filter({ hasText: "Builder" });
    const open = failedRow.getByRole("button", { name: /Open Builder's thread .*unavailable/i });
    await open.waitFor();
    assert.match(await failedRow.innerText(), /Mac mini · Online/);
    await open.click();
    await connection.getByRole("button", { name: "Try again" }).waitFor();
    assert.equal(new URL(page.url()).pathname, "/company/roster");

    await page.goto("https://company.test/company/channels?cold=mixed-presence");
    await builder.getByText("Unavailable").waitFor();
    await builder.locator('[data-host-presence="online"]').waitFor();
    const ops = page.locator("[data-pending-thread]", { hasText: "Ops" });
    assert.doesNotMatch(await ops.innerText(), /Offline|Unavailable|Connecting/);
    await builder.click();
    const retry = connection.getByRole("button", { name: "Try again" });
    await retry.waitFor();
    assert.match(await connection.innerText(), /Builder[\s\S]*Mac mini[\s\S]*Online[\s\S]*thread is unavailable/);
    assert.doesNotMatch(await connection.innerText(), /Open CommonSwarm|Offline|Verify|Sign in|Settings/);
    await shot("mixed-presence");
    const viewport = page.viewportSize()!;
    try {
      await page.setViewportSize({ width: 390, height: 844 });
      await shot("mixed-narrow");
      assert.ok((await retry.boundingBox())!.height >= 44);
      assert.ok(await connection.evaluate((dialog) => dialog.scrollWidth <= dialog.clientWidth));
    } finally {
      await page.setViewportSize(viewport);
    }
    await retry.click();
    await connection.getByRole("alert").waitFor();
    assert.equal(new URL(page.url()).pathname, "/company/channels");
    await page.evaluate(() => (window as ColdWindow).allowBuilderRetry());
    await retry.click();
    await connection.getByRole("button", { name: "Connecting…" }).waitFor();
    await connectBuilder();
    await connection.waitFor({ state: "hidden" });
    assert.equal(new URL(page.url()).pathname, builderPath);
    await ops.click();
    await page.waitForURL("**/stock-d2222222-2222-4222-8222-222222222222-1-1/thr-mac-mini-ops");
  });

  await t.test("a late thread retry cannot navigate after dismissal, a workspace change or an account change", async () => {
    for (const dismiss of ["close", "workspace", "account"] as const) {
      await page.goto("https://company.test/company/channels?cold=mixed-presence");
      await builder.getByText("Unavailable").waitFor();
      await builder.click();
      await page.evaluate(() => (window as ColdWindow).allowBuilderRetry());
      await connection.getByRole("button", { name: "Try again" }).click();
      await connection.getByRole("button", { name: "Connecting…" }).waitFor();
      if (dismiss === "close") await page.keyboard.press("Escape");
      else if (dismiss === "workspace") await page.evaluate(() => (window as ColdWindow).switchConnectionWorkspace());
      else await page.evaluate(() => (window as ColdWindow).switchFixtureAccountSameWorkspace());
      await connection.waitFor({ state: "hidden" });
      await page.evaluate(() => (window as ColdWindow).connectBuilder());
      if (dismiss === "close") {
        await builder.getByText("Unavailable").waitFor({ state: "hidden" });
        await builder.waitFor();
      } else if (dismiss === "workspace") {
        await page.waitForFunction(() => (window as ColdWindow).fixtureDirectoryReady);
        assert.equal(await builder.count(), 0);
      } else {
        await page.locator('[data-agent-host-label="Linux Box"]').waitFor();
      }
      assert.equal(new URL(page.url()).pathname, "/company/channels");
      assert.equal(await activeBuilder.count(), 0);
    }
  });

  await t.test("a failed local registration cannot mark the same identity on another computer or a new assignment", async () => {
    await page.goto("https://company.test/company/channels?cold=local-failure");
    const local = builder.filter({ hasText: "MacBook Pro" });
    const away = builder.filter({ hasText: "Mac mini" });
    await away.locator('[data-host-presence="online"]').waitFor();
    await local.click();
    await local.getByText("Unavailable").waitFor();
    assert.deepEqual(await page.evaluate(() => (window as ColdWindow).fixtureMenuCalls
      .filter(([action]) => action === "local-rejected")), [["local-rejected", "thr-macbook-scout"]]);
    assert.doesNotMatch(await away.innerText(), /Offline|Unavailable/);
    assert.equal(new URL(page.url()).pathname, "/company/channels");
    await page.evaluate(() => (window as ColdWindow).changeLocalAssignment());
    await local.getByText("Unavailable").waitFor({ state: "hidden" });
    await local.waitFor();
    assert.equal(await connection.count(), 0);
    await away.click();
    await activeBuilder.waitFor();
    assert.equal(new URL(page.url()).pathname, builderPath);
  });

  await t.test("Web returns to the chosen agent only when the account directory still has that exact binding", async () => {
    for (const cold of ["verified-stale", "verified"]) {
      await page.goto("https://company.test/company/channels?cold=" + cold);
      await page.locator('[data-slot="nav-column"]').waitFor();
      await releaseDirectory();
      await page.waitForFunction(() => typeof (window as ColdWindow).connectBuilder === "function");
      await page.evaluate(() => (window as ColdWindow).connectBuilder());
      if (cold === "verified") await activeBuilder.waitFor();
      else await builder.locator('[data-host-presence="online"]').waitFor();
      assert.equal(new URL(page.url()).pathname, cold === "verified" ? builderPath : "/company/channels");
    }
  });

  await t.test("remote threads verify this Mac once, preserve the page, and open only the selected thread", async () => {
    await page.goto("https://company.test/company/channels?cold=verify");
    await builder.waitFor();
    assert.equal(await page.getByText("Sign in again").count(), 0);
    assert.equal(await builder.getByRole("img", { name: "Verify this Mac" }).count(), 1);
    await builder.click();
    await connection.waitFor();
    assert.equal(new URL(page.url()).pathname, "/company/channels");
    assert.match(await connection.innerText(), /Builder[\s\S]*Mac mini[\s\S]*Verify this Mac/);
    assert.doesNotMatch(await connection.innerText(), /Sign out|Sign in again|Remove|Pair host/);
    await shot("verify-this-mac");
    assert.ok((await connection.boundingBox())!.width < 500);
    const viewport = page.viewportSize()!;
    try {
      await page.setViewportSize({ width: 390, height: 844 });
      await shot("verify-narrow");
      const google = connection.getByRole("button", { name: "Verify with Google" });
      assert.ok((await google.boundingBox())!.height >= 44);
      assert.ok(await connection.evaluate((dialog) => dialog.scrollWidth <= dialog.clientWidth));
    } finally {
      await page.setViewportSize(viewport);
    }
    await connection.getByRole("button", { name: "Verify with Google" }).click();
    await connection.getByRole("status").waitFor();
    await page.evaluate(() => (window as ColdWindow).finishVerification("wrong"));
    await connection.getByRole("alert").filter({ hasText: "different account" }).waitFor();
    await connection.getByRole("button", { name: "Verify with GitHub" }).click();
    await page.evaluate(() => (window as ColdWindow).finishVerification("ok"));
    await connectBuilder();
    await connection.waitFor({ state: "hidden" });
    assert.equal(new URL(page.url()).pathname, builderPath);
    assert.deepEqual(await page.evaluate(() => (window as ColdWindow).fixtureMenuCalls.filter((row) => row[0] === "verify")), [
      ["verify", "verify-account", "google"], ["verify", "verify-account", "github"],
    ]);
  });

  await t.test("offline and verification are independent, and Settings has one action for all remote agents", async () => {
    await page.goto("https://company.test/company/channels?cold=verify-offline");
    await builder.getByText("Offline").waitFor();
    await builder.click();
    await connection.getByText(/Open CommonSwarm on Mac mini/).waitFor();
    await connection.getByRole("button", { name: "Verify with Google" }).waitFor();
    await shot("offline-and-verification");
    await page.keyboard.press("Escape");
    await connection.waitFor({ state: "hidden" });
    await page.goto("https://company.test/settings/hosts?cold=verify-offline");
    const prompt = page.getByRole("button", { name: "Verify this Mac", exact: true });
    await prompt.waitFor();
    assert.equal(await prompt.count(), 1);
    const mini = page.locator('[data-slot="owner-host-row"]').filter({ hasText: "Mac mini" });
    assert.match(await mini.innerText(), /Offline/);
    assert.doesNotMatch(await mini.innerText(), /Sign in|Accounts|11111111|Remove/);
    await page.getByText(/Older installations/).waitFor();
    assert.equal(await page.getByText("Old laptop", { exact: true }).isVisible(), false);
    await shot("computers");
    await prompt.click();
    await connection.getByRole("button", { name: "Verify with Google" }).waitFor();
    await page.keyboard.press("Escape");
    await connection.waitFor({ state: "hidden" });
  });

  await t.test("a superseded account or binding never inherits a pending agent click", async () => {
    for (const changed of ["reassigned", "switch"] as const) {
      await page.goto("https://company.test/company/channels?cold=verify");
      await builder.click();
      await connection.getByRole("button", { name: "Verify with GitHub" }).click();
      if (changed === "switch") {
        await page.evaluate(() => (window as ColdWindow).switchFixtureAccountSameWorkspace());
        await connection.waitFor({ state: "hidden" });
        await page.evaluate(() => (window as ColdWindow).finishVerification("ok"));
        await page.locator('[data-agent-host-label="Linux Box"]').waitFor();
      } else {
        await page.evaluate(() => (window as ColdWindow).finishVerification("reassigned"));
        await connection.waitFor({ state: "hidden" });
        await page.waitForFunction(() => typeof (window as ColdWindow).connectBuilder === "function");
        await page.evaluate(() => (window as ColdWindow).connectBuilder());
        await builder.locator('[data-host-presence="online"]').waitFor();
      }
      assert.equal(new URL(page.url()).pathname, "/company/channels");
    }
  });

  await t.test("a stopped local Mac uses the nested identity after sync and resumes the original agent in place", async () => {
    await page.goto("https://company.test/company/channels?cold=stopped");
    await page.locator('[data-slot="nav-column"]').waitFor();
    assert.deepEqual(await page.evaluate(() => (window as ColdWindow).relayPairingChecks), []);
    await page.evaluate(() => (window as ColdWindow).releaseBindings());
    await builder.getByText("Offline").waitFor();
    assert.equal(await page.evaluate(() => (window as ColdWindow).relayPairingChecks.includes(
      "11111111-1111-4111-8111-111111111111")), false);
    await builder.click();
    await connection.waitFor();
    assert.match(await connection.innerText(), /Builder[\s\S]*Mac mini[\s\S]*This Mac/);
    assert.doesNotMatch(await connection.innerText(), /verify|pair|sign in|unavailable/i);
    await shot("local-start-failed");
    await connection.getByRole("button", { name: "Start agents on this Mac" }).click();
    await page.waitForURL("**/env-builder/thr-mac-mini-builder");
    assert.equal(await page.evaluate(() => (window as ColdWindow).fixtureMenuCalls.filter((row) => row[0] === "resume").length), 1);
  });

  await t.test("empty workspace offers creation and invitations, then opens #general", async () => {
    await page.goto("https://company.test/company/files?empty=1");
    const create = page.getByRole("button", { name: "Create workspace", exact: true });
    const name = page.getByLabel("Workspace name", { exact: true });
    await create.waitFor();
    assert.equal(await create.isDisabled(), true);
    await name.fill("Disabled");
    await create.click();
    await page.getByRole("alert").filter({ hasText: "Workspace creation is not enabled here." }).waitFor();
    await page.getByRole("button", { name: /Join with an invitation/ }).click();
    const link = page.getByLabel("Invitation link", { exact: true });
    for (const [attribute, value] of Object.entries({
      type: "text",
      autocomplete: "off",
      spellcheck: "false",
      autocapitalize: "off",
      autocorrect: "off",
      "data-1p-ignore": "true",
      "data-lpignore": "true",
      "data-form-type": "other",
    })) {
      assert.equal(await link.getAttribute(attribute), value, attribute);
    }
    assert.equal(await page.locator('input[type="password"]').count(), 0);
    assert.equal(await link.evaluate((input) => input.matches(".invitation-link input")), true);
    assert.equal(await link.evaluate((input) => getComputedStyle(input).getPropertyValue("-webkit-text-security")), "disc");
    await link.fill("https://outside.test/invite#invite=invalid");
    await page.getByRole("button", { name: "Review invitation" }).click();
    await page.getByRole("alert").filter({ hasText: "valid invitation link" }).waitFor();
    assert.equal(await link.inputValue(), "");
    // Only an https /invite link minted for this deployment reaches the server.
    const token = (n: number) => "swm_inv_" + String(n).repeat(43);
    const invite = (n: number, url = "https://company.test", anon_key = "fixture-anon") => encodeMemberInvite({
      v: 1, url, anon_key, workspace_id: "30000000-0000-4000-8000-000000000001",
      invitation_token: token(n), workspace_name: "Pinecrest", inviter_display_name: "Dev Raman",
    });
    const refused = [
      `https://commonswarm.test/invite#invite=${invite(1, "https://other.test")}`,
      `https://commonswarm.test/invite#invite=${invite(2, "https://company.test", "other-anon")}`,
      `http://commonswarm.test/invite#invite=${invite(3)}`,
      `https://commonswarm.test/join#invite=${invite(4)}`,
      `https://commonswarm.test/invite?via=mail#invite=${invite(5)}`,
    ];
    for (const value of refused) {
      await link.fill(value);
      await page.getByRole("button", { name: "Review invitation" }).click();
      await page.getByRole("alert").filter({ hasText: "valid invitation link" }).waitFor();
      assert.equal(await link.inputValue(), "");
    }
    const validLink = `https://commonswarm.test/invite#invite=${invite(6)}`;
    await page.context().grantPermissions(["clipboard-write"], { origin: "https://company.test" });
    await page.evaluate((value) => navigator.clipboard.writeText(value), validLink);
    await link.press("ControlOrMeta+v");
    assert.equal(await link.inputValue(), validLink);
    await page.getByRole("button", { name: "Review invitation" }).click();
    type Sent = { __captureInvitationRequests?: Array<{ command: unknown }> };
    await page.waitForFunction(() => ((window as Sent).__captureInvitationRequests?.length ?? 0) > 0);
    const sent = await page.evaluate(() => (window as Sent).__captureInvitationRequests?.map(({ command }) => command));
    assert.deepEqual(sent, [{ kind: "household_invitation", action: "preview", invitation: { source: "link", token: token(6) } }]);
    await page.getByRole("button", { name: "Not now" }).click();
    await page.getByRole("button", { name: "Back", exact: true }).click();
    await name.fill("Test workspace");
    await create.click();
    await page.waitForURL("**/company/channels");
    await page.getByRole("textbox", { name: "Message #general" }).waitFor();
    await page.locator("[data-workspace-title]").filter({ hasText: "Test workspace" }).first().waitFor();
  });

  for (const path of ["/company", "/company/obsolete", "/company/obsolete/detail"]) {
    await page.goto("https://company.test" + path);
    await page.waitForURL("**/company/channels");
    await page.locator('[data-slot="chat"]').waitFor();
  }
  const channelHeader = page.locator('[data-slot="stage-header"]');
  const channelPane = page.locator('[data-slot="channel-context-pane"]');
  const openTab = async (tab: string) => {
    const action = channelHeader.locator(`[data-channel-open="${tab}"]`);
    await action.click();
    await channelPane.locator(`[data-channel-tab="${tab}"][aria-selected="true"]`).waitFor();
    assert.equal(await action.getAttribute("aria-pressed"), "true");
    return channelPane.getByRole("tabpanel");
  };
  const channelFixture = (mode: "review" | "reader" | "native" | "agentOnly" | "otherLead") => page.evaluate((value) =>
    (window as unknown as { setChannelToolsFixture: (mode: string) => void }).setChannelToolsFixture(value), mode);
  const channelCalls = () => page.evaluate(() =>
    (window as unknown as { fixtureMenuCalls: unknown[][] }).fixtureMenuCalls);
  const channelReads = () => page.evaluate(() => (window as unknown as { channelReads: string[] }).channelReads);
  const resetChannels = async () => {
    await page.goto("https://company.test/company/channels");
    await page.locator('[data-slot="chat"]').waitFor();
  };

  await t.test("Company channel header opens every panel, reviews exact Ask text and restores keyboard focus", async () => {
    await channelFixture("review");
    assert.deepEqual(await channelReads(), ["ch-launch"]);
    assert.equal(await channelHeader.locator("[data-stage-title]").innerText(), "launch-plan");
    await channelHeader.getByRole("button", { name: /Channel lead, Lead · Builder/ }).waitFor();
    const waiting = await openTab("waiting");
    await waiting.locator('[data-waiting-todo-id="t1"]').waitFor();
    await waiting.locator("[data-choice-option]").first().waitFor();
    const review = waiting.locator('[data-ask-id="owned-ask"]');
    assert.equal(await review.locator('[data-slot="waiting-sender"]').innerText(), "Requester");
    assert.equal(await review.locator('[data-slot="waiting-place-pill"]').innerText(), "#launch-plan");
    await review.getByText("For Builder", { exact: true }).waitFor();
    assert.equal(await review.locator("[data-ask-content]").textContent(), "Check **this**\n  <exact> & reply");
    await review.getByLabel("Reply to Requester").fill("Please clarify");
    await review.getByRole("button", { name: "Reply", exact: true }).click();
    assert.deepEqual((await channelCalls()).at(-1), ["reply", "owned-ask", "Please clarify"]);
    await shot("channel-waiting");
    assert.equal(await (await openTab("files")).getAttribute("aria-label"), "Channel files");
    assert.equal(await (await openTab("brain")).getAttribute("aria-label"), "Channel Brain");
    assert.equal(await (await openTab("access")).getAttribute("aria-label"), "Channel access");
    // Opening Agents reuses the membership published by the reply recheck.
    assert.deepEqual(await channelReads(), ["ch-launch", "ch-launch"]);
    await page.keyboard.press("ArrowLeft");
    await channelPane.locator('[data-channel-tab="brain"]:focus').waitFor();
    await page.keyboard.press("Escape");
    await channelPane.waitFor({ state: "hidden" });
    await channelHeader.locator('[data-channel-open="waiting"]:focus').waitFor();
    const viewport = page.viewportSize()!;
    try {
      await page.setViewportSize({ width: 390, height: 844 });
      await openTab("files");
      const sheet = await channelPane.boundingBox();
      assert.ok(sheet && sheet.width >= 388 && sheet.x >= 0);
      for (const group of [channelHeader, channelPane]) {
        assert.ok(await group.locator('button:visible').evaluateAll((buttons) =>
          buttons.every((button) => button.getBoundingClientRect().width >= 44 && button.getBoundingClientRect().height >= 44)));
      }
      await shot("channel-sheet");
      await channelPane.getByRole("button", { name: "Close panel" }).click();
    } finally {
      await page.setViewportSize(viewport);
      await resetChannels();
    }
  });

  await t.test("channel management, owner-only lead choices, inheritance and read-only general follow live permissions", async () => {
    await channelFixture("review");
    const nav = page.locator('[data-slot="nav-column"]');
    const lead = channelHeader.getByRole("button", { name: /^Channel lead/ });
    const options = page.locator("[data-channel-lead-options]");
    await lead.click();
    await options.getByRole("button", { name: "Builder", exact: true }).waitFor();
    assert.equal(await options.getByRole("button", { name: /^Ops/ }).count(), 0);
    await page.keyboard.press("Escape");
    await openTab("access");
    await channelPane.getByRole("button", { name: "Add Ops" }).click();
    await channelPane.locator('[data-admitted]', { hasText: "Ops" }).waitFor();
    await lead.click();
    await options.getByRole("button", { name: "Builder", exact: true }).waitFor();
    assert.doesNotMatch(await options.innerText(), /Ops|approv|review/i);
    await options.getByRole("button", { name: "No lead" }).click();
    await channelHeader.getByText("No lead", { exact: true }).waitFor();
    await lead.click();
    await options.getByRole("button", { name: /Workspace lead/ }).click();
    await channelHeader.getByText("Lead · Builder", { exact: true }).waitFor();
    assert.deepEqual((await channelCalls()).filter(([action]) => action === "lead"), [
      ["lead", "ch-launch", { mode: "none" }],
      ["lead", "ch-launch", { mode: "workspace" }],
    ]);
    await channelFixture("otherLead");
    await channelHeader.getByText("Lead · Ops", { exact: true }).waitFor();
    await lead.click();
    await options.getByRole("button", { name: "Builder", exact: true }).waitFor();
    await options.getByRole("button", { name: "Workspace lead", exact: true }).waitFor();
    assert.doesNotMatch(await options.innerText(), /Ops|approv|review/i);
    await page.keyboard.press("Escape");
    await channelPane.getByRole("button", { name: "Remove Ops from #launch-plan" }).click();
    assert.deepEqual((await channelCalls()).at(-1), ["remove", "ch-launch", { kind: "agent", id: "a-ops" }]);
    const more = channelHeader.getByRole("button", { name: "More channel actions" });
    await more.click();
    await page.getByRole("menuitem", { name: "Archive channel" }).waitFor();
    await page.getByRole("menuitem", { name: "Rename channel" }).click();
    const rename = page.locator('[data-slot="nav-rename-dialog"]');
    await rename.getByRole("textbox").fill("release");
    await rename.getByRole("button", { name: "Rename" }).click();
    await channelHeader.getByText("release", { exact: true }).waitFor();
    await nav.locator('[data-channel-id="ch-hiring"]').click();
    await channelPane.waitFor({ state: "hidden" });
    await channelHeader.getByRole("button", { name: "Channel Members" }).click();
    await channelPane.locator('[data-member-kind="user"][data-admitted]').first().waitFor();
    await more.click();
    await page.getByRole("menuitem", { name: "Leave channel" }).click();
    await page.locator('[data-slot="nav-confirm-dialog"]').getByRole("button", { name: "Cancel" }).click();
    await channelFixture("agentOnly");
    await channelHeader.locator('[data-channel-open="waiting"]').click();
    await channelPane.getByText("Channel access could not be verified.").waitFor();
    assert.doesNotMatch(await channelPane.evaluate((node) => node.outerHTML), /hidden-request|hiring|data-ask-id/);
    await nav.locator('[data-channel-id="ch-general"]').click();
    await channelHeader.getByText("general", { exact: true }).waitFor();
    await channelHeader.getByText("Lead · Ops", { exact: true }).waitFor();
    assert.equal(await lead.count(), 0);
    assert.equal(await channelHeader.locator('[data-channel-open="access"]').count(), 0);
    await more.click();
    // The stock menu opens on the next animation frame after a pointer press.
    const menu = page.locator("[data-channel-menu]");
    await menu.getByRole("menuitem", { name: "Star", exact: true }).waitFor();
    assert.deepEqual(await menu.getByRole("menuitem").allInnerTexts(), ["Star"]);
    await resetChannels();
  });

  await t.test("native channel agents use member admission, expose only safe row fields and open only an allowed thread", async () => {
    await channelFixture("reader");
    await openTab("access");
    await channelPane.locator("[data-admitted]").first().waitFor();
    assert.equal(await channelPane.locator("[data-channel-agent-admit], [data-channel-agent-remove], input").count(), 0);
    assert.equal(await channelHeader.locator("button[data-channel-lead]").count(), 0);
    await channelFixture("native");
    await channelPane.waitFor({ state: "hidden" });
    const nav = page.locator('[data-slot="nav-column"]');
    await nav.getByRole("button", { name: "New channel" }).click();
    const create = page.getByRole("dialog", { name: "New channel" });
    await create.getByLabel("Name", { exact: true }).fill("triage");
    await create.locator("summary").click();
    await create.getByLabel("Search agents").fill("bUiL");
    assert.deepEqual(await create.locator('[data-slot="channel-access-name"]').allTextContents(), ["Builder"]);
    await create.getByRole("button", { name: "Add Builder" }).click();
    await create.getByRole("button", { name: "Create channel" }).click();
    await channelHeader.getByText("triage", { exact: true }).waitFor();
    const builder = "c1111111-1111-4111-8111-111111111111";
    const scout = "c3333333-3333-4333-8333-333333333333";
    assert.deepEqual((await channelCalls()).filter(([action]) => action === "admit"), [
      ["admit", "created", [{ kind: "agent", id: builder }]],
    ]);
    const access = await openTab("access");
    const beforeSearch = await channelReads();
    await access.getByLabel("Search agents").fill("scou");
    assert.deepEqual(await access.locator('[aria-label="Available agents"] [data-slot="channel-access-name"]').allTextContents(), ["Scout"]);
    assert.deepEqual(await channelReads(), beforeSearch);
    await access.getByRole("button", { name: "Add Scout" }).click();
    assert.deepEqual(await channelReads(), [...beforeSearch, "created"]);
    await access.locator("[data-admitted]", { hasText: "Scout" }).waitFor();
    assert.deepEqual((await channelCalls()).at(-1), ["admit", "created", [{ kind: "agent", id: scout }]]);
    const jump = access.getByRole("button", { name: "Open Builder thread" });
    await jump.waitFor();
    await jump.getByText("Mac mini", { exact: true }).waitFor();
    assert.equal(await access.getByRole("button", { name: "Open Scout thread" }).count(), 0);
    const markup = await access.locator('[data-slot="channel-access-row"]').evaluateAll((rows) =>
      rows.map((row) => row.outerHTML).join("\n"));
    assert.doesNotMatch(markup, /private-|\/private\/|thr-mac|11111111-1111-4111|22222222-2222-4222|ed25519|x25519|deviceId|threadId/i);
    await shot("channel-agents");
    await jump.click();
    await page.waitForFunction(() => (window as unknown as { fixtureMenuCalls: unknown[][] }).fixtureMenuCalls
      .some(([action]) => action === "open-thread"));
    assert.deepEqual((await channelCalls()).at(-1), ["open-thread", builder, "thr-mac-mini-builder"]);
    await resetChannels();
  });

  await t.test("shared message rendering bounds untrusted markup, URLs and scoped actions", async () => {
    const setMessage = async (
      body: string,
      scope: "current" | "foreign" = "current",
      privateChannel: boolean | "general" = false,
      budget: "available" | "exhausted" = "available",
    ) =>
      page.evaluate(({ body, scope, privateChannel, budget }) => {
        // The renderer and parser intentionally fall back to inert text after 100 ms.
        // Control elapsed time only inside the fixture's synchronous React commit,
        // so runner load cannot decide which branch the assertions exercise.
        const previous = Object.getOwnPropertyDescriptor(performance, "now");
        let current = performance.now();
        Object.defineProperty(performance, "now", {
          configurable: true,
          value() {
            if (budget === "exhausted") current += 101;
            return current;
          },
        });
        try {
          (window as unknown as { setChannelMessage: (text: string, scope: string, privateChannel: boolean | "general") => void })
            .setChannelMessage(body, scope, privateChannel);
        } finally {
          if (previous) Object.defineProperty(performance, "now", previous);
          else Reflect.deleteProperty(performance, "now");
        }
      }, { body, scope, privateChannel, budget });
    await page.evaluate(() => (window as unknown as { installExternalBridge: () => void }).installExternalBridge());
    const launches = () => page.evaluate(() => (window as unknown as { fixtureLaunches: string[] }).fixtureLaunches);
    const prose = "@Builder @Reviewer @Ops @Remote [[launch-plan]]";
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
    const unsafe = message.locator("script, iframe, img, form, object, embed, math, [id^=raw-], [name], [onerror], [onfocus], [src], [srcset]");
    await setMessage(markdown, "current", false, "exhausted");
    assert.ok((await message.textContent())?.includes("[outside](https://outside.test/safe)"));
    assert.equal(await message.locator("a, button").count(), 0);
    assert.equal(await unsafe.count(), 0);
    assert.deepEqual(await launches(), []);

    for (const partial of [prose + "\n\n![remote](https://outside.test/image.png", markdown.slice(0, markdown.indexOf("onerror") + 6), markdown]) {
      await setMessage(partial);
      await message.waitFor();
      assert.equal(await unsafe.count(), 0);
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
    assert.deepEqual(await message.locator('[data-slot="mention"]').allTextContents(), ["@Builder"]);
    assert.deepEqual(await page.locator('[data-slot="mention-receipt"]').allTextContents(), ["@Builder · Sent"]);
    assert.equal(await message.getByRole("button", { name: "launch-plan", exact: true }).count(), 1);
    await message.getByRole("link", { name: "outside", exact: true }).click();
    assert.deepEqual(await launches(), ["https://outside.test/safe"]);
    assert.equal(outsideRequests.some((url) => url.startsWith("https://outside.test/")), false);

    await setMessage(markdown, "foreign");
    assert.equal(await message.locator('[data-slot="mention"], [data-slot="brain-link"]').count(), 0);
    // A private row in the same workspace cannot use the active open channel's roster.
    await setMessage(markdown, "current", true);
    assert.equal(await message.locator('[data-slot="mention"], [data-slot="brain-link"]').count(), 0);
    assert.equal(await page.locator('[data-slot="mention-receipt"]').count(), 0);
    await page.locator('[data-slot="nav-column"]').getByRole("button", { name: /^hiring\b/ }).click();
    await setMessage(markdown, "current", true);
    // Only the private channel's native thread is actionable. A former MCP member stays prose.
    assert.deepEqual(await message.locator('[data-slot="mention"]').allTextContents(), ["@Ops"]);
    assert.equal(await page.locator('[data-slot="mention-receipt"]').count(), 0);
    assert.doesNotMatch(await page.locator('[data-slot="timeline-rows"]').innerText(), /Waiting for|Delivered|Working|Seen|Owner approval/i);
    // A #general post carries no channel id and keeps its mentions in #general.
    await page.locator('[data-slot="nav-column"]').getByRole("button", { name: /^general\b/ }).click();
    await setMessage(markdown, "current", "general");
    assert.ok((await message.locator('[data-slot="mention"]').allTextContents()).includes("@Builder"));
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

  await t.test("channel and reply pickers confirm membership, retain drafts and drop pending adds on switch", async () => {
    const switchChannel = (id: string) => page.evaluate((channelId) => {
      (window as unknown as { switchMentionFeed(feed: unknown): void }).switchMentionFeed({ kind: "channel", channelId });
    }, id);
    const adds = () => page.evaluate(() => (window as unknown as { mentionAdds: unknown[] }).mentionAdds);
    const manager = (enabled: boolean) => page.evaluate((value) => {
      (window as unknown as { setMentionManager(value: boolean): void }).setMentionManager(value);
    }, enabled);
    const dialog = page.getByRole("alertdialog");
    const options = page.getByRole("listbox", { name: "People and agents" });
    await switchChannel("ch-launch");
    const editor = page.getByRole("textbox", { name: "Message #launch-plan" });
    await editor.fill("@");
    await options.getByRole("option", { name: /Builder/ }).waitFor();
    assert.equal(await options.getByText(/Ops|Reviewer|Add and mention/).count(), 0);
    await manager(false);
    await editor.fill("Keep this @Op");
    await options.getByText("Unavailable").waitFor();
    await editor.press("Enter");
    assert.equal(await dialog.count(), 0);
    assert.equal(await editor.innerText(), "Keep this @Op");
    await manager(true);
    await options.getByText("Add and mention").waitFor();
    await editor.press("Enter");
    await dialog.waitFor();
    assert.match(await dialog.innerText(), /Add @Ops as a member of #launch-plan\?/);
    assert.equal(await dialog.getByRole("button").count(), 2);
    assert.deepEqual(await adds(), []);
    await dialog.getByRole("button", { name: "Cancel" }).click();
    assert.equal(await editor.innerText(), "Keep this @Op");
    assert.deepEqual(await adds(), []);

    await editor.fill("");
    await page.locator('[data-slot="thread-line"]').first().click();
    const reply = page.getByRole("textbox", { name: "Reply in thread" });
    await reply.fill("@");
    await options.getByRole("option", { name: /Builder/ }).waitFor();
    assert.equal(await options.getByText(/Ops|Reviewer|Add and mention/).count(), 0);
    await reply.fill("Check with @Op");
    await options.getByText("Add and mention").waitFor();
    await reply.press("Enter");
    await dialog.waitFor();
    assert.deepEqual(await adds(), []);
    await dialog.getByRole("button", { name: "Add and mention" }).click();
    await dialog.waitFor({ state: "hidden" });
    assert.deepEqual(await adds(), [{ channelId: "ch-launch", id: "a-ops" }]);
    assert.equal(await reply.innerText(), "Check with @Ops ");

    await switchChannel("ch-hiring");
    const privateEditor = page.getByRole("textbox", { name: "Message #hiring" });
    await privateEditor.fill("Private draft @");
    await options.waitFor();
    await privateEditor.fill("Private draft @Rev");
    await options.waitFor({ state: "hidden" });
    assert.equal(await privateEditor.innerText(), "Private draft @Rev");
    await privateEditor.fill("Private draft @Buil");
    await options.getByText("Add and mention").waitFor();
    await privateEditor.press("Enter");
    await dialog.waitFor();
    assert.match(await dialog.innerText(), /private channel #hiring, including its message history/);
    await switchChannel("ch-launch");
    await dialog.waitFor({ state: "hidden" });
    await switchChannel("ch-hiring");
    assert.equal(await privateEditor.innerText(), "Private draft @Buil");
    assert.equal(await dialog.count(), 0);
    assert.deepEqual(await adds(), [{ channelId: "ch-launch", id: "a-ops" }]);
    await privateEditor.fill("");
    await switchChannel("ch-launch");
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
    const navBeforeSearch = await page.locator('[data-slot="nav-column"]').elementHandle();
    await open();
    await find("launch-plan").waitFor();
    assert.ok(await navBeforeSearch?.evaluate((node) => node.isConnected), "first search kept the sidebar mounted");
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

    for (const title of ["Operations group", "Dev Raman"]) {
      if (title === "Dev Raman") {
        await page.evaluate(() => (window as unknown as { switchMentionFeed(feed: unknown): void })
          .switchMentionFeed({ kind: "conversation", conversationId: "dm-dev" }));
      }
      const dm = page.getByRole("textbox", { name: `Message ${title}` });
      await dm.fill("@Buil");
      assert.equal(await page.getByRole("button", { name: "Mention someone" }).count(), 0);
      assert.equal(await page.getByRole("listbox", { name: "People and agents" }).count(), 0);
      await dm.fill("");
    }

    await page.evaluate(() => (window as unknown as { switchMentionFeed(feed: unknown): void })
      .switchMentionFeed({ kind: "conversation", conversationId: "dm-builder" }));
    await page.getByText("Conversation unavailable", { exact: true }).waitFor();
    assert.equal(await page.getByRole("textbox", { name: "Message Builder" }).count(), 0);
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

  await t.test("only actual thread bindings appear while connecting, current host labels and settings attention stay scoped", async () => {
    await page.setViewportSize({ width: 1440, height: 900 });
    const nav = page.locator('[data-slot="nav-column"]');
    const settingsRow = nav.locator('[data-nav-destination="settings"]');
    // Machines are never rows of their own, and there is no second list of agents.
    const machineRows =
      '[data-slot="unpaired-host-row"], [data-slot="remote-thread-row"], [data-slot="connecting-host-row"], [data-slot="host-attention-row"]';
    const setDirectory = (mode: boolean | string) =>
      page.evaluate((next) => {
        (window as unknown as { setFixtureHostDirectory: (mode: boolean | string) => void }).setFixtureHostDirectory(next);
      }, mode);

    // Phase 1: no host is paired in this browser. Both count on Settings, each agent says so on
    // its own row, and ZERO relay WebSocket connection attempts occur.
    await setDirectory("unpaired-only");
    await nav.locator('[data-nav-destination="settings"][data-nav-attention="2"]').waitFor();
    assert.match(await settingsRow.innerText(), /2 hosts need you/);
    assert.equal(await nav.locator(machineRows).count(), 0);
    assert.equal(await nav.getByText("Agent threads").count(), 0);
    assert.deepEqual(await nav.locator('[data-slot="nav-section"] h2').allInnerTexts(), ["Channels", "Agents", "People"]);
    assert.equal(await nav.locator('[data-slot="sidebar-agent-host"][data-host-presence="not_paired"]').count(), 3);
    assert.match(await nav.locator('[data-pending-thread]', { hasText: "Scout" }).innerText(), /Pair host/);
    const unpairedSocketAttempts = await page.evaluate(
      () => (window as unknown as { relaySocketAttempts: string[] }).relaySocketAttempts,
    );
    assert.deepEqual(unpairedSocketAttempts, [], "unpaired hosts must never open a relay WebSocket");

    // Phase 2: Mixed mode (Mac mini paired with 2 agents, MacBook Pro unpaired with 1 agent).
    await setDirectory("mixed");
    await nav.locator('[data-nav-destination="settings"][data-nav-attention="1"]').waitFor();
    assert.equal(await nav.locator(machineRows).count(), 0);

    // Every agent appears exactly once, in Agents.
    const agentTitles = await nav.locator('[data-pending-thread]').evaluateAll((rows) =>
      rows.map((row) => row.querySelector(".font-medium, [data-slot='nav-row-title']")?.textContent?.trim() ?? row.textContent?.trim() ?? ""),
    );
    assert.equal(agentTitles.length, 3);
    for (const name of ["Builder", "Ops", "Scout"]) {
      assert.equal(await nav.locator('[data-pending-thread]', { hasText: name }).count(), 1, `${name} must appear once`);
    }
    assert.match(await nav.locator('[data-pending-thread]', { hasText: "Scout" }).innerText(), /Pair host/);

    // Agent rows show host name + presence (not generic External) for host-bound seats.
    const hostBadges = await nav.locator('[data-slot="sidebar-agent-host"]').evaluateAll((els) =>
      els.map((el) => ({
        host: el.getAttribute("data-agent-host-label"),
        presence: el.getAttribute("data-host-presence"),
        text: el.textContent?.trim(),
      })),
    );
    assert.equal(hostBadges.filter((b) => b.host === "Mac mini").length, 2);
    assert.equal(hostBadges.filter((b) => b.host === "MacBook Pro" && b.presence === "not_paired").length, 1);
    assert.equal(
      await page.evaluate(() => (window as unknown as { relaySocketAttempts: string[] }).relaySocketAttempts
        .filter((url) => url.includes("22222222-2222-4222-8222-222222222222")).length),
      0,
      "unpaired MacBook Pro must never open a relay WebSocket",
    );

    // Provider marks and hover cards come from real T3 shells (covered by the mounted sidebar test).
    // No external-only agents or duplicate agent DMs while these hosts connect.
    assert.doesNotMatch(await nav.innerText(), /Reviewer|Scribe|External/);
    assert.equal(await nav.locator('[data-agents-people-filter-trigger], [data-entity-kind="agent"]').count(), 0);

    // Switching accounts synchronously clears all old thread references before the new read finishes.
    const syncSwitchSnapshot = await page.evaluate((gone) => {
      const w = window as unknown as {
        switchFixtureAccountSameWorkspace: (opts?: { holdDirectory?: boolean }) => void;
      };
      w.switchFixtureAccountSameWorkspace({ holdDirectory: true });
      const navEl = document.querySelector('[data-slot="nav-column"]');
      const text = navEl?.textContent ?? "";
      return {
        filterBars: document.querySelectorAll('[data-slot="agents-people-filter-bar"]').length,
        machineRows: document.querySelectorAll(gone).length,
        hostCounts: document.querySelectorAll("[data-nav-attention]").length,
        hostBadges: document.querySelectorAll('[data-slot="sidebar-agent-host"]').length,
        hasMacMini: text.includes("Mac mini"),
        hasMacBook: text.includes("MacBook Pro"),
        hasPair: text.includes("Pair host"),
      };
    }, machineRows);
    assert.deepEqual(syncSwitchSnapshot, {
      filterBars: 0,
      machineRows: 0,
      hostCounts: 0,
      hostBadges: 0,
      hasMacMini: false,
      hasMacBook: false,
      hasPair: false,
    });

    // Release Account B's directory RPC and verify Account B's own host appears cleanly with zero Account A bleed.
    await page.evaluate(() => {
      (window as unknown as { releaseFixtureDirectoryReads: () => void }).releaseFixtureDirectoryReads();
    });
    await nav.locator('[data-slot="sidebar-agent-host"][data-agent-host-label="Linux Box"]').waitFor();
    await nav.locator('[data-nav-destination="settings"][data-nav-attention="1"]').waitFor();
    assert.equal((await nav.innerText()).includes("Mac mini"), false);
    assert.equal((await nav.innerText()).includes("MacBook Pro"), false);

    // Same-login/same-workspace viewGeneration bump (no CompanyWorkspace remount):
    // Host counts and names disappear synchronously when the generation changes.
    const syncGenSnapshot = await page.evaluate(() => {
      const w = window as unknown as {
        bumpFixtureViewGeneration: (opts?: { holdDirectory?: boolean }) => void;
      };
      w.bumpFixtureViewGeneration({ holdDirectory: true });
      const navEl = document.querySelector('[data-slot="nav-column"]');
      const text = navEl?.textContent ?? "";
      return {
        filterBars: document.querySelectorAll('[data-slot="agents-people-filter-bar"]').length,
        hostCounts: document.querySelectorAll("[data-nav-attention]").length,
        hostBadges: document.querySelectorAll('[data-slot="sidebar-agent-host"]').length,
        hasLinuxBox: text.includes("Linux Box"),
      };
    });
    assert.deepEqual(syncGenSnapshot, {
      filterBars: 0,
      hostCounts: 0,
      hostBadges: 0,
      hasLinuxBox: false,
    });
    await page.evaluate(() => {
      (window as unknown as { releaseFixtureDirectoryReads: () => void }).releaseFixtureDirectoryReads();
      (window as unknown as { setFixtureHostDirectory: (mode: boolean | string) => void }).setFixtureHostDirectory("mixed");
    });
    await nav.locator('[data-nav-destination="settings"][data-nav-attention="1"]').waitFor();

    // While a host needs the person, the Settings row goes straight to Hosts & devices.
    await settingsRow.click();
    await page.waitForURL("**/settings/hosts");
    await page.getByRole("heading", { name: "Hosts & devices" }).waitFor();

    // The question before a host is removed names the agents here that lose it, and says it is permanent.
    const macMiniRow = page.locator('[data-slot="owner-host-row"][data-device-id="11111111-1111-4111-8111-111111111111"]');
    await macMiniRow.getByRole("button", { name: "Manage Mac mini" }).click();
    await page.getByRole("menuitem", { name: "Remove host" }).click();
    const removeHost = page.locator('[data-slot="nav-confirm-dialog"]');
    await removeHost.waitFor();
    assert.match(await removeHost.innerText(), /Remove Mac mini\?/);
    assert.match(await removeHost.innerText(), /This is permanent\./);
    assert.match(await removeHost.innerText(), /Builder and Ops lose this host/);
    await shot("host-removal-confirm");
    await removeHost.getByRole("button", { name: "Cancel" }).click();
    await removeHost.waitFor({ state: "hidden" });

    // A host row has its own right-click menu.
    await macMiniRow.click({ button: "right", position: { x: 40, y: 12 } });
    const hostRowMenu = page.locator('[data-context-menu="true"]');
    await hostRowMenu.waitFor();
    assert.deepEqual(await hostRowMenu.getByRole("menuitem").allInnerTexts(), ["Copy host ID", "Remove host"]);
    await hostRowMenu.getByRole("menuitem", { name: "Remove host" }).click();
    await removeHost.waitFor();
    await removeHost.getByRole("button", { name: "Cancel" }).click();
    await removeHost.waitFor({ state: "hidden" });

    // Return to channels and verify clicking an unpaired bound agent also navigates to /settings/hosts.
    await page.goto("https://company.test/company/channels");
    await setDirectory("mixed");
    await nav.locator('[data-nav-destination="settings"][data-nav-attention="1"]').waitFor();
    await shot("sidebar-hosts-need-you");
    await nav.locator('[data-pending-thread]', { hasText: "Scout" }).click();
    await page.waitForURL("**/settings/hosts");
    await page.getByRole("heading", { name: "Hosts & devices" }).waitFor();

    // Auto-pairing (pending) host: the agent's host reads Connecting, nothing asks to pair and nothing counts.
    await page.goto("https://company.test/company/channels");
    await setDirectory("connecting");
    await nav.locator('[data-slot="sidebar-agent-host"][data-agent-host-label="MacBook Pro"][data-host-presence="connecting"]').waitFor();
    assert.equal(await nav.locator("[data-nav-attention]").count(), 0);
    assert.equal(await nav.locator(machineRows).count(), 0);
    assert.doesNotMatch(await nav.locator('[data-pending-thread]', { hasText: "Scout" }).innerText(), /\bPair\b/);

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

  await t.test("every navigation row has a right-click menu backed by a working action", async () => {
    const nav = page.locator('[data-slot="nav-column"]');
    const menu = page.locator('[data-context-menu="true"][data-level="0"]');
    const calls = () => page.evaluate(() => (window as unknown as { fixtureMenuCalls: unknown[][] }).fixtureMenuCalls);
    const items = () => menu.getByRole("menuitem").allInnerTexts();
    const openMenu = async (row: ReturnType<typeof nav.locator>) => {
      await row.click({ button: "right" });
      await menu.waitFor();
    };
    const closeMenu = async () => {
      await page.keyboard.press("Escape");
      await menu.waitFor({ state: "hidden" });
    };
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"], { origin: "https://company.test" });

    // No row is left without a menu.
    assert.ok((await nav.locator("[data-nav-row]").count()) > 8);
    assert.equal(await nav.locator("[data-nav-row]:not([data-nav-menu])").count(), 0);

    // Destination: open it, or copy its address.
    const brain = nav.getByRole("button", { name: "Brain", exact: true });
    await openMenu(brain);
    assert.deepEqual(await items(), ["Open", "Copy link"]);
    await menu.getByRole("menuitem", { name: "Copy link" }).click();
    await menu.waitFor({ state: "hidden" });
    await page.waitForFunction(async () => (await navigator.clipboard.readText()) === "https://company.test/company/brain");
    await openMenu(nav.locator('[data-nav-destination="settings"]'));
    assert.deepEqual(await items(), ["Open", "Copy link"]);
    await closeMenu();

    // Channel: star it, and the row says so.
    const launch = nav.locator('[data-channel-id="ch-launch"]');
    await openMenu(launch);
    assert.deepEqual(await items(), ["Open", "Star", "Mark read", "Rename channel", "Copy", "Archive channel"]);
    assert.equal(await menu.getByRole("menuitem", { name: "Mark read" }).getAttribute("aria-disabled"), "true");
    await shot("channel-menu");
    await menu.getByRole("menuitem", { name: "Star" }).click();
    await nav.locator('[data-channel-id="ch-launch"][data-starred] [data-slot="channel-star"]').waitFor();
    assert.deepEqual((await calls()).at(-1), ["star", "ch-launch", true]);
    await openMenu(launch);
    assert.equal((await items())[1], "Unstar");
    await closeMenu();

    // #general can be neither renamed nor archived; only a private channel can be left.
    await openMenu(nav.locator('[data-channel-id="ch-general"]'));
    assert.equal(await menu.getByRole("menuitem", { name: "Rename channel" }).getAttribute("aria-disabled"), "true");
    assert.equal(await menu.getByRole("menuitem", { name: "Archive channel" }).getAttribute("aria-disabled"), "true");
    assert.equal(await menu.getByRole("menuitem", { name: "Leave channel" }).count(), 0);
    await closeMenu();
    await openMenu(nav.locator('[data-channel-id="ch-hiring"]'));
    assert.equal(await menu.getByRole("menuitem", { name: "Leave channel" }).count(), 1);
    await closeMenu();

    // Rename: one field, the server's refusal shown in it, then the new name on the row.
    await openMenu(launch);
    await menu.getByRole("menuitem", { name: "Rename channel" }).click();
    const rename = page.locator('[data-slot="nav-rename-dialog"]');
    await rename.waitFor();
    await rename.getByRole("textbox").fill("refused");
    await rename.getByRole("button", { name: "Rename" }).click();
    await rename.getByText("Fixture rename refused.").waitFor();
    await rename.getByRole("textbox").fill("launch-day");
    await rename.getByRole("button", { name: "Rename" }).click();
    await rename.waitFor({ state: "hidden" });
    assert.match(await launch.innerText(), /launch-day/);

    // Archive asks first.
    await openMenu(launch);
    await menu.getByRole("menuitem", { name: "Archive channel" }).click();
    const confirm = page.locator('[data-slot="nav-confirm-dialog"]');
    await confirm.waitFor();
    assert.match(await confirm.innerText(), /Archive #launch-day\?/);
    await confirm.getByRole("button", { name: "Cancel" }).click();
    await confirm.waitFor({ state: "hidden" });
    assert.equal((await calls()).some((call) => call[0] === "archive-channel"), false);

    // Person: their direct messages and what identifies them.
    await openMenu(nav.getByRole("button", { name: "Workspace member", exact: true }));
    assert.deepEqual(await items(), ["Open DM", "Mark read", "Copy"]);
    await menu.getByRole("menuitem", { name: "Copy" }).hover();
    const personCopy = page.locator('[data-context-menu="true"][data-level="1"]');
    await personCopy.waitFor();
    assert.deepEqual(await personCopy.getByRole("menuitem").allInnerTexts(), ["Email", "User ID"]);
    await personCopy.getByRole("menuitem", { name: "Email" }).click();
    await page.waitForFunction(async () => (await navigator.clipboard.readText()) === "priya@northwind.example");

    // A direct conversation: its unread messages are marked read from the row.
    const unreadDm = nav.getByRole("button", { name: "Dev Raman 2 unread" });
    await openMenu(unreadDm);
    assert.deepEqual(await items(), ["Open DM", "Mark read", "Copy"]);
    await menu.getByRole("menuitem", { name: "Mark read" }).click();
    await page.waitForFunction(() => (window as unknown as { fixtureMenuCalls: unknown[][] }).fixtureMenuCalls
      .some((call) => call[0] === "read" && call[1] === "dm-dev"));
    await unreadDm.waitFor({ state: "hidden" });

    // Group conversation.
    await openMenu(nav.locator('[data-entity-kind="group"]').first());
    assert.deepEqual(await items(), ["Open", "Mark read", "Copy conversation ID"]);
    await closeMenu();

    // Keyboard and context menus work for people. The standalone seat menu is gone.
    const person = nav.getByRole("button", { name: "Workspace member", exact: true });
    await person.focus();
    await page.keyboard.press("Shift+F10");
    await menu.waitFor();
    assert.equal((await items())[0], "Open DM");
    await closeMenu();
    assert.equal(await nav.locator('[data-entity-kind="agent"], [data-open-agent-dm]').count(), 0);
    assert.equal((await calls()).some((call) => call[0] === "remove-agent"), false);
  });

  await t.test("local seat stage fences scope, viewGeneration, and seat switches while registration is pending and enforces routeThread match", async () => {
    const nav = page.locator('[data-slot="nav-column"]');
    await page.evaluate(() => {
      const macMiniId = "11111111-1111-4111-8111-111111111111";
      const pendingRegisters: Array<{
        seatId: string;
        threadId: string;
        resolve: (value: { ok: true; data: { reference: string; environmentId: string } } | { ok: false }) => void;
      }> = [];
      const backgroundRegisters: Array<{
        seatId: string;
        threadId: string;
        resolve: (value: { ok: true; data: { reference: string; environmentId: string } } | { ok: false }) => void;
      }> = [];
      const releasedRefs: string[] = [];
      const eventListeners = new Set<(event: unknown) => void>();
      const w = window as unknown as Record<string, unknown>;
      w.__csStockStageTest = { pendingRegisters, backgroundRegisters, releasedRefs };
      w.commonswarmDesktop = {
        getLocalHostStatus() {
          return Promise.resolve({
            ok: true,
            data: {
              mode: "embedded",
              state: "running",
              engineBundled: true,
              bundledEngineSha256: "abc123",
              appVersion: "0.3.41",
              deviceId: macMiniId,
              deviceGeneration: 1,
              ownerUserId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
              engineReady: true,
              brokerReady: true,
              relayReady: true,
              upgradeApplied: false,
              errorCode: null,
              errorMessage: null,
              hosting: {
                state: "running",
                hostProfile: "embedded",
                ownedByThisAccount: true,
                deviceId: macMiniId,
                deviceGeneration: 1,
                pairingMode: "manual",
                pairingModeExplicit: false,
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
      w.commonswarmStock = {
        register(input: { seatId: string; threadId: string; foreground?: boolean }) {
          return new Promise((resolve) => {
            if (input.foreground === false) {
              backgroundRegisters.push({ seatId: input.seatId, threadId: input.threadId, resolve });
            } else {
              pendingRegisters.push({ seatId: input.seatId, threadId: input.threadId, resolve });
            }
          });
        },
        release(input: { reference: string; foregroundOnly?: boolean }) {
          if (input.foregroundOnly) return Promise.resolve({ ok: true, data: undefined });
          releasedRefs.push(input.reference);
          return Promise.resolve({ ok: true, data: undefined });
        },
        http() { return Promise.resolve({ ok: false }); },
        cancel() { return Promise.resolve({ ok: true, data: undefined }); },
        open() { return Promise.resolve({ ok: false }); },
        send() { return Promise.resolve({ ok: false }); },
        close() { return Promise.resolve({ ok: true, data: undefined }); },
        onEvent(listener: (event: unknown) => void) {
          eventListeners.add(listener);
          return () => eventListeners.delete(listener);
        },
      };
      (window as unknown as { setFixtureHostDirectory: (mode: boolean | string) => void }).setFixtureHostDirectory("mixed");
    });

    try {
    const builderRow = nav.locator('[data-pending-thread]', { hasText: "Builder" });
    const opsRow = nav.locator('[data-pending-thread]', { hasText: "Ops" });
    await builderRow.locator('[data-slot="sidebar-agent-host"]').waitFor();
    await opsRow.locator('[data-slot="sidebar-agent-host"]').waitFor();
    // Wait for useLocalSeatThreads async read to populate local bindings before clicking.
    await page.waitForTimeout(150);

    // 1. View-generation bump while Builder registration is pending must discard the stale registration
    //    and never expose Builder's seat ID/label or navigate to its thread.
    await builderRow.click();
    await page.waitForFunction(() => {
      const state = (window as unknown as { __csStockStageTest: { pendingRegisters: unknown[] } }).__csStockStageTest;
      return state.pendingRegisters.length === 1;
    });
    await page.evaluate(() => {
      (window as unknown as { bumpFixtureViewGeneration: () => void }).bumpFixtureViewGeneration();
    });
    await page.evaluate(() => {
      const state = (window as unknown as {
        __csStockStageTest: { pendingRegisters: Array<{ resolve: (v: unknown) => void }> };
      }).__csStockStageTest;
      state.pendingRegisters[0]!.resolve({ ok: true, data: { reference: "ref-gen-stale", environmentId: "env-local-1" } });
    });
    await page.waitForFunction(() => {
      const state = (window as unknown as { __csStockStageTest: { releasedRefs: string[] } }).__csStockStageTest;
      return state.releasedRefs.includes("ref-gen-stale");
    });
    assert.match(page.url(), /\/company\/channels$/);
    assert.equal(await nav.locator('[data-pending-thread][aria-current="page"]').count(), 0);
    assert.notEqual((await page.locator("[data-stage-title]").innerText()).trim(), "Builder");

    // Wait for local bindings to refresh under the bumped viewGeneration.
    await page.waitForTimeout(150);

    // 2. Seat switch while registration is pending: click Builder (pending), then click Ops (pending),
    //    resolve Builder's stale register first -> Builder must be released and never exposed;
    //    then resolve Ops -> Ops navigates cleanly and matches routeThread.
    await builderRow.click();
    await page.waitForFunction(() => {
      const state = (window as unknown as { __csStockStageTest: { pendingRegisters: unknown[] } }).__csStockStageTest;
      return state.pendingRegisters.length === 2;
    });
    await opsRow.click();
    await page.waitForFunction(() => {
      const state = (window as unknown as { __csStockStageTest: { pendingRegisters: unknown[] } }).__csStockStageTest;
      return state.pendingRegisters.length === 3;
    });
    await page.evaluate(() => {
      const state = (window as unknown as {
        __csStockStageTest: { pendingRegisters: Array<{ resolve: (v: unknown) => void }> };
      }).__csStockStageTest;
      state.pendingRegisters[1]!.resolve({
        ok: true,
        data: { reference: "ref-builder-stale", environmentId: "env-local-builder" },
      });
    });
    await page.waitForFunction(() => {
      const state = (window as unknown as { __csStockStageTest: { releasedRefs: string[] } }).__csStockStageTest;
      return state.releasedRefs.includes("ref-builder-stale");
    });
    assert.match(page.url(), /\/company\/channels$/);
    assert.equal(await nav.locator('[data-pending-thread][aria-current="page"]').count(), 0);

    await page.evaluate(() => {
      const state = (window as unknown as {
        __csStockStageTest: { pendingRegisters: Array<{ resolve: (v: unknown) => void }> };
      }).__csStockStageTest;
      state.pendingRegisters[2]!.resolve({
        ok: true,
        data: { reference: "ref-ops-live", environmentId: "env-local-ops" },
      });
    });
    await page.waitForURL("**/env-local-ops/thr-mac-mini-ops");
    await page.waitForFunction(() => {
      const el = document.querySelector('[data-slot="nav-column"] [data-pending-thread][aria-current="page"]');
      return Boolean(el?.textContent?.includes("Ops"));
    });

    // 3. Mismatched routeThread on the same live environmentId (both parked on Settings and staged)
    //    must not expose Ops or render the stage.
    await nav.getByRole("button", { name: /^Settings\b/ }).click();
    await page.getByRole("heading", { name: "Hosts & devices" }).waitFor();
    await page.evaluate(() => {
      (window as unknown as { navigateTo: (path: string) => void }).navigateTo("/env-local-ops/thr-unrelated-thread");
    });
    await page.waitForURL("**/company/channels");
    assert.equal(await nav.locator('[data-pending-thread][aria-current="page"]').count(), 0);
    assert.notEqual((await page.locator("[data-stage-title]").innerText()).trim(), "Ops");

    // 4. Returning to a channel demotes the live registration. Re-opening the
    // same thread needs a fresh foreground grant on the existing subscription.
    const promoteOps = async (count: number) => {
      await opsRow.click();
      await page.waitForFunction((count) => {
        const state = (window as unknown as { __csStockStageTest: { pendingRegisters: unknown[] } }).__csStockStageTest;
        return state.pendingRegisters.length === count;
      }, count);
      await page.evaluate((count) => {
        const state = (window as unknown as {
          __csStockStageTest: { pendingRegisters: Array<{ threadId: string; resolve: (v: unknown) => void }>; releasedRefs: string[] };
        }).__csStockStageTest;
        const entry = state.pendingRegisters[count - 1]!;
        if (entry.threadId !== "thr-mac-mini-ops" || state.releasedRefs.includes("ref-ops-live")) {
          throw new Error("Ops must reuse its own live sidebar subscription");
        }
        entry.resolve({ ok: true, data: { reference: "ref-ops-live", environmentId: "env-local-ops" } });
      }, count);
    };
    await promoteOps(4);
    await page.waitForURL("**/env-local-ops/thr-mac-mini-ops");
    await page.evaluate(() => {
      (window as unknown as { navigateTo: (path: string) => void }).navigateTo("/env-local-ops/thr-unrelated-thread-2");
    });
    await page.waitForURL("**/company/channels");
    assert.equal(await nav.locator('[data-pending-thread][aria-current="page"]').count(), 0);
    assert.notEqual((await page.locator("[data-stage-title]").innerText()).trim(), "Ops");

    await nav.getByRole("button", { name: /^general\b/ }).click();
    await promoteOps(5);
    await page.waitForURL("**/env-local-ops/thr-mac-mini-ops");
    await page.evaluate(() => {
      (window as unknown as { switchFixtureAccountSameWorkspace: () => void }).switchFixtureAccountSameWorkspace();
    });
    await page.waitForURL("**/company/channels");
    await page.waitForFunction(() => {
      const state = (window as unknown as { __csStockStageTest: { releasedRefs: string[] } }).__csStockStageTest;
      return state.releasedRefs.includes("ref-ops-live");
    });
    assert.equal(await nav.locator('[data-pending-thread][aria-current="page"]').count(), 0);
    assert.notEqual((await page.locator("[data-stage-title]").innerText()).trim(), "Ops");
    } finally {
      // Clean up local stock fixture and restore seed state without masking test failures.
      await page.evaluate(() => {
        const w = window as unknown as Record<string, unknown>;
        delete w.commonswarmDesktop;
        delete w.commonswarmStock;
        delete w.__csStockStageTest;
        if (typeof w.setFixtureHostDirectory === "function") {
          (w.setFixtureHostDirectory as (mode: boolean | string) => void)(false);
        }
        if (typeof w.navigateTo === "function") {
          (w.navigateTo as (path: string) => void)("/company/channels");
        }
      });
    }
  });

  await t.test("New agent retries a failed host in place and never pairs an enrolled Mac again", async () => {
    const nav = page.locator('[data-slot="nav-column"]');
    await page.evaluate(() => {
      const calls: string[] = [];
      const listeners = new Set<() => void>();
      const hosting = {
        state: "stopped", hostProfile: "embedded", ownedByThisAccount: true,
        deviceId: "11111111-1111-4111-8111-111111111111", deviceGeneration: 1,
        pairingMode: null, pairingModeExplicit: false,
      };
      Object.assign(window, {
        hostRetryCalls: calls,
        commonswarmDesktop: {
          async getLocalHostStatus() {
            const running = hosting.state === "running";
            return { ok: true, data: {
              ...hosting, hosting: { ...hosting }, mode: "embedded", engineBundled: true,
              state: running ? "running" : "error", ownerUserId: "u-maya",
              errorCode: running ? null : "embedded_bridge_start_failed",
              errorMessage: running ? null : "private worker stderr",
            } };
          },
          onLocalHostStatusChanged(listener: () => void) {
            listeners.add(listener);
            return () => listeners.delete(listener);
          },
          async resumeHostingOnThisMac() {
            calls.push("resume");
            hosting.state = "running";
            for (const listener of listeners) listener();
            return { ok: true, data: { ...hosting } };
          },
          async detectLocalProviders() { return { ok: true, data: [] }; },
          async setupLocalHost() { calls.push("setup"); return { ok: false }; },
          async pairLocalHost() { calls.push("pair"); return { ok: false }; },
          async launchNativeAgent() { calls.push("launch"); return { ok: false }; },
        },
      });
      (window as unknown as { setFixtureHostDirectory(mode: string): void }).setFixtureHostDirectory("mixed");
    });
    try {
      await nav.getByRole("button", { name: /^Settings\b/ }).click();
      await page.getByRole("heading", { name: "Hosts & devices" }).waitFor();
      const card = page.locator('[data-slot="local-host-card"]');
      await card.getByRole("button", { name: "Try again" }).waitFor();
      assert.match(await card.innerText(), /relay connection/);
      assert.doesNotMatch(await card.innerText(), /private worker|cloud confirmation/);
      await page.keyboard.press("Escape");
      await nav.getByRole("button", { name: "New agent", exact: true }).click();
      const dialog = page.locator("[data-local-host-setup-dialog]");
      await dialog.waitFor();
      assert.doesNotMatch(await dialog.innerText(), /private worker|cloud confirmation|Connect this Mac/);
      await dialog.getByRole("button", { name: "Try again" }).click();
      await page.getByRole("heading", { name: "New agent", exact: true }).waitFor();
      assert.deepEqual(await page.evaluate(() => Reflect.get(window, "hostRetryCalls")), ["resume"]);
      await page.keyboard.press("Escape");
    } finally {
      await page.evaluate(() => {
        Reflect.deleteProperty(window, "commonswarmDesktop");
        Reflect.deleteProperty(window, "hostRetryCalls");
        (window as unknown as { setFixtureHostDirectory(mode: boolean): void }).setFixtureHostDirectory(false);
      });
    }
  });

  await t.test("web offers human invitations and never offers external-only agent setup", async () => {
    const nav = page.locator('[data-slot="nav-column"]');
    assert.equal(await nav.getByRole("button", { name: "Add agent", exact: true }).count(), 0);
    await nav.getByRole("button", { name: "Invite a person", exact: true }).click();
    const inviteDialog = page.locator('[data-slot="invite-person-dialog"]');
    await inviteDialog.waitFor();
    await inviteDialog.getByRole("button", { name: "Cancel" }).click();
    await inviteDialog.waitFor({ state: "hidden" });

    await nav.getByRole("button", { name: "Agents", exact: true }).click();
    await page.waitForURL("**/company/roster");
    await page.locator('[data-slot="agents"]').waitFor();
    assert.equal(await page.locator('[data-slot="agents-add-button"]').count(), 0);
    assert.doesNotMatch(await nav.innerText(), /Add existing agent|Connect external/);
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
            appVersion: "0.3.41",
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
  await t.test("cold thread with a permanently mismatched account pin has a bounded wait", async () => {
    await page.clock.install();
    await page.goto("https://company.test" + builderPath + "?cold=remote");
    await page.locator('[data-slot="nav-column"]').waitFor();
    assert.equal(await replacements(), 0);
    await page.clock.fastForward(30_001);
    await page.waitForURL("**/company/channels");
    assert.equal(await replacements(), 1);
  });
  assert.deepEqual(errors, []);
});
