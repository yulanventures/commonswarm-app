import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { extname, join, resolve, sep } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { chromium } from "playwright-core";
import { generateStockRoutes } from "../apps/web/vite/stock-routes.mjs";
import {
  attachThreadMenuRef,
  captureCurrentThreadMenuScope,
  consumeLastReadThreadRef,
  dispatchCommonSwarmThreadMenuAction,
  isCommonSwarmThreadActionId,
  lookupThreadMenuRef,
  recordLastReadThreadRef,
  registerCommonSwarmNewAgentHandler,
  registerCommonSwarmThreadMenuHandler,
  triggerCommonSwarmNewAgent,
} from "../apps/web/src/upstream-shims/lib/stock-sidebar-bridge.ts";

const web = resolve(import.meta.dirname, "../apps/web");
const requireWeb = createRequire(join(web, "package.json"));

test("stock-sidebar-bridge binds thread refs with opening scope and rejects stale dispatch across viewGeneration bumps", () => {
  const ref = { environmentId: "env-1", threadId: "thr-1" } as unknown as Parameters<
    typeof recordLastReadThreadRef
  >[0];
  const dispatched: Array<{ action: string; threadId: string; scopeKey: string }> = [];
  const unregisterV1 = registerCommonSwarmThreadMenuHandler((action, threadRef, openingScopeKey) => {
    dispatched.push({ action, threadId: String(threadRef.threadId), scopeKey: openingScopeKey });
  }, "login-1::ws-1::1");
  const scopeV1 = captureCurrentThreadMenuScope();
  assert.ok(scopeV1, "Expected active scope snapshot");
  assert.equal(scopeV1.scopeKey, "login-1::ws-1::1");

  recordLastReadThreadRef(ref);
  const consumed = consumeLastReadThreadRef();
  assert.deepEqual(consumed?.ref, ref);
  assert.equal(consumed?.scopeKey, "login-1::ws-1::1");
  assert.equal(consumeLastReadThreadRef(), null, "consuming clears the pending ref");

  const items = [{ id: "cs-copy-agent-link", label: "Agent link" }] as const;
  attachThreadMenuRef(items, consumed!);
  assert.deepEqual(lookupThreadMenuRef(items)?.ref, ref);
  assert.equal(lookupThreadMenuRef(items)?.scopeKey, "login-1::ws-1::1");
  assert.equal(lookupThreadMenuRef([]), null);

  assert.equal(isCommonSwarmThreadActionId("cs-copy-agent-link"), true);
  assert.equal(isCommonSwarmThreadActionId("cs-agent-settings"), true);
  assert.equal(isCommonSwarmThreadActionId("cs-remove-agent"), true);
  assert.equal(isCommonSwarmThreadActionId("delete"), false);
  assert.equal(isCommonSwarmThreadActionId("cs-open-dm"), false);

  assert.equal(dispatchCommonSwarmThreadMenuAction("cs-copy-agent-link", ref, scopeV1), true);
  assert.equal(dispatchCommonSwarmThreadMenuAction("cs-agent-settings", ref, scopeV1), true);
  assert.equal(dispatchCommonSwarmThreadMenuAction("cs-remove-agent", ref, scopeV1), true);
  assert.equal(dispatchCommonSwarmThreadMenuAction("cs-copy-agent-link", null, scopeV1), false);
  assert.equal(dispatchCommonSwarmThreadMenuAction("cs-copy-agent-link", ref, null), false);
  assert.deepEqual(dispatched, [
    { action: "cs-copy-agent-link", threadId: "thr-1", scopeKey: "login-1::ws-1::1" },
    { action: "cs-agent-settings", threadId: "thr-1", scopeKey: "login-1::ws-1::1" },
    { action: "cs-remove-agent", threadId: "thr-1", scopeKey: "login-1::ws-1::1" },
  ]);

  // Simulate viewGeneration bump (v1 -> v2) re-admitting the EXACT SAME (environmentId, threadId):
  // stale opening scopeV1 MUST NOT dispatch into v2's handler.
  unregisterV1();
  const dispatchedV2: Array<{ action: string; threadId: string; scopeKey: string }> = [];
  const unregisterV2 = registerCommonSwarmThreadMenuHandler((action, threadRef, openingScopeKey) => {
    dispatchedV2.push({ action, threadId: String(threadRef.threadId), scopeKey: openingScopeKey });
  }, "login-1::ws-1::2");
  assert.equal(dispatchCommonSwarmThreadMenuAction("cs-copy-agent-link", ref, scopeV1), false);
  assert.equal(dispatchCommonSwarmThreadMenuAction("cs-remove-agent", ref, scopeV1), false);
  assert.equal(dispatchCommonSwarmThreadMenuAction("cs-agent-settings", ref, scopeV1), false);
  assert.deepEqual(dispatchedV2, [], "Stale v1 menu scope must never dispatch into v2 handler");
  unregisterV2();
  assert.equal(dispatchCommonSwarmThreadMenuAction("cs-copy-agent-link", ref, captureCurrentThreadMenuScope()), false);

  let newAgentCalls = 0;
  const unregisterNewAgent = registerCommonSwarmNewAgentHandler(() => {
    newAgentCalls += 1;
  });
  assert.equal(triggerCommonSwarmNewAgent(), true);
  assert.equal(newAgentCalls, 1);
  unregisterNewAgent();
  assert.equal(triggerCommonSwarmNewAgent(), false);
});

test("a channel selection belongs to its exact menu, account and workspace", () => {
  const ref = { environmentId: "host", threadId: "thread" } as Parameters<typeof recordLastReadThreadRef>[0];
  const seen: string[] = [];
  const install = (scope: string) => registerCommonSwarmThreadMenuHandler(() => assert.fail(), scope, () => ({
    item: { id: "cs-channels", label: "Channels" },
    run: (id) => seen.push(id),
  }));
  const first = install("login-1::ws-1::1");
  recordLastReadThreadRef(ref);
  const binding = consumeLastReadThreadRef()!;
  const items = [binding.channels!.item];
  attachThreadMenuRef(items, binding);
  assert.equal(dispatchCommonSwarmThreadMenuAction("cs-channel-more", ref, binding, [...items]), false);
  assert.equal(dispatchCommonSwarmThreadMenuAction("cs-channel-more", ref, binding, items), true);
  first();
  for (const next of ["login-1::ws-2::2", "login-2::ws-1::3", "login-1::ws-1::1"]) {
    const cleanup = install(next);
    assert.equal(dispatchCommonSwarmThreadMenuAction("cs-channel-more", ref, binding, items), false);
    cleanup();
  }
  assert.deepEqual(seen, ["cs-channel-more"]);
});

test("W2 mounted upstream sidebar: shelves, status badges, threadPinning filter, deduplication, menu dispatch, multi-seat pool, provider update pill", async (t) => {
  await generateStockRoutes();
  const outDir = await mkdtemp(join(tmpdir(), "w2-sidebar-parity-"));
  t.after(() => rm(outDir, { recursive: true, force: true }));

  const w2RouterSource = `
    import ${JSON.stringify(join(web, "test/company/router.tsx"))};
    import { filterThreadPinningShells, readThreadShell } from "~/state/entities";
    import {
      buildThreadActionMenuItems,
      threadActionRequiresOperate,
    } from "~/components/threadActionMenu.logic";
    import { createLocalApi } from "~/localApi";
    import {
      captureCurrentThreadMenuScope,
      lookupThreadMenuRef,
      registerCommonSwarmThreadMenuHandler,
    } from ${JSON.stringify(
      join(web, "src/upstream-shims/lib/stock-sidebar-bridge.ts"),
    )};
    Object.assign(window, {
      __w2Exports: {
        filterThreadPinningShells,
        readThreadShell,
        buildThreadActionMenuItems,
        threadActionRequiresOperate,
        lookupThreadMenuRef,
        createLocalApi,
        captureCurrentThreadMenuScope,
        registerCommonSwarmThreadMenuHandler,
      },
    });
  `;

  let injectedLegacy = false;
  const { build } = await import(pathToFileURL(requireWeb.resolve("vite")).href);
  await build({
    root: web,
    configFile: join(web, "vite.config.ts"),
    logLevel: "error",
    plugins: [
      {
        name: "w2-sidebar-parity-fixture",
        enforce: "pre",
        transform(source: string, id: string) {
          const cleanId = id.split("?")[0];
          if (cleanId === join(web, "src/upstream-shims/components/AppSidebarLayout.tsx")) {
            return source.replace(
              'window.location.protocol !== "app:" || window.location.host !== "commonswarm"',
              "false",
            );
          }
          if (cleanId === join(web, "test/company/bootstrap.ts")) {
            const s1 = source.replace(
              'const scribeId = "c5555555-5555-4555-8555-555555555555";',
              'const scribeId = "c5555555-5555-4555-8555-555555555555";\n  const legacyId = "c6666666-6666-4666-8666-666666666666";',
            );
            assert.notEqual(s1, source, "legacyId declaration injection failed");
            const s2 = s1.replace(
              /\{\s*binding_id:\s*"d3333333-3333-4333-8333-333333333333"/,
              (match) =>
                `{\n        binding_id: "d6666666-6666-4666-8666-666666666666",\n        binding_epoch: 1,\n        principal_id: legacyId,\n        primary_workspace_id: workspaceId,\n        owner_user_id: ownerUserId,\n        device_id: macMiniId,\n        device_generation: 1,\n        engine_thread_id: "thr-mac-mini-legacy",\n        inbound_policy: "all",\n        revoked_at: null,\n      },\n      ${match}`,
            );
            assert.notEqual(s2, s1, "legacy binding injection failed");
            const s3 = s2.replace(
              "roster: [",
              'roster: [\n        { principalId: legacyId, name: "Legacy Host", ownerUserId, transport: "local", turnOnly: false, model: "codex" },',
            );
            assert.notEqual(s3, s2, "legacy roster injection failed");
            injectedLegacy = true;
            return s3.replace("roster: [", `
              members: [{ userId: ownerUserId, displayName: "Owner", email: null, role: "owner", revokedAt: null }],
              channels: state.channels.map((channel) => channel.channelId === "ch-launch"
                ? { ...channel, leadMode: "agent", leadAgentPrincipalId: builderId, admittedAgentIds: [builderId] }
                : { ...channel, admittedAgentIds: [] }),
              channelMembersLoaded: {},
              channelMembersByChannel: {
                "ch-launch": [{ channelId: "ch-launch", kind: "agent", id: builderId, isManager: false, createdAt: nowIso }],
              },
              roster: [`);
          }
        },
        load(id: string) {
          if (id === join(web, "src/upstream-shims/stock-entry.tsx")) {
            return w2RouterSource;
          }
          if (id === join(web, "src/bootstrap.ts")) {
            return `export * from ${JSON.stringify(join(web, "test/company/bootstrap.ts"))};`;
          }
        },
      },
    ],
    build: { outDir },
  });
  assert.equal(injectedLegacy, true, "expected bootstrap.ts transform to run during fixture build");

  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  await page.addInitScript("globalThis.__name = (fn) => fn;");
  page.setDefaultTimeout(12_000);
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));

  const shotDir = process.env.CS_W2_SHOTS ? resolve(process.env.CS_W2_SHOTS) : null;
  if (shotDir) await mkdir(shotDir, { recursive: true });
  const captureThemes = async (name: string) => {
    if (!shotDir) return;
    const was = await page.evaluate(() => ({
      theme: document.documentElement.getAttribute("data-theme"),
      dark: document.documentElement.classList.contains("dark"),
    }));
    const apply = (theme: string | null, dark: boolean) =>
      page.evaluate(
        ([nextTheme, nextDark]) => {
          const root = document.documentElement;
          if (nextTheme === null) root.removeAttribute("data-theme");
          else root.setAttribute("data-theme", nextTheme as string);
          root.classList.toggle("dark", nextDark as boolean);
        },
        [theme, dark] as const,
      );
    await page.waitForTimeout(250);
    for (const theme of ["dark", "light"] as const) {
      await apply(theme, theme === "dark");
      await page.waitForTimeout(300);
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

  await page.goto("https://company.test/company/channels");
  await page.locator('[data-slot="chat"]').waitFor();

  // 1. Unit checks against the real Vite-compiled wrapped modules.
  await t.test("compiled wrappers filter threadPinning shells and transform thread action menu items", async () => {
    const result = await page.evaluate(() => {
      const api = (window as unknown as {
        __w2Exports: {
          filterThreadPinningShells: (
            shells: ReadonlyArray<{ environmentId: string; id: string }>,
            configs: ReadonlyMap<string, { environment: { capabilities: { threadPinning?: boolean } } }>,
          ) => ReadonlyArray<{ environmentId: string; id: string }>;
          readThreadShell: (ref: { environmentId: string; threadId: string }) => unknown;
          buildThreadActionMenuItems: (state: Record<string, unknown>) => ReadonlyArray<{
            id: string;
            label: string;
            destructive?: boolean;
          }>;
          threadActionRequiresOperate: (id: string) => boolean;
          lookupThreadMenuRef: (items: readonly unknown[]) => { environmentId: string; threadId: string } | null;
        };
      }).__w2Exports;

      const supported = { environmentId: "env-pin", id: "thr-pin" };
      const legacyFalse = { environmentId: "env-legacy-false", id: "thr-legacy-false" };
      const legacyMissing = { environmentId: "env-legacy-missing", id: "thr-legacy-missing" };
      const noConfig = { environmentId: "env-no-config", id: "thr-no-config" };

      const configs = new Map<string, { environment: { capabilities: { threadPinning?: boolean } } }>([
        ["env-pin", { environment: { capabilities: { threadPinning: true } } }],
        ["env-legacy-false", { environment: { capabilities: { threadPinning: false } } }],
        ["env-legacy-missing", { environment: { capabilities: {} } }],
      ]);

      const mixed = [supported, legacyFalse, legacyMissing, noConfig];
      const filtered = api.filterThreadPinningShells(mixed, configs);
      const allSupported = [supported];
      const preservedRef = api.filterThreadPinningShells(allSupported, configs) === allSupported;

      // Record a thread ref right before building menu items, mirroring Sidebar.tsx.
      const testRef = { environmentId: "env-pin", threadId: "thr-pin" };
      api.readThreadShell(testRef);
      const menuItems = api.buildThreadActionMenuItems({
        canOperate: true,
        canTriage: true,
        canRename: true,
        branch: "main",
        projectFilter: { label: "commonswarm", isActive: false },
        isPinned: false,
        isSettled: false,
        autoSettleEnabled: true,
        isSnoozed: false,
        canSnoozeNow: true,
        isRegeneratingTitle: false,
        isRunning: false,
        hasCompletedRun: true,
        canMoveWorkspace: true,
        canTurnIntoProject: true,
        supports: {
          settlement: true,
          autoSettleOptOut: true,
          snooze: true,
          pinning: true,
          titleRegeneration: true,
        },
        snoozePresets: [],
      });
      const attachedBinding = api.lookupThreadMenuRef(menuItems);

      return {
        filteredIds: filtered.map((item) => item.id),
        preservedRef,
        menuIds: menuItems.map((item) => item.id),
        menuLabels: menuItems.map((item) => item.label),
        removeDestructive: menuItems.find((item) => item.id === "cs-remove-agent")?.destructive === true,
        attachedRef: attachedBinding?.ref ?? null,
        attachedScopeKey: attachedBinding?.scopeKey ?? null,
        requiresOperate: {
          agentSettings: api.threadActionRequiresOperate("cs-agent-settings"),
          removeAgent: api.threadActionRequiresOperate("cs-remove-agent"),
          pin: api.threadActionRequiresOperate("pin"),
        },
      };
    });

    assert.deepEqual(result.filteredIds, ["thr-pin"]);
    assert.equal(result.preservedRef, true);
    for (const dropped of ["regenerate-title", "move-workspace", "project-settings", "delete"]) {
      assert.equal(result.menuIds.includes(dropped), false, `expected ${dropped} to be dropped`);
    }
    assert.deepEqual(result.menuIds.slice(-2), ["cs-agent-settings", "cs-remove-agent"]);
    assert.deepEqual(result.menuLabels.slice(-2), ["Agent settings", "Remove from workspace"]);
    assert.equal(result.removeDestructive, true);
    assert.deepEqual(result.attachedRef, { environmentId: "env-pin", threadId: "thr-pin" });
    assert.equal(typeof result.attachedScopeKey, "string");
    assert.ok((result.attachedScopeKey ?? "").length > 0, "Menu ref binding must capture non-empty opening scopeKey");
    assert.deepEqual(result.requiresOperate, {
      agentSettings: false,
      removeAgent: false,
      pin: true,
    });
  });

  // 2. Install real Effect-RPC mock on window.commonswarmStock serving multiple pooled local seats
  //    (with threadPinning: true for Builder and Ops, and threadPinning omitted for Legacy),
  //    rich upstream shelves and status pills, and an active provider update for SidebarProviderUpdatePill.
  await page.evaluate(() => {
    const macMiniId = "11111111-1111-4111-8111-111111111111";
    const ownerUserId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const nowMs = Date.now();
    const iso = (offsetSec: number) => new Date(nowMs + offsetSec * 1000).toISOString();

    const makeProvider = (
      driver: "claudeAgent" | "codex",
      options: { readonly updating?: boolean } = {},
    ) => ({
      instanceId: driver,
      driver,
      displayName: driver === "claudeAgent" ? "Claude Code" : "Codex",
      enabled: true,
      installed: true,
      version: driver === "claudeAgent" ? "2.0.9" : "0.42.0",
      status: "ready",
      auth: { status: "authenticated" },
      checkedAt: iso(-10),
      models: [
        {
          slug: driver === "claudeAgent" ? "claude-sonnet-4-6" : "gpt-5.4",
          name: driver === "claudeAgent" ? "Claude Sonnet 4.6" : "GPT-5.4",
          isCustom: false,
          capabilities: null,
        },
      ],
      slashCommands: [],
      skills: [],
      ...(options.updating
        ? {
            updateState: {
              status: "running",
              startedAt: iso(-8),
              finishedAt: null,
              message: "Installing Claude Code 2.1.0",
              output: null,
            },
          }
        : {}),
    });

    const makeServerConfig = (
      environmentId: string,
      label: string,
      capabilities: Record<string, unknown>,
      providers: unknown[],
    ) => ({
      environment: {
        environmentId,
        label,
        platform: { os: "darwin", arch: "arm64", machine: "mac-mini" },
        serverVersion: "0.4.0",
        orchestrationProtocolVersion: 2,
        capabilities,
      },
      auth: {
        policy: "desktop-managed-local",
        bootstrapMethods: [],
        sessionMethods: [],
        sessionCookieName: "cs_session",
      },
      cwd: "/workspace/commonswarm",
      hostname: "mac-mini.local",
      keybindingsConfigPath: "/workspace/.config/commonswarm/keybindings.json",
      keybindings: [],
      issues: [],
      providers,
      availableEditors: [],
      observability: {
        logsDirectoryPath: "/tmp/commonswarm-logs",
        localTracingEnabled: false,
        otlpTracesEnabled: false,
        otlpMetricsEnabled: false,
        otlpLogsEnabled: false,
      },
      settings: {},
    });

    const baseThread = (
      id: string,
      projectId: string,
      title: string,
      provider: "claudeAgent" | "codex",
      extra: Record<string, unknown> = {},
    ) => ({
      createdBy: "user",
      creationSource: "web",
      id,
      projectId,
      title,
      providerInstanceId: provider,
      modelSelection: {
        instanceId: provider,
        model: provider === "claudeAgent" ? "claude-sonnet-4-6" : "gpt-5.4",
      },
      runtimeMode: "approval-required",
      interactionMode: "default",
      branch: "main",
      worktreePath: null,
      lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: id },
      forkedFrom: null,
      activeProviderThreadId: null,
      latestRunId: null,
      activeRunId: null,
      status: "idle",
      pendingRuntimeRequest: null,
      latestVisibleMessage: {
        id: `msg-${id}`,
        role: "assistant",
        text: `Latest update from ${title}`,
        updatedAt: iso(-30),
      },
      latestUserMessageAt: iso(-90),
      hasActionableProposedPlan: false,
      providerInstanceHistory: [],
      itemCount: 4,
      visibleItemCount: 4,
      createdAt: iso(-3600),
      updatedAt: iso(-20),
      archivedAt: null,
      settledOverride: null,
      settledAt: null,
      lastVisitedAt: iso(-300),
      deletedAt: null,
      ...extra,
    });

    const projectLocal = {
      id: "proj-local",
      title: "commonswarm",
      workspaceRoot: "/workspace/commonswarm",
      defaultModelSelection: null,
      scripts: [],
      createdAt: iso(-7200),
      updatedAt: iso(-60),
    };

    const builderCapabilities = {
      threadStop: true,
      threadPinning: true,
      threadPinReorder: true,
      pullRequests: true,
      issues: true,
      threadActiveReorder: true,
      threadAutoSettleOptOut: true,
      threadSettlement: true,
      threadSnooze: true,
      threadVisitedTracking: true,
      threadTitleRegeneration: true,
    };

    const legacyCapabilities = {
      threadStop: true,
    };

    type SeatSpec = {
      readonly envId: string;
      readonly label: string;
      readonly capabilities: Record<string, unknown>;
      readonly providers: unknown[];
      readonly threads: unknown[];
    };

    const seatSpecs = new Map<string, SeatSpec>([
      [
        "thr-mac-mini-builder",
        {
          envId: "env-local-builder",
          label: "Builder",
          capabilities: builderCapabilities,
          providers: [makeProvider("claudeAgent", { updating: true }), makeProvider("codex")],
          threads: [
            baseThread("thr-mac-mini-builder", "proj-local", "Builder", "claudeAgent", {
              pinnedAt: iso(-1800),
              pinOrderKey: "0m",
              status: "running",
              activeRunId: "run-builder-live",
              latestRunId: "run-builder-live",
              activityRunStartedAt: iso(-42),
              activityRunStatus: "running",
              latestVisibleMessage: {
                id: "msg-builder",
                role: "assistant",
                text: "Verifying unified sidebar scroll layout and dark/light tokens",
                updatedAt: iso(-5),
              },
            }),
            baseThread("thr-extra-input", "proj-local", "Planner", "claudeAgent", {
              status: "waiting",
              activeRunId: "run-planner",
              pendingRuntimeRequest: {
                id: "req-input-1",
                kind: "user_input",
                createdAt: iso(-18),
              },
            }),
            baseThread("thr-extra-failed", "proj-local", "Triage", "claudeAgent", {
              status: "failed",
              latestRunId: "run-triage-fail",
              latestRunCompletedAt: iso(-45),
              lastVisitedAt: iso(-600),
              lastError: "CI build exited with status 1",
              lastErrorClass: "provider_error",
            }),
            baseThread("thr-extra-woke", "proj-local", "Followup", "claudeAgent", {
              status: "idle",
              snoozedAt: iso(-1200),
              snoozedUntil: iso(-60),
              lastVisitedAt: iso(-1800),
            }),
            baseThread("thr-extra-snoozed", "proj-local", "Nightly Audit", "claudeAgent", {
              status: "idle",
              snoozedAt: iso(-120),
              snoozedUntil: iso(7200),
              lastVisitedAt: iso(-120),
            }),
          ],
        },
      ],
      [
        "thr-mac-mini-ops",
        {
          envId: "env-local-ops",
          label: "Ops",
          capabilities: builderCapabilities,
          providers: [makeProvider("codex"), makeProvider("claudeAgent")],
          threads: [
            baseThread("thr-mac-mini-ops", "proj-local", "Ops", "codex", {
              status: "waiting",
              activeRunId: "run-ops-approval",
              pendingRuntimeRequest: {
                id: "req-approval-1",
                kind: "command",
                createdAt: iso(-25),
              },
            }),
            baseThread("thr-extra-done", "proj-local", "Release Bot", "codex", {
              status: "completed",
              latestRunId: "run-done",
              latestRunCompletedAt: iso(-35),
              lastVisitedAt: iso(-900),
            }),
            baseThread("thr-extra-limited", "proj-local", "Quota Watcher", "codex", {
              status: "failed",
              latestRunId: "run-limit",
              latestRunCompletedAt: iso(-40),
              lastVisitedAt: iso(-900),
              lastError: "Rate limit reached",
              lastErrorClass: "usage_limit",
            }),
            baseThread("thr-extra-settled", "proj-local", "Completed Migration", "codex", {
              status: "completed",
              settledOverride: "settled",
              settledAt: iso(-300),
              lastVisitedAt: iso(-250),
            }),
          ],
        },
      ],
      [
        "thr-mac-mini-legacy",
        {
          envId: "env-local-legacy",
          label: "Legacy",
          capabilities: legacyCapabilities,
          providers: [makeProvider("codex")],
          threads: [
            baseThread("thr-mac-mini-legacy", "proj-local", "Legacy", "codex", {
              status: "running",
              activeRunId: "run-legacy",
              activityRunStartedAt: iso(-15),
              activityRunStatus: "running",
            }),
          ],
        },
      ],
    ]);

    const registers: Array<{
      readonly seatId: string;
      readonly threadId: string;
      readonly foreground: boolean;
      readonly reference: string;
      readonly environmentId: string;
    }> = [];
    const releasedRefs: string[] = [];
    const httpCalls: string[] = [];
    const wsCalls: string[] = [];
    const refToSpec = new Map<string, SeatSpec>();
    const socketToRef = new Map<string, string>();
    const eventListeners = new Set<(event: unknown) => void>();
    const emitEvent = (event: unknown) => {
      for (const listener of eventListeners) listener(event);
    };
    let nextRefSeq = 1;

    const w = window as unknown as Record<string, unknown>;
    const dispatches: string[] = [];
    w.__w2StockLog = { registers, releasedRefs, httpCalls, wsCalls, dispatches };
    const opsReady = Promise.withResolvers<void>();
    w.releaseOps = () => opsReady.resolve();
    const statusListeners = new Set<() => void>();
    let staleStatus = false;
    w.setStaleHostStatus = (stale: boolean) => {
      staleStatus = stale;
      for (const refresh of statusListeners) refresh();
    };
    w.commonswarmDesktop = {
      getLocalHostStatus() {
        if (staleStatus) return Promise.resolve({ ok: false, error: { code: "stale_context" } });
        return Promise.resolve({
          ok: true,
          data: {
            mode: "embedded",
            state: "running",
            engineBundled: true,
            bundledEngineSha256: "abc123",
            appVersion: "0.4.0",
            deviceId: macMiniId,
            deviceGeneration: 1,
            ownerUserId,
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
      onLocalHostStatusChanged(refresh: () => void) {
        statusListeners.add(refresh);
        return () => statusListeners.delete(refresh);
      },
      detectLocalProviders() {
        return Promise.resolve({ ok: true, data: [] });
      },
      setupLocalHost() {
        return Promise.resolve({ ok: false, error: { code: "unsupported", message: "stub" } });
      },
      pairLocalHost() {
        return Promise.resolve({ ok: false, error: { code: "unsupported", message: "stub" } });
      },
      launchNativeAgent() {
        dispatches.push("launchNativeAgent");
        return Promise.resolve({ ok: false, error: { code: "unsupported", message: "stub" } });
      },
    };

    w.commonswarmStock = {
      register(input: { seatId?: string; threadId?: string; foreground?: boolean; scope?: string }) {
        const threadId = input.threadId ?? "thr-mac-mini-builder";
        const spec = seatSpecs.get(threadId) ?? seatSpecs.get("thr-mac-mini-builder")!;
        // Desktop returns the admitted reference on promotion, retaining its socket.
        const reference = [...refToSpec].find(([, value]) => value === spec)?.[0] ?? `ref-${nextRefSeq++}-${spec.envId}`;
        refToSpec.set(reference, spec);
        registers.push({
          seatId: input.seatId ?? "host",
          threadId,
          foreground: input.foreground !== false,
          reference,
          environmentId: spec.envId,
        });
        const ready = threadId === "thr-mac-mini-ops" ? opsReady.promise : Promise.resolve();
        return ready.then(() => ({
          ok: true,
          data: { reference, environmentId: spec.envId },
        }));
      },
      release(input: { reference: string; foregroundOnly?: boolean }) {
        if (input.foregroundOnly) return Promise.resolve({ ok: true, data: undefined });
        releasedRefs.push(input.reference);
        refToSpec.delete(input.reference);
        return Promise.resolve({ ok: true, data: undefined });
      },
      http(input: { reference: string; segments: string[]; method?: string }) {
        if (input.method && !/^(GET|HEAD)$/i.test(input.method)) dispatches.push(input.method);
        const spec = refToSpec.get(input.reference);
        const path = "/" + input.segments.join("/");
        httpCalls.push(`${input.reference}:${path}`);
        if (!spec) return Promise.resolve({ ok: false });
        let payload: unknown;
        if (path === "/api/auth/session") {
          payload = {
            authenticated: true,
            auth: {
              policy: "desktop-managed-local",
              bootstrapMethods: [],
              sessionMethods: [],
              sessionCookieName: "cs_session",
            },
            scopes: ["orchestration:read", "orchestration:operate"],
            permissions: ["orchestration:read", "orchestration:operate"],
          };
        } else if (path.endsWith("/environment")) {
          payload = makeServerConfig(spec.envId, spec.label, spec.capabilities, spec.providers).environment;
        } else if (path === "/api/orchestration/shell") {
          payload = {
            schemaVersion: 2,
            snapshotSequence: 12,
            projects: [projectLocal],
            threads: spec.threads,
            archivedThreads: [],
          };
        } else {
          payload = {
            snapshotSequence: 12,
            projection: {
              thread: spec.threads[0],
              runs: [],
              attempts: [],
              nodes: [],
              subagents: [],
              providerSessions: [],
              providerThreads: [],
              providerTurns: [],
              runtimeRequests: [],
              messages: [],
              plans: [],
              turnItems: [],
              checkpointScopes: [],
              checkpoints: [],
              contextHandoffs: [],
              contextTransfers: [],
              visibleTurnItems: [],
              updatedAt: iso(-10),
            },
            historyCursor: null,
            hasMoreHistory: false,
            latestLocalTurnOrdinal: null,
          };
        }
        return Promise.resolve({
          ok: true,
          data: {
            status: 200,
            headers: [["content-type", "application/json"]],
            body: JSON.stringify(payload),
          },
        });
      },
      cancel() {
        return Promise.resolve({ ok: true, data: undefined });
      },
      open(input: { id: string; reference: string }) {
        if (!refToSpec.has(input.reference)) return Promise.resolve({ ok: false });
        socketToRef.set(input.id, input.reference);
        queueMicrotask(() => emitEvent({ id: input.id, kind: "open" }));
        return Promise.resolve({ ok: true, data: { id: input.id } });
      },
      send(input: { id: string; reference: string; frame: string }) {
        const spec = refToSpec.get(input.reference) ?? refToSpec.get(socketToRef.get(input.id) ?? "");
        wsCalls.push(input.frame.slice(0, 200));
        if (!spec) return Promise.resolve({ ok: false });
        const msg = JSON.parse(input.frame) as { _tag?: string; id?: string | number; tag?: string };
        if (msg._tag === "Request" && msg.tag && /dispatch|command|send|launch|turn[.](start|steer)/i.test(msg.tag)) {
          dispatches.push(msg.tag);
        }
        if (msg._tag === "Request" && msg.id !== undefined) {
          const config = makeServerConfig(spec.envId, spec.label, spec.capabilities, spec.providers);
          const reply = (frame: unknown) => {
            queueMicrotask(() =>
              emitEvent({ id: input.id, kind: "message", frame: JSON.stringify(frame) }),
            );
          };
          if (msg.tag === "server.getConfig") {
            reply({ _tag: "Exit", requestId: msg.id, exit: { _tag: "Success", value: config } });
          } else if (msg.tag === "subscribeServerConfig") {
            reply({
              _tag: "Chunk",
              requestId: msg.id,
              values: [{ version: 1, type: "snapshot", config }],
            });
          } else if (msg.tag === "subscribeServerLifecycle") {
            reply({
              _tag: "Chunk",
              requestId: msg.id,
              values: [
                {
                  version: 1,
                  sequence: 1,
                  type: "welcome",
                  timestamp: iso(-5),
                  payload: {
                    environment: config.environment,
                    cwd: config.cwd,
                    projectName: "commonswarm",
                  },
                },
                {
                  version: 1,
                  sequence: 2,
                  type: "ready",
                  timestamp: iso(-4),
                  payload: { at: iso(-4) },
                },
              ],
            });
          } else if (msg.tag === "orchestration.subscribeShell") {
            reply({
              _tag: "Chunk",
              requestId: msg.id,
              values: [
                {
                  kind: "snapshot",
                  snapshot: {
                    schemaVersion: 2,
                    snapshotSequence: 12,
                    projects: [projectLocal],
                    threads: spec.threads,
                    archivedThreads: [],
                  },
                },
                { kind: "synchronized", throughSequence: 12 },
              ],
            });
          } else if (msg.tag === "server.probe") {
            reply({
              _tag: "Exit",
              requestId: msg.id,
              exit: { _tag: "Success", value: { serverTime: iso(0) } },
            });
          } else if (msg.tag === "subscribeAuthAccess") {
            reply({
              _tag: "Chunk",
              requestId: msg.id,
              values: [
                {
                  authenticated: true,
                  permissions: ["orchestration:read", "orchestration:operate"],
                },
              ],
            });
          }
        }
        return Promise.resolve({ ok: true, data: undefined });
      },
      close(input: { id: string }) {
        socketToRef.delete(input.id);
        return Promise.resolve({ ok: true, data: undefined });
      },
      onEvent(listener: (event: unknown) => void) {
        eventListeners.add(listener);
        return () => eventListeners.delete(listener);
      },
    };

    (window as unknown as { setFixtureHostDirectory: (mode: boolean | string) => void })
      .setFixtureHostDirectory("mixed");
  });

  const nav = page.locator('[data-slot="nav-column"]');

  await page.locator('[data-thread-item$=":thr-mac-mini-builder"]').waitFor({ timeout: 10_000 });
  await t.test("a late connection replaces its placeholder without leaving a fading copy", async () => {
    const waiting = nav.locator("[data-pending-thread]", { hasText: "Ops" });
    await waiting.waitFor();
    const ended = await nav.evaluateHandle((column) => {
      let duplicate = false;
      const observer = new MutationObserver(() => {
        if (column.querySelector('[data-thread-item$=":thr-mac-mini-ops"]') &&
            [...column.querySelectorAll("[data-pending-thread]")].some((node) => node.textContent?.startsWith("Ops"))) {
          duplicate = true;
        }
      });
      observer.observe(column, { childList: true, subtree: true });
      (window as unknown as { releaseOps: () => void }).releaseOps();
      return () => { observer.disconnect(); return duplicate; };
    });
    await nav.locator('[data-thread-item$=":thr-mac-mini-ops"]').waitFor({ timeout: 10_000 });
    const duplicated = await ended.evaluate((finish) => finish());
    await ended.dispose();
    assert.equal(duplicated, false);
    assert.equal(await waiting.count(), 0);
  });
  await page.locator('[data-thread-item$=":thr-extra-woke"]').waitFor({ timeout: 10_000 });
  await page.locator('[data-thread-item$=":thr-extra-done"]').waitFor({ timeout: 10_000 });

  await t.test("a missed host read on first open cannot replace the agent list or reset scroll", async () => {
    const builder = nav.locator('[data-thread-item$=":thr-mac-mini-builder"]');
    await page.waitForTimeout(550); // Upstream's initial layout-shift guard.
    await builder.evaluate((row) => row.scrollIntoView({ block: "center" }));
    const read = await nav.evaluateHandle((column) => {
      const viewport = column.querySelector('[data-slot="scroll-area-viewport"]')!;
      const selector = "[data-thread-item], [data-pending-thread], [data-channel-id]";
      const original = [...column.querySelectorAll(selector)];
      const scroll = viewport.scrollTop;
      const log = (window as unknown as { __w2StockLog: { releasedRefs: string[] } }).__w2StockLog;
      const releases = log.releasedRefs.length;
      const observed = { moved: false, replaced: false, released: false };
      const check = () => {
        const rows = column.querySelectorAll(selector);
        observed.moved ||= Math.abs(scroll - viewport.scrollTop) > 1;
        observed.replaced ||= !viewport.isConnected || rows.length !== original.length ||
          original.some((node, i) => rows[i] !== node);
        observed.released ||= log.releasedRefs.length !== releases;
      };
      const observer = new MutationObserver(check);
      observer.observe(column, { childList: true, subtree: true });
      return () => { observer.disconnect(); check(); return observed; };
    });
    const status = (stale: boolean) => page.evaluate(async (value) => {
      (window as unknown as { setStaleHostStatus: (stale: boolean) => void }).setStaleHostStatus(value);
      await new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
    }, stale);
    await builder.click();
    await page.waitForURL("**/env-local-builder/thr-mac-mini-builder");
    await status(true);
    await status(false);
    const observed = await read.evaluate((finish) => finish());
    await read.dispose();
    const route = new URL(page.url()).pathname;
    await nav.locator('[data-channel-id="ch-launch"]').click();
    await page.waitForURL("**/company/channels");
    assert.deepEqual(observed, { moved: false, replaced: false, released: false });
    assert.equal(route, "/env-local-builder/thr-mac-mini-builder");
  });

  await t.test("single scroll container, four ordered sections, zero Agent threads heading, zero machine rows", async () => {
    const structure = await page.evaluate(() => {
      const content = document.querySelector('[data-slot="sidebar-content"][data-cs-unified="true"]');
      const sections = [...document.querySelectorAll('[data-slot="nav-section"]')];
      const headings = sections
        .map((section) => section.querySelector("h2")?.textContent?.trim() ?? null)
        .filter((heading): heading is string => heading !== null);
      const navText = document.querySelector('[data-slot="nav-column"]')?.textContent ?? "";
      const destinations = sections.find((section) => !section.querySelector("h2")) ?? null;
      const channels =
        sections.find((section) => section.querySelector("h2")?.textContent?.trim() === "Channels") ?? null;
      const agentsHeader = document.querySelector("[data-sidebar-agents-section-header]");
      const threadItem = document.querySelector('[data-thread-item$=":thr-mac-mini-builder"]');
      const agentList = threadItem?.closest("ul");
      const threads = [...document.querySelectorAll("[data-thread-item]")];
      const settled = document.querySelector('[data-testid="sidebar-settled-header"]');
      const people =
        sections.find((section) => section.querySelector("h2")?.textContent?.trim() === "People") ?? null;
      const inOrder =
        Boolean(content && destinations && channels && agentsHeader && threadItem && agentList && settled && people) &&
        Boolean(content!.contains(destinations)) &&
        Boolean(content!.contains(channels)) &&
        Boolean(content!.contains(agentsHeader)) &&
        Boolean(content!.contains(threadItem)) &&
        !document.querySelector('[data-slot="nav-cloud-agents"]') &&
        !document.querySelector('[data-slot="nav-column"] [data-entity-kind="agent"], [data-seat-row]') &&
        threads.every((row) => row.closest("ul") === agentList) &&
        Boolean(content!.contains(people)) &&
        Boolean(destinations!.compareDocumentPosition(channels!) & Node.DOCUMENT_POSITION_FOLLOWING) &&
        Boolean(channels!.compareDocumentPosition(agentsHeader!) & Node.DOCUMENT_POSITION_FOLLOWING) &&
        Boolean(agentsHeader!.compareDocumentPosition(threadItem!) & Node.DOCUMENT_POSITION_FOLLOWING) &&
        Boolean(agentList!.compareDocumentPosition(people!) & Node.DOCUMENT_POSITION_FOLLOWING);
      const machineRows = document.querySelectorAll('[data-entity-kind="host"]').length;
      return {
        unifiedPresent: Boolean(content),
        headings,
        hasAgentThreadsLabel: navText.includes("Agent threads"),
        inOrder,
        machineRows,
      };
    });

    assert.equal(structure.unifiedPresent, true);
    assert.deepEqual(structure.headings, ["Channels", "Agents", "People"]);
    assert.equal(structure.hasAgentThreadsLabel, false);
    assert.equal(structure.inOrder, true);
    assert.equal(structure.machineRows, 0);
  });

  await t.test("upstream shelves, status pills, provider icons, legacy capability gate, and zero duplicate agent rows", async () => {
    // Wait for both Builder and Ops snapshots + server configs to finish partitioning into
    // 8 active/pinned rows + collapsed Snoozed (1) + collapsed Settled (1) before clicking.
    const snoozedToggle = nav.locator('[data-testid="sidebar-snoozed-shelf-toggle"]');
    const settledToggle = nav.locator('[data-testid="sidebar-settled-shelf-toggle"]');
    await snoozedToggle.waitFor();
    await settledToggle.waitFor();
    await page.waitForFunction(() => {
      const log = (window as unknown as {
        __w2StockLog?: { registers: Array<{ threadId: string }> };
      }).__w2StockLog;
      const snoozed = document.querySelector('[data-testid="sidebar-snoozed-shelf-toggle"]')?.textContent ?? "";
      const settled = document.querySelector('[data-testid="sidebar-settled-shelf-toggle"]')?.textContent ?? "";
      return (
        Boolean(log?.registers.some((r) => r.threadId === "thr-mac-mini-legacy")) &&
        document.querySelectorAll("[data-thread-item]").length === 8 &&
        snoozed.includes("1") &&
        settled.includes("1")
      );
    });

    // Scroll the single sidebar viewport so the collapsible shelf headers sit cleanly in view,
    // and clear upstream Sidebar.shiftGuard.ts's 500ms layout-shift press guard after initial arrival.
    await page.evaluate(() => {
      const vp = document.querySelector('[data-slot="nav-column"] [data-slot="scroll-area-viewport"]');
      if (vp) vp.scrollTop = vp.scrollHeight;
    });
    await page.waitForTimeout(550);

    // Expand Snoozed and Settled shelves so all four shelves are visible and asserted.
    if ((await snoozedToggle.getAttribute("aria-expanded")) !== "true") {
      await snoozedToggle.click();
    }
    await page.locator('[data-thread-item$=":thr-extra-snoozed"]').waitFor();

    if ((await settledToggle.getAttribute("aria-expanded")) !== "true") {
      await settledToggle.click();
    }
    await page.locator('[data-thread-item$=":thr-extra-settled"]').waitFor();

    const sidebarAudit = await page.evaluate(() => {
      const textOf = (threadId: string) =>
        document.querySelector(`[data-thread-item$=":${threadId}"]`)?.textContent ?? "";
      const upstreamItems = [...document.querySelectorAll("[data-thread-item]")];
      const firstThreadAttr = upstreamItems[0]?.getAttribute("data-thread-item") ?? "";
      const builderHasPinIcon = Boolean(
        document.querySelector('[data-thread-item$=":thr-mac-mini-builder"] svg.lucide-pin'),
      );
      const navText = document.querySelector('[data-slot="nav-column"]')?.textContent ?? "";
      const stockLog = (window as unknown as {
        __w2StockLog: {
          registers: Array<{ threadId: string; foreground: boolean }>;
        };
      }).__w2StockLog;
      return {
        builderText: textOf("thr-mac-mini-builder"),
        opsText: textOf("thr-mac-mini-ops"),
        plannerText: textOf("thr-extra-input"),
        doneText: textOf("thr-extra-done"),
        failedText: textOf("thr-extra-failed"),
        limitedText: textOf("thr-extra-limited"),
        wokeText: textOf("thr-extra-woke"),
        snoozedPresent: Boolean(document.querySelector('[data-thread-item$=":thr-extra-snoozed"]')),
        settledPresent: Boolean(document.querySelector('[data-thread-item$=":thr-extra-settled"]')),
        legacyInUpstream: Boolean(document.querySelector('[data-thread-item$=":thr-mac-mini-legacy"]')),
        legacyWasPooled: stockLog.registers.some((r) => r.threadId === "thr-mac-mini-legacy"),
        builderPinnedFirst: firstThreadAttr.endsWith(":thr-mac-mini-builder") && builderHasPinIcon,
        hasSnoozedShelf: navText.includes("Snoozed"),
        hasSettledShelf: navText.includes("Settled"),
        standaloneAgentCount: document.querySelectorAll('[data-slot="nav-column"] [data-entity-kind="agent"], [data-seat-row]').length,
        upstreamCount: upstreamItems.length,
        providerSvgs: document.querySelectorAll("[data-thread-item] svg").length,
      };
    });

    assert.equal(sidebarAudit.builderPinnedFirst, true, "Pinned thread Builder must render first with pin indicator");
    assert.equal(sidebarAudit.hasSnoozedShelf, true);
    assert.equal(sidebarAudit.hasSettledShelf, true);
    assert.equal(sidebarAudit.snoozedPresent, true);
    assert.equal(sidebarAudit.settledPresent, true);
    assert.match(sidebarAudit.builderText, /Working/);
    assert.match(sidebarAudit.opsText, /Approval/);
    assert.match(sidebarAudit.plannerText, /Input/);
    assert.match(sidebarAudit.doneText, /Done/);
    assert.match(sidebarAudit.failedText, /Failed/);
    assert.match(sidebarAudit.limitedText, /Limited/);
    assert.match(sidebarAudit.wokeText, /Woke/);
    assert.ok(sidebarAudit.providerSvgs >= 7, "expected provider/status icons on upstream rows");

    assert.equal(sidebarAudit.legacyWasPooled, true);
    assert.equal(sidebarAudit.legacyInUpstream, true, "a real thread does not need pinning to be readable");
    const legacy = nav.locator('[data-thread-item$=":thr-mac-mini-legacy"]');
    await legacy.click({ button: "right" });
    const menu = page.locator('[data-context-menu="true"]').first();
    await menu.waitFor();
    assert.doesNotMatch(await menu.innerText(), /\b(Pin|Snooze|Settle)\b/);
    await page.keyboard.press("Escape");
    await menu.waitFor({ state: "hidden" });
    assert.equal(sidebarAudit.standaloneAgentCount, 0);
    assert.doesNotMatch(await nav.innerText(), /Reviewer|Scribe|Hosted MCP|External/);
    assert.match(sidebarAudit.builderText, /Mac mini/);
    assert.match(sidebarAudit.opsText, /Mac mini/);
  });

  await t.test("search and creation use only real threads, with no second DM or external agent actions", async () => {
    const search = nav.getByRole("combobox", { name: "Filter agents" });
    try {
      await search.fill("Reviewer");
      await nav.locator("[data-thread-item]").first().waitFor({ state: "detached" });
      assert.equal(await nav.getByRole("option", { name: /Reviewer/ }).count(), 0);
      await search.fill("Builder");
      await nav.getByRole("listbox").getByRole("option", { name: /Builder/ }).waitFor({ timeout: 3000 });
    } finally {
      await search.press("Escape");
    }
    await nav.locator('[data-thread-item$=":thr-mac-mini-builder"]').waitFor();
    assert.equal(await nav.locator('[data-agents-people-filter-trigger], [data-agents-people-add]').count(), 0);
    assert.equal(await nav.getByRole("button", { name: "New agent", exact: true }).count(), 1);
  });

  await t.test("the one plus button opens native creation directly and cancel leaves every thread in place", async () => {
    const existing = await nav.locator("[data-thread-item]").count();
    await nav.getByRole("button", { name: "New agent", exact: true }).click();
    const dialog = page.locator("[data-new-agent]");
    await dialog.waitFor({ timeout: 5000 });
    assert.doesNotMatch(await dialog.innerText(), /connect external|join code|invite an agent|existing agent/i);
    await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await dialog.waitFor({ state: "hidden" });
    assert.equal(await nav.locator("[data-thread-item]").count(), existing);
  });

  await t.test("switching agents and channels preserves mounted rows, shelf state and warmed subscriptions", async () => {
    const builder = nav.locator('[data-thread-item$=":thr-mac-mini-builder"]');
    const ops = nav.locator('[data-thread-item$=":thr-mac-mini-ops"]');
    const channel = nav.locator('[data-channel-id="ch-launch"]');
    const people = nav.locator('[data-slot="nav-section"]').filter({ has: page.getByRole("heading", { name: "People" }) });
    await nav.locator('[data-nav-destination="pull-requests"]').waitFor();
    await nav.locator('[data-nav-destination="issues"]').waitFor();
    await page.waitForTimeout(550);
    const tracked = await Promise.all([builder, ops, channel, people].map((row) => row.elementHandle()));
    const snapshot = () => page.evaluate(() => {
      const log = (window as unknown as {
        __w2StockLog: { releasedRefs: string[]; wsCalls: string[] };
      }).__w2StockLog;
      const top = document.querySelector('[data-channel-id="ch-launch"]')!.getBoundingClientRect().top;
      const viewport = document.querySelector('[data-slot="nav-column"] [data-slot="scroll-area-viewport"]')!;
      return {
        contents: [...document.querySelectorAll("[data-thread-item], [data-pending-thread]")].map(
          (row) => row.getAttribute("data-thread-item") ?? row.textContent),
        channelOffset: Math.round(top + viewport.scrollTop),
        expanded: [...document.querySelectorAll('[data-testid$="-shelf-toggle"][aria-expanded="true"]')].map(
          (row) => row.getAttribute("data-testid")),
        released: log.releasedRefs.length,
        subscribed: log.wsCalls.filter((frame) => frame.includes("orchestration.subscribeShell")).length,
      };
    });
    const before = await snapshot();
    assert.ok(before.expanded.includes("sidebar-settled-shelf-toggle"));
    assert.ok(before.expanded.includes("sidebar-snoozed-shelf-toggle"));
    for (const [target, url] of [
      [builder, "**/env-local-builder/thr-mac-mini-builder"],
      [ops, "**/env-local-ops/thr-mac-mini-ops"],
      [channel, "**/company/channels"],
    ] as const) {
      await target.click();
      await page.waitForURL(url);
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      assert.deepEqual(await snapshot(), before);
      for (const node of tracked) assert.equal(await node!.evaluate((el) => el.isConnected), true);
    }
  });

  await t.test("SidebarProviderUpdatePill mounts and renders in SidebarChromeFooter on primary environment", async () => {
    // Clicking Builder promotes it to foreground primary environment so primaryServerProvidersAtom
    // receives Claude's running updateState and renders SidebarProviderUpdatePill.
    await page.locator('[data-thread-item$=":thr-mac-mini-builder"]').click();
    await page.waitForURL("**/env-local-builder/thr-mac-mini-builder");
    const updateRegion = nav.locator('[data-slot="sidebar-provider-updates"]');
    await updateRegion.getByText("Updating Claude").waitFor({ timeout: 8_000 });
    assert.match(await updateRegion.innerText(), /Updating Claude/);

    // Scroll to top for the primary full-sidebar shot (Destinations, Channels, Agents shelves + footer pill).
    await page.mouse.move(900, 500);
    await page.evaluate(() => {
      const vp = document.querySelector('[data-slot="nav-column"] [data-slot="scroll-area-viewport"]');
      if (vp) vp.scrollTop = 0;
    });
    await captureThemes("w2-sidebar-full");

    // Scroll down in the single scroll container to capture the end of Agents and the start of People.
    await page.evaluate(() => {
      const vp = document.querySelector('[data-slot="nav-column"] [data-slot="scroll-area-viewport"]');
      if (vp) vp.scrollTop = vp.scrollHeight;
    });
    await captureThemes("w2-sidebar-scrolled");

    // Scroll to Agents section so Builder & Release Bot are comfortably in view for hover + context menu shots.
    await page.evaluate(() => {
      const vp = document.querySelector('[data-slot="nav-column"] [data-slot="scroll-area-viewport"]');
      if (vp) vp.scrollTop = 320;
    });
  });

  await t.test("hover quick actions and hover card on upstream thread row", async () => {
    const doneRow = page.locator('[data-thread-item$=":thr-extra-done"]');
    await doneRow.hover();
    await page.waitForTimeout(450);
    const hasQuickAction = await page.evaluate(() => {
      const row = document.querySelector('[data-thread-item$=":thr-extra-done"]');
      if (!row) return false;
      const buttons = [...row.querySelectorAll("button")].map((btn) => btn.getAttribute("aria-label") ?? "");
      return buttons.some((label) => /Settle|Snooze/i.test(label));
    });
    assert.equal(hasQuickAction, true, "expected Settle/Snooze hover quick action buttons on upstream row");
    await captureThemes("w2-sidebar-hover");
    await page.mouse.move(900, 500);
  });

  await t.test("native thread channels show the lead, search eligible channels and confirm private access", async () => {
    const builder = page.locator('[data-thread-item$=":thr-mac-mini-builder"]');
    const channels = async () => {
      await builder.click({ button: "right" });
      await page.getByRole("menuitem", { name: /Channels · Builder · Mac mini/ }).hover();
    };
    const adds = () => page.evaluate(() => (window as unknown as { fixtureMenuCalls: unknown[][] })
      .fixtureMenuCalls.filter(([action]) => action === "add-to-channel"));

    await channels();
    await page.getByRole("menuitem", { name: "#launch-plan · Lead" }).waitFor();
    await page.getByRole("menuitem", { name: "Join channel", exact: true }).click();
    const picker = page.getByRole("dialog");
    await picker.getByText("#on-call").waitFor();
    await picker.getByRole("searchbox").fill("#hiri");
    assert.equal(await picker.getByText("#on-call").count(), 0);
    await picker.getByRole("button", { name: /#hiring/ }).click();
    await picker.getByText(/private channel #hiring/).waitFor();
    assert.doesNotMatch(await picker.innerText(), /approv|review/i);
    assert.deepEqual(await adds(), []);
    await picker.getByRole("button", { name: "Add to channel" }).click();
    await picker.waitFor({ state: "hidden" });
    assert.deepEqual(await adds(), [["add-to-channel", "ch-hiring",
      [{ kind: "agent", id: "c1111111-1111-4111-8111-111111111111" }]]]);

    await channels();
    await page.getByRole("menuitem", { name: "More", exact: true }).click();
    await picker.getByRole("button", { name: "Remove from #launch-plan" }).click();
    await picker.getByText(/inherit the workspace lead/).waitFor();
    await picker.getByRole("button", { name: "Cancel" }).click();
    await picker.waitFor({ state: "hidden" });

    await channels();
    await page.getByRole("menuitem", { name: "#launch-plan · Lead" }).click();
    await page.waitForURL("**/company/channels");
  });

  await t.test("admit from @, assign lead, remove from the native menu and keep the private thread", async () => {
    await nav.locator('[data-channel-id="ch-launch"]').click();
    const editor = page.getByRole("textbox", { name: "Message #launch-plan" });
    const header = page.locator('[data-slot="stage-header"]');
    const count = header.locator('[data-slot="channel-member-count"]');
    const ops = nav.locator('[data-thread-item$=":thr-mac-mini-ops"]');
    const attempts = () => page.evaluate(() => (window as unknown as { postAttempts: string[] }).postAttempts);
    assert.equal(await count.innerText(), "1");
    await editor.fill("Keep this @Op");
    await page.getByRole("option", { name: /Ops/ }).filter({ hasText: "Add and mention" }).click();
    const confirmation = page.getByRole("alertdialog");
    await confirmation.getByRole("button", { name: "Add and mention" }).click();
    await confirmation.waitFor({ state: "hidden" });
    assert.equal(await editor.innerText(), "Keep this @Ops ");
    assert.equal(await count.innerText(), "2");
    await header.locator("button[data-channel-lead]").click();
    const choice = page.locator("[data-channel-lead-options]").getByRole("button", { name: /^Ops/ });
    assert.ok(await choice.isEnabled());
    await choice.click();
    await header.getByText("Lead · Ops", { exact: true }).waitFor();

    await ops.click({ button: "right" });
    await page.getByRole("menuitem", { name: /Channels · Ops · Mac mini/ }).hover();
    await page.getByRole("menuitem", { name: "#launch-plan · Lead" }).waitFor();
    await page.getByRole("menuitem", { name: "More", exact: true }).click();
    const picker = page.getByRole("dialog");
    await picker.getByRole("button", { name: "Remove from #launch-plan" }).click();
    await picker.getByRole("button", { name: "Remove", exact: true }).click();
    await picker.waitFor({ state: "hidden" });
    await header.getByText("Lead · Builder", { exact: true }).waitFor();
    assert.equal(await count.innerText(), "1");
    assert.deepEqual(await attempts(), []);
    await page.locator("[data-composer-send]").click();
    await page.getByText(/A mention is no longer available here/).waitFor();
    assert.equal(await editor.innerText(), "Keep this @Ops ");
    assert.deepEqual(await attempts(), [], "No post to a replacement or the inherited lead");
    await ops.click();
    await page.waitForURL("**/env-local-ops/thr-mac-mini-ops");
    await page.waitForFunction(() => (window as unknown as {
      __w2StockLog: { registers: Array<{ seatId: string; threadId: string; foreground: boolean }> };
    }).__w2StockLog.registers.some((row) => row.foreground && row.threadId === "thr-mac-mini-ops" &&
      row.seatId === "c2222222-2222-4222-8222-222222222222"));

    await nav.locator('[data-channel-id="ch-launch"]').click();
    assert.equal(await editor.innerText(), "Keep this @Ops ");
    await page.locator("[data-composer-send]").click();
    await page.getByText(/A mention is no longer available here/).waitFor();
    assert.deepEqual(await attempts(), [], "Restoring the draft must preserve its original recipient");
    await editor.fill("");
  });

  await t.test("another owner's agent stays plain text without a target, delivery claim or host dispatch", async () => {
    await nav.locator('[data-channel-id="ch-launch"]').click();
    const editor = page.getByRole("textbox", { name: "Message #launch-plan" });
    await editor.waitFor();
    await page.evaluate(() => (window as unknown as { prepareHeldRequest(): void }).prepareHeldRequest());
    const dispatches = () => page.evaluate(() => {
      const fixture = window as unknown as {
        __w2StockLog: { dispatches: string[] }; directCommands: unknown[]; relaySocketAttempts: string[];
      };
      return [fixture.__w2StockLog.dispatches, fixture.directCommands, fixture.relaySocketAttempts];
    });
    const before = await dispatches();
    await editor.fill("@Scribe please check");
    await page.locator("[data-composer-send]").click();
    const posted = page.locator('[data-signal-id="held-post"]');
    await posted.getByText("@Scribe please check", { exact: true }).waitFor();
    assert.equal(await posted.locator('[data-slot="mention"]').count(), 0);
    assert.doesNotMatch(await posted.innerText(), /delivered|seen|working|sent/i);
    assert.equal(await posted.locator('[data-slot="mention-receipt"], [data-status="working"]').count(), 0);
    assert.deepEqual(await page.evaluate(() => (window as unknown as { heldPosts: unknown[] }).heldPosts), [{
      kind: "post_signal", signal_kind: "note", body: "@Scribe please check", conversation_id: "ch-launch",
      mentions: [], to_agent_principal_id: null, to_user_id: null, in_reply_to: null, about: null,
    }]);
    assert.deepEqual(await dispatches(), before);
  });

  await t.test("right-click menu drops forbidden items, appends CommonSwarm actions, and dispatches each handler", async () => {
    const builderRow = page.locator('[data-thread-item$=":thr-mac-mini-builder"]');
    await builderRow.click({ button: "right" });
    const menu = page.locator('[data-context-menu="true"]').first();
    await menu.waitFor();

    const labels = await menu.getByRole("menuitem").allInnerTexts();
    for (const dropped of ["Regenerate title", "Move to project", "Delete"]) {
      assert.equal(
        labels.some((label) => label.trim() === dropped),
        false,
        `expected ${dropped} to be absent from thread context menu (got: ${labels.join(", ")})`,
      );
    }
    assert.equal(labels.some((label) => label.includes("Open DM")), false);
    assert.equal(labels.some((label) => label.includes("Agent settings")), true);
    assert.equal(labels.some((label) => label.includes("Remove from workspace")), true);

    await captureThemes("w2-sidebar-context-menu");

    await page.keyboard.press("Escape");
    await menu.waitFor({ state: "hidden" });

    const reads = () => page.evaluate(() => (window as unknown as { fixtureMenuCalls: unknown[][] })
      .fixtureMenuCalls.filter(([action]) => action === "read-channel-members").length);
    const beforeRoster = await reads();
    // Settings and the shareable link both land on this agent.
    await builderRow.click({ button: "right" });
    await menu.waitFor();
    await menu.getByRole("menuitem", { name: "Agent settings" }).click();
    await page.waitForURL((url) => url.pathname === "/company/roster" &&
      url.searchParams.get("agent") === "c1111111-1111-4111-8111-111111111111");

    const builder = page.locator('[data-slot="agent-row"]').filter({ has: page.getByRole("button", { name: /^Builder · Mac mini/ }) });
    await builder.getByText("#launch-plan · Lead").waitFor();
    assert.doesNotMatch(await page.locator('[data-slot="agents"]').innerText(), /Reviewer|Scribe/);
    await builder.getByText("#hiring").waitFor();
    await builder.getByText("Mac mini · Online").waitFor();
    assert.equal(await reads(), beforeRoster, "Opening the roster never loads one membership list per channel");
    assert.doesNotMatch(await builder.innerText(), /thr-mac-mini|Verifying unified sidebar|ed25519|env-local/);

    // Remove from workspace -> opens Remove Builder confirmation dialog.
    await builderRow.click({ button: "right" });
    await menu.waitFor();
    await menu.getByRole("menuitem", { name: "Remove from workspace" }).click();
    const confirmDialog = page.getByRole("dialog", { name: /Remove Builder/i });
    await confirmDialog.waitFor();
    await confirmDialog.getByRole("button", { name: "Cancel" }).click();
    await confirmDialog.waitFor({ state: "hidden" });
  });

  await t.test("syncLocalStockSeats pools multiple local seats and clears cleanly on scope switch with zero stale leak", async () => {
    const before = await page.evaluate(() => {
      const log = (window as unknown as {
        __w2StockLog: {
          registers: Array<{ seatId: string; threadId: string; foreground: boolean; reference: string }>;
          releasedRefs: string[];
        };
      }).__w2StockLog;
      return {
        pooledThreads: [...new Set(log.registers.filter((r) => !r.foreground).map((r) => r.threadId))],
        allRefs: log.registers.map((r) => r.reference),
      };
    });
    assert.equal(before.pooledThreads.includes("thr-mac-mini-builder"), true);
    assert.equal(before.pooledThreads.includes("thr-mac-mini-ops"), true);
    assert.equal(before.pooledThreads.includes("thr-mac-mini-legacy"), true);

    // Switch account on the same workspace -> releases all prior pooled seats synchronously and clears rows.
    await page.evaluate(() => {
      (window as unknown as { switchFixtureAccountSameWorkspace: () => void }).switchFixtureAccountSameWorkspace();
    });
    await page.waitForFunction(() => {
      return document.querySelectorAll('[data-thread-item$=":thr-mac-mini-builder"]').length === 0 &&
        document.querySelectorAll('[data-thread-item$=":thr-mac-mini-ops"]').length === 0;
    });
    const after = await page.evaluate(() => {
      const log = (window as unknown as {
        __w2StockLog: {
          registers: Array<{ reference: string }>;
          releasedRefs: string[];
        };
      }).__w2StockLog;
      return {
        releasedCount: log.releasedRefs.length,
        upstreamRows: document.querySelectorAll("[data-thread-item]").length,
      };
    });
    assert.ok(after.releasedCount >= 3, "expected all prior pooled registrations to be released on scope switch");
    assert.equal(after.upstreamRows, 0, "expected zero stale upstream rows after scope switch");
  });

  await t.test("native contextMenu held open across viewGeneration bump with same (environmentId, threadId) dispatches zero actions", async () => {
    const outcome = await page.evaluate(async () => {
      const api = (window as unknown as {
        __w2Exports: {
          readThreadShell: (ref: { environmentId: string; threadId: string }) => unknown;
          buildThreadActionMenuItems: (state: Record<string, unknown>) => Array<{ id: string; label: string }>;
          createLocalApi: () => {
            contextMenu: {
              show: <T extends string>(items: readonly { id: T; label: string }[]) => Promise<T | null>;
            };
          };
          registerCommonSwarmThreadMenuHandler: (
            handler: ((action: string, ref: { environmentId: string; threadId: string }, scopeKey: string) => void) | null,
            scopeKey: string,
          ) => () => void;
        };
      }).__w2Exports;

      // Intercept window.desktopBridge.showContextMenu so we can hold the native menu open across a viewGeneration bump.
      const prevDesktopBridge = (window as unknown as { desktopBridge?: Record<string, unknown> }).desktopBridge;
      let resolveNativePick!: (value: string | null) => void;
      const nativeOpened = new Promise<void>((resolveOpened) => {
        (window as unknown as { desktopBridge: Record<string, unknown> }).desktopBridge = {
          ...(prevDesktopBridge ?? {}),
          showContextMenu: () => {
            resolveOpened();
            return new Promise<string | null>((res) => {
              resolveNativePick = res;
            });
          },
        };
      });

      const v1Dispatches: string[] = [];
      const v2Dispatches: string[] = [];
      const unregisterV1 = api.registerCommonSwarmThreadMenuHandler((action, ref) => {
        v1Dispatches.push(`${action}:${ref.environmentId}:${ref.threadId}`);
      }, "login-1::ws-1::1");

      try {
        const sameRef = { environmentId: "env-local-builder", threadId: "thr-mac-mini-builder" };
        api.readThreadShell(sameRef);
        const menuItems = api.buildThreadActionMenuItems({
          canOperate: true,
          canTriage: true,
          canRename: true,
          branch: "main",
          projectFilter: null,
          isPinned: false,
          isSettled: false,
          autoSettleEnabled: true,
          isSnoozed: false,
          canSnoozeNow: true,
          isRegeneratingTitle: false,
          isRunning: false,
          hasCompletedRun: true,
          supports: {
            settlement: true,
            autoSettleOptOut: true,
            snooze: true,
            pinning: true,
            titleRegeneration: false,
          },
          snoozePresets: [],
        });

        const localApi = api.createLocalApi();
        // Hold native contextMenu open in viewGeneration 1.
        const pendingNative = localApi.contextMenu.show(menuItems);
        await nativeOpened;

        // Bump viewGeneration (1 -> 2) with the EXACT SAME (environmentId, threadId) re-admitted in v2.
        unregisterV1();
        const unregisterV2 = api.registerCommonSwarmThreadMenuHandler((action, ref) => {
          v2Dispatches.push(`${action}:${ref.environmentId}:${ref.threadId}`);
        }, "login-1::ws-1::2");

        try {
          // User clicks "cs-remove-agent" on the stale held native menu from v1.
          resolveNativePick("cs-remove-agent");
          const returnedCommonSwarm = await pendingNative;

          // Also verify a held native menu selecting an upstream action ("archive") returns null after viewGeneration bump.
          let resolveUpstreamPick!: (value: string | null) => void;
          const upstreamOpened = new Promise<void>((res) => {
            (window as unknown as { desktopBridge: Record<string, unknown> }).desktopBridge = {
              ...(prevDesktopBridge ?? {}),
              showContextMenu: () => {
                res();
                return new Promise<string | null>((pickRes) => {
                  resolveUpstreamPick = pickRes;
                });
              },
            };
          });
          api.readThreadShell(sameRef);
          const v2Items = api.buildThreadActionMenuItems({
            canOperate: true,
            canTriage: true,
            canRename: true,
            branch: "main",
            projectFilter: null,
            isPinned: false,
            isSettled: false,
            autoSettleEnabled: true,
            isSnoozed: false,
            canSnoozeNow: true,
            isRegeneratingTitle: false,
            isRunning: false,
            hasCompletedRun: true,
            supports: {
              settlement: true,
              autoSettleOptOut: true,
              snooze: true,
              pinning: true,
              titleRegeneration: false,
            },
            snoozePresets: [],
          });
          const pendingUpstream = localApi.contextMenu.show(v2Items);
          await upstreamOpened;
          unregisterV2();
          const unregisterV3 = api.registerCommonSwarmThreadMenuHandler((action, ref) => {
            v2Dispatches.push(`v3:${action}:${ref.environmentId}:${ref.threadId}`);
          }, "login-1::ws-1::3");
          try {
            resolveUpstreamPick("archive");
            const returnedUpstream = await pendingUpstream;

            // Also verify a held non-thread native menu returns null across a viewGeneration bump (v3 -> v4).
            let resolveGenericPick!: (value: string | null) => void;
            const genericOpened = new Promise<void>((res) => {
              (window as unknown as { desktopBridge: Record<string, unknown> }).desktopBridge = {
                ...(prevDesktopBridge ?? {}),
                showContextMenu: () => {
                  res();
                  return new Promise<string | null>((pickRes) => {
                    resolveGenericPick = pickRes;
                  });
                },
              };
            });
            const pendingGeneric = localApi.contextMenu.show([{ id: "pin", label: "Pin project" }]);
            await genericOpened;
            unregisterV3();
            const unregisterV4 = api.registerCommonSwarmThreadMenuHandler((action, ref) => {
              v2Dispatches.push(`v4:${action}:${ref.environmentId}:${ref.threadId}`);
            }, "login-1::ws-1::4");
            try {
              resolveGenericPick("pin");
              const returnedGeneric = await pendingGeneric;
              return { v1Dispatches, v2Dispatches, returnedCommonSwarm, returnedUpstream, returnedGeneric };
            } finally {
              unregisterV4();
            }
          } finally {
            unregisterV3();
          }
        } finally {
          unregisterV2();
        }
      } finally {
        unregisterV1();
        (window as unknown as { desktopBridge?: Record<string, unknown> }).desktopBridge = prevDesktopBridge;
      }
    });

    assert.deepEqual(outcome.v1Dispatches, [], "Stale native menu must not dispatch into v1 after unmount");
    assert.deepEqual(
      outcome.v2Dispatches,
      [],
      "Held native menu from v1 must NEVER dispatch cs-remove-agent into v2 with same (environmentId, threadId)",
    );
    assert.equal(outcome.returnedCommonSwarm, null);
    assert.equal(outcome.returnedUpstream, null, "Held native menu selecting upstream archive across viewGeneration bump must return null");
    assert.equal(outcome.returnedGeneric, null, "Held non-thread native menu across viewGeneration bump must return null");
  });

  assert.deepEqual(errors, [], `unexpected page errors: ${errors.join("; ")}`);
});
