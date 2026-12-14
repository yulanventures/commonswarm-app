import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { extname, join, resolve, sep } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { chromium } from "playwright-core";
import { generateStockRoutes } from "../apps/web/vite/stock-routes.mjs";
import {
  captureCurrentThreadRenameScope,
  isCommonSwarmThreadActionId,
  isCommonSwarmThreadRenameRequired,
  registerCommonSwarmThreadRenameHandler,
  renameCommonSwarmBoundThread,
  resetCommonSwarmRenameBridgeForTests,
  StaleRenameScopeError,
} from "../apps/web/src/upstream-shims/lib/stock-sidebar-bridge.ts";
import { navAgentLink } from "../apps/web/src/shell/nav-menus.ts";
import {
  isArchivePlacementStillValid,
  resolveAllLivePlacementsForPrincipal,
  resolveArchivePlacement,
} from "../apps/web/src/shell/agent-archive-placement.ts";
import { remoteStockEnvironmentId } from "../packages/contracts/src/stock-scope.ts";
import type { OwnerHostDirectorySnapshot, OwnerHostEntry } from "../apps/web/src/company/host-directory-view.ts";
import type { LocalStockEnvironment } from "../apps/web/src/upstream-shims/lib/stock-ipc.ts";
import type { RemoteStockEnvironment } from "../apps/web/src/upstream-shims/lib/stock-remote.ts";

const web = resolve(import.meta.dirname, "../apps/web");
const requireWeb = createRequire(join(web, "package.json"));

test("stock-sidebar-bridge cloud-first rename handler enforces opening scope and fails closed after mount", async () => {
  resetCommonSwarmRenameBridgeForTests();
  const ref = { environmentId: "env-1", threadId: "thr-1" } as unknown as Parameters<
    typeof renameCommonSwarmBoundThread
  >[0];

  assert.equal(isCommonSwarmThreadActionId("cs-copy-agent-link"), true);
  assert.equal(isCommonSwarmThreadRenameRequired(), false);
  assert.equal(captureCurrentThreadRenameScope(), null);

  let resolveDelayed!: (value: { readonly kind: "accepted"; readonly name: string }) => void;
  const calls: Array<{ threadId: string; name: string; scopeKey: string }> = [];
  const unregisterV1 = registerCommonSwarmThreadRenameHandler(async (threadRef, nextName, scopeKey) => {
    calls.push({ threadId: String(threadRef.threadId), name: nextName, scopeKey });
    if (nextName === "Delayed") {
      return new Promise((resolvePromise) => {
        resolveDelayed = resolvePromise;
      });
    }
    if (nextName === "Taken") {
      throw new Error("Another agent already uses that name.");
    }
    return { kind: "accepted", name: `Server:${nextName}` };
  }, "login-1::ws-1::1");

  assert.equal(isCommonSwarmThreadRenameRequired(), true);
  const scopeV1 = captureCurrentThreadRenameScope();
  assert.ok(scopeV1);
  assert.equal(scopeV1.scopeKey, "login-1::ws-1::1");

  const ok = await renameCommonSwarmBoundThread(ref, "Alpha", scopeV1);
  assert.deepEqual(ok, { kind: "accepted", name: "Server:Alpha" });
  assert.deepEqual(calls, [{ threadId: "thr-1", name: "Alpha", scopeKey: "login-1::ws-1::1" }]);

  await assert.rejects(
    () => renameCommonSwarmBoundThread(ref, "Taken", scopeV1),
    /Another agent already uses that name/,
  );

  // Mid-flight viewGeneration bump rejects with StaleRenameScopeError after cloud resolves.
  const inFlight = renameCommonSwarmBoundThread(ref, "Delayed", scopeV1);
  unregisterV1();
  const unregisterV2 = registerCommonSwarmThreadRenameHandler(async () => ({
    kind: "accepted",
    name: "Wrong",
  }), "login-1::ws-1::2");
  resolveDelayed({ kind: "accepted", name: "Delayed" });
  await assert.rejects(() => inFlight, StaleRenameScopeError);

  // Stale opening scopeV1 is rejected before even invoking v2 handler.
  await assert.rejects(() => renameCommonSwarmBoundThread(ref, "Beta", scopeV1), StaleRenameScopeError);

  // After sign-out (empty scope), rename bridge stays fail-closed (required === true, scope === null).
  unregisterV2();
  const clearCleanup = registerCommonSwarmThreadRenameHandler(null, "");
  assert.equal(captureCurrentThreadRenameScope(), null);
  assert.equal(isCommonSwarmThreadRenameRequired(), true);
  clearCleanup();
  resetCommonSwarmRenameBridgeForTests();
});

test("navAgentLink builds safe browser and Desktop agent URLs", () => {
  assert.equal(
    navAgentLink("c1111111-1111-4111-8111-111111111111", { protocol: "https:", origin: "https://commonswarm.com" }, "/app/"),
    "https://commonswarm.com/app/#/company/roster?agent=c1111111-1111-4111-8111-111111111111",
  );
  assert.equal(
    navAgentLink("c1111111-1111-4111-8111-111111111111", { protocol: "app:", origin: "app://commonswarm" }, "/"),
    "https://commonswarm.com/app/#/company/roster?agent=c1111111-1111-4111-8111-111111111111",
  );
  assert.equal(navAgentLink(" ", null), null);
});

test("resolveArchivePlacement and isArchivePlacementStillValid enforce exact placement targeting and skip ambiguous multi-placement roster removals", () => {
  const scopeKey = JSON.stringify(["login-1", "ws-1", 1]);
  const principalId = "c5555555-5555-4555-8555-555555555555";
  const localHostId = "11111111-1111-4111-8111-111111111111";
  const remoteHostAId = "22222222-2222-4222-8222-222222222222";
  const remoteHostBId = "33333333-3333-4333-8333-333333333333";

  const makeBinding = (
    bindingId: string,
    deviceId: string,
    engineThreadId: string,
    revokedAt: string | null = null,
  ) => ({
    bindingId,
    bindingEpoch: 1,
    principalId,
    primaryWorkspaceId: "ws-1",
    ownerUserId: "u-owner",
    deviceId,
    deviceGeneration: 1,
    engineThreadId,
    inboundPolicy: "all" as const,
    revokedAt,
  });

  const makeHost = (
    deviceId: string,
    label: string,
    isLocalMac: boolean,
    paired: boolean,
    bindings: ReturnType<typeof makeBinding>[],
  ): OwnerHostEntry => ({
    deviceId,
    deviceGeneration: 1,
    label,
    isLocalMac,
    paired,
    online: paired,
    lastSeenAt: "2026-12-10T00:00:00Z",
    pairingMode: "manual_sas",
    trustSource: isLocalMac ? "local" : paired ? "sas" : null,
    presenceKind: paired ? "online" : "not_paired",
    presenceLabel: paired ? "Online" : "Pair host",
    bindings,
  });

  const makeDirectory = (
    hosts: readonly OwnerHostEntry[],
    loaded = true,
    dirScopeKey: string | null = scopeKey,
  ): OwnerHostDirectorySnapshot => {
    const bindingsByPrincipalId = new Map();
    for (const host of hosts) {
      for (const binding of host.bindings) {
        if (!binding.revokedAt && !bindingsByPrincipalId.has(binding.principalId.toLowerCase())) {
          bindingsByPrincipalId.set(binding.principalId.toLowerCase(), { host, binding });
        }
      }
    }
    return {
      scopeKey: dirScopeKey,
      workspaceId: "ws-1",
      directoryLoaded: loaded,
      keyStatusKind: "ready",
      hosts,
      bindingsByPrincipalId,
    };
  };

  const localEnv1: LocalStockEnvironment = {
    kind: "seat",
    scopeKey,
    reference: "ref-local-1",
    environmentId: "env-local-1",
    seatId: principalId,
    threadId: "thr-local-1",
  };
  const remoteEnvA: RemoteStockEnvironment = {
    id: remoteStockEnvironmentId("bind-remote-a", 1, 1),
    hostId: remoteHostAId,
    seatId: principalId,
    threadId: "thr-remote-a",
    label: "MacBook Pro",
    presence: "connected",
    marker: 1,
  };
  const remoteEnvB: RemoteStockEnvironment = {
    id: remoteStockEnvironmentId("bind-remote-b", 1, 1),
    hostId: remoteHostBId,
    seatId: principalId,
    threadId: "thr-remote-b",
    label: "Linux Box",
    presence: "connected",
    marker: 2,
  };

  const multiHostDir = makeDirectory([
    makeHost(localHostId, "Mac mini", true, true, [makeBinding("bind-local-1", localHostId, "thr-local-1")]),
    makeHost(remoteHostAId, "MacBook Pro", false, true, [makeBinding("bind-remote-a", remoteHostAId, "thr-remote-a")]),
    makeHost(remoteHostBId, "Linux Box", false, true, [makeBinding("bind-remote-b", remoteHostBId, "thr-remote-b")]),
  ]);

  // 1. Explicit target selects ONLY that exact remote placement (never falls back to local first).
  const pickedRemoteB = resolveArchivePlacement({
    scopeKey,
    principalId,
    targetThreadRef: { environmentId: remoteEnvB.id, threadId: remoteEnvB.threadId },
    localDeviceId: localHostId,
    localSeats: [{ seatId: principalId, threadId: "thr-local-1" }],
    localEnvironments: [localEnv1],
    remoteEnvironments: [remoteEnvA, remoteEnvB],
    hostDirectory: multiHostDir,
  });
  assert.deepEqual(pickedRemoteB, {
    selectionMode: "explicit",
    kind: "remote",
    principalId,
    environmentId: remoteEnvB.id,
    threadId: "thr-remote-b",
    hostDeviceId: remoteHostBId,
    bindingId: "bind-remote-b",
  });

  // 2. Explicit target selects ONLY local when local thread row is targeted.
  const pickedLocal = resolveArchivePlacement({
    scopeKey,
    principalId,
    targetThreadRef: { environmentId: localEnv1.environmentId, threadId: localEnv1.threadId },
    localDeviceId: localHostId,
    localSeats: [{ seatId: principalId, threadId: "thr-local-1" }],
    localEnvironments: [localEnv1],
    remoteEnvironments: [remoteEnvA, remoteEnvB],
    hostDirectory: multiHostDir,
  });
  assert.deepEqual(pickedLocal, {
    selectionMode: "explicit",
    kind: "local",
    principalId,
    environmentId: "env-local-1",
    threadId: "thr-local-1",
    localReference: "ref-local-1",
    hostDeviceId: localHostId,
    bindingId: "bind-local-1",
  });

  // 3. Explicit target that does not match any live placement returns null (never falls back).
  assert.equal(
    resolveArchivePlacement({
      scopeKey,
      principalId,
      targetThreadRef: { environmentId: "env-unknown", threadId: "thr-unknown" },
      localDeviceId: localHostId,
      localSeats: [{ seatId: principalId, threadId: "thr-local-1" }],
      localEnvironments: [localEnv1],
      remoteEnvironments: [remoteEnvA, remoteEnvB],
      hostDirectory: multiHostDir,
    }),
    null,
  );

  // 4. Roster-only removal with multiple placements returns null (skips automatic archive).
  assert.equal(
    resolveArchivePlacement({
      scopeKey,
      principalId,
      targetThreadRef: null,
      localDeviceId: localHostId,
      localSeats: [{ seatId: principalId, threadId: "thr-local-1" }],
      localEnvironments: [localEnv1],
      remoteEnvironments: [remoteEnvA, remoteEnvB],
      hostDirectory: multiHostDir,
    }),
    null,
  );

  // 5. Roster-only removal ALSO returns null if the 2nd placement is an unpaired/offline host binding.
  const dirWithUnpairedSecond = makeDirectory([
    makeHost(localHostId, "Mac mini", true, true, [makeBinding("bind-local-1", localHostId, "thr-local-1")]),
    makeHost(remoteHostAId, "MacBook Pro", false, false, [makeBinding("bind-remote-a", remoteHostAId, "thr-remote-a")]),
  ]);
  assert.equal(
    resolveArchivePlacement({
      scopeKey,
      principalId,
      targetThreadRef: null,
      localDeviceId: localHostId,
      localSeats: [{ seatId: principalId, threadId: "thr-local-1" }],
      localEnvironments: [localEnv1],
      remoteEnvironments: [],
      hostDirectory: dirWithUnpairedSecond,
    }),
    null,
  );

  // 6. Roster-only removal fails closed when hostDirectory has not loaded yet.
  const unloadedDir = makeDirectory([], false, scopeKey);
  assert.equal(
    resolveArchivePlacement({
      scopeKey,
      principalId,
      targetThreadRef: null,
      localDeviceId: localHostId,
      localSeats: [{ seatId: principalId, threadId: "thr-local-1" }],
      localEnvironments: [localEnv1],
      remoteEnvironments: [],
      hostDirectory: unloadedDir,
    }),
    null,
  );

  // 7. Roster-only removal succeeds when loaded directory proves strictly one unambiguous placement.
  const singleLocalDir = makeDirectory([
    makeHost(localHostId, "Mac mini", true, true, [makeBinding("bind-local-1", localHostId, "thr-local-1")]),
  ]);
  const pickedRosterUnique = resolveArchivePlacement({
    scopeKey,
    principalId,
    targetThreadRef: null,
    localDeviceId: localHostId,
    localSeats: [{ seatId: principalId, threadId: "thr-local-1" }],
    localEnvironments: [localEnv1],
    remoteEnvironments: [],
    hostDirectory: singleLocalDir,
  });
  assert.deepEqual(pickedRosterUnique, {
    ...pickedLocal,
    selectionMode: "roster_unique",
  });

  // 8. Revalidation rejects changed scopeKey, localReference, hostDeviceId, bindingId, unloaded/mismatched
  // hostDirectory for captured bindingIds, and late-arriving second placements on roster_unique removals.
  const singleSeat = [{ seatId: principalId, threadId: "thr-local-1" }];
  assert.equal(
    isArchivePlacementStillValid(pickedLocal!, {
      scopeKey,
      expectedScopeKey: scopeKey,
      localDeviceId: localHostId,
      localSeats: singleSeat,
      localEnvironments: [localEnv1],
      remoteEnvironments: [remoteEnvA, remoteEnvB],
      hostDirectory: multiHostDir,
    }),
    true,
  );
  assert.equal(
    isArchivePlacementStillValid(pickedRosterUnique!, {
      scopeKey,
      expectedScopeKey: scopeKey,
      localDeviceId: localHostId,
      localSeats: singleSeat,
      localEnvironments: [localEnv1],
      remoteEnvironments: [],
      hostDirectory: singleLocalDir,
    }),
    true,
  );
  // Roster-unique fails closed if a second placement arrives in hostDirectory OR localSeats during removal.
  assert.equal(
    isArchivePlacementStillValid(pickedRosterUnique!, {
      scopeKey,
      expectedScopeKey: scopeKey,
      localDeviceId: localHostId,
      localSeats: singleSeat,
      localEnvironments: [localEnv1],
      remoteEnvironments: [],
      hostDirectory: dirWithUnpairedSecond,
    }),
    false,
  );
  assert.equal(
    isArchivePlacementStillValid(pickedRosterUnique!, {
      scopeKey,
      expectedScopeKey: scopeKey,
      localDeviceId: localHostId,
      localSeats: [...singleSeat, { seatId: principalId, threadId: "thr-local-2" }],
      localEnvironments: [localEnv1],
      remoteEnvironments: [],
      hostDirectory: singleLocalDir,
    }),
    false,
  );
  // Captured bindingId on explicit local target MUST fail closed if hostDirectory unloads or mismatches scope.
  assert.equal(
    isArchivePlacementStillValid(pickedLocal!, {
      scopeKey,
      expectedScopeKey: scopeKey,
      localDeviceId: localHostId,
      localSeats: singleSeat,
      localEnvironments: [localEnv1],
      remoteEnvironments: [],
      hostDirectory: unloadedDir,
    }),
    false,
  );
  const wrongScopeDir = makeDirectory(
    [makeHost(localHostId, "Mac mini", true, true, [makeBinding("bind-local-1", localHostId, "thr-local-1")])],
    true,
    JSON.stringify(["login-1", "ws-1", 2]),
  );
  assert.equal(
    isArchivePlacementStillValid(pickedLocal!, {
      scopeKey,
      expectedScopeKey: scopeKey,
      localDeviceId: localHostId,
      localSeats: singleSeat,
      localEnvironments: [localEnv1],
      remoteEnvironments: [],
      hostDirectory: wrongScopeDir,
    }),
    false,
  );
  assert.equal(
    isArchivePlacementStillValid(pickedLocal!, {
      scopeKey: JSON.stringify(["login-1", "ws-1", 2]),
      expectedScopeKey: scopeKey,
      localDeviceId: localHostId,
      localSeats: singleSeat,
      localEnvironments: [localEnv1],
      remoteEnvironments: [remoteEnvA, remoteEnvB],
      hostDirectory: multiHostDir,
    }),
    false,
  );
  assert.equal(
    isArchivePlacementStillValid(pickedLocal!, {
      scopeKey,
      expectedScopeKey: scopeKey,
      localDeviceId: localHostId,
      localSeats: singleSeat,
      localEnvironments: [{ ...localEnv1, reference: "ref-rebound-2" }],
      remoteEnvironments: [remoteEnvA, remoteEnvB],
      hostDirectory: multiHostDir,
    }),
    false,
  );
  const rotatedBindingDir = makeDirectory([
    makeHost(localHostId, "Mac mini", true, true, [makeBinding("bind-local-new", localHostId, "thr-local-1")]),
    makeHost(remoteHostBId, "Linux Box", false, true, [makeBinding("bind-remote-new", remoteHostBId, "thr-remote-b")]),
  ]);
  assert.equal(
    isArchivePlacementStillValid(pickedLocal!, {
      scopeKey,
      expectedScopeKey: scopeKey,
      localDeviceId: localHostId,
      localSeats: singleSeat,
      localEnvironments: [localEnv1],
      remoteEnvironments: [remoteEnvB],
      hostDirectory: rotatedBindingDir,
    }),
    false,
  );
  assert.equal(
    isArchivePlacementStillValid(pickedRemoteB!, {
      scopeKey,
      expectedScopeKey: scopeKey,
      localDeviceId: localHostId,
      localSeats: singleSeat,
      localEnvironments: [localEnv1],
      remoteEnvironments: [remoteEnvB],
      hostDirectory: rotatedBindingDir,
    }),
    false,
  );

  // 9. resolveAllLivePlacementsForPrincipal enumerates all live local + navigable remote placements.
  assert.deepEqual(
    resolveAllLivePlacementsForPrincipal({
      scopeKey,
      principalId,
      localEnvironments: [localEnv1],
      remoteEnvironments: [remoteEnvA, remoteEnvB],
      hostDirectory: multiHostDir,
    }),
    [
      { environmentId: "env-local-1", threadId: "thr-local-1" },
      { environmentId: remoteEnvA.id, threadId: "thr-remote-a" },
      { environmentId: remoteEnvB.id, threadId: "thr-remote-b" },
    ],
  );
});

test("W3 mounted upstream sidebar: cloud-first rename, refusal/scope fencing, Copy Agent link, and composite remove-then-archive", async (t) => {
  await generateStockRoutes();
  const outDir = await mkdtemp(join(tmpdir(), "w3-sidebar-parity-"));
  t.after(() => rm(outDir, { recursive: true, force: true }));

  const w3RouterSource = `
    import ${JSON.stringify(join(web, "test/company/router.tsx"))};
    import { buildThreadActionMenuItems, threadActionRequiresOperate } from "~/components/threadActionMenu.logic";
    import { readThreadShell } from "~/state/entities";
    Object.assign(window, {
      __w3Exports: {
        buildThreadActionMenuItems,
        threadActionRequiresOperate,
        readThreadShell,
      },
    });
  `;

  let transformedBootstrap = false;
  const { build } = await import(pathToFileURL(requireWeb.resolve("vite")).href);
  await build({
    root: web,
    configFile: join(web, "vite.config.ts"),
    logLevel: "error",
    plugins: [
      {
        name: "w3-sidebar-parity-fixture",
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
            const replacement = `
        renameAgent: async (principalId, name) => {
          const controls = window.__w3Controls;
          controls?.log.push(\`cloud:rename_agent:\${principalId}:\${name}\`);
          if (controls?.renameMode === "refuse") {
            const err = Object.assign(new Error("Rename refused"), {
              status: 409,
              code: "principal_name_taken",
              detail: \`Another agent is already named \${name}.\`,
            });
            throw err;
          }
          if (controls?.renameMode === "malformed_2xx") {
            const err = Object.assign(new Error("The server returned an unreadable command response."), {
              status: 502,
              code: "malformed_response",
            });
            throw err;
          }
          if (controls?.renameMode === "hold") {
            await new Promise((resolveHold) => {
              controls.resolveHeldRename = resolveHold;
              controls.onRenameHeld?.();
            });
          }
          menuCalls.push(["rename-agent", principalId, name]);
          patch({ roster: state.roster.map((agent) => agent.principalId === principalId ? { ...agent, name } : agent) });
        },
        beginAgentRemoval: (principalId) => {
          const openedGen = viewGeneration;
          return {
            principalId,
            isCurrent: () => viewGeneration === openedGen,
            readScope: async () => "workspace",
            remove: async () => {
              const controls = window.__w3Controls;
              controls?.log.push(\`cloud:remove_agent:\${principalId}\`);
              if (controls?.removeMode === "refuse") {
                const err = Object.assign(new Error("Removal refused"), {
                  status: 403,
                  code: "forbidden",
                  detail: "Only workspace owners can remove this agent.",
                });
                throw err;
              }
              if (controls?.removeMode === "malformed_2xx") {
                const err = Object.assign(new Error("The server returned an unreadable command response."), {
                  status: 502,
                  code: "malformed_response",
                });
                throw err;
              }
              if (controls?.removeMode === "hold") {
                await new Promise((resolveHold) => {
                  controls.resolveHeldRemove = resolveHold;
                  controls.onRemoveHeld?.();
                });
              }
              menuCalls.push(["remove-agent", principalId]);
              patch({ roster: state.roster.filter((agent) => agent.principalId !== principalId) });
            },
            outcome: async () => {
              const controls = window.__w3Controls;
              return controls?.removeOutcome ?? "unknown";
            },
          };
        },`;
            const extraBindingsPattern =
              /engine_thread_id:\s*["']thr-macbook-scout["'][\s\S]*?revoked_at:\s*null\s*,?\s*\},?/;
            const extraBindingsReplacement = `engine_thread_id: "thr-macbook-scout",
        inbound_policy: "owner_only",
        revoked_at: null,
      },
      {
        binding_id: "d3333333-3333-4333-8333-333333333334",
        binding_epoch: 1,
        principal_id: scoutId,
        primary_workspace_id: workspaceId,
        owner_user_id: ownerUserId,
        device_id: macMiniId,
        device_generation: 1,
        engine_thread_id: "thr-mac-mini-scout",
        inbound_policy: "all",
        revoked_at: null,
      },
      {
        binding_id: "d4444444-4444-4444-8444-444444444441",
        binding_epoch: 1,
        principal_id: reviewerId,
        primary_workspace_id: workspaceId,
        owner_user_id: ownerUserId,
        device_id: macMiniId,
        device_generation: 1,
        engine_thread_id: "thr-mac-mini-reviewer",
        inbound_policy: "all",
        revoked_at: null,
      },
      {
        binding_id: "d5555555-5555-4555-8555-555555555551",
        binding_epoch: 1,
        principal_id: scribeId,
        primary_workspace_id: workspaceId,
        owner_user_id: ownerUserId,
        device_id: macMiniId,
        device_generation: 1,
        engine_thread_id: "thr-mac-mini-scribe-primary",
        inbound_policy: "all",
        revoked_at: null,
      },
      {
        binding_id: "d5555555-5555-4555-8555-555555555552",
        binding_epoch: 1,
        principal_id: scribeId,
        primary_workspace_id: workspaceId,
        owner_user_id: ownerUserId,
        device_id: macMiniId,
        device_generation: 1,
        engine_thread_id: "thr-mac-mini-scribe-secondary",
        inbound_policy: "all",
        revoked_at: null,
      },
      {
        binding_id: "d6666666-6666-4666-8666-666666666661",
        binding_epoch: 1,
        principal_id: "c6666666-6666-4666-8666-666666666666",
        primary_workspace_id: workspaceId,
        owner_user_id: ownerUserId,
        device_id: macMiniId,
        device_generation: 1,
        engine_thread_id: "thr-mac-mini-auditor",
        inbound_policy: "all",
        revoked_at: null,
      },`;
            const extraRosterPattern =
              /principalId:\s*scribeId[^}]*model:\s*null\s*,?\s*\},?/;
            const extraRosterReplacement = `principalId: scribeId, name: "Scribe", ownerUserId, transport: "local", turnOnly: false, model: null },
        { principalId: "c6666666-6666-4666-8666-666666666666", name: "Auditor", ownerUserId, transport: "local", turnOnly: false, model: "claude" },`;
            const dirReadsPattern =
              /if\s*\(\s*request\.resource\s*===\s*["']my_host_devices["']\s*\)\s*return\s*\{\s*devices:\s*directoryFixture\.devices\s*\};?\s*if\s*\(\s*request\.resource\s*===\s*["']my_agent_thread_bindings["']\s*\)\s*return\s*\{\s*bindings:\s*directoryFixture\.bindings\s*\};?/;
            const dirReadsReplacement = `if (request.resource === "my_host_devices") {
            const controls = window.__w3Controls;
            if (controls) controls.directoryReads += 1;
            if (controls?.directoryMode === "unsupported") {
              throw Object.assign(new Error("Directory unsupported"), { status: 404 });
            }
            return { devices: directoryFixture.devices };
          }
          if (request.resource === "my_agent_thread_bindings") {
            const controls = window.__w3Controls;
            const extra = controls?.extraDirectoryBindings ?? [];
            return { bindings: [...directoryFixture.bindings, ...extra] };
          }`;
            const pattern =
              /renameAgent:\s*async\s*\([^)]*\)\s*=>\s*\{[\s\S]*?outcome:\s*async\s*\(\)\s*=>\s*["']unknown["'][^,\n]*,?\s*\}\s*\),/;
            const withExtraBindings = source.replace(extraBindingsPattern, () => extraBindingsReplacement);
            assert.notEqual(withExtraBindings, source, "Expected bootstrap.ts extra multi-placement bindings transform to match");
            // This fixture gives Reviewer a real local thread. The base fixture's
            // hosted MCP account cannot own a native binding.
            const withReviewer = withExtraBindings.replace(
              /(principalId:\s*reviewerId[^}]*transport:\s*)["']hosted_mcp["']/,
              '$1"local"',
            );
            assert.notEqual(withReviewer, withExtraBindings, "Expected a hosted Reviewer in the base fixture");
            const withExtraRoster = withReviewer.replace(extraRosterPattern, () => extraRosterReplacement);
            assert.notEqual(withExtraRoster, withReviewer, "Expected bootstrap.ts extra roster transform to match");
            const withDirReads = withExtraRoster.replace(dirReadsPattern, () => dirReadsReplacement);
            assert.notEqual(withDirReads, withExtraRoster, "Expected bootstrap.ts directory reads transform to match");
            const next = withDirReads.replace(pattern, () => replacement);
            assert.notEqual(
              next,
              withDirReads,
              `Expected bootstrap.ts transform to match; slice=${source.slice(source.indexOf("renameAgent"), source.indexOf("renameAgent") + 600)}`,
            );
            transformedBootstrap = true;
            return next;
          }
        },
        load(id: string) {
          if (id === join(web, "src/upstream-shims/stock-entry.tsx")) {
            return w3RouterSource;
          }
          if (id === join(web, "test/company/router.tsx")) {
            const raw = readFileSync(id, "utf8");
            const patched = raw.replace(
              /<AppSidebarLayout>[\s\S]*?<\/AppSidebarLayout>/,
              "<ToastProvider>$&</ToastProvider>",
            );
            assert.notEqual(patched, raw, "Expected router.tsx ToastProvider injection to match");
            return 'import { ToastProvider } from "~/components/ui/toast";\n' + patched;
          }
          if (id === join(web, "src/bootstrap.ts")) {
            return `export * from ${JSON.stringify(join(web, "test/company/bootstrap.ts"))};`;
          }
        },
      },
    ],
    build: { outDir },
  });
  assert.equal(transformedBootstrap, true);

  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  await page.addInitScript(`
    globalThis.__name = (fn) => fn;
    globalThis.__w3Copied = [];
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: async (text) => {
          globalThis.__w3Copied.push(String(text));
        },
      },
    });
  `);
  page.setDefaultTimeout(12_000);
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));

  const shotDir = process.env.CS_W3_SHOTS ? resolve(process.env.CS_W3_SHOTS) : null;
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
    await page.waitForTimeout(200);
    for (const theme of ["dark", "light"] as const) {
      await apply(theme, theme === "dark");
      await page.waitForTimeout(250);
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

  // Mount local stock bridge mock serving Builder and Ops with threadPinning: true and live command logging.
  await page.evaluate(() => {
    const now = Date.now();
    const iso = (offsetSec: number) => new Date(now + offsetSec * 1000).toISOString();
    const macMiniId = "11111111-1111-4111-8111-111111111111";
    const ownerUserId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const builderId = "c1111111-1111-4111-8111-111111111111";
    const opsId = "c2222222-2222-4222-8222-222222222222";
    const scoutId = "c3333333-3333-4333-8333-333333333333";
    const reviewerId = "c4444444-4444-4444-8444-444444444444";
    const scribeId = "c5555555-5555-4555-8555-555555555555";
    const auditorId = "c6666666-6666-4666-8666-666666666666";

    const controls = {
      log: [] as string[],
      renameMode: "ok" as "ok" | "refuse" | "malformed_2xx" | "hold",
      removeMode: "ok" as "ok" | "refuse" | "malformed_2xx" | "hold",
      removeOutcome: "unknown" as "removed" | "still_here" | "unknown",
      directoryMode: "ok" as "ok" | "unsupported",
      directoryReads: 0,
      extraDirectoryBindings: [] as Array<Record<string, unknown>>,
      engineCommands: [] as Array<{ type: string; threadId?: string; title?: string; ref: string }>,
      releasedRefs: [] as string[],
      resolveHeldRename: undefined as (() => void) | undefined,
      onRenameHeld: undefined as (() => void) | undefined,
      resolveHeldRemove: undefined as (() => void) | undefined,
      onRemoveHeld: undefined as (() => void) | undefined,
    };
    (window as unknown as { __w3Controls: typeof controls }).__w3Controls = controls;

    const makeProvider = (driver: "claudeAgent" | "codex") => ({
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
    });

    const capabilities = {
      threadStop: true,
      threadPinning: true,
      threadPinReorder: true,
      threadActiveReorder: true,
      threadAutoSettleOptOut: true,
      threadSettlement: true,
      threadSnooze: true,
      threadVisitedTracking: true,
      threadTitleRegeneration: true,
    };

    const makeServerConfig = (environmentId: string, label: string) => ({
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
      providers: [makeProvider("claudeAgent"), makeProvider("codex")],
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

    const projectLocal = {
      id: "proj-local",
      title: "commonswarm",
      workspaceRoot: "/workspace/commonswarm",
      defaultModelSelection: null,
      scripts: [],
      createdAt: iso(-7200),
      updatedAt: iso(-60),
    };

    const makeThread = (threadId: string, title: string, provider: "claudeAgent" | "codex") => ({
      createdBy: "user",
      creationSource: "web",
      id: threadId,
      projectId: "proj-local",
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
      lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: threadId },
      forkedFrom: null,
      activeProviderThreadId: null,
      latestRunId: null,
      activeRunId: null,
      status: "idle",
      pendingRuntimeRequest: null,
      latestVisibleMessage: {
        id: `msg-${threadId}`,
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
      archivedAt: null as string | null,
      settledOverride: null,
      settledAt: null,
      lastVisitedAt: iso(-300),
      deletedAt: null,
    });

    const threadsByEnv = new Map<string, ReturnType<typeof makeThread>>([
      ["env-local-builder", makeThread("thr-mac-mini-builder", "Builder", "claudeAgent")],
      ["env-local-ops", makeThread("thr-mac-mini-ops", "Ops", "codex")],
      ["env-local-scout", makeThread("thr-mac-mini-scout", "Scout", "claudeAgent")],
      ["env-local-reviewer", makeThread("thr-mac-mini-reviewer", "Reviewer", "claudeAgent")],
      ["env-local-scribe-primary", makeThread("thr-mac-mini-scribe-primary", "Scribe Primary", "claudeAgent")],
      ["env-local-scribe-secondary", makeThread("thr-mac-mini-scribe-secondary", "Scribe Secondary", "codex")],
      ["env-local-auditor", makeThread("thr-mac-mini-auditor", "Auditor", "claudeAgent")],
    ]);

    const seatSpecs = new Map<string, { envId: string; threadId: string; label: string }>([
      [`${builderId}:thr-mac-mini-builder`, { envId: "env-local-builder", threadId: "thr-mac-mini-builder", label: "Mac mini" }],
      [`${opsId}:thr-mac-mini-ops`, { envId: "env-local-ops", threadId: "thr-mac-mini-ops", label: "Mac mini" }],
      [`${scoutId}:thr-mac-mini-scout`, { envId: "env-local-scout", threadId: "thr-mac-mini-scout", label: "Mac mini" }],
      [`${reviewerId}:thr-mac-mini-reviewer`, { envId: "env-local-reviewer", threadId: "thr-mac-mini-reviewer", label: "Mac mini" }],
      [`${scribeId}:thr-mac-mini-scribe-primary`, { envId: "env-local-scribe-primary", threadId: "thr-mac-mini-scribe-primary", label: "Mac mini" }],
      [`${scribeId}:thr-mac-mini-scribe-secondary`, { envId: "env-local-scribe-secondary", threadId: "thr-mac-mini-scribe-secondary", label: "Mac mini" }],
      [`${auditorId}:thr-mac-mini-auditor`, { envId: "env-local-auditor", threadId: "thr-mac-mini-auditor", label: "Mac mini" }],
    ]);

    const eventListeners = new Set<(event: unknown) => void>();
    const refToEnv = new Map<string, string>();
    const socketToRef = new Map<string, string>();
    const shellSubByEnv = new Map<string, { socketId: string; requestId: string | number; seq: number }>();
    let nextRef = 1;

    const emit = (event: unknown) => {
      for (const listener of eventListeners) listener(event);
    };

    const emitShellSnapshot = (envId: string) => {
      const sub = shellSubByEnv.get(envId);
      const thread = threadsByEnv.get(envId);
      if (!sub || !thread) return;
      sub.seq += 1;
      emit({
        id: sub.socketId,
        kind: "message",
        frame: JSON.stringify({
          _tag: "Chunk",
          requestId: sub.requestId,
          values: [
            {
              kind: "snapshot",
              snapshot: {
                schemaVersion: 2,
                snapshotSequence: sub.seq,
                projects: [projectLocal],
                threads: thread.archivedAt === null ? [thread] : [],
                archivedThreads: thread.archivedAt !== null ? [thread] : [],
              },
            },
            { kind: "synchronized", throughSequence: sub.seq },
          ],
        }),
      });
    };

    const w = window as unknown as Record<string, unknown>;
    w.commonswarmDesktop = {
      getLocalHostStatus() {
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
      onLocalHostStatusChanged: () => () => {},
      detectLocalProviders: () => Promise.resolve({ ok: true, data: [] }),
      setupLocalHost: () => Promise.resolve({ ok: false, error: { code: "unsupported", message: "stub" } }),
      pairLocalHost: () => Promise.resolve({ ok: false, error: { code: "unsupported", message: "stub" } }),
      launchNativeAgent: () => Promise.resolve({ ok: false, error: { code: "unsupported", message: "stub" } }),
    };

    w.commonswarmStock = {
      register(input: { seatId?: string; threadId?: string }) {
        const spec = seatSpecs.get(`${input.seatId}:${input.threadId}`);
        if (!spec) return Promise.resolve({ ok: false });
        const reference = [...refToEnv].find(([, env]) => env === spec.envId)?.[0] ?? `w3-ref-${nextRef++}`;
        refToEnv.set(reference, spec.envId);
        return Promise.resolve({ ok: true, data: { reference, environmentId: spec.envId } });
      },
      release(input: { reference: string; foregroundOnly?: boolean }) {
        if (input.foregroundOnly) return Promise.resolve({ ok: true, data: undefined });
        controls.releasedRefs.push(input.reference);
        const envId = refToEnv.get(input.reference);
        if (envId) shellSubByEnv.delete(envId);
        refToEnv.delete(input.reference);
        return Promise.resolve({ ok: true, data: undefined });
      },
      http(input: { reference: string; segments: string[] }) {
        const envId = refToEnv.get(input.reference);
        if (!envId) return Promise.resolve({ ok: false });
        const path = `/${input.segments.join("/")}`;
        const thread = threadsByEnv.get(envId);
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
          payload = makeServerConfig(envId, "Mac mini").environment;
        } else if (path === "/api/orchestration/shell") {
          payload = {
            schemaVersion: 2,
            snapshotSequence: 12,
            projects: [projectLocal],
            threads: thread && thread.archivedAt === null ? [thread] : [],
            archivedThreads: thread && thread.archivedAt !== null ? [thread] : [],
          };
        } else {
          payload = {
            snapshotSequence: 12,
            projection: {
              thread,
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
          data: { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify(payload) },
        });
      },
      cancel: () => Promise.resolve({ ok: true, data: undefined }),
      open(input: { id: string; reference: string }) {
        if (!refToEnv.has(input.reference)) return Promise.resolve({ ok: false });
        socketToRef.set(input.id, input.reference);
        queueMicrotask(() => emit({ id: input.id, kind: "open" }));
        return Promise.resolve({ ok: true, data: { id: input.id } });
      },
      send(input: { id: string; reference?: string; frame: string }) {
        const ref = input.reference ?? socketToRef.get(input.id);
        const envId = ref ? refToEnv.get(ref) : undefined;
        if (!ref || !envId) return Promise.resolve({ ok: false });
        const parsed = JSON.parse(input.frame);
        const messages = Array.isArray(parsed) ? parsed : [parsed];
        const config = makeServerConfig(envId, "Mac mini");
        const reply = (payload: unknown) => {
          queueMicrotask(() => emit({ id: input.id, kind: "message", frame: JSON.stringify(payload) }));
        };

        for (const msg of messages) {
          if (msg._tag !== "Request") continue;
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
                  payload: { environment: config.environment, cwd: config.cwd, projectName: "commonswarm" },
                },
                { version: 1, sequence: 2, type: "ready", timestamp: iso(-4), payload: { at: iso(-4) } },
              ],
            });
          } else if (msg.tag === "orchestration.subscribeShell") {
            shellSubByEnv.set(envId, { socketId: input.id, requestId: msg.id, seq: 12 });
            emitShellSnapshot(envId);
          } else if (msg.tag === "server.probe") {
            reply({ _tag: "Exit", requestId: msg.id, exit: { _tag: "Success", value: { serverTime: iso(0) } } });
          } else if (msg.tag === "subscribeAuthAccess") {
            reply({
              _tag: "Chunk",
              requestId: msg.id,
              values: [{ authenticated: true, permissions: ["orchestration:read", "orchestration:operate"] }],
            });
          } else if (msg.tag === "orchestration.dispatchCommand") {
            const cmd = msg.payload ?? {};
            const type = String(cmd.type ?? "");
            controls.engineCommands.push({
              type,
              threadId: typeof cmd.threadId === "string" ? cmd.threadId : undefined,
              title: typeof cmd.title === "string" ? cmd.title : undefined,
              ref,
            });
            controls.log.push(
              type === "thread.metadata.update"
                ? `engine:thread.metadata.update:${String(cmd.threadId)}:${String(cmd.title ?? "")}`
                : `engine:${type}:${String(cmd.threadId ?? "")}`,
            );
            const thread = threadsByEnv.get(envId);
            if (thread && type === "thread.metadata.update" && typeof cmd.title === "string") {
              thread.title = cmd.title;
              emitShellSnapshot(envId);
            } else if (thread && type === "thread.archive") {
              thread.archivedAt = iso(0);
              emitShellSnapshot(envId);
            }
            reply({ _tag: "Exit", requestId: msg.id, exit: { _tag: "Success", value: { sequence: 99 } } });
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

    (window as unknown as { setFixtureHostDirectory: (mode: string) => void }).setFixtureHostDirectory("mixed");
  });

  await page.locator('[data-thread-item$=":thr-mac-mini-builder"]').waitFor({ timeout: 10_000 });
  await page.locator('[data-thread-item$=":thr-mac-mini-ops"]').waitFor({ timeout: 10_000 });
  await page.locator('[data-thread-item$=":thr-mac-mini-reviewer"]').waitFor({ timeout: 10_000 }).catch(async (error) => {
    t.diagnostic(await page.locator('[data-slot="nav-column"]').innerText());
    throw error;
  });
  await page.locator('[data-thread-item$=":thr-mac-mini-scribe-primary"]').waitFor({ timeout: 10_000 });
  await page.locator('[data-thread-item$=":thr-mac-mini-scribe-secondary"]').waitFor({ timeout: 10_000 });
  await page.locator('[data-thread-item$=":thr-mac-mini-auditor"]').waitFor({ timeout: 10_000 });
  // Upstream Sidebar.shiftGuard drops pointer/contextmenu on moved rows for MOVED_ROW_PRESS_DELAY_MS (500ms).
  await page.waitForTimeout(550);

  const openThreadContextMenu = async (row: ReturnType<typeof page.locator>) => {
    await page.locator('[data-thread-item] input').waitFor({ state: "detached", timeout: 5_000 }).catch(() => {});
    await row.waitFor({ state: "visible", timeout: 10_000 });
    const menu = page.locator('[data-context-menu="true"]').first();
    for (let attempt = 0; attempt < 4; attempt += 1) {
      await row.click({ button: "right" });
      try {
        await menu.waitFor({ state: "visible", timeout: 750 });
        return menu;
      } catch {
        await page.waitForTimeout(300);
      }
    }
    await row.click({ button: "right" });
    await menu.waitFor({ state: "visible", timeout: 5_000 });
    return menu;
  };

  await t.test("Copy > Agent link appears in Copy submenu and copies shareable CommonSwarm agent URL", async () => {
    const builderRow = page.locator('[data-thread-item$=":thr-mac-mini-builder"]');
    const menu = await openThreadContextMenu(builderRow);

    const copyItem = menu.getByRole("menuitem", { name: /^Copy$/ });
    await copyItem.waitFor();
    await copyItem.hover();

    const agentLinkItem = page.locator('[data-context-menu="true"]').getByRole("menuitem", { name: "Agent link" });
    await agentLinkItem.waitFor();
    await captureThemes("w3-copy-agent-link-submenu");

    await agentLinkItem.click();
    await page.waitForFunction(() => {
      const copied = (window as unknown as { __w3Copied?: string[] }).__w3Copied ?? [];
      return copied.length > 0;
    });
    const copied = await page.evaluate(() => (window as unknown as { __w3Copied: string[] }).__w3Copied);
    assert.equal(
      copied[copied.length - 1],
      "https://company.test/company/roster?agent=c1111111-1111-4111-8111-111111111111",
    );
  });

  await t.test("cloud-first rename calls rename_agent before engine thread.metadata.update", async () => {
    await page.evaluate(() => {
      const controls = (window as unknown as { __w3Controls: { log: string[]; renameMode: string } }).__w3Controls;
      controls.log.length = 0;
      controls.renameMode = "ok";
    });

    const builderRow = page.locator('[data-thread-item$=":thr-mac-mini-builder"]');
    const menu = await openThreadContextMenu(builderRow);
    await menu.getByRole("menuitem", { name: "Rename thread" }).click();

    const renameInput = builderRow.locator("input");
    await renameInput.waitFor();
    await renameInput.fill("Builder Prime");
    await renameInput.press("Enter");

    await page.waitForFunction(() => {
      const row = document.querySelector('[data-thread-item$=":thr-mac-mini-builder"]');
      return row?.textContent?.includes("Builder Prime");
    });

    const log = await page.evaluate(() => (window as unknown as { __w3Controls: { log: string[] } }).__w3Controls.log);
    assert.deepEqual(log, [
      "cloud:rename_agent:c1111111-1111-4111-8111-111111111111:Builder Prime",
      "engine:thread.metadata.update:thr-mac-mini-builder:Builder Prime",
    ]);
  });

  await t.test("refused cloud rename shows server reason toast and NEVER dispatches engine thread.metadata.update", async () => {
    await page.evaluate(() => {
      const controls = (window as unknown as { __w3Controls: { log: string[]; renameMode: string } }).__w3Controls;
      controls.log.length = 0;
      controls.renameMode = "refuse";
    });

    const builderRow = page.locator('[data-thread-item$=":thr-mac-mini-builder"]');
    const menu = await openThreadContextMenu(builderRow);
    await menu.getByRole("menuitem", { name: "Rename thread" }).click();

    const renameInput = builderRow.locator("input");
    await renameInput.waitFor();
    await renameInput.fill("Ops");
    await renameInput.press("Enter");

    await page.getByText("Another agent is already named Ops.").waitFor({ timeout: 5_000 });
    await captureThemes("w3-rename-refusal-toast");
    const result = await page.evaluate(() => ({
      log: (window as unknown as { __w3Controls: { log: string[] } }).__w3Controls.log,
      rowText: document.querySelector('[data-thread-item$=":thr-mac-mini-builder"]')?.textContent ?? "",
    }));
    assert.deepEqual(result.log, ["cloud:rename_agent:c1111111-1111-4111-8111-111111111111:Ops"]);
    assert.equal(result.rowText.includes("Builder Prime"), true);
  });

  await t.test("composite Remove agent: cloud refusal never archives; confirmed cloud removal archives via H4 thread.archive and never calls thread.delete", async () => {
    await page.evaluate(() => {
      const controls = (window as unknown as {
        __w3Controls: { log: string[]; removeMode: string; engineCommands: unknown[] };
      }).__w3Controls;
      controls.log.length = 0;
      controls.engineCommands.length = 0;
      controls.removeMode = "refuse";
    });

    const opsRow = page.locator('[data-thread-item$=":thr-mac-mini-ops"]');
    const menu = await openThreadContextMenu(opsRow);
    await menu.getByRole("menuitem", { name: "Remove from workspace" }).click();

    const dialog = page.getByRole("dialog", { name: /Remove Ops/i });
    await dialog.waitFor();
    await captureThemes("w3-remove-agent-dialog");

    const confirmBtn = dialog.locator('[data-remove-agent="workspace"]');
    await confirmBtn.waitFor();
    await confirmBtn.click();
    await dialog.locator('[data-slot="removal-failed"]').waitFor();

    const afterRefusal = await page.evaluate(() => (window as unknown as {
      __w3Controls: { log: string[]; engineCommands: Array<{ type: string }> };
    }).__w3Controls);
    assert.deepEqual(afterRefusal.log, ["cloud:remove_agent:c2222222-2222-4222-8222-222222222222"]);
    assert.equal(afterRefusal.engineCommands.length, 0, "Refused cloud removal must never archive or delete thread");

    // Now allow cloud removal to succeed -> cloud remove first, then H4 thread.archive, NEVER thread.delete.
    await page.evaluate(() => {
      const controls = (window as unknown as {
        __w3Controls: { log: string[]; removeMode: string; engineCommands: unknown[]; releasedRefs: string[] };
      }).__w3Controls;
      controls.log.length = 0;
      controls.engineCommands.length = 0;
      controls.releasedRefs.length = 0;
      controls.removeMode = "ok";
    });

    await confirmBtn.click();
    await dialog.waitFor({ state: "hidden" });

    await page.waitForFunction(() => {
      const controls = (window as unknown as {
        __w3Controls: { log: string[]; releasedRefs: string[] };
      }).__w3Controls;
      return controls.log.some((entry) => entry.startsWith("engine:thread.archive:")) && controls.releasedRefs.length > 0;
    });

    const afterConfirm = await page.evaluate(() => (window as unknown as {
      __w3Controls: { log: string[]; engineCommands: Array<{ type: string; threadId?: string }>; releasedRefs: string[] };
    }).__w3Controls);
    assert.deepEqual(afterConfirm.log, [
      "cloud:remove_agent:c2222222-2222-4222-8222-222222222222",
      "engine:thread.archive:thr-mac-mini-ops",
    ]);
    assert.equal(
      afterConfirm.engineCommands.some((cmd) => cmd.type === "thread.delete"),
      false,
      "Composite agent removal must NEVER dispatch raw thread.delete",
    );
    assert.ok(afterConfirm.releasedRefs.length >= 1, "Held local seat must be released cleanly after archive settles");
  });

  await t.test("malformed/unconfirmed 2xx cloud rename and removal receipts fail closed without dispatching engine commands", async () => {
    await page.evaluate(() => {
      const controls = (window as unknown as {
        __w3Controls: { log: string[]; renameMode: string; removeMode: string; removeOutcome: string; engineCommands: unknown[] };
      }).__w3Controls;
      controls.log.length = 0;
      controls.engineCommands.length = 0;
      controls.renameMode = "malformed_2xx";
      controls.removeMode = "malformed_2xx";
      controls.removeOutcome = "still_here";
    });

    const builderRow = page.locator('[data-thread-item$=":thr-mac-mini-builder"]');
    const renameMenu = await openThreadContextMenu(builderRow);
    await renameMenu.getByRole("menuitem", { name: "Rename thread" }).click();
    const renameInput = builderRow.locator("input");
    await renameInput.waitFor();
    await renameInput.fill("Builder Unconfirmed");
    await renameInput.press("Enter");
    await page.getByText("The rename could not be confirmed.").waitFor({ timeout: 5_000 });

    const afterMalformedRename = await page.evaluate(() => (window as unknown as {
      __w3Controls: { log: string[]; engineCommands: Array<{ type: string }> };
    }).__w3Controls);
    assert.deepEqual(afterMalformedRename.log, [
      "cloud:rename_agent:c1111111-1111-4111-8111-111111111111:Builder Unconfirmed",
    ]);
    assert.equal(afterMalformedRename.engineCommands.length, 0);

    // Malformed 2xx removal with outcome() === "still_here" must NEVER archive.
    const scribeSecondaryRow = page.locator('[data-thread-item$=":thr-mac-mini-scribe-secondary"]');
    const removeMenu = await openThreadContextMenu(scribeSecondaryRow);
    await removeMenu.getByRole("menuitem", { name: "Remove from workspace" }).click();
    const dialog = page.getByRole("dialog", { name: /Remove Scribe/i });
    await dialog.waitFor();
    const confirmBtn = dialog.locator('[data-remove-agent="workspace"]');
    await confirmBtn.waitFor();
    await confirmBtn.click();
    await dialog.locator('[data-slot="removal-failed"]').waitFor();

    const afterMalformedRemove = await page.evaluate(() => (window as unknown as {
      __w3Controls: { log: string[]; engineCommands: Array<{ type: string }> };
    }).__w3Controls);
    assert.equal(afterMalformedRemove.engineCommands.length, 0);

    await dialog.getByRole("button", { name: "Cancel" }).click();
    await dialog.waitFor({ state: "hidden" });
  });

  await t.test("multi-placement removal: explicit thread menu archives ONLY the targeted placement, and roster-only removal skips automatic archive", async () => {
    // 1. Scribe has TWO local placements: primary and secondary. Right-clicking secondary archives ONLY secondary.
    await page.evaluate(() => {
      const controls = (window as unknown as {
        __w3Controls: { log: string[]; removeMode: string; engineCommands: unknown[]; releasedRefs: string[] };
      }).__w3Controls;
      controls.log.length = 0;
      controls.engineCommands.length = 0;
      controls.releasedRefs.length = 0;
      controls.removeMode = "ok";
    });

    const scribeSecondaryRow = page.locator('[data-thread-item$=":thr-mac-mini-scribe-secondary"]');
    const menu = await openThreadContextMenu(scribeSecondaryRow);
    await menu.getByRole("menuitem", { name: "Remove from workspace" }).click();

    const scribeDialog = page.getByRole("dialog", { name: /Remove Scribe/i });
    await scribeDialog.waitFor();
    const scribeConfirm = scribeDialog.locator('[data-remove-agent="workspace"]');
    await scribeConfirm.waitFor();
    await scribeConfirm.click();
    await scribeDialog.waitFor({ state: "hidden" });

    await page.waitForFunction(() => {
      const controls = (window as unknown as {
        __w3Controls: { log: string[] };
      }).__w3Controls;
      return controls.log.some((entry) => entry === "engine:thread.archive:thr-mac-mini-scribe-secondary");
    });

    const afterScribeRemove = await page.evaluate(() => (window as unknown as {
      __w3Controls: { log: string[]; engineCommands: Array<{ type: string; threadId?: string }> };
    }).__w3Controls);
    assert.deepEqual(afterScribeRemove.log, [
      "cloud:remove_agent:c5555555-5555-4555-8555-555555555555",
      "engine:thread.archive:thr-mac-mini-scribe-secondary",
    ]);
    assert.equal(
      afterScribeRemove.engineCommands.some((cmd) => cmd.threadId === "thr-mac-mini-scribe-primary"),
      false,
      "Explicit removal of secondary placement must NEVER archive the primary placement",
    );

    // 2. Scout has TWO placements across Mac mini (local) and MacBook Pro (remote/unpaired).
    // Roster-only removal from /company/roster has no targetThreadRef and MUST skip automatic archive.
    await page.evaluate(() => {
      const controls = (window as unknown as {
        __w3Controls: { log: string[]; removeMode: string; engineCommands: unknown[] };
      }).__w3Controls;
      controls.log.length = 0;
      controls.engineCommands.length = 0;
      controls.removeMode = "ok";
    });

    // Open /company/roster via "Agent settings" in the sidebar thread menu (keeps SPA state & mocks intact).
    const builderRowForRoster = page.locator('[data-thread-item$=":thr-mac-mini-builder"]');
    const rosterNavMenu = await openThreadContextMenu(builderRowForRoster);
    await rosterNavMenu.getByRole("menuitem", { name: "Agent settings" }).click();
    await page.locator('[data-linked-agent="c1111111-1111-4111-8111-111111111111"]:focus').waitFor();
    assert.equal(new URL(page.url()).searchParams.get("agent"), "c1111111-1111-4111-8111-111111111111");

    const scoutActionsBtn = page.getByRole("button", { name: "Actions for Scout" });
    await scoutActionsBtn.waitFor({ timeout: 5_000 });
    await scoutActionsBtn.click();
    await page.getByRole("menuitem", { name: "Remove" }).click();

    const scoutDialog = page.getByRole("dialog", { name: /Remove Scout/i });
    await scoutDialog.waitFor();
    const scoutConfirm = scoutDialog.locator('[data-remove-agent="workspace"]');
    await scoutConfirm.waitFor();
    await scoutConfirm.click();
    await scoutDialog.waitFor({ state: "hidden" });
    await page.waitForTimeout(200);

    const afterScoutRosterRemove = await page.evaluate(() => (window as unknown as {
      __w3Controls: { log: string[]; engineCommands: Array<{ type: string; threadId?: string }> };
    }).__w3Controls);
    assert.deepEqual(afterScoutRosterRemove.log, [
      "cloud:remove_agent:c3333333-3333-4333-8333-333333333333",
    ]);
    assert.equal(
      afterScoutRosterRemove.engineCommands.length,
      0,
      "Roster-only removal of a multi-placement agent must skip automatic archive",
    );
  });

  await t.test("delayed removal transitions: late second placement on roster-only removal and unloaded hostDirectory on captured local bindingId both abort thread.archive", async () => {
    // Transition 1: Reviewer starts with strictly ONE placement (thr-mac-mini-reviewer).
    // Open roster-only removal -> hold cloud removal -> second placement arrives on MacBook Pro
    // via live hostDirectory refresh -> release cloud removal -> ZERO thread.archive dispatched.
    await page.evaluate(() => {
      const controls = (window as unknown as {
        __w3Controls: {
          log: string[];
          removeMode: string;
          directoryMode: string;
          extraDirectoryBindings: Array<Record<string, unknown>>;
          engineCommands: unknown[];
          heldRemovePromise?: Promise<void>;
          onRemoveHeld?: () => void;
        };
      }).__w3Controls;
      controls.log.length = 0;
      controls.engineCommands.length = 0;
      controls.directoryMode = "ok";
      controls.extraDirectoryBindings.length = 0;
      controls.removeMode = "hold";
      controls.heldRemovePromise = new Promise<void>((resolveHeld) => {
        controls.onRemoveHeld = resolveHeld;
      });
    });

    const reviewerActionsBtn = page.getByRole("button", { name: "Actions for Reviewer" });
    await reviewerActionsBtn.waitFor({ timeout: 5_000 });
    await reviewerActionsBtn.click();
    await page.getByRole("menuitem", { name: "Remove" }).click();

    const reviewerDialog = page.getByRole("dialog", { name: /Remove Reviewer/i });
    await reviewerDialog.waitFor();
    const reviewerConfirm = reviewerDialog.locator('[data-remove-agent="workspace"]');
    await reviewerConfirm.waitFor();
    await reviewerConfirm.click();

    await page.evaluate(async () => {
      const controls = (window as unknown as {
        __w3Controls: {
          directoryReads: number;
          extraDirectoryBindings: Array<Record<string, unknown>>;
          heldRemovePromise?: Promise<void>;
          resolveHeldRemove?: () => void;
        };
      }).__w3Controls;
      await controls.heldRemovePromise;
      const readsBefore = controls.directoryReads;
      controls.extraDirectoryBindings.push({
        binding_id: "d4444444-4444-4444-8444-444444444442",
        binding_epoch: 1,
        principal_id: "c4444444-4444-4444-8444-444444444444",
        primary_workspace_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        owner_user_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        device_id: "22222222-2222-4222-8222-222222222222",
        device_generation: 1,
        engine_thread_id: "thr-macbook-reviewer-late",
        inbound_policy: "owner_only",
        revoked_at: null,
      });
      window.dispatchEvent(new Event("online"));
      for (let i = 0; i < 40 && controls.directoryReads <= readsBefore; i += 1) {
        await new Promise((res) => setTimeout(res, 25));
      }
      // Allow React commit of the refreshed 2-placement hostDirectory before releasing removal.
      await new Promise((res) => setTimeout(res, 100));
      controls.resolveHeldRemove?.();
    });

    await reviewerDialog.waitFor({ state: "hidden" });
    await page.waitForTimeout(200);

    const afterDelayedRoster = await page.evaluate(() => (window as unknown as {
      __w3Controls: { log: string[]; engineCommands: Array<{ type: string; threadId?: string }> };
    }).__w3Controls);
    assert.deepEqual(afterDelayedRoster.log, [
      "cloud:remove_agent:c4444444-4444-4444-8444-444444444444",
    ]);
    assert.equal(
      afterDelayedRoster.engineCommands.length,
      0,
      "Late second placement arriving during roster-only removal must prevent thread.archive",
    );

    // Transition 2: Auditor is an explicit local target with a captured bindingId (d6666666-...).
    // Open explicit thread-row removal -> hold cloud removal -> hostDirectory becomes unloaded
    // (unsupported 404 -> EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT on same scopeKey) -> release removal ->
    // ZERO thread.archive dispatched (never skips captured bindingId verification).
    await page.evaluate(() => {
      const controls = (window as unknown as {
        __w3Controls: {
          log: string[];
          removeMode: string;
          directoryMode: string;
          extraDirectoryBindings: Array<Record<string, unknown>>;
          engineCommands: unknown[];
          heldRemovePromise?: Promise<void>;
          onRemoveHeld?: () => void;
        };
      }).__w3Controls;
      controls.log.length = 0;
      controls.engineCommands.length = 0;
      controls.directoryMode = "ok";
      controls.extraDirectoryBindings.length = 0;
      controls.removeMode = "hold";
      controls.heldRemovePromise = new Promise<void>((resolveHeld) => {
        controls.onRemoveHeld = resolveHeld;
      });
    });

    const auditorRow = page.locator('[data-thread-item$=":thr-mac-mini-auditor"]');
    const auditorMenu = await openThreadContextMenu(auditorRow);
    await auditorMenu.getByRole("menuitem", { name: "Remove from workspace" }).click();

    const auditorDialog = page.getByRole("dialog", { name: /Remove Auditor/i });
    await auditorDialog.waitFor();
    const auditorConfirm = auditorDialog.locator('[data-remove-agent="workspace"]');
    await auditorConfirm.waitFor();
    await auditorConfirm.click();

    await page.evaluate(async () => {
      const controls = (window as unknown as {
        __w3Controls: {
          directoryMode: string;
          directoryReads: number;
          heldRemovePromise?: Promise<void>;
          resolveHeldRemove?: () => void;
        };
      }).__w3Controls;
      await controls.heldRemovePromise;
      const readsBefore = controls.directoryReads;
      controls.directoryMode = "unsupported";
      window.dispatchEvent(new Event("online"));
      for (let i = 0; i < 40 && controls.directoryReads <= readsBefore; i += 1) {
        await new Promise((res) => setTimeout(res, 25));
      }
      // Allow React commit of EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT before releasing removal.
      await new Promise((res) => setTimeout(res, 100));
      if (!document.querySelector('[data-thread-item$=":thr-mac-mini-auditor"]')) {
        throw new Error("Expected Auditor local thread row to stay live while hostDirectory unloaded");
      }
      controls.resolveHeldRemove?.();
    });

    await auditorDialog.waitFor({ state: "hidden" });
    await page.waitForTimeout(200);

    const afterUnloadedLocal = await page.evaluate(() => (window as unknown as {
      __w3Controls: { log: string[]; engineCommands: Array<{ type: string; threadId?: string }>; directoryMode: string };
    }).__w3Controls);
    assert.deepEqual(afterUnloadedLocal.log, [
      "cloud:remove_agent:c6666666-6666-4666-8666-666666666666",
    ]);
    assert.equal(
      afterUnloadedLocal.engineCommands.length,
      0,
      "Unloaded hostDirectory during local target removal with captured bindingId must prevent thread.archive",
    );

    // Restore directoryMode for subsequent subtest.
    await page.evaluate(() => {
      const controls = (window as unknown as { __w3Controls: { directoryMode: string } }).__w3Controls;
      controls.directoryMode = "ok";
    });
  });

  await t.test("mid-flight viewGeneration bump during cloud rename aborts without dispatching engine thread.metadata.update", async () => {
    await page.evaluate(() => {
      const controls = (window as unknown as {
        __w3Controls: {
          log: string[];
          renameMode: string;
          engineCommands: unknown[];
          heldPromise?: Promise<void>;
          onRenameHeld?: () => void;
        };
      }).__w3Controls;
      controls.log.length = 0;
      controls.engineCommands.length = 0;
      controls.renameMode = "hold";
      controls.heldPromise = new Promise<void>((resolveHeld) => {
        controls.onRenameHeld = resolveHeld;
      });
    });

    const builderRow = page.locator('[data-thread-item$=":thr-mac-mini-builder"]');
    const menu = await openThreadContextMenu(builderRow);
    await menu.getByRole("menuitem", { name: "Rename thread" }).click();

    const renameInput = builderRow.locator("input");
    await renameInput.waitFor();
    await renameInput.fill("Builder Stale");
    await renameInput.press("Enter");

    await page.evaluate(async () => {
      const controls = (window as unknown as {
        __w3Controls: { heldPromise?: Promise<void>; resolveHeldRename?: () => void };
      }).__w3Controls;
      await controls.heldPromise;
      // Switch account / bump viewGeneration while cloud rename is in flight, then let cloud rename resolve.
      (window as unknown as { switchFixtureAccountSameWorkspace: () => void }).switchFixtureAccountSameWorkspace();
      controls.resolveHeldRename?.();
      await new Promise((res) => setTimeout(res, 150));
    });

    const afterStale = await page.evaluate(() => (window as unknown as {
      __w3Controls: { log: string[]; engineCommands: Array<{ type: string }> };
    }).__w3Controls);
    assert.deepEqual(afterStale.log, ["cloud:rename_agent:c1111111-1111-4111-8111-111111111111:Builder Stale"]);
    assert.equal(
      afterStale.engineCommands.length,
      0,
      "Scope switch during in-flight cloud rename must NEVER dispatch thread.metadata.update",
    );
  });

  assert.deepEqual(errors, [], `unexpected page errors: ${errors.join("; ")}`);
});
