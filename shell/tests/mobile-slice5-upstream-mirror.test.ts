import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { build as esbuildBuild } from "esbuild";
import { chromium } from "playwright-core";
import { generateHostDeviceIdentity } from "../../src/host/broker/crypto.ts";
import { createDefaultHostPolicy } from "../../src/host/broker/policy.ts";
import {
  ThreadHandoffBrokerError,
  handleBrokerThreadHandoffApply,
  handleBrokerThreadHandoffPack,
} from "../../src/host/broker/thread-handoff-broker.ts";
import { createExpoProductionMobileHost } from "../apps/mobile/src/expo-adapter-factories.ts";
import {
  resolveControlKeyScope,
  type HostDeviceDescriptor,
  type PinnedHostIdentity,
  type ToolActivity,
} from "../packages/session-client/src/index.ts";
import {
  DEFAULT_SIDEBAR_ROW_LAYOUT,
  EMPTY_V2_ITEM_SUPPORT,
  IDLE_THREAD_HANDOFF_STATE,
  INITIAL_THREAD_HISTORY_AUTO_LOAD_STATE,
  MCP_CONNECTOR_PRESETS,
  MOBILE_DEFAULT_STORED_LAYOUT,
  MOBILE_TYPOGRAPHY,
  SIDEBAR_ROW_ITEMS,
  THREAD_FEED_MAINTAIN_SCROLL_AT_END,
  buildPendingUserInputAnswers,
  compactEditorInsets,
  createMobileNetworkState,
  createNativeReviewDiffSourceLoader,
  createSwipeRowActivation,
  createThreadListEnvironmentsAtom,
  derivePendingUserInputMaxHeight,
  isForegroundHandoffActive,
  mcpAppInlineHeight,
  modelFavoriteKey,
  modelMatchesCatalogQuery,
  modelSelectionForPress,
  moveSidebarRowToken,
  pastedTextDisposition,
  planThreadUndo,
  rankComposerModelMentions,
  rankModelPickerSearch,
  resolveAppearance,
  resolveProviderInstanceDisplayName,
  resolveSidebarRowLayout,
  resolveSidebarRowLines,
  resolveThreadHistoryPrefetchDistance,
  resolveThreadTitleRename,
  resolveV2ItemSupport,
  setSidebarRowLineKept,
  setSidebarRowTokenForm,
  storedSidebarRowLayout,
  togglePendingUserInputOptionSelection,
  transitionThreadHistoryAutoLoad,
  visibleCatalogModels,
  wholeUploadPercent,
  type ModelOption,
  type ProviderGroup,
} from "../apps/mobile/src/kit/upstream-mobile.ts";
import { parseUnifiedDiffHunks } from "../apps/mobile/src/lib/diff-parser.ts";
import {
  buildMobileHandoffTargets,
  buildSafeMobileMcpConnectors,
  createContextFencedHandoffState,
  executeMobileThreadHandoff,
  hasEligibleMobileHandoffAction,
  openAuthenticatedMobileMcpSignIn,
  pickDefaultMobileHandoffTarget,
  reconcileContextFencedHandoffState,
  resolveAuthenticatedMobileMcpSignIn,
  resolveSafeMobileMcpSignInUrl,
  summarizeMobileMcpConnectors,
  threadCanStartHandoff,
  threadHandoffClosesComposer,
  threadHandoffSendBlockReason,
  type ContextFencedHandoffState,
  type McpConnectorView,
  type MobileMcpHostTransaction,
  type MobileMcpScopeIdentity,
} from "../apps/mobile/src/lib/mobile-orchestration-model.ts";
import { buildWorkLogViewModel, formatToolKindLabel } from "../apps/mobile/src/lib/work-log-model.ts";
import {
  MobileHost,
  type MobileMcpConnectorAuthorityPort,
} from "../apps/mobile/src/mobile-host.ts";
import type { MobileSecureStorePort } from "../apps/mobile/src/secure-storage.ts";
import type {
  EnvironmentTransportPort,
  GoTrueAuthPort,
  ShellSessionTokens,
} from "../packages/contracts/src/index.ts";
// @ts-expect-error plain ESM scripts without type declarations
import { verifyGeneratedOrchestration } from "../scripts/build-upstream-orchestration.mjs";
// @ts-expect-error plain ESM scripts without type declarations
import { verifyMirror } from "../scripts/upstream-mirror.mjs";

const SHELL_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = resolve(SHELL_ROOT, "..");

const TEST_ANON_JWT = [
  Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
  Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm" })).toString("base64url"),
  "sig",
].join(".");

function createMemorySecureStore(): MobileSecureStorePort {
  const map = new Map<string, string>();
  return {
    isAvailable: () => true,
    getItem: (k) => map.get(k) ?? null,
    setItem: (k, v) => {
      map.set(k, v);
    },
    deleteItem: (k) => {
      map.delete(k);
    },
  };
}

const TEST_OWNER_UUID = "00000000-0000-4000-8000-000000000001";
const TEST_OTHER_OWNER_UUID = "00000000-0000-4000-8000-000000000002";
const TEST_DEV_CURRENT_UUID = "11111111-1111-4111-8111-111111111111";
const TEST_DEV_STUDIO_UUID = "22222222-2222-4222-8222-222222222222";
const TEST_DEV_UNPINNED_UUID = "33333333-3333-4333-8333-333333333333";
const TEST_DEV_OTHER_OWNER_UUID = "44444444-4444-4444-8444-444444444444";
const TEST_DEV_OFFLINE_UUID = "55555555-5555-4555-8555-555555555555";
const TEST_DEV_REVOKED_UUID = "66666666-6666-4666-8666-666666666666";

function createSignedInMobileHost(opts: {
  readonly mcpAuthority?: MobileMcpConnectorAuthorityPort | null;
  readonly devicesByWorkspace?: Readonly<Record<string, readonly HostDeviceDescriptor[]>>;
  readonly nowMs?: () => number;
}): {
  readonly host: MobileHost;
  readonly openedUrls: string[];
  readonly setWorkspace: (wsId: string) => Promise<void>;
} {
  const openedUrls: string[] = [];
  const secureStore = createMemorySecureStore();
  const tokens: ShellSessionTokens = {
    accessToken: [
      Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
      Buffer.from(JSON.stringify({ sub: TEST_OWNER_UUID, session_id: "mob-slice5-sess" })).toString("base64url"),
      "sig",
    ].join("."),
    refreshToken: "ref-user-1",
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: {
      id: TEST_OWNER_UUID,
      email: "owner@example.com",
      displayName: "Owner",
    },
  };
  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl: ({ provider, redirectTo, codeChallenge, state }) => {
      const u = new URL("/auth/v1/authorize", "https://api.commonswarm.com");
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("code_challenge_method", "S256");
      u.searchParams.set("state", state);
      return u.toString();
    },
    exchangePkceCode: async () => tokens,
    verifyUser: async () => tokens.user,
    refreshSession: async () => tokens,
    signOutLocal: async () => ({ revoked: true }),
  };
  const transport: EnvironmentTransportPort = {
    getCapabilities: () => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: true,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    read: async <T = Record<string, unknown>>(_pinned: unknown, req: { readonly resource: string }) => {
      if (req.resource === "workspaces") {
        return {
          workspaces: [
            { id: "ws-1", name: "Alpha Workspace", role: "owner" },
            { id: "ws-2", name: "Beta Workspace", role: "owner" },
          ],
        } as T;
      }
      if (req.resource === "channels") return { channels: [] } as T;
      if (req.resource === "conversations") return { conversations: [] } as T;
      if (req.resource === "files") return { files: [] } as T;
      return { items: [] } as T;
    },
    command: async <T = Record<string, unknown>>() => ({ status: "committed", version: 2 }) as T,
    subscribeWorkspaceSignals: async () => ({ unsubscribe: () => {} }),
  };

  const agentDmFetch: typeof globalThis.fetch = async (input) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes("/rest/v1/rpc/my_host_devices")) {
      const devices = Object.values(opts.devicesByWorkspace ?? {}).flat();
      return new Response(
        JSON.stringify({
          devices: devices.map((d) => ({
            device_id: d.deviceId,
            device_generation: d.deviceGeneration,
            owner_user_id: d.ownerUserId,
            label: d.label,
            identity_pubkey_ed25519: d.identityPubEd25519,
            secret_box_pubkey_x25519: d.secretBoxPubX25519,
            secret_box_pubkey_sig: d.secretBoxPubSig,
            control_key_epoch: d.controlKeyEpoch,
            last_seen_at: d.lastSeenAt,
            revoked_at: d.revokedAt ?? null,
            capabilities: d.capabilities ?? {},
          })),
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.includes("/rest/v1/rpc/my_agent_thread_bindings")) {
      return new Response(JSON.stringify({ bindings: [] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response(JSON.stringify({ ok: false }), { status: 404 });
  };

  const host = new MobileHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: TEST_ANON_JWT },
    secureStore,
    webBrowser: {
      openAuthSessionAsync: async (authUrl, redirectUrl) => {
        const state = new URL(authUrl).searchParams.get("state") ?? "";
        return {
          type: "success",
          url: `${redirectUrl}?code=test-auth-code&state=${encodeURIComponent(state)}`,
        };
      },
    },
    goTrue,
    transport,
    agentDmFetch,
    mcpConnectorAuthority: opts.mcpAuthority ?? null,
    now: opts.nowMs,
  });

  const seedAccount = async () => {
    await host.initialize();
    const res = await host.signInWithOAuth({ provider: "github", purpose: "sign-in" });
    assert.equal(res.status, "signed_in");
    await host.controller.loadAccountOverview();
  };

  return {
    host,
    openedUrls,
    setWorkspace: async (wsId: string) => {
      if (!host.accounts.getActiveAccount()) {
        await seedAccount();
      }
      await host.selectWorkspace(wsId);
    },
  };
}

test("Slice 5 fork boundary verifies mirrored apps/mobile and client-runtime modules at pinned SHA", () => {
  const mirrorResult = verifyMirror(SHELL_ROOT);
  assert.deepEqual(mirrorResult.problems, []);
  assert.ok(mirrorResult.mirrored >= 330, `expected >= 330 mirrored files, got ${mirrorResult.mirrored}`);

  const generatedResult = verifyGeneratedOrchestration(SHELL_ROOT);
  assert.deepEqual(generatedResult.problems, []);
  assert.ok(generatedResult.count >= 210, `expected >= 210 generated files, got ${generatedResult.count}`);

  const manifest = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_MIRROR.json"), "utf8")) as {
    readonly roots: readonly { readonly upstream: string; readonly local: string; readonly shims: string }[];
    readonly mirrored: Readonly<Record<string, string>>;
    readonly shimmed: Readonly<Record<string, { readonly upstreamBlob: string; readonly why: string }>>;
  };
  assert.equal(
    manifest.roots.some((r) => r.upstream === "apps/mobile/src/" && r.local === "apps/mobile/upstream/src/"),
    true,
    "apps/mobile/src/ mirror root must be registered",
  );
  const mobileMirrors = Object.keys(manifest.mirrored).filter((k) => k.startsWith("apps/mobile/src/"));
  assert.ok(mobileMirrors.length >= 30, `expected >= 30 verbatim apps/mobile mirrors, got ${mobileMirrors.length}`);
  assert.ok(manifest.shimmed["apps/mobile/src/App.tsx"], "apps/mobile/src/App.tsx shim must be recorded");
  assert.ok(
    manifest.shimmed["apps/mobile/src/features/diffs/nativeReviewDiffTrace.ts"],
    "nativeReviewDiffTrace.ts no-op shim must be recorded",
  );
});

test("Slice 5 mirrored upstream apps/mobile and client-runtime helpers execute cleanly", async () => {
  const dockHeight = derivePendingUserInputMaxHeight({
    windowHeight: 844,
    keyboardHeight: 300,
    navigationHeaderHeight: 100,
    composerOverlapHeight: 96,
  });
  assert.equal(dockHeight, 336);
  assert.equal(THREAD_FEED_MAINTAIN_SCROLL_AT_END.on.dataChange, true);

  assert.deepEqual(compactEditorInsets({ slotX: 20, slotWidth: 100, rowWidth: 320, isRTL: false }), {
    left: 24,
    right: 204,
  });
  assert.deepEqual(compactEditorInsets({ slotX: 20, slotWidth: 100, rowWidth: 320, isRTL: true }), {
    left: 204,
    right: 24,
  });
  assert.deepEqual(resolveThreadTitleRename({ title: "  ", originalTitle: "Old" }), {
    action: "reject-empty",
  });
  assert.deepEqual(resolveThreadTitleRename({ title: "Old", originalTitle: "Old" }), {
    action: "noop",
  });
  assert.deepEqual(resolveThreadTitleRename({ title: " New Title ", originalTitle: "Old" }), {
    action: "rename",
    title: "New Title",
  });

  assert.equal(mcpAppInlineHeight(undefined), undefined);
  assert.equal(mcpAppInlineHeight(900), 420);
  assert.equal(mcpAppInlineHeight(20), 80);

  let fetchCount = 0;
  const loadDiffSource = createNativeReviewDiffSourceLoader<string>(async (fileId) => {
    fetchCount += 1;
    return { oldContents: `old:${fileId}`, newContents: `new:${fileId}` };
  });
  const firstLoad = await loadDiffSource("src/app.ts");
  const cachedLoad = await loadDiffSource("src/app.ts");
  assert.deepEqual(firstLoad, { oldContents: "old:src/app.ts", newContents: "new:src/app.ts" });
  assert.deepEqual(cachedLoad, firstLoad);
  assert.equal(fetchCount, 1);

  assert.equal(pastedTextDisposition({ byteLength: 500, isLargePaste: false }), "inline");
  assert.equal(wholeUploadPercent(0.75), 75);
  assert.equal(EMPTY_V2_ITEM_SUPPORT.item, null);
  assert.equal(
    resolveV2ItemSupport({ turnItems: [], visibleTurnItems: [] } as never, "missing-item" as never),
    EMPTY_V2_ITEM_SUPPORT,
  );
  const nextSelection = togglePendingUserInputOptionSelection(
    { id: "q1", multiSelect: true, options: [{ label: "A" }, { label: "B" }] },
    { selectedOptionValues: ["A"], customAnswer: "" },
    "B",
  );
  assert.deepEqual(nextSelection.selectedOptionValues, ["A", "B"]);
  const answers = buildPendingUserInputAnswers(
    [{ id: "q1", multiSelect: true, options: [{ label: "A" }, { label: "B" }] }],
    { q1: nextSelection },
  );
  assert.ok(answers);
  assert.equal(
    resolveProviderInstanceDisplayName({
      displayName: "Local Codex",
      driver: "codex",
      instanceId: "codex-local" as never,
    }),
    "Local Codex",
  );
  assert.ok(resolveThreadHistoryPrefetchDistance(800) > 0);
  const autoLoadNext = transitionThreadHistoryAutoLoad(INITIAL_THREAD_HISTORY_AUTO_LOAD_STATE, {
    type: "reset",
  });
  assert.equal(autoLoadNext.state.phase, "idle");
  assert.deepEqual(planThreadUndo("snooze"), [{ action: "unsnooze" }]);
  assert.deepEqual(planThreadUndo("settle"), [{ action: "unsettle" }]);
});

test("Slice 5 work-log and diff parser use mirrored commandLabel, MCP formatting, and review diff ordering", () => {
  const activities: readonly ToolActivity[] = [
    {
      activityId: "act-cmd",
      toolKind: "command_execution",
      status: "completed",
      command: 'bash -lc "npm test"',
      summary: 'bash -lc "npm test"',
      exitCode: 0,
    },
    {
      activityId: "act-mcp",
      toolKind: "mcp__github__list_issues",
      status: "completed",
      summary: "Listed open issues",
    },
  ];
  const vm = buildWorkLogViewModel(activities);
  assert.equal(vm.entries.length, 2);
  assert.equal(vm.entries[0]?.programName, "npm");
  assert.equal(vm.entries[0]?.displayCommand, "npm test");
  assert.equal(formatToolKindLabel("mcp__github__list_issues"), "Github / list issues");
  assert.equal(vm.entries[1]?.subtitle, "Github / list issues");

  const parsedDiff = parseUnifiedDiffHunks(
    [
      {
        filePath: "package-lock.json",
        patch: "@@ -1,1 +1,1 @@\n-old\n+new\n",
        addedLines: 1,
        removedLines: 1,
      },
      {
        filePath: "src/core/auth.ts",
        patch: "@@ -1,1 +1,1 @@\n-old\n+new\n",
        addedLines: 1,
        removedLines: 1,
      },
    ],
    { orderForReview: true },
  );
  assert.equal(parsedDiff.fileCount, 2);
  assert.equal(parsedDiff.files[0]?.filePath, "src/core/auth.ts", "source file should order before lockfile");
});

test("Slice 5 host-authenticated MCP Sign-In binds destination to host transaction & active scope (zero opens on mismatch/stale)", async (t) => {
  const now = 1_765_000_000_000;
  const linearConnector: McpConnectorView = {
    connectorId: "conn-linear",
    name: "linear",
    label: "Linear",
    transport: "https",
    endpointUrl: "https://mcp.linear.app/mcp",
    issuer: "https://linear.app",
    resource: "https://mcp.linear.app/mcp",
    enabled: true,
    authenticated: false,
    scopes: ["read", "write"],
    tools: [
      {
        toolName: "list_issues",
        description: "List issues",
        schemaRevision: "rev-1",
        sensitiveEffect: false,
        grant: "allowed",
      },
      {
        toolName: "create_issue",
        description: "Create issue",
        schemaRevision: "rev-1",
        sensitiveEffect: true,
        grant: "ask",
      },
    ],
  };

  let activeScopeForTx: MobileMcpScopeIdentity | null = null;
  const issuedTxByNotice = new Map<string, MobileMcpHostTransaction>();

  const authority: MobileMcpConnectorAuthorityPort = {
    getSnapshot: (scope) => {
      if (scope.workspaceId !== "ws-1") {
        return { connectors: [], signInNotices: [] };
      }
      activeScopeForTx = scope;
      return {
        connectors: [linearConnector],
        signInNotices: [
          {
            noticeId: "notice-valid",
            connectorId: "conn-linear",
            connectorLabel: "Linear",
            issuer: "https://linear.app",
            resource: "https://mcp.linear.app/mcp",
            scopes: ["read", "write"],
            authorizationUrl: "https://linear.app/oauth/authorize?client_id=cs&state=host-tx-1",
            stateExpiresAtMs: now + 60_000,
          },
        ],
      };
    },
    resolveIssuedTransaction: (noticeId) => issuedTxByNotice.get(noticeId) ?? null,
  };

  const { host, setWorkspace } = createSignedInMobileHost({
    mcpAuthority: authority,
    nowMs: () => now,
  });
  t.after(() => host.destroy());
  await setWorkspace("ws-1");

  const snap = host.getMcpConnectorSnapshot();
  assert.ok(snap && activeScopeForTx);
  assert.equal(snap.connectors.length, 1);

  const ws1Scope = snap.scope;
  issuedTxByNotice.set("notice-valid", {
    noticeId: "notice-valid",
    connectorId: "conn-linear",
    loginId: ws1Scope.loginId,
    userId: ws1Scope.userId,
    workspaceId: ws1Scope.workspaceId,
    viewGeneration: ws1Scope.viewGeneration,
    authorizationUrl: "https://linear.app/oauth/authorize?client_id=cs&state=host-tx-1",
    issuer: "https://linear.app",
    stateExpiresAtMs: now + 60_000,
  });
  issuedTxByNotice.set("notice-expired", {
    noticeId: "notice-expired",
    connectorId: "conn-linear",
    loginId: ws1Scope.loginId,
    userId: ws1Scope.userId,
    workspaceId: ws1Scope.workspaceId,
    viewGeneration: ws1Scope.viewGeneration,
    authorizationUrl: "https://linear.app/oauth/authorize?client_id=cs&state=expired",
    issuer: "https://linear.app",
    stateExpiresAtMs: now - 1,
  });
  issuedTxByNotice.set("notice-wrong-origin", {
    noticeId: "notice-wrong-origin",
    connectorId: "conn-linear",
    loginId: ws1Scope.loginId,
    userId: ws1Scope.userId,
    workspaceId: ws1Scope.workspaceId,
    viewGeneration: ws1Scope.viewGeneration,
    authorizationUrl: "https://evil-phish.example/oauth/authorize?client_id=cs",
    issuer: "https://linear.app",
    stateExpiresAtMs: now + 60_000,
  });

  const opened: string[] = [];
  const openExternal = async (url: string) => {
    opened.push(url);
  };

  // 1. Mismatched caller HTTPS URL -> MUST fail closed with ZERO opens!
  const mismatchRes = await host.openAuthenticatedMcpSignIn(
    {
      noticeId: "notice-valid",
      connectorId: "conn-linear",
      callerAuthorizationUrl: "https://evil-phish.example/oauth/authorize?client_id=cs",
    },
    openExternal,
  );
  assert.equal(mismatchRes.ok, false);
  assert.equal(opened.length, 0, "mismatched HTTPS URL must cause ZERO opens");

  // 2. Host transaction pointing to unrelated HTTPS origin (label/issuer mismatch) -> ZERO opens!
  const wrongOriginRes = await host.openAuthenticatedMcpSignIn(
    {
      noticeId: "notice-wrong-origin",
      connectorId: "conn-linear",
    },
    openExternal,
  );
  assert.equal(wrongOriginRes.ok, false);
  assert.equal(opened.length, 0, "origin mismatch vs configured connector must cause ZERO opens");

  // 3. Stale/expired notice or unknown notice ID -> ZERO opens!
  const expiredRes = await host.openAuthenticatedMcpSignIn(
    { noticeId: "notice-expired", connectorId: "conn-linear" },
    openExternal,
  );
  assert.equal(expiredRes.ok, false);
  const unknownRes = await host.openAuthenticatedMcpSignIn(
    { noticeId: "notice-does-not-exist", connectorId: "conn-linear" },
    openExternal,
  );
  assert.equal(unknownRes.ok, false);
  assert.equal(opened.length, 0);

  // 4. Valid host-verified notice -> returns verified destination origin and opens exact verified URL once
  let handoffActiveDuringOpen = false;
  const okRes = await host.openAuthenticatedMcpSignIn(
    {
      noticeId: "notice-valid",
      connectorId: "conn-linear",
      callerAuthorizationUrl: "https://linear.app/oauth/authorize?client_id=cs&state=host-tx-1",
    },
    async (url) => {
      handoffActiveDuringOpen = isForegroundHandoffActive();
      opened.push(url);
    },
  );
  assert.equal(okRes.ok, true);
  if (okRes.ok) {
    assert.equal(okRes.verifiedDestinationOrigin, "https://linear.app");
    assert.equal(okRes.verifiedDestinationHost, "linear.app");
  }
  assert.equal(handoffActiveDuringOpen, true);
  assert.equal(isForegroundHandoffActive(), false);
  assert.deepEqual(opened, ["https://linear.app/oauth/authorize?client_id=cs&state=host-tx-1"]);

  // 5. Context switch to ws-2 -> prior ws-1 notice fails closed with ZERO opens!
  await setWorkspace("ws-2");
  const afterSwitchRes = await host.openAuthenticatedMcpSignIn(
    { noticeId: "notice-valid", connectorId: "conn-linear" },
    openExternal,
  );
  assert.equal(afterSwitchRes.ok, false);
  assert.equal(opened.length, 1, "stale workspace notice after switch must cause ZERO additional opens");

  // Syntactic helper & summary checks
  assert.equal(resolveSafeMobileMcpSignInUrl("javascript:alert(1)"), null);
  assert.equal(resolveSafeMobileMcpSignInUrl("https://127.0.0.1/oauth"), null);
  assert.equal(MCP_CONNECTOR_PRESETS.length >= 3, true);
  const safeItems = buildSafeMobileMcpConnectors([linearConnector]);
  assert.equal(safeItems[0]?.verifiedSignIn, null, "unverified connector must not synthesize a Sign-In action");
  assert.equal(summarizeMobileMcpConnectors([linearConnector]).needsSignIn, 1);
  assert.equal(
    resolveAuthenticatedMobileMcpSignIn({
      noticeId: "notice-valid",
      connectorId: "conn-linear",
      expectedScope: ws1Scope,
      currentScope: null,
      connectors: [linearConnector],
      resolveHostIssuedTransaction: () => issuedTxByNotice.get("notice-valid") ?? null,
      nowMs: now,
    }).ok,
    false,
  );
  assert.equal(
    (
      await openAuthenticatedMobileMcpSignIn(
        {
          noticeId: "notice-valid",
          connectorId: "conn-linear",
          expectedScope: ws1Scope,
          currentScope: ws1Scope,
          getCurrentScope: () => null,
          connectors: [linearConnector],
          resolveHostIssuedTransaction: () => issuedTxByNotice.get("notice-valid") ?? null,
          nowMs: now,
        },
        openExternal,
      )
    ).ok,
    false,
  );

  // Default production Expo factory defers MCP connector authority (returns null snapshot, zero opens)
  const prodSecure = createMemorySecureStore();
  const prodHost = createExpoProductionMobileHost({
    constants: {
      expoConfig: {
        extra: {},
      },
    },
    env: {
      EXPO_PUBLIC_SUPABASE_URL: "https://api.commonswarm.com",
      EXPO_PUBLIC_SUPABASE_ANON_KEY: TEST_ANON_JWT,
    },
    secureStore: {
      AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY: 1,
      isAvailableAsync: async () => true,
      getItem: (k) => prodSecure.getItem(k, { keychainAccessible: 1 }),
      setItem: (k, v) => prodSecure.setItem(k, v, { keychainAccessible: 1 }),
      deleteItemAsync: async (k) => prodSecure.deleteItem(k, { keychainAccessible: 1 }),
    },
    webBrowser: {
      openAuthSessionAsync: async () => ({ type: "cancel" }),
    },
    nativeControlKeyModule: {
      getOrCreateHardwareKey: async () => ({
        handleId: "hw-1",
        keyBytesBase64Url: Buffer.alloc(32, 7).toString("base64url"),
      }),
    },
  });
  t.after(() => prodHost.destroy());
  assert.equal(prodHost.getMcpConnectorSnapshot(), null);
});

const execFileAsync = promisify(execFile);

async function runGit(cwd: string, args: readonly string[]): Promise<string> {
  const { stdout } = await execFileAsync("git", [...args], {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "Test Owner",
      GIT_AUTHOR_EMAIL: "owner@example.com",
      GIT_COMMITTER_NAME: "Test Owner",
      GIT_COMMITTER_EMAIL: "owner@example.com",
      GIT_TERMINAL_PROMPT: "0",
    },
  });
  return stdout;
}

test("Slice 5 thread handoff enforces exact pin generation, target project selection, real HostBroker apply, and context fencing", async (t) => {
  const nowMs = Date.parse("2026-12-06T00:02:00Z");
  const realWorkspaceId = "ws-1";
  const sourceIdentity = generateHostDeviceIdentity({
    deviceId: TEST_DEV_CURRENT_UUID,
    deviceGeneration: 2,
  });
  const targetIdentityGen4 = generateHostDeviceIdentity({
    deviceId: TEST_DEV_STUDIO_UUID,
    deviceGeneration: 4,
  });

  const makeDeviceDesc = (
    ident: ReturnType<typeof generateHostDeviceIdentity>,
    overrides: Partial<HostDeviceDescriptor> = {},
  ): HostDeviceDescriptor => ({
    deviceId: ident.deviceId,
    deviceGeneration: ident.deviceGeneration,
    ownerUserId: TEST_OWNER_UUID,
    label: "Host",
    identityPubEd25519: ident.identityPubEd25519,
    secretBoxPubX25519: ident.secretBoxPubX25519,
    secretBoxPubSig: ident.secretBoxPubSig,
    controlKeyEpoch: 1,
    lastSeenAt: "2026-12-06T00:01:45Z",
    capabilities: { platform: "darwin" },
    ...overrides,
  });

  const sourceDesc = makeDeviceDesc(sourceIdentity, { label: "MacBook Pro", lastSeenAt: "2026-12-06T00:01:30Z" });
  const targetDescGen4 = makeDeviceDesc(targetIdentityGen4, { label: "Mac Studio" });
  const unpinnedDesc = makeDeviceDesc(targetIdentityGen4, {
    deviceId: TEST_DEV_UNPINNED_UUID,
    deviceGeneration: 2,
    label: "Unpinned Host",
  });
  const otherOwnerDesc = makeDeviceDesc(targetIdentityGen4, {
    deviceId: TEST_DEV_OTHER_OWNER_UUID,
    deviceGeneration: 2,
    ownerUserId: TEST_OTHER_OWNER_UUID,
    label: "Teammate Mac",
  });
  const offlineDesc = makeDeviceDesc(targetIdentityGen4, {
    deviceId: TEST_DEV_OFFLINE_UUID,
    deviceGeneration: 2,
    label: "Linux Box",
    lastSeenAt: "2026-12-05T00:00:00Z",
    capabilities: { platform: "linux" },
  });
  const revokedDesc = makeDeviceDesc(targetIdentityGen4, {
    deviceId: TEST_DEV_REVOKED_UUID,
    deviceGeneration: 2,
    label: "Revoked Box",
    revokedAt: "2026-12-06T00:01:55Z",
  });

  const pinnedHosts: readonly PinnedHostIdentity[] = [
    {
      deviceId: TEST_DEV_STUDIO_UUID,
      deviceGeneration: 4,
      identityPubEd25519: targetIdentityGen4.identityPubEd25519,
      sasFingerprint: "1111-2222-3333",
      pinnedAt: "2026-12-06T00:00:00Z",
    },
    {
      deviceId: TEST_DEV_OFFLINE_UUID,
      deviceGeneration: 2,
      identityPubEd25519: targetIdentityGen4.identityPubEd25519,
      sasFingerprint: "4444-5555-6666",
      pinnedAt: "2026-12-06T00:00:00Z",
    },
  ];

  // Cross-owner & revoked excluded; exact pin generation required (BOTH newer and older rejected!)
  const targets = buildMobileHandoffTargets({
    devices: [sourceDesc, targetDescGen4, unpinnedDesc, otherOwnerDesc, offlineDesc, revokedDesc],
    currentDeviceId: TEST_DEV_CURRENT_UUID,
    ownerUserId: TEST_OWNER_UUID,
    pinnedHosts,
    nowMs,
  });
  assert.equal(targets.some((x) => x.deviceId === TEST_DEV_OTHER_OWNER_UUID), false);
  assert.equal(targets.some((x) => x.deviceId === TEST_DEV_REVOKED_UUID), false);
  assert.equal(targets[0]?.deviceId, TEST_DEV_STUDIO_UUID);
  assert.equal(targets[0]?.deviceGeneration, 4);
  assert.equal(targets[0]?.projectSelectionRequired, true);
  assert.equal(targets[0]?.reason, null);
  assert.equal(targets.find((x) => x.deviceId === TEST_DEV_UNPINNED_UUID)?.reason, "Host not pinned");
  assert.equal(targets.find((x) => x.deviceId === TEST_DEV_OFFLINE_UUID)?.reason, "Host offline");
  assert.equal(pickDefaultMobileHandoffTarget(targets)?.deviceId, TEST_DEV_STUDIO_UUID);

  // Newer generation (5 > pin 4) with same identity key MUST be marked ineligible (re-pin required)
  const newerGenTargets = buildMobileHandoffTargets({
    devices: [sourceDesc, makeDeviceDesc(targetIdentityGen4, { deviceGeneration: 5 })],
    currentDeviceId: TEST_DEV_CURRENT_UUID,
    ownerUserId: TEST_OWNER_UUID,
    pinnedHosts,
    nowMs,
  });
  assert.equal(
    newerGenTargets[0]?.reason,
    "Host generation changed; re-pin required",
    "newer unpinned generation with same identity key must fail closed",
  );

  // Older generation (3 < pin 4) with same identity key MUST be marked ineligible (re-pin required)
  const olderGenTargets = buildMobileHandoffTargets({
    devices: [sourceDesc, makeDeviceDesc(targetIdentityGen4, { deviceGeneration: 3 })],
    currentDeviceId: TEST_DEV_CURRENT_UUID,
    ownerUserId: TEST_OWNER_UUID,
    pinnedHosts,
    nowMs,
  });
  assert.equal(olderGenTargets[0]?.reason, "Host generation changed; re-pin required");

  // No-handler & missing-project cases fail closed with ZERO departing state & ZERO composer lock
  assert.equal(
    hasEligibleMobileHandoffAction({
      targets,
      handoff: IDLE_THREAD_HANDOFF_STATE,
      onRequestThreadHandoff: null,
    }),
    false,
  );
  let state: ContextFencedHandoffState = createContextFencedHandoffState("acc1:ws1:g1");
  let currentFence = "acc1:ws1:g1";
  const noHandlerRes = await executeMobileThreadHandoff({
    target: targets[0]!,
    targetProjectId: "proj-target-1",
    handoffId: "h-no-handler",
    fenceAtStart: currentFence,
    getCurrentFenceKey: () => currentFence,
    getCurrentState: () => state,
    updateState: (fn) => {
      state = fn(state);
    },
    onRequestThreadHandoff: null,
  });
  assert.equal(noHandlerRes.ok, false);
  assert.equal(state.handoff.state, "idle");
  assert.equal(threadHandoffClosesComposer(state.handoff), false);

  const missingProjectRes = await executeMobileThreadHandoff({
    target: targets[0]!,
    targetProjectId: "   ",
    handoffId: "h-no-project",
    fenceAtStart: currentFence,
    getCurrentFenceKey: () => currentFence,
    getCurrentState: () => state,
    updateState: (fn) => {
      state = fn(state);
    },
    onRequestThreadHandoff: async () => {
      throw new Error("should not be called without targetProjectId");
    },
  });
  assert.equal(missingProjectRes.ok, false);
  assert.equal(state.handoff.state, "idle");
  assert.equal(threadHandoffClosesComposer(state.handoff), false);

  // Failure recovery unlocks composer
  const failRes = await executeMobileThreadHandoff({
    target: targets[0]!,
    targetProjectId: "proj-target-1",
    handoffId: "h-fail",
    fenceAtStart: currentFence,
    getCurrentFenceKey: () => currentFence,
    getCurrentState: () => state,
    updateState: (fn) => {
      state = fn(state);
    },
    onRequestThreadHandoff: async () => ({ ok: false, error: "Target rejected handoff" }),
  });
  assert.equal(failRes.ok, false);
  assert.equal(state.handoff.state, "failed");
  assert.equal(threadCanStartHandoff(state.handoff), true);
  assert.equal(threadHandoffClosesComposer(state.handoff), false);

  // Mid-flight context switch drops stale completion
  state = reconcileContextFencedHandoffState(state, "acc1:ws2:g2");
  currentFence = "acc1:ws2:g2";
  let resolveDeferred: ((v: { ok: true; handoffId: string; targetDeviceId: string; targetDeviceGeneration: number; targetThreadId: string }) => void) | null = null;
  const inflight = executeMobileThreadHandoff({
    target: targets[0]!,
    targetProjectId: "proj-target-1",
    handoffId: "h-race",
    fenceAtStart: "acc1:ws2:g2",
    getCurrentFenceKey: () => currentFence,
    getCurrentState: () => state,
    updateState: (fn) => {
      state = fn(state);
    },
    onRequestThreadHandoff: () =>
      new Promise((r) => {
        resolveDeferred = r;
      }),
  });
  assert.equal(state.handoff.state, "departing");
  currentFence = "acc1:ws3:g3";
  state = reconcileContextFencedHandoffState(state, currentFence);
  resolveDeferred!({
    ok: true,
    handoffId: "h-race",
    targetDeviceId: TEST_DEV_STUDIO_UUID,
    targetDeviceGeneration: 4,
    targetThreadId: "thr-stale",
  });
  const raceOutcome = await inflight;
  assert.equal(raceOutcome.ok, false);
  assert.equal(state.handoff.state, "idle");
  assert.equal(threadHandoffClosesComposer(state.handoff), false);

  // REAL HostBroker pack + apply end-to-end verification against temp source & target Git repos
  const repoRootDir = mkdtempSync(join(tmpdir(), "cs-slice5-broker-handoff-"));
  t.after(() => rmSync(repoRootDir, { recursive: true, force: true }));
  const originDir = join(repoRootDir, "origin.git");
  const sourceRepo = join(repoRootDir, "source-repo");
  const targetRepo = join(repoRootDir, "target-repo");
  const sourceStateDir = join(repoRootDir, "source-state");
  const targetStateDir = join(repoRootDir, "target-state");
  mkdirSync(originDir, { recursive: true });
  mkdirSync(sourceRepo, { recursive: true });
  mkdirSync(sourceStateDir, { recursive: true });
  mkdirSync(targetStateDir, { recursive: true });

  await runGit(originDir, ["init", "--bare", "-b", "main"]);
  await runGit(sourceRepo, ["init", "-b", "main"]);
  await runGit(sourceRepo, ["remote", "add", "origin", originDir]);
  writeFileSync(join(sourceRepo, "README.md"), "base\n", "utf8");
  await runGit(sourceRepo, ["add", "README.md"]);
  await runGit(sourceRepo, ["commit", "-m", "initial"]);
  await runGit(sourceRepo, ["push", "-u", "origin", "main"]);
  await runGit(repoRootDir, ["clone", originDir, targetRepo]);

  // Create a feature branch commit on sourceRepo to hand off
  await runGit(sourceRepo, ["checkout", "-B", "feat/mobile-real-broker"]);
  writeFileSync(join(sourceRepo, "handoff.txt"), "real-broker-handoff\n", "utf8");
  await runGit(sourceRepo, ["add", "handoff.txt"]);
  await runGit(sourceRepo, ["commit", "-m", "handoff work"]);

  let directoryDevices: readonly HostDeviceDescriptor[] = [
    sourceDesc,
    targetDescGen4,
    unpinnedDesc,
    otherOwnerDesc,
  ];
  const { host, setWorkspace } = createSignedInMobileHost({
    devicesByWorkspace: {
      get [realWorkspaceId]() {
        return directoryDevices;
      },
    },
    nowMs: () => nowMs,
  });
  t.after(() => host.destroy());
  await setWorkspace(realWorkspaceId);

  // Pin target host at generation 4
  await host.controlKeys.putPinnedHost(
    resolveControlKeyScope("https://api.commonswarm.com", TEST_OWNER_UUID),
    pinnedHosts[0]!,
  );

  const sourcePolicy = { ...createDefaultHostPolicy(), allow_remote_launch: true };
  const targetPolicy = { ...createDefaultHostPolicy(), allow_remote_launch: true };
  const launchedOnTarget: Array<Record<string, unknown>> = [];
  let packCallCount = 0;
  let applyCallCount = 0;

  const sourceBrokerCtx = {
    commandId: "cmd-pack-1",
    workspaceId: realWorkspaceId,
    ownerUserId: TEST_OWNER_UUID,
    stateDir: sourceStateDir,
    identity: sourceIdentity,
    policy: sourcePolicy,
    engineAdapter: {
      getThreadProjection: async () => ({
        thread: {
          id: "thr-src-1",
          title: "Mobile Handoff Real Broker",
          worktreePath: sourceRepo,
          projectId: "proj-src-1",
          messages: [{ role: "user", text: "continue on Mac Studio", createdAt: "2026-12-06T00:01:00Z" }],
        },
      }),
    } as never,
    shellSnapshot: null,
    nowMs: () => nowMs,
    resolveLaunchPath: (p: string) => p,
    resolveProjectWorkspaceRoot: () => null,
    getAuthorizedPeerHosts: () => [
      {
        deviceId: targetIdentityGen4.deviceId,
        deviceGeneration: targetIdentityGen4.deviceGeneration,
        ownerUserId: TEST_OWNER_UUID,
        workspaceIds: [realWorkspaceId],
        identityPubEd25519: targetIdentityGen4.identityPubEd25519,
        secretBoxPubX25519: targetIdentityGen4.secretBoxPubX25519,
        secretBoxPubSig: targetIdentityGen4.secretBoxPubSig,
      },
    ],
  };

  const targetBrokerCtx = {
    commandId: "cmd-apply-1",
    workspaceId: realWorkspaceId,
    ownerUserId: TEST_OWNER_UUID,
    stateDir: targetStateDir,
    identity: targetIdentityGen4,
    policy: targetPolicy,
    engineAdapter: {
      launchThread: async (req: Record<string, unknown>) => {
        launchedOnTarget.push(req);
        return { threadId: "thr-real-broker-continued" };
      },
    } as never,
    shellSnapshot: null,
    nowMs: () => nowMs,
    resolveLaunchPath: (p: string) => p,
    resolveProjectWorkspaceRoot: (projectId: string) =>
      projectId === "proj-target-1" ? targetRepo : null,
    getAuthorizedPeerHosts: () => [
      {
        deviceId: sourceIdentity.deviceId,
        deviceGeneration: sourceIdentity.deviceGeneration,
        ownerUserId: TEST_OWNER_UUID,
        workspaceIds: [realWorkspaceId],
        identityPubEd25519: sourceIdentity.identityPubEd25519,
        secretBoxPubX25519: sourceIdentity.secretBoxPubX25519,
        secretBoxPubSig: sourceIdentity.secretBoxPubSig,
      },
    ],
  };

  // Wire MobileHost's host shell sessions directly to the REAL broker pack & apply handlers
  const origAcquire = host.agentDms.acquireHostShell.bind(host.agentDms);
  const origRelease = host.agentDms.releaseHostShell.bind(host.agentDms);
  const released: string[] = [];
  host.agentDms.acquireHostShell = ((dev: HostDeviceDescriptor) =>
    ({
      getSnapshot: () => ({
        projects:
          dev.deviceId === TEST_DEV_STUDIO_UUID
            ? [
                {
                  projectId: "proj-target-1",
                  title: "CommonSwarm",
                  workspaceRoot: targetRepo,
                  defaultBranch: "main",
                },
              ]
            : [],
      }),
      getRelayClient: () => ({ getState: () => "connected" }),
      packThreadHandoff: async (p: { handoffId: string; threadId: string; targetDevice: HostDeviceDescriptor }) => {
        packCallCount += 1;
        const ack = await handleBrokerThreadHandoffPack(sourceBrokerCtx, {
          handoff_id: p.handoffId,
          thread_id: p.threadId,
          target_device: {
            device_id: p.targetDevice.deviceId,
            device_generation: p.targetDevice.deviceGeneration,
            identity_pubkey_ed25519: p.targetDevice.identityPubEd25519,
            secret_box_pubkey_x25519: p.targetDevice.secretBoxPubX25519,
            secret_box_pubkey_sig: p.targetDevice.secretBoxPubSig,
          },
        });
        return {
          handoffId: String(ack.handoff_id),
          envelope: ack.envelope as Readonly<Record<string, unknown>>,
          ack,
        };
      },
      applyThreadHandoff: async (p: { envelope: Readonly<Record<string, unknown>>; projectId?: string | null }) => {
        applyCallCount += 1;
        const ack = await handleBrokerThreadHandoffApply(targetBrokerCtx, {
          workspace_id: realWorkspaceId,
          envelope: p.envelope,
          ...(p.projectId ? { project_id: p.projectId } : {}),
        });
        return {
          handoffId: String(ack.handoff_id),
          threadId: String(ack.thread_id),
          worktreePath: typeof ack.worktree_path === "string" ? ack.worktree_path : null,
          branch: typeof ack.branch === "string" ? ack.branch : null,
          tip: typeof ack.tip === "string" ? ack.tip : null,
          ack,
        };
      },
    }) as never) as typeof origAcquire;
  host.agentDms.releaseHostShell = ((id: string) => {
    released.push(id);
  }) as typeof origRelease;

  // Confirm real broker rejects apply without project_id / cwd with project_required
  await assert.rejects(
    () =>
      handleBrokerThreadHandoffApply(targetBrokerCtx, {
        workspace_id: realWorkspaceId,
        envelope: { v: 1 },
      }),
    (err: unknown) => err instanceof ThreadHandoffBrokerError && err.code === "project_required",
  );

  // 1. Newer unpinned generation (5 > pin 4) with SAME identity key -> rejected BEFORE pack (0 pack, 0 apply!)
  directoryDevices = [sourceDesc, makeDeviceDesc(targetIdentityGen4, { deviceGeneration: 5 })];
  const newerGenRes = await host.requestThreadHandoff({
    sourceDeviceId: TEST_DEV_CURRENT_UUID,
    sourceThreadId: "thr-src-1",
    targetDeviceId: TEST_DEV_STUDIO_UUID,
    targetDeviceGeneration: 5,
    targetProjectId: "proj-target-1",
  });
  assert.equal(newerGenRes.ok, false);
  assert.equal(packCallCount, 0, "newer unpinned generation must cause ZERO pack calls");
  assert.equal(applyCallCount, 0, "newer unpinned generation must cause ZERO apply calls");
  assert.deepEqual(
    await host.listTargetHostProjects({
      targetDeviceId: TEST_DEV_STUDIO_UUID,
      targetDeviceGeneration: 5,
    }),
    [],
  );

  // 2. Older unpinned generation (3 < pin 4) with SAME identity key -> rejected BEFORE pack (0 pack, 0 apply!)
  directoryDevices = [sourceDesc, makeDeviceDesc(targetIdentityGen4, { deviceGeneration: 3 })];
  const olderGenRes = await host.requestThreadHandoff({
    sourceDeviceId: TEST_DEV_CURRENT_UUID,
    sourceThreadId: "thr-src-1",
    targetDeviceId: TEST_DEV_STUDIO_UUID,
    targetDeviceGeneration: 3,
    targetProjectId: "proj-target-1",
  });
  assert.equal(olderGenRes.ok, false);
  assert.equal(packCallCount, 0);
  assert.equal(applyCallCount, 0);

  // Restore exact pinned generation 4
  directoryDevices = [sourceDesc, targetDescGen4, unpinnedDesc, otherOwnerDesc];

  // 3. Cross-owner, unpinned, missing project, and unpermitted project -> ALL rejected BEFORE pack!
  assert.equal(
    (
      await host.requestThreadHandoff({
        sourceDeviceId: TEST_DEV_CURRENT_UUID,
        sourceThreadId: "thr-src-1",
        targetDeviceId: TEST_DEV_OTHER_OWNER_UUID,
        targetDeviceGeneration: 2,
        targetProjectId: "proj-target-1",
      })
    ).ok,
    false,
  );
  assert.equal(
    (
      await host.requestThreadHandoff({
        sourceDeviceId: TEST_DEV_CURRENT_UUID,
        sourceThreadId: "thr-src-1",
        targetDeviceId: TEST_DEV_UNPINNED_UUID,
        targetDeviceGeneration: 2,
        targetProjectId: "proj-target-1",
      })
    ).ok,
    false,
  );
  assert.equal(
    (
      await host.requestThreadHandoff({
        sourceDeviceId: TEST_DEV_CURRENT_UUID,
        sourceThreadId: "thr-src-1",
        targetDeviceId: TEST_DEV_STUDIO_UUID,
        targetDeviceGeneration: 4,
        targetProjectId: "",
      })
    ).ok,
    false,
  );
  assert.equal(
    (
      await host.requestThreadHandoff({
        sourceDeviceId: TEST_DEV_CURRENT_UUID,
        sourceThreadId: "thr-src-1",
        targetDeviceId: TEST_DEV_STUDIO_UUID,
        targetDeviceGeneration: 4,
        targetProjectId: "proj-not-permitted",
      })
    ).ok,
    false,
  );
  assert.equal(packCallCount, 0, "unpermitted/missing target project must reject BEFORE pack");
  assert.equal(applyCallCount, 0);

  // 4. Permitted target project listing returns exact target host projects
  const listedProjects = await host.listTargetHostProjects({
    targetDeviceId: TEST_DEV_STUDIO_UUID,
    targetDeviceGeneration: 4,
  });
  assert.equal(listedProjects.length, 1);
  assert.equal(listedProjects[0]?.projectId, "proj-target-1");

  // 5. Exact pinned generation 4 + permitted targetProjectId -> real broker pack & apply SUCCEEDS!
  released.length = 0;
  const stages: string[] = [];
  const signedRes = await host.requestThreadHandoff({
    sourceDeviceId: TEST_DEV_CURRENT_UUID,
    sourceThreadId: "thr-src-1",
    targetDeviceId: TEST_DEV_STUDIO_UUID,
    targetDeviceGeneration: 4,
    targetProjectId: "proj-target-1",
    handoffId: "h-real-broker-1",
    onStage: (s) => stages.push(s),
  });
  assert.equal(signedRes.ok, true, !signedRes.ok ? signedRes.error : "");
  if (signedRes.ok) {
    assert.equal(signedRes.targetThreadId, "thr-real-broker-continued");
    assert.equal(signedRes.targetDeviceGeneration, 4);
    assert.equal(signedRes.branch, "feat/mobile-real-broker");
    assert.ok(signedRes.worktreePath && readFileSync(join(signedRes.worktreePath, "handoff.txt"), "utf8") === "real-broker-handoff\n");
  }
  assert.deepEqual(stages, ["packing", "transferring", "applying"]);
  assert.equal(packCallCount, 1);
  assert.equal(applyCallCount, 1);
  assert.equal(launchedOnTarget.length, 1);
  assert.equal(launchedOnTarget[0]?.projectId, "proj-target-1");
  assert.deepEqual(released.sort(), [TEST_DEV_CURRENT_UUID, TEST_DEV_STUDIO_UUID].sort());
});

test("Slice 5 mounted MobileNavigator end-to-end test: deferred MCP UI hidden, target project selection, pinned handoff, failure recovery, and context switch", async (t) => {
  const workDir = mkdtempSync(join(tmpdir(), "cs-slice5-nav-"));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));

  const shimsDir = join(workDir, "shims");
  mkdirSync(shimsDir, { recursive: true });

  // Minimal DOM-backed shims for RN + React Navigation + Expo packages so REAL MobileNavigator,
  // MessagesScreens, WorkspaceHubAndSettings, MobileAgentThreadView, MobileMcpConnectorsPanel,
  // and MobileThreadHandoff mount and execute interactively inside real headless Chromium!
  writeFileSync(
    join(shimsDir, "react-native.mjs"),
    `import React from "react";
const make = (tag) => React.forwardRef(({ children, testID, onPress, onChangeText, disabled, value, visible, ...rest }, ref) => {
  if (tag === "modal" && visible === false) return null;
  if (tag === "input") {
    return React.createElement("input", {
      ref,
      "data-testid": testID,
      disabled: Boolean(disabled),
      value: value ?? "",
      onChange: (e) => onChangeText?.(e.target.value),
    });
  }
  if (tag === "button") {
    return React.createElement("button", {
      ref,
      type: "button",
      "data-testid": testID,
      disabled: Boolean(disabled),
      onClick: () => { if (!disabled) onPress?.(); },
    }, children);
  }
  return React.createElement("div", { ref, "data-testid": testID }, children);
});
export const View = make("div");
export const Text = make("span");
export const ScrollView = make("div");
export const SafeAreaView = make("div");
export const KeyboardAvoidingView = make("div");
export const Pressable = make("button");
export const TouchableOpacity = make("button");
export const Modal = make("modal");
export const TextInput = make("input");
export const ActivityIndicator = ({ testID }) => React.createElement("div", { "data-testid": testID || "spinner" }, "loading");
export const RefreshControl = () => null;
export const StatusBar = () => null;
export const Switch = () => null;
export const FlatList = ({ data = [], renderItem, ListEmptyComponent }) =>
  React.createElement("div", null, data.length ? data.map((item, index) => renderItem({ item, index })) : (ListEmptyComponent || null));
export const SectionList = ({ sections = [], renderItem }) =>
  React.createElement("div", null, sections.flatMap((s) => (s.data || []).map((item, index) => renderItem({ item, index, section: s }))));
export const Image = () => null;
export const StyleSheet = { create: (s) => s, hairlineWidth: 1, flatten: (s) => s };
export const Platform = { OS: "ios", select: (o) => o.ios ?? o.default };
export const Dimensions = { get: () => ({ width: 390, height: 844 }) };
export const useWindowDimensions = () => ({ width: 390, height: 844 });
export const useColorScheme = () => "dark";
export const Linking = {
  openURL: async (u) => {
    window.__rawLinkingOpens = (window.__rawLinkingOpens || 0) + 1;
    window.__rawLinkingUrls = [...(window.__rawLinkingUrls || []), u];
  },
};
export const Alert = { alert: () => {} };
export const Share = { share: async () => ({}) };
export const Keyboard = { dismiss: () => {}, addListener: () => ({ remove: () => {} }) };
export const Appearance = { getColorScheme: () => "dark", addChangeListener: () => ({ remove: () => {} }) };
export const AppState = { currentState: "active", addEventListener: () => ({ remove: () => {} }) };
export default { View, Text, ScrollView, Pressable, Modal, TextInput, ActivityIndicator, StyleSheet, Platform, Linking, useWindowDimensions, useColorScheme };
`,
  );

  writeFileSync(
    join(shimsDir, "react-navigation-native.mjs"),
    `import React from "react";
export function NavigationContainer({ children }) { return React.createElement("div", { "data-testid": "nav-container" }, children); }
export function createNavigationContainerRef() { return { current: null, isReady: () => false, navigate: () => {} }; }
export function useNavigation() { return { navigate: () => {}, goBack: () => {}, setOptions: () => {} }; }
export const DarkTheme = { dark: true, colors: {} };
export const DefaultTheme = { dark: false, colors: {} };
`,
  );

  writeFileSync(
    join(shimsDir, "react-navigation-stack.mjs"),
    `import React from "react";
export function createNativeStackNavigator() {
  const Screen = () => null;
  const Navigator = ({ children, initialRouteName }) => {
    const screens = React.Children.toArray(children).filter(Boolean);
    const active = screens.find((s) => s.props?.name === initialRouteName) || screens[0];
    if (!active) return null;
    const { component: Comp, children: renderFn, initialParams } = active.props;
    const nav = { navigate: () => {}, goBack: () => {}, setOptions: () => {} };
    const route = { name: active.props.name, params: initialParams || {} };
    if (typeof renderFn === "function") return renderFn({ navigation: nav, route });
    if (Comp) return React.createElement(Comp, { navigation: nav, route });
    return null;
  };
  return { Navigator, Screen };
}
`,
  );

  writeFileSync(
    join(shimsDir, "react-navigation-tabs.mjs"),
    `import React from "react";
export function createBottomTabNavigator() {
  const Screen = () => null;
  const Navigator = ({ children, initialRouteName }) => {
    const screens = React.Children.toArray(children).filter(Boolean);
    const active = screens.find((s) => s.props?.name === initialRouteName) || screens[0];
    if (!active) return null;
    const { component: Comp, children: renderFn } = active.props;
    if (typeof renderFn === "function") return renderFn({ navigation: {}, route: { name: active.props.name } });
    if (Comp) return React.createElement(Comp, {});
    return null;
  };
  return { Navigator, Screen };
}
`,
  );

  writeFileSync(
    join(shimsDir, "noop-ui.mjs"),
    `import React from "react";
export const SafeAreaProvider = ({ children }) => React.createElement("div", null, children);
export const SafeAreaView = ({ children }) => React.createElement("div", null, children);
export const useSafeAreaInsets = () => ({ top: 0, bottom: 0, left: 0, right: 0 });
export const GestureHandlerRootView = ({ children }) => React.createElement("div", null, children);
export const KeyboardProvider = ({ children }) => React.createElement("div", null, children);
export const KeyboardAvoidingView = ({ children }) => React.createElement("div", null, children);
export const SymbolView = () => null;
export const setStringAsync = async () => {};
export const impactAsync = async () => {};
export const notificationAsync = async () => {};
export const selectionAsync = async () => {};
export const ImpactFeedbackStyle = { Light: 0, Medium: 1, Heavy: 2 };
export const NotificationFeedbackType = { Success: 0, Warning: 1, Error: 2 };
export default () => null;
`,
  );

  writeFileSync(
    join(shimsDir, "app-symbol.mjs"),
    `import React from "react";
export function AppSymbol({ name }) { return React.createElement("span", { "data-symbol": name }, ""); }
`,
  );

  const entryPath = join(workDir, "harness-entry.tsx");
  writeFileSync(
    entryPath,
    `import React, { useState } from "react";
import { createRoot } from "react-dom/client";
import { MobileThemeProvider } from ${JSON.stringify(join(SHELL_ROOT, "apps/mobile/src/ui/ThemeContext.tsx"))};
import { MobileHostProvider } from ${JSON.stringify(join(SHELL_ROOT, "apps/mobile/src/screens/MobileHostContext.tsx"))};
import { MobileNavigator } from ${JSON.stringify(join(SHELL_ROOT, "apps/mobile/src/navigation/MobileNavigator.tsx"))};
import { MobileAgentThreadView } from ${JSON.stringify(join(SHELL_ROOT, "apps/mobile/src/MobileAgentThreadView.tsx"))};
import { resolveMobilePalette } from ${JSON.stringify(join(SHELL_ROOT, "apps/mobile/src/lib/mobile-theme.ts"))};
const DARK_THEME = resolveMobilePalette("dark");
import {
  openAuthenticatedMobileMcpSignIn,
  resolveAuthenticatedMobileMcpSignIn,
  type McpConnectorView,
  type McpSignInNoticeView,
  type MobileMcpHostTransaction,
  type MobileMcpScopeIdentity,
} from ${JSON.stringify(join(SHELL_ROOT, "apps/mobile/src/lib/mobile-orchestration-model.ts"))};

const now = 1_765_000_000_000;
const ws1Scope: MobileMcpScopeIdentity = { loginId: "login-1", userId: "user-1", workspaceId: "ws-1", viewGeneration: 1 };
const ws2Scope: MobileMcpScopeIdentity = { loginId: "login-1", userId: "user-1", workspaceId: "ws-2", viewGeneration: 2 };

const linearConnector: McpConnectorView = {
  connectorId: "conn-linear",
  name: "linear",
  label: "Linear",
  transport: "https",
  endpointUrl: "https://mcp.linear.app/mcp",
  issuer: "https://linear.app",
  resource: "https://mcp.linear.app/mcp",
  enabled: true,
  authenticated: false,
  scopes: ["read", "write"],
  tools: [{ toolName: "list_issues", description: "List", schemaRevision: "r1", sensitiveEffect: false, grant: "allowed" }],
};

const validNotice: McpSignInNoticeView = {
  noticeId: "notice-ok",
  connectorId: "conn-linear",
  connectorLabel: "Linear",
  issuer: "https://linear.app",
  resource: "https://mcp.linear.app/mcp",
  scopes: ["read", "write"],
  authorizationUrl: "https://linear.app/oauth/authorize?client_id=cs&state=ok",
  stateExpiresAtMs: now + 60_000,
};

const spoofedNotice: McpSignInNoticeView = {
  noticeId: "notice-ok",
  connectorId: "conn-linear",
  connectorLabel: "Linear",
  issuer: "https://linear.app",
  resource: "https://mcp.linear.app/mcp",
  scopes: ["read"],
  authorizationUrl: "https://evil.example/oauth/phish",
  stateExpiresAtMs: now + 60_000,
};

const staleNotice: McpSignInNoticeView = {
  noticeId: "notice-stale",
  connectorId: "conn-linear",
  connectorLabel: "Linear",
  issuer: "https://linear.app",
  resource: "https://mcp.linear.app/mcp",
  scopes: ["read"],
  authorizationUrl: "https://linear.app/oauth/authorize?client_id=cs&state=stale",
  stateExpiresAtMs: now - 10,
};

const hostTxMap = new Map<string, MobileMcpHostTransaction>([
  ["notice-ok", {
    noticeId: "notice-ok",
    connectorId: "conn-linear",
    loginId: "login-1",
    userId: "user-1",
    workspaceId: "ws-1",
    viewGeneration: 1,
    authorizationUrl: "https://linear.app/oauth/authorize?client_id=cs&state=ok",
    issuer: "https://linear.app",
    stateExpiresAtMs: now + 60_000,
  }],
  ["notice-stale", {
    noticeId: "notice-stale",
    connectorId: "conn-linear",
    loginId: "login-1",
    userId: "user-1",
    workspaceId: "ws-1",
    viewGeneration: 1,
    authorizationUrl: "https://linear.app/oauth/authorize?client_id=cs&state=stale",
    issuer: "https://linear.app",
    stateExpiresAtMs: now - 10,
  }],
]);

const baseDev = {
  deviceGeneration: 2,
  ownerUserId: "user-1",
  identityPubEd25519: "ed-cur",
  secretBoxPubX25519: "x-cur",
  secretBoxPubSig: "sig-cur",
  controlKeyEpoch: 1,
  lastSeenAt: new Date().toISOString(),
};
const currentDev = { ...baseDev, deviceId: "dev-cur", label: "MacBook Pro" };
const peerDev = { ...baseDev, deviceId: "dev-studio", deviceGeneration: 5, label: "Mac Studio", identityPubEd25519: "ed-studio" };
const pinnedHosts = [{ deviceId: "dev-studio", deviceGeneration: 5, identityPubEd25519: "ed-studio", sasFingerprint: "1111-2222", pinnedAt: new Date().toISOString() }];

const conv = {
  conversationId: "conv-agent-1",
  workspaceId: "ws-1",
  kind: "dm",
  title: "Atlas",
  participantIds: ["user-1", "agent-1"],
  participantNames: ["Owner", "Atlas"],
  updatedAt: new Date().toISOString(),
};

const route = {
  kind: "bound_owner_agent",
  showOwnerControls: true,
  agentSeat: { principalId: "agent-1", displayName: "Atlas", ownerUserId: "user-1", status: "online" },
  binding: { bindingId: "b-1", bindingEpoch: 1, inboxThreadId: "thr-1", engineThreadId: "thr-1", deviceId: "dev-cur" },
  device: currentDev,
};

const threadState = {
  mode: "live_owner",
  fallbackReason: null,
  binding: route.binding,
  device: currentDev,
  connected: true,
  hostOnline: true,
  lastSeenAt: new Date().toISOString(),
  clockSkewMs: 0,
  engineSeq: 1,
  activeRunId: null,
  runState: "ready",
  modelSelection: null,
  items: [],
  toolActivities: [],
  diffHunks: [],
  pendingApprovals: [],
  pendingUserInputs: [],
  pendingSecrets: [],
  queuedTurns: [],
  offlineQueue: [],
  subagents: [],
  linkedPrs: [],
  hasMoreOnHost: false,
  lastError: null,
};

const fakeStore = {
  subscribe: () => () => {},
  getSnapshot: () => threadState,
  sendTurn: async () => ({ ok: true }),
  steerTurn: async () => ({ ok: true }),
  interruptTurn: async () => {},
  respondApproval: async () => {},
  respondUserInput: async () => {},
  respondSecretRequest: async () => {},
  cancelQueuedTurn: async () => {},
  editQueuedTurn: async () => {},
  promoteQueuedTurnToSteer: async () => {},
  setPullRequestWatch: async () => {},
};

const fakeHostShellSnapshot = {
  device: currentDev,
  connectionState: "connected",
  capabilities: null,
  activeThreadId: "thr-1",
  threads: [{ threadId: "thr-1", title: "Atlas", pinned: false, settled: false }],
  activeThreadProjection: null,
  projects: [],
};

const fakeHostShellStore = {
  subscribe: () => () => {},
  getSnapshot: () => fakeHostShellSnapshot,
  getSelectionGeneration: () => 1,
  getRelayClient: () => ({ getState: () => "connected" }),
  connect: async () => {},
  selectThread: async () => {},
  toAgentThreadStateView: () => threadState,
  pinThread: async () => {},
  settleThread: async () => {},
  forkThread: async () => ({ threadId: "thr-fork" }),
};

const fakeAgentDmSnapshot = {
  activeConversationId: "conv-agent-1",
  activeSession: {
    route,
    store: fakeStore,
    hostShellStore: fakeHostShellStore,
    pinnedHost: pinnedHosts[0],
    device: currentDev,
    localOfflineQueue: [],
  },
  waitingItems: [],
  statusBeacons: {},
};

(window as any).__openedUrls = [];
(window as any).__handoffCalls = [];
(window as any).__handoffMode = "succeed";
(window as any).__projectsMode = "populated";
let resolveDeferredHandoff: ((v: any) => void) | null = null;

function HarnessApp() {
  const [wsId, setWsId] = useState("ws-1");
  const [screen, setScreen] = useState<"settings" | "agent-thread" | "no-handler">("settings");
  const scope = wsId === "ws-1" ? ws1Scope : ws2Scope;
  const fenceKey = \`\${scope.loginId}:\${scope.workspaceId}:\${scope.viewGeneration}\`;

  (window as any).__setHarness = ({ nextWs, nextScreen, nextHandoffMode, nextProjectsMode }: any) => {
    if (nextHandoffMode) (window as any).__handoffMode = nextHandoffMode;
    if (nextProjectsMode) (window as any).__projectsMode = nextProjectsMode;
    if (nextWs) setWsId(nextWs);
    if (nextScreen) setScreen(nextScreen);
  };
  (window as any).__finishDeferredHandoff = () => {
    resolveDeferredHandoff?.({
      ok: true,
      handoffId: "h-deferred",
      targetDeviceId: "dev-studio",
      targetDeviceGeneration: 5,
      targetThreadId: "thr-studio-late",
    });
    resolveDeferredHandoff = null;
  };

  const onLoadHandoffTargetProjects = async () => {
    if ((window as any).__projectsMode === "empty") return [];
    return [
      {
        projectId: "proj-studio-1",
        title: "CommonSwarm",
        workspaceRoot: "/workspace/commonswarm",
        defaultBranch: "main",
      },
    ];
  };

  const onRequestThreadHandoff = async (opts: any) => {
    (window as any).__handoffCalls.push({ wsId, ...opts });
    if ((window as any).__handoffMode === "fail") {
      return { ok: false, error: "Target rejected handoff" };
    }
    if ((window as any).__handoffMode === "defer") {
      return new Promise((r) => {
        resolveDeferredHandoff = r;
      });
    }
    opts.onStage?.("packing");
    opts.onStage?.("applying");
    return {
      ok: true,
      handoffId: opts.handoffId,
      targetDeviceId: opts.targetDeviceId,
      targetDeviceGeneration: opts.targetDeviceGeneration,
      targetThreadId: "thr-studio-99",
      branch: "feat/mobile-handoff",
    };
  };

  const fakeHost: any = {
    accounts: {
      pinContext: () => ({ workspaceId: wsId, isCurrent: () => true }),
    },
    agentDms: {
      subscribe: () => () => {},
      getSnapshot: () => fakeAgentDmSnapshot,
      openConversation: async () => fakeAgentDmSnapshot.activeSession,
      closeActiveConversation: () => {},
      sendTurn: async () => ({ ok: true }),
      cancelLocalOfflineTurn: () => {},
    },
    controller: {
      getState: () => ({ activeFeed: null }),
      selectFeed: async () => {},
      refreshActiveFeed: async () => {},
      postSignal: async () => {},
      loadConversationSignals: async () => {},
      sendConversationMessage: async () => {},
    },
  };

  if (screen === "no-handler") {
    return (
      <MobileThemeProvider>
        <MobileAgentThreadView
          conversation={conv as any}
          route={route as any}
          store={fakeStore as any}
          hostShellStore={fakeHostShellStore as any}
          contextFenceKey={fenceKey}
          pinnedHost={pinnedHosts[0] as any}
          device={currentDev as any}
          hostDevices={[currentDev, peerDev] as any}
          pinnedHosts={pinnedHosts as any}
          activeOwnerUserId="user-1"
          onLoadHandoffTargetProjects={null}
          onRequestThreadHandoff={null}
          localOfflineQueue={[]}
          asyncSignals={[]}
          palette={DARK_THEME}
          onBack={() => {}}
          onSubmitTurn={async () => ({ ok: true } as any)}
          onCancelLocalOfflineTurn={() => {}}
          onSendAsyncMessage={async () => {}}
          onOpenUrl={async () => {}}
        />
      </MobileThemeProvider>
    );
  }

  return (
    <MobileThemeProvider>
      <MobileHostProvider
        value={{
          host: fakeHost,
          authState: {
            accounts: [{ loginId: "login-1", userId: "user-1", label: "Owner", email: "owner@example.com", provider: "github" } as any],
            activeAccount: { loginId: "login-1", userId: "user-1", label: "Owner", email: "owner@example.com", provider: "github" } as any,
            activeWorkspaceId: wsId,
            viewGeneration: scope.viewGeneration,
          },
          contextFenceKey: fenceKey,
          controllerState: {
            workspaces: [{ workspaceId: "ws-1", name: "Alpha" }, { workspaceId: "ws-2", name: "Beta" }],
            channels: [],
            conversations: [conv],
            signals: [],
            todos: [],
            waitingAsks: [],
            waitingTodos: [],
            files: [],
            brainTopics: [],
            roster: [route.agentSeat],
            members: [],
            unreadCounts: {},
          } as any,
          engineWaitingItems: [],
          beaconsByPrincipal: {},
          hostDevices: [currentDev, peerDev] as any,
          pinnedHosts: pinnedHosts as any,
          knownBrainTopics: [],
          waitingBadgeCount: 0,
          busyAuth: false,
          authError: null,
          clearAuthError: () => {},
          onSignIn: async () => {},
          onSwitchAccount: async () => {},
          onSelectWorkspace: async (id) => setWsId(id),
          onSignOut: async () => {},
          onSignOutAll: async () => {},
          onOpenWorkspaceSwitcher: () => {},
          onOpenExternalUrl: async (u) => { (window as any).__openedUrls.push(u); },
          onLoadHandoffTargetProjects,
          onRequestThreadHandoff,
          onJumpToBrainTopic: () => {},
          onJumpToConversation: () => {},
        }}
      >
        <MobileNavigator key={screen} previewScreen={screen} />
      </MobileHostProvider>
    </MobileThemeProvider>
  );
}

createRoot(document.getElementById("root")!).render(<HarnessApp />);
(window as any).__mounted = true;
`,
  );

  const webNodeModules = join(SHELL_ROOT, "apps/web/node_modules");
  const bundlePath = join(workDir, "harness-bundle.js");
  const exactShims: Readonly<Record<string, string>> = {
    "react-native": join(shimsDir, "react-native.mjs"),
    "@react-navigation/native": join(shimsDir, "react-navigation-native.mjs"),
    "@react-navigation/native-stack": join(shimsDir, "react-navigation-stack.mjs"),
    "@react-navigation/bottom-tabs": join(shimsDir, "react-navigation-tabs.mjs"),
    "react-native-safe-area-context": join(shimsDir, "noop-ui.mjs"),
    "react-native-gesture-handler": join(shimsDir, "noop-ui.mjs"),
    "react-native-keyboard-controller": join(shimsDir, "noop-ui.mjs"),
    "react-native-reanimated": join(shimsDir, "noop-ui.mjs"),
    "react-native-worklets": join(shimsDir, "noop-ui.mjs"),
    "expo-haptics": join(shimsDir, "noop-ui.mjs"),
    "expo-clipboard": join(shimsDir, "noop-ui.mjs"),
    "expo-symbols": join(shimsDir, "noop-ui.mjs"),
  };
  await esbuildBuild({
    entryPoints: [entryPath],
    bundle: true,
    platform: "browser",
    format: "iife",
    outfile: bundlePath,
    nodePaths: [webNodeModules],
    plugins: [
      {
        name: "mobile-dom-shims",
        setup(build) {
          build.onResolve({ filter: /.*/ }, (args) => {
            if (args.path in exactShims) {
              return { path: exactShims[args.path]! };
            }
            if (
              args.path.startsWith("@tabler/icons-react-native") ||
              args.path.startsWith("react-native/") ||
              args.path.startsWith("react-native-gesture-handler/") ||
              args.path.startsWith("react-native-reanimated/")
            ) {
              return { path: join(shimsDir, "noop-ui.mjs") };
            }
            if (args.path.endsWith("/AppSymbol.tsx") || args.path.endsWith("/AppSymbol")) {
              return { path: join(shimsDir, "app-symbol.mjs") };
            }
            if (args.path === "react") {
              return { path: join(webNodeModules, "react/index.js") };
            }
            if (args.path === "react/jsx-runtime") {
              return { path: join(webNodeModules, "react/jsx-runtime.js") };
            }
            if (args.path === "react/jsx-dev-runtime") {
              return { path: join(webNodeModules, "react/jsx-dev-runtime.js") };
            }
            if (args.path === "react-dom/client") {
              return { path: join(webNodeModules, "react-dom/client.js") };
            }
            if (args.path === "react-dom") {
              return { path: join(webNodeModules, "react-dom/index.js") };
            }
            return null;
          });
        },
      },
    ],
  });

  const browser = await chromium.launch({ headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage();
  const pageErrors: string[] = [];
  page.on("pageerror", (e) => pageErrors.push(e.message));
  await page.setContent(`<!doctype html><html><body><div id="root"></div></body></html>`);
  await page.addScriptTag({ path: bundlePath });
  await page.waitForFunction(() => (window as any).__mounted === true);

  // 1. Production SettingsScreen via MobileNavigator hides deferred MCP connectors completely (zero dead UI, zero opens)
  assert.equal(await page.locator('[data-testid="settings-sign-out"]').count(), 1);
  assert.equal(await page.locator('[data-testid="mobile-mcp-connectors-panel"]').count(), 0);
  assert.equal(await page.locator('[data-testid="mobile-mcp-signin-list"]').count(), 0);
  assert.equal(await page.evaluate(() => (window as any).__rawLinkingOpens || 0), 0);

  // 2. No-handler case on MobileAgentThreadView -> ZERO Move button (even in thread picker), ZERO handoff sheet, composer unlocked!
  await page.evaluate(() => (window as any).__setHarness({ nextWs: "ws-1", nextScreen: "no-handler" }));
  await page.locator('[data-testid="thread-switcher-button"]').waitFor({ timeout: 5000 });
  assert.deepEqual(pageErrors, [], `unexpected browser page errors: ${pageErrors.join("; ")}`);
  await page.locator('[data-testid="thread-switcher-button"]').click();
  assert.equal(await page.locator('[data-testid="mobile-thread-open-handoff"]').count(), 0);
  assert.equal(await page.locator('[data-testid="mobile-thread-handoff-sheet"]').count(), 0);
  assert.equal(await page.locator('[data-testid="mobile-thread-handoff-banner-departing"]').count(), 0);
  assert.equal(await page.locator('[data-testid="mobile-mcp-signin-list"]').count(), 0);

  // 3. Normal MobileNavigator -> ConversationScreen -> target host with ZERO permitted projects disables confirm!
  await page.evaluate(() => (window as any).__setHarness({ nextWs: "ws-1", nextScreen: "agent-thread", nextHandoffMode: "succeed", nextProjectsMode: "empty" }));
  await page.locator('[data-testid="thread-switcher-button"]').waitFor({ timeout: 5000 });
  assert.equal(await page.locator('[data-testid="mobile-mcp-signin-list"]').count(), 0);
  await page.locator('[data-testid="thread-switcher-button"]').click();
  await page.locator('[data-testid="mobile-thread-open-handoff"]').click();
  await page.locator('[data-testid="mobile-handoff-projects-empty"]').waitFor({ timeout: 5000 });
  assert.equal(await page.locator('[data-testid="mobile-handoff-confirm"]').isDisabled(), true);
  assert.equal((await page.evaluate(() => (window as any).__handoffCalls)).length, 0);

  // 4. Normal MobileNavigator -> ConversationScreen -> permitted target project selected -> valid pinned handoff succeeds to departed
  await page.evaluate(() => (window as any).__setHarness({ nextWs: "ws-2", nextProjectsMode: "populated" }));
  await page.locator('[data-testid="mobile-thread-handoff-sheet"]').waitFor({ state: "detached" });
  await page.evaluate(() => (window as any).__setHarness({ nextWs: "ws-1", nextScreen: "agent-thread", nextHandoffMode: "succeed", nextProjectsMode: "populated" }));
  await page.locator('[data-testid="thread-switcher-button"]').click();
  await page.locator('[data-testid="mobile-thread-open-handoff"]').click();
  await page.locator('[data-testid="mobile-handoff-project-proj-studio-1"]').waitFor({ timeout: 5000 });
  await page.locator('[data-testid="mobile-handoff-confirm"]').click();
  await page.locator('[data-testid="mobile-thread-handoff-banner-departed"]').waitFor();
  const handoffCalls = await page.evaluate(() => (window as any).__handoffCalls);
  assert.equal(handoffCalls.length, 1);
  assert.equal(handoffCalls[0].targetDeviceId, "dev-studio");
  assert.equal(handoffCalls[0].targetDeviceGeneration, 5);
  assert.equal(handoffCalls[0].targetProjectId, "proj-studio-1");

  // 5. Failed handoff through MobileNavigator recovers to failed banner (never stuck in departing) and dismisses cleanly
  await page.evaluate(() => (window as any).__setHarness({ nextWs: "ws-2" }));
  await page.locator('[data-testid="mobile-thread-handoff-banner-departed"]').waitFor({ state: "detached" });
  await page.evaluate(() => (window as any).__setHarness({ nextWs: "ws-1", nextScreen: "agent-thread", nextHandoffMode: "fail" }));
  await page.locator('[data-testid="thread-switcher-button"]').click();
  await page.locator('[data-testid="mobile-thread-open-handoff"]').click();
  await page.locator('[data-testid="mobile-handoff-project-proj-studio-1"]').waitFor({ timeout: 5000 });
  await page.locator('[data-testid="mobile-handoff-confirm"]').click();
  await page.locator('[data-testid="mobile-thread-handoff-banner-failed"]').waitFor();
  assert.equal(await page.locator('[data-testid="mobile-thread-handoff-banner-departing"]').count(), 0);
  await page.locator('[data-testid="mobile-thread-handoff-dismiss"]').click();
  assert.equal(await page.locator('[data-testid="mobile-thread-handoff-banner-failed"]').count(), 0);

  // 6. Context switch mid-flight during deferred handoff -> resets cleanly and drops stale completion
  await page.evaluate(() => (window as any).__setHarness({ nextHandoffMode: "defer" }));
  await page.locator('[data-testid="thread-switcher-button"]').click();
  await page.locator('[data-testid="mobile-thread-open-handoff"]').click();
  await page.locator('[data-testid="mobile-handoff-project-proj-studio-1"]').waitFor({ timeout: 5000 });
  await page.locator('[data-testid="mobile-handoff-confirm"]').click();
  await page.locator('[data-testid="mobile-thread-handoff-banner-departing"]').waitFor();
  await page.evaluate(() => (window as any).__setHarness({ nextWs: "ws-2" }));
  await page.locator('[data-testid="mobile-thread-handoff-banner-departing"]').waitFor({ state: "detached" });
  await page.evaluate(() => (window as any).__finishDeferredHandoff());
  await page.waitForTimeout(50);
  assert.equal(await page.locator('[data-testid="mobile-thread-handoff-banner-departing"]').count(), 0);
  assert.equal(await page.locator('[data-testid="mobile-thread-handoff-banner-departed"]').count(), 0);
  assert.equal(await page.evaluate(() => (window as any).__rawLinkingOpens || 0), 0);

  assert.deepEqual(pageErrors, [], `unexpected browser page errors: ${pageErrors.join("; ")}`);
});

test("Slice 5 preserves all CommonSwarm Mobile team surfaces, PQC crypto, and zero forbidden reads", () => {
  const kemKeys = ml_kem768.keygen();
  assert.equal(kemKeys.publicKey.byteLength, 1184);
  const dsaKeys = ml_dsa65.keygen();
  assert.equal(dsaKeys.publicKey.byteLength, 1952);

  const navSrc = readFileSync(join(SHELL_ROOT, "apps/mobile/src/navigation/MobileNavigator.tsx"), "utf8");
  for (const surface of [
    "ChannelsTab",
    "MessagesTab",
    "WaitingTab",
    "BrainTab",
    "MoreTab",
    "WorkspaceHub",
    "Files",
    "Roster",
    "Schedules",
    "Usage",
    "Settings",
  ]) {
    assert.ok(navSrc.includes(surface), `MobileNavigator must preserve ${surface}`);
  }

  const slice5Files = [
    "apps/mobile/src/kit/upstream-mobile.ts",
    "apps/mobile/src/lib/mobile-orchestration-model.ts",
    "apps/mobile/src/components/agent/MobileThreadHandoff.tsx",
    "apps/mobile/src/components/agent/MobileMcpConnectorsPanel.tsx",
    "apps/mobile/src/upstream-shims/App.tsx",
    "apps/mobile/src/upstream-shims/features/diffs/nativeReviewDiffTrace.ts",
  ];
  const forbiddenRe = new RegExp(
    [
      "find-generic-password",
      "SecKeychain",
      "login\\.keychain",
      "Login Data",
      "Cookies",
      "expo-file-system",
      "diff-highlight-trace\\.jsonl",
    ].join("|"),
    "i",
  );
  for (const rel of slice5Files) {
    const src = readFileSync(join(SHELL_ROOT, rel), "utf8");
    assert.equal(
      forbiddenRe.test(src),
      false,
      `${rel} must not contain forbidden credential scraping or diagnostic file writes`,
    );
  }
});

test("Slice 5b-1 mirrored Mobile 2.5 modules (pin 1cf91f7c89ce, model search, sheet state, row layout, warm resume network state, threadListEnvironments, appearance/fonts)", async () => {
  // 1. Pin + MIT license lockstep proof
  const pin = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_PIN.json"), "utf8")) as {
    readonly pinnedCommit: string;
    readonly upstreamLicense: string;
    readonly upstreamLicenseBlob: string;
  };
  assert.equal(pin.pinnedCommit, "1cf91f7c89ce7e3f444b3119dfeec6afc9f529b1");
  assert.equal(pin.upstreamLicense, "MIT");
  assert.equal(pin.upstreamLicenseBlob, "55ee675bb1de9e580b69f3dd68684df2a4dffba7");

  const mirrorResult = verifyMirror(SHELL_ROOT);
  assert.deepEqual(mirrorResult.problems, []);
  assert.ok(mirrorResult.mirrored >= 345, `expected >= 345 mirrored files, got ${mirrorResult.mirrored}`);
  const genResult = verifyGeneratedOrchestration(SHELL_ROOT);
  assert.deepEqual(genResult.problems, []);

  // 2. Decomposed-accent model search (#50286) in modelSearch.ts and composerModelMentions.ts
  const catalog = [
    {
      id: "cafe-pro",
      name: "Caf\u00e9 Pro",
      shortName: "Caf\u00e9",
      providerDisplayName: "OpenAI",
      driverKind: "codex",
      isFavorite: false,
    },
    {
      id: "gpt-5",
      name: "GPT-5.4",
      shortName: "GPT-5.4",
      providerDisplayName: "OpenAI",
      driverKind: "codex",
      isFavorite: true,
    },
  ];
  const accentedSearchHits = rankModelPickerSearch(catalog, "cafe\u0301", (m) => ({
    name: m.name,
    shortName: m.shortName,
    providerDisplayName: m.providerDisplayName,
    driverKind: m.driverKind,
    isFavorite: m.isFavorite,
  }));
  assert.equal(accentedSearchHits.length, 1);
  assert.equal(accentedSearchHits[0]?.id, "cafe-pro");

  const mentionHits = rankComposerModelMentions(catalog, "cafe\u0301", (m) => ({
    name: m.name,
    shortName: m.shortName,
    providerDisplayName: m.providerDisplayName,
    driverKind: m.driverKind,
    isFavorite: m.isFavorite,
  }));
  assert.equal(mentionHits.length, 1);
  assert.equal(mentionHits[0]?.id, "cafe-pro");

  // 3. Model picker Show More + immediate selection without Done button (#49312, #49794)
  const makeOption = (overrides: Partial<ModelOption> & { readonly slug: string }): ModelOption => ({
    key: `codex-default:${overrides.slug}`,
    slug: overrides.slug,
    label: overrides.label ?? overrides.slug,
    subtitle: overrides.subtitle ?? "Codex",
    providerKey: "codex-default",
    providerLabel: "Codex",
    providerDriver: "codex",
    isDefault: false,
    isLegacy: false,
    capabilities: null,
    selection: {
      provider: "codex",
      instanceId: "codex-default" as never,
      model: overrides.slug,
    } as never,
    ...overrides,
  });
  const currentOpt = makeOption({ slug: "gpt-5.4", label: "GPT-5.4", isDefault: true });
  const legacyOpt = makeOption({ slug: "gpt-4.1", label: "GPT-4.1 Legacy", isLegacy: true });
  const unavailableOpt = makeOption({ slug: "locked-model", label: "Locked", isUnavailable: true });
  const groups: readonly ProviderGroup[] = [
    {
      providerKey: "codex-default",
      providerLabel: "Codex",
      models: [currentOpt, legacyOpt, unavailableOpt],
    },
  ];
  const favKey = modelFavoriteKey("codex-default" as never, "gpt-5.4");
  assert.equal(favKey, "codex-default:gpt-5.4");
  const folded = visibleCatalogModels({
    models: groups[0]!.models,
    providerLabel: "Codex",
    query: "",
    favoriteKeys: new Set(),
    favoritesOnly: false,
    showLegacy: false,
    isDisplayed: (m) => m.key === currentOpt.key,
  });
  assert.equal(folded.some((m) => m.slug === "gpt-4.1"), false, "legacy models stay folded until Show More");
  const expanded = visibleCatalogModels({
    models: groups[0]!.models,
    providerLabel: "Codex",
    query: "",
    favoriteKeys: new Set(),
    favoritesOnly: false,
    showLegacy: true,
    isDisplayed: (m) => m.key === currentOpt.key,
  });
  assert.equal(expanded.some((m) => m.slug === "gpt-4.1"), true, "Show More reveals legacy models");
  assert.equal(
    modelMatchesCatalogQuery({ model: makeOption({ slug: "cafe", label: "Caf\u00e9" }), providerLabel: "Codex", query: "cafe\u0301" }),
    true,
  );
  // Immediate selection returns pressed option when selectable and not already applied, null otherwise
  assert.equal(
    modelSelectionForPress({ pressed: legacyOpt, pressedIsApplied: false, providerGroups: groups })?.slug,
    "gpt-4.1",
  );
  assert.equal(
    modelSelectionForPress({ pressed: currentOpt, pressedIsApplied: true, providerGroups: groups }),
    null,
  );
  assert.equal(
    modelSelectionForPress({ pressed: unavailableOpt, pressedIsApplied: false, providerGroups: groups }),
    null,
  );

  // 4. Shared thread row layout & detail preferences (#48707)
  assert.ok(SIDEBAR_ROW_ITEMS.some((item) => item.id === "title"));
  assert.ok(SIDEBAR_ROW_ITEMS.some((item) => item.id === "branch"));
  const mobileLayout = resolveSidebarRowLayout(MOBILE_DEFAULT_STORED_LAYOUT);
  assert.ok(mobileLayout.top.length > 0);
  const compactBranch = setSidebarRowTokenForm(DEFAULT_SIDEBAR_ROW_LAYOUT, "branch", "compact");
  const moved = moveSidebarRowToken(compactBranch, "branch", "bottom", 0);
  const kept = setSidebarRowLineKept(moved, "bottom", true);
  const roundTripped = resolveSidebarRowLayout(storedSidebarRowLayout(kept));
  assert.equal(roundTripped.bottom.some((tok) => tok.id === "branch" && tok.form === "compact"), true);
  const resolvedLines = resolveSidebarRowLines({
    lines: {
      top: roundTripped.top,
      middle: roundTripped.middle,
      bottom: roundTripped.bottom,
    },
    titleLine: "top",
    keepLines: roundTripped.keepLines,
    hasContent: (tok) => tok.id === "title" || tok.id === "branch" || tok.id === "time",
  });
  assert.ok(resolvedLines.top && resolvedLines.top.length > 0);
  assert.ok(resolvedLines.bottom && resolvedLines.bottom.some((tok) => tok.id === "branch"));

  // 5. Warm resume shared in-flight network state read (#49725)
  let getCalls = 0;
  let resolveNetworkRead!: (state: { readonly isConnected: boolean; readonly type: "WIFI" }) => void;
  const networkState = createMobileNetworkState({
    getNetworkState: () => {
      getCalls += 1;
      return new Promise((resolvePromise) => {
        resolveNetworkRead = resolvePromise;
      });
    },
    addNetworkStateListener: () => ({ remove: () => {} }),
    addAppStateListener: () => ({ remove: () => {} }),
  });
  const firstRead = networkState.readNetworkState();
  const secondRead = networkState.readNetworkState();
  assert.equal(getCalls, 1, "concurrent warm-resume reads must share one in-flight getNetworkState() call");
  resolveNetworkRead({ isConnected: true, type: "WIFI" });
  const [r1, r2] = await Promise.all([firstRead, secondRead]);
  assert.deepEqual(r1, { isConnected: true, type: "WIFI" });
  assert.deepEqual(r2, r1);

  // 6. Configurable typography / appearance preferences & fontFamilies mirror (#43840)
  const appearance = resolveAppearance({
    baseFontSize: MOBILE_TYPOGRAPHY.body.fontSize + 2,
    terminalFontSize: null,
    codeFontSize: 13,
    codeWordBreak: true,
  });
  assert.equal(appearance.baseFontSize, MOBILE_TYPOGRAPHY.body.fontSize + 2);
  assert.equal(appearance.codeFontSize, 13);
  assert.equal(appearance.isCodeFontSizeCustom, true);
  const fontFamiliesSrc = readFileSync(
    join(SHELL_ROOT, "apps/mobile/upstream/src/lib/fontFamilies.ts"),
    "utf8",
  );
  assert.match(fontFamiliesSrc, /DEFAULT_MOBILE_FONT_ID/);
  assert.match(fontFamiliesSrc, /resolveFontFamilyVariables/);

  // 7. threadListEnvironments + swipe-row-activation export sanity
  assert.equal(typeof createThreadListEnvironmentsAtom, "function");
  const swipe = createSwipeRowActivation();
  swipe.activate(["row-1"]);
  assert.equal(swipe.isActive("row-1"), true);
  swipe.trackTouches(["touch-1"], ["touch-1"]);
  swipe.activate(["row-2"]);
  assert.equal(swipe.isActive("row-1"), true, "deferred while finger is active");
  swipe.trackTouches([], []);
  assert.equal(swipe.isActive("row-2"), true, "applies once finger lifts");
});
