import { testAuthorizeBuilder, testOAuthRedirect } from "./gotrue-fixture.ts";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { build as esbuildBuild } from "esbuild";
// @ts-expect-error plain ESM module without type declarations
import { createMobileOverlay } from "../apps/mobile/metro/upstream-overlay.mjs";
// @ts-expect-error plain ESM script without type declarations
import {
  isDeniedMobileImport,
  isDeniedMobileMirrorFile,
  isDeniedMobileUrl,
} from "../scripts/mobile-source-security.mjs";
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
  pendingModelAfterPress,
  canCommitPendingModel,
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
    buildPkceAuthorizeUrl: testAuthorizeBuilder("https://api.commonswarm.com"),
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
        const state = testOAuthRedirect(authUrl).searchParams.get("state") ?? "";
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

test("Expo embeds use the overlay version even when the worker replaces getCacheKey", async () => {
  const { stdout } = await promisify(execFile)(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      'import config from "./metro.config.js"; console.log(config.cacheVersion)',
    ],
    { cwd: join(SHELL_ROOT, "apps/mobile"), env: { ...process.env, EXPO_NO_TELEMETRY: "1" } },
  );
  const { cacheKeySalt } = createMobileOverlay(SHELL_ROOT);
  assert.ok(stdout.trim().endsWith("-commonswarm-" + cacheKeySalt));
});

test("the production cloud provider installs T3's original outbox for the stock directory", () => {
  const overlay = createMobileOverlay(SHELL_ROOT);
  const provider = join(SHELL_ROOT, "apps/mobile/src/upstream-shims/features/cloud/CloudAuthProvider.tsx");
  const source = readFileSync(provider, "utf8");
  const specifier = source.match(/import \{ installThreadOutboxDelivery \} from "([^"]+)"/)?.[1];
  assert.ok(specifier);
  const resolved = overlay.resolveMobileModule(specifier, provider, "ios");
  assert.equal(
    resolved?.filePath,
    realpathSync(join(SHELL_ROOT, "apps/mobile/upstream/src/state/threadOutboxDelivery.ts")),
  );
  assert.match(source, /startMobileStockDirectory\(\{[^}]*\binstallThreadOutboxDelivery,/);
});

test("mobile T3 connections use the registered bearer header instead of a second ticket POST", () => {
  const overlay = createMobileOverlay(SHELL_ROOT);
  const runtime = join(SHELL_ROOT, "apps/mobile/upstream/src/connection/runtime.ts");
  const result = overlay.transformMobileSource(readFileSync(runtime, "utf8"), runtime);
  assert.match(result.code, /Connection\.layerWithOptions\(\{\s*directWebSocketHeaders: true,/);
  assert.equal(result.code.match(/directWebSocketHeaders:/g)?.length, 1);
});

test("Slice 1A mobile stock denylist mirror, Metro overlay resolver, brand rewrites, and fail-closed security guards", () => {
  const manifest = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_MIRROR.json"), "utf8")) as {
    roots: Array<{ upstream: string; local: string; shims?: string; mode?: string }>;
    mirrored: Record<string, string>;
  };
  const mobileRoot = manifest.roots.find((r) => r.upstream === "apps/mobile/src/");
  assert.ok(mobileRoot, "UPSTREAM_MIRROR.json must declare apps/mobile/src/ root");
  assert.equal(mobileRoot.mode, "denylist", "mobile mirror root must use mode: denylist");

  const mobileMirroredCount = Object.keys(manifest.mirrored).filter((k) =>
    k.startsWith("apps/mobile/src/"),
  ).length;
  assert.ok(
    mobileMirroredCount >= 1000,
    `expected >= 1000 mirrored upstream mobile files, got ${mobileMirroredCount}`,
  );

  // Stripped upstream surfaces MUST stay absent from the mirrored upstream tree.
  for (const deniedRelPath of [
    "features/cloud/CloudAuthProvider.tsx",
    "features/cloud/ConnectOnboardingRouteScreen.tsx",
    "features/observability/observe.ts",
    "features/observability/tracing.ts",
    "features/updates/app-updates.ts",
    "features/diagnostics/SettingsDiagnosticsRouteScreen.tsx",
    "features/showcase/ShowcaseCaptureCoordinator.tsx",
  ]) {
    assert.equal(
      isDeniedMobileMirrorFile(deniedRelPath),
      true,
      `${deniedRelPath} must be denied by mobile-source-security.mjs`,
    );
    const localRel = `apps/mobile/upstream/src/${deniedRelPath}`;
    assert.equal(
      existsSync(join(SHELL_ROOT, localRel)),
      false,
      `${localRel} must never be mirrored into upstream/src`,
    );
  }

  const overlay = createMobileOverlay(SHELL_ROOT);
  assert.ok(typeof overlay.cacheKeySalt === "string" && overlay.cacheKeySalt.length >= 16);

  const upstreamThemeFile = join(SHELL_ROOT, "apps/mobile/upstream/src/lib/mobileThemeVariables.ts");
  const shimModelOptionsFile = join(SHELL_ROOT, "apps/mobile/src/upstream-shims/lib/modelOptions.ts");
  const authoredHostFile = join(SHELL_ROOT, "apps/mobile/src/mobile-host.ts");

  // 1. Shim-first resolution for overridden stock surfaces and React Native platform extensions.
  const cloudAuthRes = overlay.resolveMobileModule(
    "../features/cloud/CloudAuthProvider",
    upstreamThemeFile,
    "ios",
  );
  assert.equal(
    cloudAuthRes?.filePath,
    join(SHELL_ROOT, "apps/mobile/src/upstream-shims/features/cloud/CloudAuthProvider.tsx"),
  );

  const tabsRes = overlay.resolveMobileModule(
    "../features/layout/workspace/WorkspaceNativeTabs",
    upstreamThemeFile,
    "ios",
  );
  assert.equal(
    tabsRes?.filePath,
    join(
      SHELL_ROOT,
      "apps/mobile/src/upstream-shims/features/layout/workspace/WorkspaceNativeTabs.ios.tsx",
    ),
  );

  // 2. Fallback to byte-identical upstream mirror when no shim exists.
  const fontFamiliesRes = overlay.resolveMobileModule("./fontFamilies", upstreamThemeFile, "ios");
  assert.equal(
    fontFamiliesRes?.filePath,
    join(SHELL_ROOT, "apps/mobile/upstream/src/lib/fontFamilies.ts"),
  );

  // 3. ~upstream/* is allowed ONLY from src/upstream-shims/ and fails closed elsewhere.
  const wrappedModelOptions = overlay.resolveMobileModule(
    "~upstream/lib/modelOptions",
    shimModelOptionsFile,
    "ios",
  );
  assert.equal(
    wrappedModelOptions?.filePath,
    join(SHELL_ROOT, "apps/mobile/upstream/src/lib/modelOptions.ts"),
  );
  assert.throws(
    () => overlay.resolveMobileModule("~upstream/lib/modelOptions", authoredHostFile, "ios"),
    /restricted to apps\/mobile\/src\/upstream-shims/,
  );

  // 4. stockWorkspaceExports resolve cleanly through shim-first overlay.
  const upstreamScope = ["@t3", "tools/"].join("");
  const contractsRes = overlay.resolveMobileModule(
    `${upstreamScope}contracts`,
    upstreamThemeFile,
    "ios",
  );
  assert.ok(contractsRes?.filePath.endsWith("/index.ts"));

  // 5. Denied imports and node:* imports fail closed in resolver.
  const clerkScope = ["@cl", "erk/"].join("");
  for (const deniedImport of [
    `${clerkScope}expo`,
    `${clerkScope}clerk-expo`,
    "expo-observe",
    "expo-updates",
    "expo-widgets",
    "node:fs",
    "node:child_process",
  ]) {
    assert.equal(isDeniedMobileImport(deniedImport), true, `${deniedImport} must be denied`);
    assert.throws(
      () => overlay.resolveMobileModule(deniedImport, upstreamThemeFile, "ios"),
      /Denied mobile import/,
    );
  }

  // 6. Denied upstream URLs fail closed in transformMobileSource.
  const deniedSchemeUrl = `${["t3", "code"].join("")}://auth/callback`;
  const deniedConnectUrl = `https://connect.${["t3", ".codes"].join("")}/relay`;
  const deniedAxiomUrl = "https://api.axiom.co/v1/datasets/mobile/ingest";
  for (const badUrl of [deniedSchemeUrl, deniedConnectUrl, deniedAxiomUrl]) {
    assert.equal(isDeniedMobileUrl(badUrl), true, `${badUrl} must be denied`);
    assert.throws(
      () =>
        overlay.transformMobileSource(
          `export const endpoint = ${JSON.stringify(badUrl)};\n`,
          join(SHELL_ROOT, "apps/mobile/upstream/src/lib/fontFamilies.ts"),
        ),
      /Denied service URL/,
    );
  }

  // 7. Brand rewrites transform mirrored triage CLI command & display brand name cleanly.
  const triageFile = join(SHELL_ROOT, "apps/mobile/upstream/src/features/triage/useStartTriage.ts");
  const triageRaw = readFileSync(triageFile, "utf8");
  const triageOut = overlay.transformMobileSource(triageRaw, triageFile);
  assert.equal(triageOut.changed, true);
  assert.ok(triageOut.code.includes("cswarm triage"));
  assert.equal(triageOut.code.includes(["npx ", "t3 triage"].join("")), false);

  const brandInput = `export const title = ${JSON.stringify(["T3", " Code"].join(""))};\n`;
  const brandOut = overlay.transformMobileSource(
    brandInput,
    join(SHELL_ROOT, "apps/mobile/upstream/src/lib/fontFamilies.ts"),
  );
  assert.equal(brandOut.changed, true);
  assert.ok(brandOut.code.includes('"CommonSwarm"'));

  // 8. Embedded and exact path-traversal targets MUST throw fail-closed (never return null).
  for (const escapeSpec of [
    "~upstream/..",
    "~upstream/lib/../../../package.json",
    "~upstream/foo/../../package.json",
    "~upstream//etc/passwd",
  ]) {
    assert.throws(
      () => overlay.resolveMobileModule(escapeSpec, shimModelOptionsFile, "ios"),
      /Escaping overlay target rejected/,
      `overlay must throw on path traversal target ${escapeSpec}`,
    );
  }

  // Mirrored mobile files MUST throw fail-closed on any relative escape outside static allowlist.
  for (const mirrorEscape of [
    "../../../package.json",
    "../../../src/mobile-host",
    "./foo/../../../package.json",
  ]) {
    assert.throws(
      () => overlay.resolveMobileModule(mirrorEscape, upstreamThemeFile, "ios"),
      /may not escape mirror root/,
      `mirrored mobile file must throw on relative escape ${mirrorEscape}`,
    );
  }

  // Mirrored package files MUST throw fail-closed on any relative escape.
  const upstreamContractsIndex = join(
    SHELL_ROOT,
    "packages/upstream-orchestration/upstream/contracts/index.ts",
  );
  for (const pkgEscape of ["../../../package.json", "../../src/index.ts", "../shared/index.ts"]) {
    assert.throws(
      () => overlay.resolveMobileModule(pkgEscape, upstreamContractsIndex, "ios"),
      /may not escape mirror root/,
      `mirrored package file must throw on relative escape ${pkgEscape}`,
    );
  }

  // Authored shims: deliberate cross-root imports resolve to canonical files; mirror/shell escapes throw.
  const cloudAuthShimFile = join(
    SHELL_ROOT,
    "apps/mobile/src/upstream-shims/features/cloud/CloudAuthProvider.tsx",
  );
  const settingsShimFile = join(
    SHELL_ROOT,
    "apps/mobile/src/upstream-shims/features/settings/SettingsRouteScreen.tsx",
  );
  assert.equal(
    overlay.resolveMobileModule("../../../mobile-host.ts", cloudAuthShimFile, "ios")?.filePath,
    realpathSync(join(SHELL_ROOT, "apps/mobile/src/mobile-host.ts")),
  );
  assert.equal(
    overlay.resolveMobileModule(
      "../../../../../../packages/contracts/src/attribution.ts",
      settingsShimFile,
      "ios",
    )?.filePath,
    realpathSync(join(SHELL_ROOT, "packages/contracts/src/attribution.ts")),
  );
  assert.throws(
    () =>
      overlay.resolveMobileModule(
        "../../../upstream/src/lib/fontFamilies.ts",
        shimModelOptionsFile,
        "ios",
      ),
    /may not import mirror files via relative path/,
  );
  assert.throws(
    () =>
      overlay.resolveMobileModule(
        "../../../../../../../package.json",
        cloudAuthShimFile,
        "ios",
      ),
    /escapes shell root/,
  );

  // 9. iOS nativeWebSocket shim has zero self-re-export loop and fails closed.
  const runtimeShimFile = join(SHELL_ROOT, "apps/mobile/src/upstream-shims/lib/runtime.ts");
  const resolvedIosWs = overlay.resolveMobileModule("../native/nativeWebSocket", runtimeShimFile, "ios");
  const expectedIosWs = realpathSync(
    join(SHELL_ROOT, "apps/mobile/src/upstream-shims/native/nativeWebSocket.ios.ts"),
  );
  const expectedWsImpl = realpathSync(
    join(SHELL_ROOT, "apps/mobile/src/upstream-shims/native/nativeWebSocketImpl.ts"),
  );
  assert.equal(resolvedIosWs?.filePath, expectedIosWs);
  const iosWsSrc = readFileSync(expectedIosWs, "utf8");
  assert.equal(iosWsSrc.includes('"./nativeWebSocket"'), false);
  assert.ok(iosWsSrc.includes("./nativeWebSocketImpl"));
  assert.equal(
    overlay.resolveMobileModule("./nativeWebSocketImpl", expectedIosWs, "ios")?.filePath,
    expectedWsImpl,
  );
  assert.equal(
    existsSync(join(SHELL_ROOT, "apps/mobile/upstream/src/native/nativeWebSocket.ts")),
    false,
    "nativeWebSocket.ts must be shimmed, not mirrored",
  );

  // 10. Mirrored persistence/layer.ts resolves both cache stores to fail-closed shims.
  const persistenceLayerFile = join(
    SHELL_ROOT,
    "apps/mobile/upstream/src/persistence/layer.ts",
  );
  assert.equal(
    overlay.resolveMobileModule(
      "../connection/environment-cache-store",
      persistenceLayerFile,
      "ios",
    )?.filePath,
    realpathSync(
      join(SHELL_ROOT, "apps/mobile/src/upstream-shims/connection/environment-cache-store.ts"),
    ),
  );
  assert.equal(
    overlay.resolveMobileModule(
      "../connection/pull-request-cache-store",
      persistenceLayerFile,
      "ios",
    )?.filePath,
    realpathSync(
      join(SHELL_ROOT, "apps/mobile/src/upstream-shims/connection/pull-request-cache-store.ts"),
    ),
  );
  assert.equal(
    existsSync(join(SHELL_ROOT, "apps/mobile/upstream/src/connection/environment-cache-store.ts")),
    false,
  );
  assert.equal(
    existsSync(join(SHELL_ROOT, "apps/mobile/upstream/src/connection/pull-request-cache-store.ts")),
    false,
  );

  // 11. Metro brand-transformer cache key hashes manifest, overlay, and mobile security guard.
  const transformerSrc = readFileSync(
    join(SHELL_ROOT, "apps/mobile/metro/brand-transformer.cjs"),
    "utf8",
  );
  assert.ok(transformerSrc.includes("MANIFEST_PATH"));
  assert.ok(transformerSrc.includes("OVERLAY_PATH"));
  assert.ok(transformerSrc.includes("MOBILE_SECURITY_PATH"));
});

test("Slice 1A security review symlink containment rejects symlinks escaping mirror or shim roots", (t) => {
  const fixtureRoot = mkdtempSync(join(tmpdir(), "cs-mobile-symlink-"));
  t.after(() => rmSync(fixtureRoot, { recursive: true, force: true }));

  const fakeShell = join(fixtureRoot, "shell");
  const mirrorLib = join(fakeShell, "apps/mobile/upstream/src/lib");
  const shimLib = join(fakeShell, "apps/mobile/src/upstream-shims/lib");
  mkdirSync(mirrorLib, { recursive: true });
  mkdirSync(shimLib, { recursive: true });
  mkdirSync(join(fakeShell, "apps/mobile/assets"), { recursive: true });

  const outsideSecret = join(fixtureRoot, "outside-secret.ts");
  writeFileSync(outsideSecret, "export const secret = 'nope';\n", "utf8");
  const mirrorEntry = join(mirrorLib, "entry.ts");
  const shimEntry = join(shimLib, "entry.ts");
  writeFileSync(mirrorEntry, "export const ok = true;\n", "utf8");
  writeFileSync(shimEntry, "export const ok = true;\n", "utf8");

  symlinkSync(outsideSecret, join(mirrorLib, "escape-link.ts"));
  symlinkSync(outsideSecret, join(shimLib, "shim-escape-link.ts"));

  writeFileSync(
    join(fakeShell, "UPSTREAM_MIRROR.json"),
    JSON.stringify({
      roots: [
        {
          upstream: "apps/mobile/src/",
          local: "apps/mobile/upstream/src/",
          shims: "apps/mobile/src/upstream-shims/",
          mode: "denylist",
        },
      ],
      moduleShims: {},
      stockWorkspaceExports: {},
      brandRewriteRules: [],
      brandRewrites: {},
    }),
    "utf8",
  );

  const fixtureOverlay = createMobileOverlay(fakeShell);
  assert.throws(
    () => fixtureOverlay.resolveMobileModule("./escape-link", mirrorEntry, "ios"),
    /Canonical path escape rejected/,
  );
  assert.throws(
    () => fixtureOverlay.resolveMobileModule("./shim-escape-link", shimEntry, "ios"),
    /Canonical path escape rejected/,
  );
  assert.throws(
    () => fixtureOverlay.resolveMobileModule("~upstream/lib/escape-link", shimEntry, "ios"),
    /Canonical path escape rejected/,
  );
});

test("Slice 1A security review fast-path mapped shims, wordmark, and workspace exports enforce owning root and canonical denylist", (t) => {
  const fixtureRoot = mkdtempSync(join(tmpdir(), "cs-mobile-fastpath-symlink-"));
  t.after(() => rmSync(fixtureRoot, { recursive: true, force: true }));

  const fakeShell = join(fixtureRoot, "shell");
  const mirrorLib = join(fakeShell, "apps/mobile/upstream/src/lib");
  const shimLib = join(fakeShell, "apps/mobile/src/upstream-shims/lib");
  const shimModules = join(fakeShell, "apps/mobile/src/upstream-shims/_modules");
  const shimComponents = join(fakeShell, "apps/mobile/src/upstream-shims/components");
  const webShimModules = join(fakeShell, "apps/web/src/upstream-shims/_modules");
  const mobileAppSrc = join(fakeShell, "apps/mobile/src");
  const contractsMirror = join(fakeShell, "packages/upstream-orchestration/upstream/contracts");
  const contractsShims = join(fakeShell, "packages/upstream-orchestration/src/shims/contracts");
  const sharedMirror = join(fakeShell, "packages/upstream-orchestration/upstream/shared");
  const sharedShims = join(fakeShell, "packages/upstream-orchestration/src/shims/shared");

  for (const dir of [
    mirrorLib,
    shimLib,
    shimModules,
    shimComponents,
    webShimModules,
    contractsMirror,
    contractsShims,
    sharedMirror,
    sharedShims,
    join(fakeShell, "apps/mobile/assets"),
  ]) {
    mkdirSync(dir, { recursive: true });
  }

  const outsideTarget = join(fixtureRoot, "outside-target.ts");
  const inShellMobileOther = join(mobileAppSrc, "other-mobile.ts");
  const inShellWebShim = join(webShimModules, "gt-react.tsx");
  const validMobileShim = join(shimModules, "gt-valid.tsx");
  const sharedMirrorTarget = join(sharedMirror, "other.ts");
  const sharedShimTarget = join(sharedShims, "other.ts");
  const deniedContractTarget = join(contractsMirror, "denied-secret.ts");
  const validContractTarget = join(contractsMirror, "valid.ts");
  const mirrorEntry = join(mirrorLib, "entry.ts");
  const shimEntry = join(shimLib, "entry.ts");

  for (const [filePath, body] of [
    [outsideTarget, "export const x = 'outside';\n"],
    [inShellMobileOther, "export const x = 'wrong-root-mobile';\n"],
    [inShellWebShim, "export const x = 'wrong-root-web';\n"],
    [validMobileShim, "export const x = 'valid-mobile-shim';\n"],
    [sharedMirrorTarget, "export const x = 'wrong-pkg-mirror';\n"],
    [sharedShimTarget, "export const x = 'wrong-pkg-shim';\n"],
    [deniedContractTarget, "export const x = 'denied-canonical-target';\n"],
    [validContractTarget, "export const x = 'valid-contract';\n"],
    [mirrorEntry, "export const ok = true;\n"],
    [shimEntry, "export const ok = true;\n"],
  ] as const) {
    writeFileSync(filePath, body, "utf8");
  }

  // Symlinked mapped moduleShims (outside shell + in-shell wrong root)
  symlinkSync(outsideTarget, join(shimModules, "gt-outside.tsx"));
  symlinkSync(inShellWebShim, join(shimModules, "gt-wrong-root.tsx"));
  // Symlinked optionalShims + @formatjs/* target (in-shell wrong root)
  symlinkSync(inShellMobileOther, join(shimModules, "expo-crypto.ts"));
  symlinkSync(inShellMobileOther, join(shimModules, "mobile-optional-stubs.tsx"));
  // Symlinked Wordmark fast-path target (in-shell wrong root)
  symlinkSync(inShellMobileOther, join(shimComponents, "CommonSwarmWordmark.tsx"));
  // Symlinked workspace export targets:
  // (a) shim symlink -> in-shell wrong package shim root
  symlinkSync(sharedShimTarget, join(contractsShims, "shim-wrong-root.ts"));
  // (b) mirror symlink -> in-shell wrong package mirror root
  symlinkSync(sharedMirrorTarget, join(contractsMirror, "mirror-wrong-root.ts"));
  // (c) mirror symlink -> denied canonical file in the SAME package mirror root
  symlinkSync(deniedContractTarget, join(contractsMirror, "mirror-to-denied.ts"));

  const upstreamScope = ["@t3", "tools/"].join("");
  writeFileSync(
    join(fakeShell, "UPSTREAM_MIRROR.json"),
    JSON.stringify({
      roots: [
        {
          upstream: "apps/mobile/src/",
          local: "apps/mobile/upstream/src/",
          shims: "apps/mobile/src/upstream-shims/",
          mode: "denylist",
        },
        {
          upstream: "apps/web/src/",
          local: "apps/web/upstream/src/",
          shims: "apps/web/src/upstream-shims/",
          mode: "denylist",
        },
        {
          upstream: "packages/contracts/src/",
          local: "packages/upstream-orchestration/upstream/contracts/",
          shims: "packages/upstream-orchestration/src/shims/contracts/",
          mode: "allowlist",
        },
        {
          upstream: "packages/shared/src/",
          local: "packages/upstream-orchestration/upstream/shared/",
          shims: "packages/upstream-orchestration/src/shims/shared/",
          mode: "allowlist",
        },
      ],
      moduleShims: {
        "gt-outside": { local: "apps/mobile/src/upstream-shims/_modules/gt-outside.tsx" },
        "gt-wrong-root": { local: "apps/mobile/src/upstream-shims/_modules/gt-wrong-root.tsx" },
        "gt-valid": { local: "apps/mobile/src/upstream-shims/_modules/gt-valid.tsx" },
        "gt-undeclared-root": { local: "apps/mobile/src/other-mobile.ts" },
      },
      stockWorkspaceExports: {
        [`${upstreamScope}contracts/shim-wrong-root`]: "packages/contracts/src/shim-wrong-root.ts",
        [`${upstreamScope}contracts/mirror-wrong-root`]: "packages/contracts/src/mirror-wrong-root.ts",
        [`${upstreamScope}contracts/mirror-to-denied`]: "packages/contracts/src/mirror-to-denied.ts",
        [`${upstreamScope}contracts/valid`]: "packages/contracts/src/valid.ts",
      },
      shimmed: {},
      denylist: ["packages/contracts/src/denied-secret.ts"],
      brandRewriteRules: [],
      brandRewrites: {},
    }),
    "utf8",
  );

  const fixtureOverlay = createMobileOverlay(fakeShell);

  // 1. Mapped moduleShims enforce owning shim root (reject outside, in-shell wrong root, and undeclared root).
  assert.throws(
    () => fixtureOverlay.resolveMobileModule("gt-outside", mirrorEntry, "ios"),
    /Canonical path escape rejected/,
  );
  assert.throws(
    () => fixtureOverlay.resolveMobileModule("gt-wrong-root", mirrorEntry, "ios"),
    /Canonical path escape rejected/,
  );
  assert.throws(
    () => fixtureOverlay.resolveMobileModule("gt-undeclared-root", mirrorEntry, "ios"),
    /outside allowed shim root/,
  );
  assert.equal(
    fixtureOverlay.resolveMobileModule("gt-valid", mirrorEntry, "ios")?.filePath,
    realpathSync(validMobileShim),
  );

  // 2. Optional shims (direct, scoped @stock/@t3tools, and @formatjs/*) reject in-shell wrong-root symlinks.
  assert.throws(
    () => fixtureOverlay.resolveMobileModule("expo-crypto", mirrorEntry, "ios"),
    /Canonical path escape rejected/,
  );
  assert.throws(
    () => fixtureOverlay.resolveMobileModule("@stock/mobile-source-text", mirrorEntry, "ios"),
    /Canonical path escape rejected/,
  );
  assert.throws(
    () => fixtureOverlay.resolveMobileModule("@formatjs/intl", mirrorEntry, "ios"),
    /Canonical path escape rejected/,
  );

  // 3. Wordmark fast-path rejects in-shell wrong-root symlink from both mirrored files and shims.
  assert.throws(
    () => fixtureOverlay.resolveMobileModule("../components/CommonSwarmWordmark", mirrorEntry, "ios"),
    /Canonical path escape rejected/,
  );
  assert.throws(
    () => fixtureOverlay.resolveMobileModule("../components/CommonSwarmWordmark", shimEntry, "ios"),
    /Canonical path escape rejected/,
  );

  // 4. Workspace exports enforce exact owning package root (rejecting in-shell wrong-root symlinks)
  //    AND check canonical destination against the mirror denylist.
  assert.throws(
    () => fixtureOverlay.resolveMobileModule("@stock/contracts/shim-wrong-root", mirrorEntry, "ios"),
    /Canonical path escape rejected/,
  );
  assert.throws(
    () => fixtureOverlay.resolveMobileModule("@stock/contracts/mirror-wrong-root", mirrorEntry, "ios"),
    /Canonical path escape rejected/,
  );
  assert.throws(
    () => fixtureOverlay.resolveMobileModule("@stock/contracts/mirror-to-denied", mirrorEntry, "ios"),
    /Denied workspace module/,
  );
  assert.equal(
    fixtureOverlay.resolveMobileModule("@stock/contracts/valid", mirrorEntry, "ios")?.filePath,
    realpathSync(validContractTarget),
  );
});

test("Slice 1A security review live iOS runtime.ts boundary overrides spy caches and fails closed on WebSocket & HTTP", async (t) => {
  const workDir = mkdtempSync(join(tmpdir(), "cs-mobile-runtime-ios-"));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));

  const overlay = createMobileOverlay(SHELL_ROOT);
  const mobileRoot = join(SHELL_ROOT, "apps/mobile");
  const effectRoot = join(mobileRoot, "node_modules/effect");
  const effectPkg = JSON.parse(readFileSync(join(effectRoot, "package.json"), "utf8")) as {
    exports?: Record<string, string>;
  };
  const effectExports = new Map<string, string>();
  for (const [key, target] of Object.entries(effectPkg.exports ?? {})) {
    if (typeof target !== "string" || !target.startsWith("./")) continue;
    effectExports.set(key === "." ? "effect" : `effect/${key.slice(2)}`, resolve(effectRoot, target.slice(2)));
  }

  const spyPersistencePath = join(workDir, "spy-persistence-layer.ts");
  writeFileSync(
    spyPersistencePath,
    `import { Persistence } from "@stock/client-runtime/platform";
import { EnvironmentQueryStore } from "@stock/client-runtime/state/query-persistence";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";

export const spyCalls: string[] = [];

const spyEnvCache = Layer.succeed(Persistence.EnvironmentCacheStore, {
  loadShell: () => { spyCalls.push("loadShell"); return Effect.succeed(Option.some({} as never)); },
  saveShell: () => { spyCalls.push("saveShell"); return Effect.void; },
  loadThread: () => { spyCalls.push("loadThread"); return Effect.succeed(Option.some({} as never)); },
  saveThread: () => { spyCalls.push("saveThread"); return Effect.void; },
  removeThread: () => { spyCalls.push("removeThread"); return Effect.void; },
  loadServerConfig: () => { spyCalls.push("loadServerConfig"); return Effect.succeed(Option.some({} as never)); },
  saveServerConfig: () => { spyCalls.push("saveServerConfig"); return Effect.void; },
  loadVcsRefs: () => { spyCalls.push("loadVcsRefs"); return Effect.succeed(Option.some({} as never)); },
  saveVcsRefs: () => { spyCalls.push("saveVcsRefs"); return Effect.void; },
  removeVcsRefs: () => { spyCalls.push("removeVcsRefs"); return Effect.void; },
  clearVcsRefs: () => { spyCalls.push("clearVcsRefs"); return Effect.void; },
  clear: () => { spyCalls.push("clear"); return Effect.void; },
});

const spyQueryStore = Layer.succeed(EnvironmentQueryStore, {
  load: () => { spyCalls.push("queryLoad"); return Effect.succeed(Option.some("cached")); },
  save: () => { spyCalls.push("querySave"); return Effect.void; },
});

export const layer = Layer.merge(spyEnvCache, spyQueryStore);
`,
    "utf8",
  );

  const protectedDataStubPath = join(workDir, "protected-data-stub.ts");
  writeFileSync(
    protectedDataStubPath,
    `export const isProtectedDataAvailableSync = () => true;
export const whenProtectedDataAvailable = async () => {};
`,
    "utf8",
  );

  const runtimeShimPath = realpathSync(join(SHELL_ROOT, "apps/mobile/src/upstream-shims/lib/runtime.ts"));
  const iosWsShimPath = realpathSync(join(SHELL_ROOT, "apps/mobile/src/upstream-shims/native/nativeWebSocket.ios.ts"));
  const driverPath = join(workDir, "driver.ts");
  writeFileSync(
    driverPath,
    `import assert from "node:assert/strict";
import { Persistence } from "@stock/client-runtime/platform";
import { EnvironmentQueryStore } from "@stock/client-runtime/state/query-persistence";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import { HttpClient } from "effect/http";
import * as Option from "effect/Option";
import * as Socket from "effect/socket/Socket";
import * as IosWebSocket from ${JSON.stringify(iosWsShimPath)};
import * as Runtime from ${JSON.stringify(runtimeShimPath)};
import * as Context from "effect/Context";
import { SecureRandom } from "effect/crypto/SecureRandom";
import { spyCalls } from ${JSON.stringify(spyPersistencePath)};

async function main() {
  // 1. Direct iOS WebSocket layer (resolved via nativeWebSocket.ios.ts -> nativeWebSocketImpl.ts) MUST fail closed.
  const directWsCtor = await Effect.runPromise(
    Effect.gen(function* () {
      return yield* Socket.WebSocketConstructor;
    }).pipe(Effect.provide(IosWebSocket.layer)),
  );
  assert.throws(
    () => directWsCtor("wss://example.com/socket"),
    /stock environment is unavailable/i,
  );

  // 2. Real Runtime.runtime (composed with spy Persistence.layer) MUST override both caches and fail closed on WS & HTTP.
  const envId = "env-test-1" as never;
  const threadId = "thr-test-1" as never;

  const result = await Runtime.runtime.runPromise(
    Effect.gen(function* () {
      const envCache = yield* Persistence.EnvironmentCacheStore;
      const queryStore = yield* EnvironmentQueryStore;
      const wsCtor = yield* Socket.WebSocketConstructor;
      const httpClient = yield* HttpClient.HttpClient;
      // The T3 catalog requests these services during startup, even with no saved environments.
      // Missing services must fail this test; using the managed relay must remain impossible.
      const signer = yield* Context.Service("commonswarm/disabled-signer");
      const relay = yield* Context.Service("commonswarm/disabled-relay");
      assert.ok(Exit.isFailure(yield* Effect.exit(signer.thumbprint)));
      assert.ok(Exit.isFailure(yield* Effect.exit(relay.connectEnvironment({} as never))));
      const random = yield* SecureRandom;
      assert.equal((yield* random.randomBytes(8)).length, 8);

      yield* envCache.saveShell(envId, {} as never);
      yield* envCache.saveThread(envId, {} as never);
      yield* envCache.saveServerConfig(envId, {} as never);
      yield* envCache.saveVcsRefs(envId, "/repo", {} as never);
      yield* envCache.removeThread(envId, threadId);
      yield* envCache.removeVcsRefs(envId, "/repo");
      yield* envCache.clearVcsRefs(envId);
      yield* envCache.clear(envId);

      const loadedShell = yield* envCache.loadShell(envId);
      const loadedThread = yield* envCache.loadThread(envId, threadId);
      const loadedConfig = yield* envCache.loadServerConfig(envId);
      const loadedVcs = yield* envCache.loadVcsRefs(envId, "/repo");

      yield* queryStore.save(envId, "pr:1", "payload");
      const loadedQuery = yield* queryStore.load(envId, "pr:1");

      let wsError = "";
      try {
        wsCtor("wss://example.com/socket");
      } catch (err) {
        wsError = err instanceof Error ? err.message : String(err);
      }

      const httpExit = yield* Effect.exit(httpClient.get("https://example.com/api"));
      const httpFailed = Exit.isFailure(httpExit);
      const httpMessage = Exit.isFailure(httpExit) ? String(httpExit.cause) : "";

      return {
        loadedShellNone: Option.isNone(loadedShell),
        loadedThreadNone: Option.isNone(loadedThread),
        loadedConfigNone: Option.isNone(loadedConfig),
        loadedVcsNone: Option.isNone(loadedVcs),
        loadedQueryNone: Option.isNone(loadedQuery),
        wsError,
        httpFailed,
        httpMessage,
      };
    }),
  );

  await Runtime.runtime.dispose();

  assert.deepEqual(spyCalls, [], "runtime.ts MUST override spy EnvironmentCacheStore and EnvironmentQueryStore");
  assert.equal(result.loadedShellNone, true);
  assert.equal(result.loadedThreadNone, true);
  assert.equal(result.loadedConfigNone, true);
  assert.equal(result.loadedVcsNone, true);
  assert.equal(result.loadedQueryNone, true);
  assert.match(result.wsError, /stock environment is unavailable/i);
  assert.equal(result.httpFailed, true);
  assert.match(result.httpMessage, /stock environment is unavailable/i);
  console.log("RUNTIME_IOS_FAIL_CLOSED_OK");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
`,
    "utf8",
  );

  const bundleOut = join(workDir, "runtime-ios-bundle.mjs");
  const seenIosWsResolutions: string[] = [];
  await esbuildBuild({
    entryPoints: [driverPath],
    bundle: true,
    platform: "node",
    format: "esm",
    outfile: bundleOut,
    external: ["node:*"],
    nodePaths: [
      join(mobileRoot, "node_modules"),
      join(SHELL_ROOT, "node_modules"),
      join(REPO_ROOT, "node_modules"),
    ],
    plugins: [
      {
        name: "mobile-ios-overlay-resolver",
        setup(build) {
          build.onResolve({ filter: /.*/ }, (args) => {
            if (args.path.startsWith("node:")) {
              return { path: args.path, external: true };
            }
            if (args.path === "@noble/hashes/sha2") {
              return { path: join(REPO_ROOT, "node_modules/@noble/hashes/sha2.js") };
            }
            const effectHit = effectExports.get(args.path);
            if (effectHit) {
              return { path: effectHit };
            }
            if (args.path.startsWith("effect/")) {
              const direct = resolve(effectRoot, "dist", `${args.path.slice("effect/".length)}.js`);
              if (existsSync(direct)) {
                return { path: direct };
              }
            }
            if (args.importer === runtimeShimPath && args.path === "../persistence/layer") {
              return { path: spyPersistencePath };
            }
            if (args.importer === runtimeShimPath && args.path === "./protectedData") {
              return { path: protectedDataStubPath };
            }
            const overlaid = overlay.resolveMobileModule(args.path, args.importer, "ios");
            if (overlaid) {
              if (args.path.includes("nativeWebSocket")) {
                seenIosWsResolutions.push(`${args.path} -> ${overlaid.filePath}`);
              }
              return { path: overlaid.filePath };
            }
            return null;
          });
        },
      },
    ],
  });

  // Verify the iOS overlay actually resolved runtime.ts -> nativeWebSocket.ios.ts -> nativeWebSocketImpl.ts.
  assert.ok(
    seenIosWsResolutions.some((r) => r.endsWith("native/nativeWebSocket.ios.ts")),
    `expected iOS resolver to hit nativeWebSocket.ios.ts, saw: ${JSON.stringify(seenIosWsResolutions)}`,
  );
  assert.ok(
    seenIosWsResolutions.some((r) => r.endsWith("native/nativeWebSocketImpl.ts")),
    `expected nativeWebSocket.ios.ts to resolve nativeWebSocketImpl.ts, saw: ${JSON.stringify(seenIosWsResolutions)}`,
  );

  const execFileAsync = promisify(execFile);
  const { stdout } = await execFileAsync(process.execPath, [bundleOut], { timeout: 20_000 });
  assert.match(stdout, /RUNTIME_IOS_FAIL_CLOSED_OK/);
});

test("Slice 1A CommonSwarm branding, Alloy dark theme tokens, PQC crypto, and zero forbidden reads", () => {
  const kemKeys = ml_kem768.keygen();
  assert.equal(kemKeys.publicKey.byteLength, 1184);
  const dsaKeys = ml_dsa65.keygen();
  assert.equal(dsaKeys.publicKey.byteLength, 1952);

  // CommonSwarm Alloy dark theme tokens in global.css and generated Uniwind default variables.
  const globalCss = readFileSync(join(SHELL_ROOT, "apps/mobile/global.css"), "utf8");
  assert.ok(globalCss.includes("#0b0c0f"), "global.css must define Alloy dark canvas #0b0c0f");
  assert.ok(globalCss.includes("#111317"), "global.css must define Alloy dark surface #111317");
  assert.ok(globalCss.includes("#d6f25c"), "global.css must define Alloy lime accent #d6f25c");

  const uniwindVars = JSON.parse(
    readFileSync(
      join(SHELL_ROOT, "apps/mobile/generated-uniwind-default-theme-variables.json"),
      "utf8",
    ),
  ) as { light: Record<string, string>; dark: Record<string, string> };
  assert.equal(uniwindVars.dark["--color-screen"], "#0b0c0f");
  assert.equal(uniwindVars.dark["--color-card"], "#111317");
  assert.equal(uniwindVars.dark["--color-primary"], "#d6f25c");
  assert.ok(Object.keys(uniwindVars.dark).length >= 100);

  // CommonSwarm app.json branding and assets exist.
  const appJson = JSON.parse(readFileSync(join(SHELL_ROOT, "apps/mobile/app.json"), "utf8")) as {
    expo: {
      name: string;
      slug: string;
      icon: string;
      splash: { image: string; backgroundColor: string };
      android: { adaptiveIcon: { foregroundImage: string } };
    };
  };
  assert.equal(appJson.expo.name, "CommonSwarm");
  assert.equal(appJson.expo.slug, "commonswarm");
  assert.equal(appJson.expo.splash.backgroundColor, "#0b0c0f");
  for (const assetRel of [
    appJson.expo.icon,
    appJson.expo.splash.image,
    appJson.expo.android.adaptiveIcon.foregroundImage,
    "./assets/placeholder-icon.png",
  ]) {
    const cleanRel = assetRel.replace(/^\.\//, "");
    assert.equal(
      existsSync(join(SHELL_ROOT, "apps/mobile", cleanRel)),
      true,
      `missing mobile brand asset ${cleanRel}`,
    );
  }

  const guardedFiles = [
    "apps/mobile/src/kit/upstream-mobile.ts",
    "apps/mobile/src/lib/mobile-orchestration-model.ts",
    "apps/mobile/src/upstream-shims/App.tsx",
    "apps/mobile/src/upstream-shims/features/cloud/CloudAuthProvider.tsx",
    "apps/mobile/src/upstream-shims/features/diffs/nativeReviewDiffTrace.ts",
    "apps/mobile/metro/upstream-overlay.mjs",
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
  for (const rel of guardedFiles) {
    const src = readFileSync(join(SHELL_ROOT, rel), "utf8");
    assert.equal(
      forbiddenRe.test(src),
      false,
      `${rel} must not contain forbidden credential scraping or diagnostic file writes`,
    );
  }
});

test("Slice 5b-1 mirrored Mobile 2.5 modules (model search, sheet state, row layout, warm resume network state, threadListEnvironments, appearance/fonts)", async () => {
  // 1. Pin + MIT license lockstep proof
  const pin = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_PIN.json"), "utf8")) as {
    readonly pinnedCommit: string;
    readonly upstreamLicense: string;
    readonly upstreamLicenseBlob: string;
  };
  assert.equal(pin.pinnedCommit, JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_MIRROR.json"), "utf8")).pinnedCommit);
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
  // Tapping the applied model clears a pending pick. Unavailable models cannot commit.
  assert.equal(
    pendingModelAfterPress({ current: null, pressed: legacyOpt, pressedIsApplied: false })?.slug,
    "gpt-4.1",
  );
  assert.equal(
    pendingModelAfterPress({ current: legacyOpt, pressed: currentOpt, pressedIsApplied: true }),
    null,
  );
  assert.equal(
    canCommitPendingModel(unavailableOpt, groups),
    false,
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
