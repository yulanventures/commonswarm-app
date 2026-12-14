/**
 * Mobile Slice 2 (Full Mobile App Parity) unit, overlay-resolution, Markdown URL safety,
 * Channels/Waiting/Brain/Files/Hosts view-model, and static security invariant tests.
 */
import { testAuthorizeBuilder } from "./gotrue-fixture.ts";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

// @ts-expect-error plain ESM module without type declarations
import { createMobileOverlay } from "../apps/mobile/metro/upstream-overlay.mjs";
// @ts-expect-error plain ESM module without type declarations
import { isDeniedMobileImport, isDeniedMobileUrl } from "../scripts/mobile-source-security.mjs";
import {
  FILE_CONTENT_WARNING,
  type ChannelRecord,
  type ConversationRecord,
  type SignalRecord,
  type WorkspaceFileRecord,
} from "../packages/contracts/src/index.ts";
import type { PinnedHostIdentity } from "../packages/session-client/src/index.ts";
import {
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  ShellAccountManager,
} from "../packages/runtime/src/index.ts";
import {
  acceptTrustResetConfirmation,
  isTrustResetConfirmationCurrent,
  openTrustResetConfirmation,
} from "../apps/mobile/src/lib/trust-reset-confirmation.ts";
import {
  buildMobileFeedLists,
  buildMobileHostDirectoryRows,
  buildMobileWorkspaceFileRows,
  filterMobileSignalsForView,
  formatMobileByteSize,
  formatPairingStateLabel,
  parseSafeMarkdownBlocks,
  parseSafeMarkdownInline,
  resolveMobileTabBadges,
  sanitizeMarkdownExternalUrl,
  type MobileHostDirectoryDeviceSummary,
} from "../apps/mobile/src/index.ts";

const SHELL_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const MOBILE_ROOT = join(SHELL_ROOT, "apps", "mobile");

test("Slice 2 Metro overlay resolves ComposerEditor, SegmentedControl, WorkspaceTabDock, and WorkspaceRootScreen without self-re-export loops", () => {
  const overlay = createMobileOverlay(SHELL_ROOT);
  const stackOrigin = join(MOBILE_ROOT, "upstream", "src", "Stack.tsx");
  const composerOrigin = join(
    MOBILE_ROOT,
    "upstream",
    "src",
    "features",
    "threads",
    "ThreadComposer.tsx",
  );

  // 1. ComposerEditor resolves to distinct impl on both iOS and Android (zero self-re-export loop).
  const iosEditor = overlay.resolveMobileModule("../../native/T3ComposerEditor", composerOrigin, "ios");
  assert.ok(iosEditor, "iOS ComposerEditor shim must resolve");
  assert.ok(iosEditor.filePath.endsWith("src/upstream-shims/native/T3ComposerEditor.ios.tsx"));
  const iosEditorImpl = overlay.resolveMobileModule("./T3ComposerEditorImpl", iosEditor.filePath, "ios");
  assert.ok(iosEditorImpl, "iOS ComposerEditor impl must resolve");
  assert.ok(iosEditorImpl.filePath.endsWith("src/upstream-shims/native/T3ComposerEditorImpl.tsx"));
  assert.notEqual(iosEditorImpl.filePath, iosEditor.filePath);

  const androidEditor = overlay.resolveMobileModule(
    "../../native/T3ComposerEditor",
    composerOrigin,
    "android",
  );
  assert.ok(androidEditor, "Android ComposerEditor shim must resolve");
  assert.ok(androidEditor.filePath.endsWith("src/upstream-shims/native/T3ComposerEditor.native.tsx"));
  const androidEditorImpl = overlay.resolveMobileModule(
    "./T3ComposerEditorImpl",
    androidEditor.filePath,
    "android",
  );
  assert.ok(androidEditorImpl?.filePath.endsWith("src/upstream-shims/native/T3ComposerEditorImpl.tsx"));
  assert.notEqual(androidEditorImpl?.filePath, androidEditor.filePath);

  // 2. SegmentedControl resolves to pure-RN shim -> upstream SegmentedControl.shared.tsx.
  const segShim = overlay.resolveMobileModule(
    "../../components/ui/SegmentedControl",
    composerOrigin,
    "ios",
  );
  assert.ok(segShim?.filePath.endsWith("src/upstream-shims/components/ui/SegmentedControl.tsx"));
  const segShared = overlay.resolveMobileModule(
    "~upstream/components/ui/SegmentedControl.shared",
    segShim!.filePath,
    "ios",
  );
  assert.ok(segShared?.filePath.endsWith("upstream/src/components/ui/SegmentedControl.shared.tsx"));

  // 3. WorkspaceTabDock resolves to Alloy RN shim on iOS (never T3NativeControls mirror).
  const dockShim = overlay.resolveMobileModule(
    "./features/layout/workspace/WorkspaceTabDock",
    stackOrigin,
    "ios",
  );
  assert.ok(
    dockShim?.filePath.endsWith("src/upstream-shims/features/layout/workspace/WorkspaceTabDock.ios.tsx"),
  );

  // 4. WorkspaceRootScreen resolves to Alloy tab-bar shim and its cross-root surface imports stay inside apps/mobile/src.
  const rootShim = overlay.resolveMobileModule(
    "./features/layout/workspace/WorkspaceRootScreen",
    stackOrigin,
    "ios",
  );
  assert.ok(
    rootShim?.filePath.endsWith("src/upstream-shims/features/layout/workspace/WorkspaceRootScreen.tsx"),
  );
  for (const relSurface of [
    "../../../../surfaces/MobileChannelsView.tsx",
    "../../../../surfaces/MobileWaitingView.tsx",
    "../../../../surfaces/MobileBrainFilesView.tsx",
    "../../../../lib/mobile-surfaces-model.ts",
  ]) {
    const target = overlay.resolveMobileModule(relSurface, rootShim!.filePath, "ios");
    assert.ok(target, `WorkspaceRootScreen import ${relSurface} must resolve`);
    assert.ok(
      target.filePath.includes("/apps/mobile/src/"),
      `resolved target ${target.filePath} must stay inside apps/mobile/src/`,
    );
  }
});

test("Slice 2 safe Markdown parser and URL sanitizer allow https:// only and degrade dangerous schemes to plain text", () => {
  assert.equal(sanitizeMarkdownExternalUrl("https://commonswarm.com/app"), "https://commonswarm.com/app");
  assert.equal(sanitizeMarkdownExternalUrl("http://commonswarm.com/app"), null);
  assert.equal(sanitizeMarkdownExternalUrl("javascript:alert(1)"), null);
  assert.equal(sanitizeMarkdownExternalUrl("data:text/html,<script>alert(1)</script>"), null);
  assert.equal(sanitizeMarkdownExternalUrl("file:///etc/passwd"), null);
  assert.equal(sanitizeMarkdownExternalUrl("https://user:secret@commonswarm.com/app"), null);
  assert.equal(sanitizeMarkdownExternalUrl("not a url"), null);

  const md = [
    "# Release Plan",
    "",
    "Run `pnpm test` with **strict** checks and see [Docs](https://commonswarm.com/docs) or [Bad](javascript:alert(1)).",
    "",
    "- First item",
    "2. Second item",
    "",
    "```ts",
    "const ok = true;",
    "```",
  ].join("\n");

  const blocks = parseSafeMarkdownBlocks(md);
  assert.equal(blocks.length, 5);
  assert.deepEqual(blocks[0], { kind: "heading", level: 1, text: "Release Plan" });
  assert.equal(blocks[1]!.kind, "paragraph");
  assert.equal(blocks[2]!.kind, "list_item");
  assert.equal(blocks[3]!.kind, "list_item");
  assert.deepEqual(blocks[4], { kind: "code_block", language: "ts", code: "const ok = true;" });

  const inline = parseSafeMarkdownInline(
    blocks[1]!.kind === "paragraph" ? blocks[1]!.text : "",
  );
  assert.ok(inline.some((t) => t.kind === "code" && t.text === "pnpm test"));
  assert.ok(inline.some((t) => t.kind === "bold" && t.text === "strict"));
  assert.ok(
    inline.some(
      (t) =>
        t.kind === "link" &&
        t.label === "Docs" &&
        t.url === "https://commonswarm.com/docs",
    ),
  );
  // Dangerous link must degrade strictly to plain text, never a link token.
  assert.equal(
    inline.some((t) => t.kind === "link" && t.label === "Bad"),
    false,
  );
  assert.ok(inline.some((t) => t.kind === "text" && t.text === "Bad"));
});

test("Slice 2 Channels, Waiting, Brain/Files, and Host Directory view models preserve sorting, unread badges, and untrusted-file guards", () => {
  const channels: ChannelRecord[] = [
    {
      channelId: "ch-z",
      conversationId: "ch-z",
      name: "ops",
      slug: "ops",
      isGeneral: false,
      isPrivate: false,
      unreadCount: 2,
      starred: false,
      archivedAt: null,
    },
    {
      channelId: "ch-star",
      conversationId: "ch-star",
      name: "mobile",
      slug: "mobile",
      isGeneral: false,
      isPrivate: false,
      unreadCount: 1,
      starred: true,
      archivedAt: null,
    },
    {
      channelId: "ch-gen",
      conversationId: "ch-gen",
      name: "general",
      slug: "general",
      isGeneral: true,
      isPrivate: false,
      unreadCount: 0,
      starred: false,
      archivedAt: null,
    },
    {
      channelId: "ch-arch",
      conversationId: "ch-arch",
      name: "old",
      slug: "old",
      isGeneral: false,
      isPrivate: false,
      unreadCount: 9,
      starred: false,
      archivedAt: "2026-01-01T00:00:00Z",
    },
  ];
  const conversations: ConversationRecord[] = [
    {
      conversationId: "dm-older",
      kind: "dm",
      title: "Alpha",
      peerUserId: "alpha",
      participantNames: ["Alpha"],
      unreadCount: 0,
      lastActivityAt: "2026-12-10T10:00:00Z",
    },
    {
      conversationId: "dm-newer",
      kind: "dm",
      title: "Beta",
      peerUserId: "beta",
      participantNames: ["Beta"],
      unreadCount: 3,
      lastActivityAt: "2026-12-11T10:00:00Z",
    },
    {
      conversationId: "retired",
      kind: "dm",
      title: "Old agent DM",
      peerAgentId: "agent",
      participantNames: ["Former agent"],
      unreadCount: 8,
      lastActivityAt: null,
    },
  ];

  // Unread badges exclude archived channels (2 + 1 + 3 = 6 chat unreads, 4 waiting).
  const badges = resolveMobileTabBadges({
    channels,
    waitingAsksTotal: 2,
    waitingTodosTotal: 2,
    waitingAsks: [],
    waitingTodos: [],
  }, buildMobileFeedLists(channels, conversations, null).directMessages);
  assert.deepEqual(badges, { chatUnread: 6, waitingCount: 4 });

  // Feed lists sort #general -> starred -> alphabetical, omit archived, and sort DMs newest-first.
  const feeds = buildMobileFeedLists(channels, conversations, {
    kind: "channel",
    channelId: "ch-star",
  });
  assert.deepEqual(
    feeds.channels.map((c) => c.title),
    ["#general", "#mobile", "#ops"],
  );
  assert.equal(feeds.channels[1]!.active, true);
  assert.deepEqual(
    feeds.directMessages.map((d) => d.title),
    ["Beta", "Alpha"],
  );

  // Thread filtering keeps top-level & broadcast signals on main feed, and [root, ...replies] inside thread.
  const signals: SignalRecord[] = [
    {
      id: "sig-root",
      workspaceId: "ws-1",
      channelId: "ch-gen",
      conversationId: "ch-gen",
      parentSignalId: null,
      kind: "note",
      body: "Root post",
      author: { kind: "user", id: "u-1", displayName: "Owner" },
      createdAt: "2026-12-11T10:00:00Z",
      replyCount: 2,
      attachmentFileIds: [],
    },
    {
      id: "sig-reply-1",
      workspaceId: "ws-1",
      channelId: "ch-gen",
      conversationId: "ch-gen",
      parentSignalId: "sig-root",
      kind: "note",
      body: "Private thread reply",
      author: { kind: "agent", id: "a-1", displayName: "Builder" },
      createdAt: "2026-12-11T10:01:00Z",
      replyCount: 0,
      attachmentFileIds: [],
    },
    {
      id: "sig-reply-2",
      workspaceId: "ws-1",
      channelId: "ch-gen",
      conversationId: "ch-gen",
      parentSignalId: "sig-root",
      broadcastToChannel: true,
      kind: "note",
      body: "Broadcast reply",
      author: { kind: "agent", id: "a-1", displayName: "Builder" },
      createdAt: "2026-12-11T10:02:00Z",
      replyCount: 0,
      attachmentFileIds: [],
    },
  ];
  const mainFeed = filterMobileSignalsForView(signals, null);
  assert.deepEqual(
    mainFeed.items.map((s) => s.id),
    ["sig-root", "sig-reply-2"],
  );
  const threadFeed = filterMobileSignalsForView(signals, "sig-root");
  assert.equal(threadFeed.root?.id, "sig-root");
  assert.deepEqual(
    threadFeed.items.map((s) => s.id),
    ["sig-root", "sig-reply-1", "sig-reply-2"],
  );

  // Workspace file classification strictly guards active/untrusted formats to OS Share Only.
  const files: WorkspaceFileRecord[] = [
    {
      fileId: "f-img",
      name: "mockup.png",
      contentType: "image/png",
      sizeBytes: 2048,
      sha256: null,
      uploadedBy: "Owner",
      uploadedAt: "2026-12-11T10:00:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "workspace",
      channelId: null,
      channelSlug: null,
    },
    {
      fileId: "f-svg",
      name: "diagram.svg",
      contentType: "image/svg+xml",
      sizeBytes: 512,
      sha256: null,
      uploadedBy: "Owner",
      uploadedAt: "2026-12-11T10:00:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "workspace",
      channelId: null,
      channelSlug: null,
    },
    {
      fileId: "f-html",
      name: "report.html",
      contentType: "text/html",
      sizeBytes: 1_500_000,
      sha256: null,
      uploadedBy: "Owner",
      uploadedAt: "2026-12-11T10:00:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "workspace",
      channelId: null,
      channelSlug: null,
    },
  ];
  const fileRows = buildMobileWorkspaceFileRows(files);
  assert.equal(fileRows[0]!.previewDecision.mode, "inline-raster");
  assert.equal(fileRows[0]!.sizeLabel, "2.0 KB");
  assert.equal(fileRows[1]!.previewDecision.mode, "os-share-sheet");
  assert.equal(fileRows[1]!.canInlinePreview, false);
  assert.equal(fileRows[2]!.previewDecision.mode, "os-share-sheet");
  assert.equal(fileRows[2]!.previewDecision.warning, FILE_CONTENT_WARNING);
  assert.equal(formatMobileByteSize(1_572_864), "1.5 MB");

  // Host directory rows combine PQ stock devices, live connection state (joined through the
  // registry's scoped environment ID), and pinned SAS fingerprints.
  const scopeKey = "login-a:user-a:ws-1:3";
  const devices: MobileHostDirectoryDeviceSummary[] = [
    {
      deviceId: "11111111-1111-4111-8111-111111111111",
      label: "Mac mini",
      deviceGeneration: 2,
      lastSeenAt: "2026-12-11T14:50:00Z",
      pqProtocolFloor: 2,
      pairingState: "ready",
      activeBindings: 3,
      channelWakeOnlyBindings: 1,
    },
  ];
  const pinnedHosts: PinnedHostIdentity[] = [
    {
      deviceId: "11111111-1111-4111-8111-111111111111",
      deviceGeneration: 2,
      identityPubEd25519: "edpub",
      identityFingerprintSha256: "fp",
      identitySasFingerprint: "ab12:cd34:ef56:7890",
      pinnedAt: "2026-12-11T14:00:00Z",
      protocolFloor: 2,
    },
  ];
  const hostRows = buildMobileHostDirectoryRows({
    currentScopeKey: scopeKey,
    directory: { scopeKey, value: devices },
    pinnedHosts: { scopeKey, value: pinnedHosts },
    stockEnvironments: [
      { id: "stock-env-binding-a-1-2", hostId: "11111111-1111-4111-8111-111111111111" },
    ],
    connectedEnvironments: [{ environmentId: "stock-env-binding-a-1-2", connectionState: "connected" }],
  });
  assert.equal(hostRows.length, 1);
  assert.equal(hostRows[0]!.pairingLabel, "PQ E2EE v2 paired");
  assert.equal(hostRows[0]!.liveConnectionState, "connected");
  assert.equal(hostRows[0]!.pinnedSasFingerprint, "ab12:cd34:ef56:7890");
  assert.equal(hostRows[0]!.isPinned, true);
  assert.equal(formatPairingStateLabel("manual_pairing_required"), "Verify SAS");
  assert.equal(formatPairingStateLabel("host_update_required"), "Waiting for computer");
  const previous = buildMobileHostDirectoryRows({
    currentScopeKey: scopeKey,
    directory: { scopeKey, value: [{ ...devices[0]!, pairingState: "host_update_required", olderInstallation: true }] },
    pinnedHosts: { scopeKey, value: [] },
    stockEnvironments: [],
    connectedEnvironments: [],
  });
  assert.equal(previous[0]?.pairingLabel, "Older installation");
  assert.equal(previous[0]?.activeBindings, 3);
});

test("Slice 2 authored files enforce zero node:*, zero Buffer, zero raw fetch/WebSocket egress, zero denied imports/URLs, and zero em/en dashes", () => {
  const slice2Files = [
    "apps/mobile/src/lib/mobile-markdown.ts",
    "apps/mobile/src/lib/mobile-surfaces-model.ts",
    "apps/mobile/src/lib/mobile-inbox.ts",
    "apps/mobile/src/lib/mobile-composer-send.ts",
    "apps/mobile/src/lib/mobile-composer-drafts.ts",
    "apps/mobile/src/lib/trust-reset-confirmation.ts",
    "apps/mobile/src/lib/mobile-stock-directory.ts",
    "apps/mobile/src/surfaces/MobileChannelsView.tsx",
    "apps/mobile/src/surfaces/MobileWorkspaceHome.tsx",
    "apps/mobile/src/surfaces/MobileWaitingView.tsx",
    "apps/mobile/src/surfaces/MobileBrainFilesView.tsx",
    "apps/mobile/src/upstream-shims/_modules/mobile-optional-stubs.tsx",
    "apps/mobile/src/upstream-shims/_modules/react-native-enriched-markdown.tsx",
    "apps/mobile/src/upstream-shims/components/ui/SegmentedControl.tsx",
    "apps/mobile/src/upstream-shims/features/cloud/CloudAuthProvider.tsx",
    "apps/mobile/src/upstream-shims/features/connection/ConnectionsNewRouteScreen.tsx",
    "apps/mobile/src/upstream-shims/features/layout/workspace/WorkspaceRootScreen.tsx",
    "apps/mobile/src/upstream-shims/features/layout/workspace/WorkspaceTabDock.ios.tsx",
    "apps/mobile/src/upstream-shims/features/settings/SettingsAuthRouteScreen.tsx",
    "apps/mobile/src/upstream-shims/features/settings/SettingsEnvironmentsRouteScreen.tsx",
    "apps/mobile/src/upstream-shims/features/settings/SettingsRouteScreen.tsx",
    "apps/mobile/src/upstream-shims/native/T3ComposerEditorImpl.tsx",
    "apps/mobile/src/upstream-shims/native/T3ComposerEditor.ios.tsx",
    "apps/mobile/src/upstream-shims/native/T3ComposerEditor.native.tsx",
  ];

  for (const rel of slice2Files) {
    const abs = join(SHELL_ROOT, rel);
    const src = readFileSync(abs, "utf8");
    assert.equal(
      /[\u2013\u2014]/.test(src),
      false,
      `${rel} must contain zero em dashes or en dashes`,
    );
    assert.equal(
      /from\s+["']node:/.test(src),
      false,
      `${rel} must contain zero node:* imports`,
    );
    assert.equal(
      /\bBuffer\./.test(src),
      false,
      `${rel} must contain zero Node Buffer usage`,
    );
    assert.equal(
      /\bAsyncStorage\b|\blocalStorage\b/.test(src),
      false,
      `${rel} must contain zero AsyncStorage/localStorage usage`,
    );
    assert.equal(
      /\bnew\s+WebSocket\s*\(|\bfetch\s*\(/.test(src),
      false,
      `${rel} must contain zero raw fetch/WebSocket egress`,
    );
    assert.equal(
      isDeniedMobileUrl(src),
      false,
      `${rel} must contain zero denied upstream URLs`,
    );
    const importMatches = src.matchAll(/(?:from|import)\s+["']([^"']+)["']/g);
    for (const match of importMatches) {
      const spec = match[1]!;
      assert.equal(
        isDeniedMobileImport(spec),
        false,
        `${rel} imports denied mobile package: ${spec}`,
      );
    }
  }
});

test("security review R1 (1): trust reset confirmation is bound to its opening login, user, workspace and generation and is discarded on drift, including a same-user re-login", async () => {
  const anonKey = [
    Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
    Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm-test" })).toString("base64url"),
    "sig",
  ].join(".");
  const accounts = new ShellAccountManager({
    config: { apiUrl: "https://api.commonswarm.com", anonKey },
    goTrue: {
      buildPkceAuthorizeUrl: testAuthorizeBuilder("https://api.commonswarm.com"),
      exchangePkceCode: async () => {
        throw new Error("unused");
      },
      verifyUser: async () => {
        throw new Error("unused");
      },
      refreshSession: async () => {
        throw new Error("unused");
      },
      signOutLocal: async () => ({ revoked: true }),
    },
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: ["https://commonswarm.com/app"],
  });
  const userA = randomUUID();
  const userB = randomUUID();
  const tokens = (userId: string, token: string) => ({
    accessToken: token,
    refreshToken: `rt-${token}`,
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: { id: userId, email: `${token}@example.test`, displayName: token },
  });
  const cleared: string[] = [];
  const clearAccount = async (userId: string) => {
    cleared.push(userId);
  };

  assert.equal(openTrustResetConfirmation(null), null, "no account means no confirmation");

  const loginA1 = await accounts.commitSignedInSession(tokens(userA, "a1"));
  accounts.setActiveWorkspace("ws-1");

  // Workspace drift discards the confirmation.
  const beforeWorkspaceSwitch = openTrustResetConfirmation(accounts.pinContext());
  assert.ok(isTrustResetConfirmationCurrent(beforeWorkspaceSwitch));
  accounts.setActiveWorkspace("ws-2");
  assert.equal(isTrustResetConfirmationCurrent(beforeWorkspaceSwitch), false);
  assert.equal(await acceptTrustResetConfirmation(beforeWorkspaceSwitch, clearAccount), "discarded");
  // Returning to the original workspace does not revive it (the view generation moved on).
  accounts.setActiveWorkspace("ws-1");
  assert.equal(isTrustResetConfirmationCurrent(beforeWorkspaceSwitch), false);

  // Same-user re-login discards the confirmation even though the user ID is unchanged.
  const beforeRelogin = openTrustResetConfirmation(accounts.pinContext());
  assert.ok(isTrustResetConfirmationCurrent(beforeRelogin));
  assert.equal(beforeRelogin!.context.loginId, loginA1.loginId);
  const loginA2 = await accounts.commitSignedInSession(tokens(userA, "a2"));
  assert.equal(loginA2.userId, userA);
  assert.notEqual(loginA2.loginId, loginA1.loginId);
  accounts.setActiveWorkspace("ws-1");
  assert.equal(accounts.pinContext()!.userId, beforeRelogin!.context.userId);
  assert.equal(accounts.pinContext()!.workspaceId, beforeRelogin!.context.workspaceId);
  assert.equal(isTrustResetConfirmationCurrent(beforeRelogin), false);
  assert.equal(await acceptTrustResetConfirmation(beforeRelogin, clearAccount), "discarded");

  // Account switch discards the confirmation, and never clears the new account.
  const beforeAccountSwitch = openTrustResetConfirmation(accounts.pinContext());
  await accounts.commitSignedInSession(tokens(userB, "b1"));
  accounts.setActiveWorkspace("ws-1");
  assert.equal(await acceptTrustResetConfirmation(beforeAccountSwitch, clearAccount), "discarded");

  assert.deepEqual(cleared, [], "no drifted confirmation may clear trust state");

  // A confirmation accepted in its own context clears exactly the captured user.
  const current = openTrustResetConfirmation(accounts.pinContext());
  assert.equal(await acceptTrustResetConfirmation(current, clearAccount), "cleared");
  assert.deepEqual(cleared, [userB]);

  // The provider and screen route through the bound confirmation, never a bare user ID.
  const provider = readFileSync(
    join(MOBILE_ROOT, "src/upstream-shims/features/cloud/CloudAuthProvider.tsx"),
    "utf8",
  );
  const screen = readFileSync(
    join(MOBILE_ROOT, "src/upstream-shims/features/settings/SettingsAuthRouteScreen.tsx"),
    "utf8",
  );
  assert.match(provider, /forgetTrustedHosts: \(confirmation: TrustResetConfirmation\)/);
  assert.match(provider, /acceptTrustResetConfirmation\(confirmation,/);
  assert.doesNotMatch(provider, /clearAccount\(pinned\.userId\)/);
  assert.doesNotMatch(screen, /forgetTrustedHosts\(\w*\.?userId\)|forgetTrustedHosts\(expectedUserId\)/);
  assert.match(screen, /isTrustResetConfirmationCurrent\(pendingForget\)/);
});

test("security review R1 (2): host directory joins live transport only by scoped environment ID, unknown environments claim no pairing, and scope mismatch suppresses rows and pins", () => {
  const scopeKey = "login-a:user-a:ws-1:4";
  const macMini = "11111111-1111-4111-8111-111111111111";
  const studio = "22222222-2222-4222-8222-222222222222";
  const devices: MobileHostDirectoryDeviceSummary[] = [
    {
      deviceId: macMini,
      label: "Mac mini",
      deviceGeneration: 2,
      lastSeenAt: null,
      pqProtocolFloor: 2,
      pairingState: "ready",
      activeBindings: 1,
      channelWakeOnlyBindings: 0,
    },
    {
      deviceId: studio,
      label: "Studio",
      deviceGeneration: 1,
      lastSeenAt: null,
      pqProtocolFloor: 2,
      pairingState: "manual_pairing_required",
      activeBindings: 1,
      channelWakeOnlyBindings: 0,
    },
  ];
  const pins: PinnedHostIdentity[] = [
    {
      deviceId: macMini,
      deviceGeneration: 2,
      identityPubEd25519: "edpub",
      identityFingerprintSha256: "fp",
      identitySasFingerprint: "ab12:cd34",
      pinnedAt: "2026-12-11T14:00:00Z",
      protocolFloor: 2,
    },
  ];
  const input = {
    currentScopeKey: scopeKey,
    directory: { scopeKey, value: devices },
    pinnedHosts: { scopeKey, value: pins },
    stockEnvironments: [
      { id: "env-mac-b1-e1-g2", hostId: macMini },
      { id: "env-studio-b2-e1-g1", hostId: studio },
      // Registry row for a device that is not in this scope's directory.
      { id: "env-ghost-b9-e1-g1", hostId: "99999999-9999-4999-8999-999999999999" },
    ],
    connectedEnvironments: [
      { environmentId: "env-mac-b1-e1-g2", connectionState: "connecting" },
      { environmentId: "env-studio-b2-e1-g1", connectionState: "connected" },
      { environmentId: "env-ghost-b9-e1-g1", connectionState: "connected" },
      // Live environment with no registry row at all (for example a label that matches "Mac mini").
      { environmentId: "Mac mini", connectionState: "connected" },
      { environmentId: "env-unknown", connectionState: "connected" },
    ],
  };

  const rows = buildMobileHostDirectoryRows(input);
  assert.deepEqual(
    rows.map((row) => row.deviceId),
    [macMini, studio],
    "only directory devices produce rows; unknown environments add none",
  );
  const mac = rows.find((row) => row.deviceId === macMini)!;
  const st = rows.find((row) => row.deviceId === studio)!;
  // The "Mac mini" environment that matches by label alone does not upgrade the Mac mini row.
  assert.equal(mac.liveConnectionState, "connecting");
  assert.equal(st.liveConnectionState, "connected");
  // Pairing comes from the directory only, never from a live socket.
  assert.equal(st.pairingState, "manual_pairing_required");
  assert.equal(st.pairingLabel, "Verify SAS");
  assert.ok(rows.every((row) => row.pairingLabel !== "PQ E2EE v2 paired" || row.deviceId === macMini));
  assert.equal(mac.isPinned, true);
  assert.equal(mac.pinnedSasFingerprint, "ab12:cd34");

  // No label-based join: same-labelled live environments without a registry row change nothing.
  const labelOnly = buildMobileHostDirectoryRows({
    ...input,
    stockEnvironments: [],
  });
  assert.ok(labelOnly.every((row) => row.liveConnectionState === null));

  // Directory loaded for another scope renders nothing.
  assert.deepEqual(
    buildMobileHostDirectoryRows({ ...input, directory: { scopeKey: "login-b:user-b:ws-1:5", value: devices } }),
    [],
  );
  assert.deepEqual(buildMobileHostDirectoryRows({ ...input, currentScopeKey: null }), []);
  // Pins loaded for another scope (for example before a same-user re-login) show no pin state.
  const stalePins = buildMobileHostDirectoryRows({
    ...input,
    pinnedHosts: { scopeKey: "login-a0:user-a:ws-1:3", value: pins },
  });
  assert.equal(stalePins.length, 2);
  assert.ok(stalePins.every((row) => !row.isPinned && row.pinnedSasFingerprint === null));

  // The settings screen stamps pins with their scope and checks the live scope during render.
  const screen = readFileSync(
    join(MOBILE_ROOT, "src/upstream-shims/features/settings/SettingsEnvironmentsRouteScreen.tsx"),
    "utf8",
  );
  assert.match(screen, /setPinnedHosts\(Object\.freeze\(\{ scopeKey: loadedFor, value: list \}\)\)/);
  assert.match(screen, /mobileStockScopeKey\(host\.accounts\.pinContext\(\)\)/);
  assert.doesNotMatch(screen, /environmentLabel/);
});

function referenceRegexInline(text: string) {
  // The pre-fix regex tokenizer, kept here as a behavioral reference.
  const re = /`([^`\n]+)`|\*\*([^*\n]+)\*\*|\[([^\]\n]+)\]\(([^)\s]+)\)/g;
  const tokens: Array<Record<string, string>> = [];
  let cursor = 0;
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) {
    if (match.index > cursor) tokens.push({ kind: "text", text: text.slice(cursor, match.index) });
    if (match[1] !== undefined) tokens.push({ kind: "code", text: match[1] });
    else if (match[2] !== undefined) tokens.push({ kind: "bold", text: match[2] });
    else if (match[3] !== undefined && match[4] !== undefined) {
      const url = sanitizeMarkdownExternalUrl(match[4]);
      tokens.push(url ? { kind: "link", label: match[3], url } : { kind: "text", text: match[3] });
    }
    cursor = match.index + match[0].length;
  }
  if (cursor < text.length) tokens.push({ kind: "text", text: text.slice(cursor) });
  return tokens;
}

function mergeAdjacentText(tokens: ReadonlyArray<Record<string, string>>) {
  const out: Array<Record<string, string>> = [];
  for (const token of tokens) {
    const last = out[out.length - 1];
    if (token.kind === "text" && last?.kind === "text") last.text += token.text;
    else out.push({ ...token });
  }
  return out;
}

test("security review R1 (3): inline Markdown scanning stays linear on adversarial unclosed labels and matches the prior tokenizer", () => {
  const adversarial = [
    "[".repeat(64_000),
    "[a".repeat(32_000),
    "[a](".repeat(16_000),
    "[a](b ".repeat(10_000),
    "[a]".repeat(21_000),
    "`".repeat(64_000),
    "*".repeat(64_000),
    "**a".repeat(21_000),
  ];
  for (const input of adversarial) {
    const started = performance.now();
    const tokens = parseSafeMarkdownInline(input);
    const elapsedMs = performance.now() - started;
    assert.ok(elapsedMs < 250, `inline parse of ${JSON.stringify(input.slice(0, 6))}... took ${elapsedMs.toFixed(1)}ms`);
    assert.equal(
      tokens.map((t) => ("text" in t ? t.text : t.label)).join("").length <= input.length,
      true,
    );
  }

  // Doubling the input must not quadruple the work: compare 16k and 64k unclosed labels.
  const time = (n: number) => {
    const input = "[".repeat(n);
    let best = Number.POSITIVE_INFINITY;
    for (let run = 0; run < 5; run += 1) {
      const started = performance.now();
      parseSafeMarkdownInline(input);
      best = Math.min(best, performance.now() - started);
    }
    return best;
  };
  const small = Math.max(time(16_000), 0.05);
  const large = time(64_000);
  assert.ok(large / small < 12, `4x input grew time ${(large / small).toFixed(1)}x (quadratic would be ~16x)`);

  // An unclosed run is plain text, unchanged.
  assert.deepEqual(parseSafeMarkdownInline("[[[[x"), [{ kind: "text", text: "[[[[x" }]);

  // Fuzz against the prior regex tokenizer: same tokens on ordinary and malformed input.
  let seed = 0x5eed;
  const rand = () => {
    seed = (seed * 1_103_515_245 + 12_345) & 0x7fffffff;
    return seed / 0x7fffffff;
  };
  const alphabet = ["[", "]", "(", ")", "`", "*", " ", "\n", "a", "b", "https://x.y/z", "javascript:1"];
  for (let iter = 0; iter < 3_000; iter += 1) {
    const len = Math.floor(rand() * 24);
    let input = "";
    for (let i = 0; i < len; i += 1) input += alphabet[Math.floor(rand() * alphabet.length)]!;
    assert.deepEqual(
      mergeAdjacentText(parseSafeMarkdownInline(input) as ReadonlyArray<Record<string, string>>),
      mergeAdjacentText(referenceRegexInline(input)),
      `tokenizer mismatch for ${JSON.stringify(input)}`,
    );
  }
});
