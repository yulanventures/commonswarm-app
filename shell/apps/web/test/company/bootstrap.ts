import { flushSync } from "react-dom";
import { SEED_STATE, SEED_DM_SIGNALS } from "../../src/capture/seed.ts";
import { ComposerDraftStore, type WorkspaceControllerState } from "../../../../packages/runtime/src/index.ts";
import type { ActiveFeedTarget, PinnedAccountContext, SignalAttachmentRecord } from "../../../../packages/contracts/src/index.ts";
import type { HostDeviceDescriptor } from "../../../../packages/session-client/src/types.ts";

let state: WorkspaceControllerState = {
  ...SEED_STATE,
  members: SEED_STATE.members.map((member) => member.userId === "u-priya"
    ? { ...member, displayName: "Workspace member" }
    : member),
  conversations: SEED_STATE.conversations.map((conversation) => conversation.kind === "group_dm"
    ? { ...conversation, title: "Operations group" }
    : conversation),
};
const listeners = new Set<() => void>();
const accountListeners = new Set<() => void>();
let viewGeneration = 1;
let directoryFixture: {
  readonly devices: readonly Record<string, unknown>[];
  readonly bindings: readonly Record<string, unknown>[];
  readonly pairedDeviceIds: ReadonlySet<string>;
  readonly pendingDeviceIds?: ReadonlySet<string>;
} | null = null;
let directoryReadGate: Promise<void> | null = null;
let releaseDirectoryReadGate: (() => void) | null = null;
const relayPairingChecks: string[] = [];
const relaySocketAttempts: string[] = [];

function holdFixtureDirectoryReads() {
  if (!directoryReadGate) {
    directoryReadGate = new Promise<void>((resolve) => {
      releaseDirectoryReadGate = resolve;
    });
  }
}

function releaseFixtureDirectoryReads() {
  const release = releaseDirectoryReadGate;
  directoryReadGate = null;
  releaseDirectoryReadGate = null;
  release?.();
}

function switchFixtureAccountSameWorkspace(options?: { readonly holdDirectory?: boolean }) {
  if (options?.holdDirectory) holdFixtureDirectoryReads();
  viewGeneration += 1;
  relayPairingChecks.length = 0;
  relaySocketAttempts.length = 0;
  const secondOwnerId = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
  const secondLoginId = "login-account-b";
  const sharedWorkspaceId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const linuxHostId = "33333333-3333-4333-8333-333333333333";
  const builderId = "c1111111-1111-4111-8111-111111111111";
  const nowIso = new Date().toISOString();

  directoryFixture = {
    pairedDeviceIds: new Set(),
    devices: [
      {
        device_id: linuxHostId,
        owner_user_id: secondOwnerId,
        label: "Linux Box",
        device_generation: 1,
        identity_pubkey_ed25519: "ed25519-linux",
        secret_box_pubkey_x25519: "x25519-linux",
        secret_box_pubkey_sig: "sig-linux",
        control_key_epoch: 1,
        last_seen_at: nowIso,
        created_at: "2026-12-03T00:00:00Z",
        revoked_at: null,
      },
    ],
    bindings: [
      {
        binding_id: "d4444444-4444-4444-8444-444444444444",
        binding_epoch: 1,
        principal_id: builderId,
        primary_workspace_id: sharedWorkspaceId,
        owner_user_id: secondOwnerId,
        device_id: linuxHostId,
        device_generation: 1,
        engine_thread_id: "thr-linux-builder",
        inbound_policy: "owner_only",
        revoked_at: null,
      },
    ],
  };

  flushSync(() => {
    patch({
      activeAccount: state.activeAccount
        ? { ...state.activeAccount, loginId: secondLoginId, userId: secondOwnerId, label: "Account B" }
        : null,
      activeWorkspaceId: sharedWorkspaceId,
    });
    for (const notify of accountListeners) notify();
  });
}

function bumpFixtureViewGeneration(options?: { readonly holdDirectory?: boolean }) {
  if (options?.holdDirectory) holdFixtureDirectoryReads();
  viewGeneration += 1;
  flushSync(() => {
    for (const notify of accountListeners) notify();
  });
}

function patch(next: Partial<WorkspaceControllerState>) {
  state = { ...state, ...next };
  for (const notify of listeners) notify();
}

function setFixtureLoading(loading: boolean) {
  flushSync(() =>
    patch({
      loading,
      listsLoaded: !loading,
    }),
  );
}

function setFixtureHostDirectory(mode: boolean | "unpaired-only" | "mixed" | "connecting") {
  viewGeneration += 1;
  relayPairingChecks.length = 0;
  relaySocketAttempts.length = 0;
  if (!mode) {
    directoryFixture = null;
    flushSync(() =>
      patch({
        ...SEED_STATE,
        members: SEED_STATE.members.map((member) => member.userId === "u-priya"
          ? { ...member, displayName: "Workspace member" }
          : member),
        conversations: SEED_STATE.conversations.map((conversation) => conversation.kind === "group_dm"
          ? { ...conversation, title: "Operations group" }
          : conversation),
      }),
    );
    for (const notify of accountListeners) notify();
    return;
  }

  const ownerUserId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const workspaceId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const macMiniId = "11111111-1111-4111-8111-111111111111";
  const macBookId = "22222222-2222-4222-8222-222222222222";
  const builderId = "c1111111-1111-4111-8111-111111111111";
  const opsId = "c2222222-2222-4222-8222-222222222222";
  const scoutId = "c3333333-3333-4333-8333-333333333333";
  const reviewerId = "c4444444-4444-4444-8444-444444444444";
  const scribeId = "c5555555-5555-4555-8555-555555555555";
  const nowIso = new Date().toISOString();

  directoryFixture = {
    pairedDeviceIds: mode === "unpaired-only" ? new Set() : new Set([macMiniId]),
    ...(mode === "connecting" ? { pendingDeviceIds: new Set([macBookId]) } : {}),
    devices: [
      {
        device_id: macMiniId,
        owner_user_id: ownerUserId,
        label: "Mac mini",
        device_generation: 1,
        identity_pubkey_ed25519: "ed25519-mac-mini",
        secret_box_pubkey_x25519: "x25519-mac-mini",
        secret_box_pubkey_sig: "sig-mac-mini",
        control_key_epoch: 1,
        last_seen_at: nowIso,
        created_at: "2026-12-01T00:00:00Z",
        revoked_at: null,
      },
      {
        device_id: macBookId,
        owner_user_id: ownerUserId,
        label: "MacBook Pro",
        device_generation: 1,
        identity_pubkey_ed25519: "ed25519-macbook",
        secret_box_pubkey_x25519: "x25519-macbook",
        secret_box_pubkey_sig: "sig-macbook",
        control_key_epoch: 1,
        last_seen_at: nowIso,
        created_at: "2026-12-02T00:00:00Z",
        revoked_at: null,
      },
    ],
    bindings: [
      {
        binding_id: "d1111111-1111-4111-8111-111111111111",
        binding_epoch: 1,
        principal_id: builderId,
        primary_workspace_id: workspaceId,
        owner_user_id: ownerUserId,
        device_id: macMiniId,
        device_generation: 1,
        engine_thread_id: "thr-mac-mini-builder",
        inbound_policy: "all",
        revoked_at: null,
      },
      {
        binding_id: "d2222222-2222-4222-8222-222222222222",
        binding_epoch: 1,
        principal_id: opsId,
        primary_workspace_id: workspaceId,
        owner_user_id: ownerUserId,
        device_id: macMiniId,
        device_generation: 1,
        engine_thread_id: "thr-mac-mini-ops",
        inbound_policy: "all",
        revoked_at: null,
      },
      {
        binding_id: "d3333333-3333-4333-8333-333333333333",
        binding_epoch: 1,
        principal_id: scoutId,
        primary_workspace_id: workspaceId,
        owner_user_id: ownerUserId,
        device_id: macBookId,
        device_generation: 1,
        engine_thread_id: "thr-macbook-scout",
        inbound_policy: "owner_only",
        revoked_at: null,
      },
    ],
  };

  flushSync(() =>
    patch({
      activeAccount: state.activeAccount ? { ...state.activeAccount, userId: ownerUserId } : null,
      activeWorkspaceId: workspaceId,
      workspaces: state.workspaces.map((ws, idx) => (idx === 0 ? { ...ws, workspaceId } : ws)),
      roster: [
        { principalId: builderId, name: "Builder", ownerUserId, transport: "local", turnOnly: false, model: "claude" },
        { principalId: opsId, name: "Ops", ownerUserId, transport: "local", turnOnly: false, model: "codex" },
        { principalId: scoutId, name: "Scout", ownerUserId, transport: "local", turnOnly: false, model: "claude" },
        { principalId: reviewerId, name: "Reviewer", ownerUserId, transport: "hosted_mcp", turnOnly: false, model: "claude" },
        { principalId: scribeId, name: "Scribe", ownerUserId, transport: "local", turnOnly: false, model: null },
      ],
      conversations: [
        {
          conversationId: "conv-builder-unread",
          kind: "dm",
          title: "Builder",
          peerAgentId: builderId,
          peerUserId: null,
          soleActiveAgentId: null,
          participantNames: ["Builder"],
          unreadCount: 2,
          lastActivityAt: nowIso,
        },
        ...SEED_STATE.conversations
          .filter((conversation) => !conversation.peerAgentId)
          .map((conversation) => (conversation.kind === "group_dm"
            ? { ...conversation, title: "Operations group" }
            : conversation)),
      ],
      overview: null,
    }),
  );
  for (const notify of accountListeners) notify();
}

export function setChannelMessage(body: string, scope: "current" | "foreign", privateChannel = false) {
  const seed = SEED_STATE.signals[0]!;
  flushSync(() => patch({
    signals: [{
      ...seed,
      id: "channel-witness",
      body,
      workspaceId: scope === "current" ? state.activeWorkspaceId! : "other-workspace",
      channelId: privateChannel ? "ch-hiring" : "ch-launch",
      mentions: [
        { kind: "agent", id: "a-builder", source: "author" },
        { kind: "agent", id: "a-reviewer", source: "author" },
        { kind: "user", id: "foreign-person", source: "author" },
      ],
    }],
  }));
}

/** Every row menu action that reached the controller, in order. */
const menuCalls: Array<readonly [string, ...unknown[]]> = [];
const launches: string[] = [];
const attachmentReads: Array<{ fileId: string; purpose?: string; forceFresh?: boolean }> = [];
const imageBytes = Uint8Array.from(atob("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j6u8AAAAASUVORK5CYII="), (character) => character.charCodeAt(0));
function showAttachments() {
  setChannelMessage("Attachment fixture", "current");
  const seed = state.signals[0]!;
  flushSync(() => patch({ signals: [{
    ...seed,
    attachments: [
      { fileId: "fixture-png", versionN: 1, name: "pixel.png", contentType: "image/png", sizeBytes: imageBytes.length },
      { fileId: "fixture-svg", versionN: 1, name: "source.svg", contentType: "image/svg+xml", sizeBytes: 96 },
    ],
  }] }));
}
Object.assign(window, {
  setChannelMessage,
  setFixtureHostDirectory,
  switchFixtureAccountSameWorkspace,
  bumpFixtureViewGeneration,
  releaseFixtureDirectoryReads,
  setFixtureLoading,
  showAttachments,
  attachmentReads,
  fixtureLaunches: launches,
  fixtureMenuCalls: menuCalls,
  relayPairingChecks,
  relaySocketAttempts,
  installExternalBridge: () => {
    Object.assign(window, { commonswarmDesktop: { openExternal: (url: string) => launches.push(url) } });
  },
});

export const resolveWebOAuthCallbackUrl = () => location.href;

export async function bootstrapWebShell() {
  return {
    status: "ready",
    runtime: {
      config: { apiUrl: "https://company.test", anonKey: "fixture-anon", mcpOrigin: "https://mcp.company.test" },
      accounts: {
        switchAccount: async () => {},
        getValidAccessToken: async () => "fixture-access-token",
        getViewGeneration: () => viewGeneration,
        onChange: (notify: () => void) => {
          accountListeners.add(notify);
          return () => accountListeners.delete(notify);
        },
        pinContext: (): PinnedAccountContext | null => {
          const account = state.activeAccount;
          const workspaceId = state.activeWorkspaceId;
          if (!account || !workspaceId) return null;
          const pinnedGen = viewGeneration;
          return {
            loginId: account.loginId,
            userId: account.userId,
            workspaceId,
            viewGeneration: pinnedGen,
            isCurrent: (expected?: string | null) =>
              viewGeneration === pinnedGen &&
              state.activeAccount?.loginId === account.loginId &&
              (expected == null || state.activeWorkspaceId === expected),
          };
        },
      },
      connection: {
        read: async (_pinned: PinnedAccountContext, request: { readonly resource: string }) => {
          if (directoryReadGate) await directoryReadGate;
          if (request.resource === "my_owner_control_keys") {
            return { keys: [] };
          }
          if (!directoryFixture) {
            return request.resource === "my_host_devices" ? { devices: [] } : { bindings: [] };
          }
          if (request.resource === "my_host_devices") return { devices: directoryFixture.devices };
          if (request.resource === "my_agent_thread_bindings") return { bindings: directoryFixture.bindings };
          return {};
        },
      },
      stockRelayPairing: async (host: HostDeviceDescriptor, pinned: PinnedAccountContext) => {
        relayPairingChecks.push(host.deviceId);
        if (directoryFixture?.pendingDeviceIds?.has(host.deviceId)) {
          return { kind: "pending" as const };
        }
        if (!directoryFixture?.pairedDeviceIds.has(host.deviceId)) return null;
        return {
          workspaceId: pinned.workspaceId!,
          deviceKeyId: host.deviceId,
          expectedHostFingerprintSha384: "fixture-fp",
          pinnedHostPublicKey: {
            suite: "ed25519+ml-dsa-65" as const,
            classicalPublicKey: new Uint8Array(),
            mlDsa65PublicKey: new Uint8Array(),
          },
          ownerSigner: {
            suite: "ecdsa-p256+ml-dsa-65" as const,
            clientKeyId: "fixture-client-key",
            signClassical: () => {
              throw new Error("Fixture must not sign relay frames.");
            },
            mlDsa65SecretKey: new Uint8Array(),
          },
        };
      },
      sessionWebSocketFactory: (url: string) => {
        relaySocketAttempts.push(url);
        throw new Error("Fixture relay websocket disabled.");
      },
      drafts: new ComposerDraftStore({ originHash: "company-fixture" }),
      signOutAccount: async () => patch({ activeAccount: null, accounts: [] }),
      controller: {
        getState: () => state,
        subscribe: (notify: () => void) => {
          listeners.add(notify);
          return () => listeners.delete(notify);
        },
        setSection: (section: WorkspaceControllerState["section"]) => patch({ section }),
        selectWorkspace: (activeWorkspaceId: string) =>
          patch({
            activeWorkspaceId,
            channels: activeWorkspaceId === SEED_STATE.activeWorkspaceId ? SEED_STATE.channels : [
              { channelId: "harbor-channel", conversationId: "harbor-channel", name: "Harbor channel",
                slug: "harbor-channel", isGeneral: true, isPrivate: false, unreadCount: 0, archivedAt: null },
            ],
            activeFeed: null,
            files: SEED_STATE.files.map((file) => ({ ...file, name: "Other workspace file" })),
          }),
        selectFeed: (activeFeed: ActiveFeedTarget) =>
          patch({
            activeFeed,
            signals: activeFeed.kind === "channel" ? SEED_STATE.signals : SEED_DM_SIGNALS,
          }),
        refreshFiles: async () => {
          document.body.dataset.filesRefreshed = "true";
        },
        refreshBrainMemories: async () => {
          document.body.dataset.memoriesRefreshed = "true";
        },
        refreshWaiting: async () => {},
        refreshOverview: async () => {},
        refreshPeople: async () => {},
        inviteMember: async () => {},
        beginAgentAdd: () => ({
          list: async () => [],
          add: async () => ({ status: "refused" as const, reason: "Fixture add refused." }),
        }),
        beginAgentConnect: () => ({
          open: async () => ({ status: "refused" as const, reason: "Fixture connect refused." }),
        }),
        markActiveRead: async () => {},
        setChannelStarred: async (channelId: string, starred: boolean) => {
          menuCalls.push(["star", channelId, starred]);
          patch({ channels: state.channels.map((channel) => channel.channelId === channelId ? { ...channel, starred } : channel) });
        },
        markConversationsRead: async (conversationIds: readonly string[]) => {
          menuCalls.push(["read", ...conversationIds]);
          patch({
            channels: state.channels.map((channel) => conversationIds.includes(channel.conversationId) ? { ...channel, unreadCount: 0 } : channel),
            conversations: state.conversations.map((conversation) =>
              conversationIds.includes(conversation.conversationId) ? { ...conversation, unreadCount: 0 } : conversation),
          });
        },
        renameChannel: async (channelId: string, name: string) => {
          menuCalls.push(["rename-channel", channelId, name]);
          if (name === "refused") throw new Error("Fixture rename refused.");
          patch({ channels: state.channels.map((channel) => channel.channelId === channelId ? { ...channel, name, slug: name } : channel) });
        },
        leaveChannel: async (channelId: string) => {
          menuCalls.push(["leave-channel", channelId]);
          patch({ channels: state.channels.filter((channel) => channel.channelId !== channelId) });
        },
        archiveChannel: async (channelId: string) => {
          menuCalls.push(["archive-channel", channelId]);
          patch({ channels: state.channels.map((channel) => channel.channelId === channelId ? { ...channel, archivedAt: new Date().toISOString() } : channel) });
        },
        renameAgent: async (principalId: string, name: string) => {
          menuCalls.push(["rename-agent", principalId, name]);
          patch({ roster: state.roster.map((agent) => agent.principalId === principalId ? { ...agent, name } : agent) });
        },
        beginAgentRemoval: (principalId: string) => ({
          principalId,
          isCurrent: () => true,
          readScope: async () => "workspace" as const,
          remove: async () => {
            menuCalls.push(["remove-agent", principalId]);
            patch({ roster: state.roster.filter((agent) => agent.principalId !== principalId) });
          },
          outcome: async () => "unknown" as const,
        }),
        postSignal: async () => { throw new Error("Fixture send refused."); },
        loadAttachmentMedia: async (input: SignalAttachmentRecord & { purpose?: string; forceFresh?: boolean }) => {
          attachmentReads.push({ fileId: input.fileId, purpose: input.purpose, forceFresh: input.forceFresh });
          if (input.fileId !== "fixture-png") throw new Error("Fixture preview unavailable.");
          return { blob: new Blob([imageBytes], { type: "image/png" }) };
        },
      },
    },
  };
}
