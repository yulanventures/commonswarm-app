import { createElement, useSyncExternalStore } from "react";
import { flushSync } from "react-dom";
import { createRoot } from "react-dom/client";
import type { CompanyRuntime } from "../../src/company/workspace.tsx";
import { StockRelayConnection } from "../../../../packages/session-client/src/stock-relay.ts";
import { remoteStockEnvironments } from "../../../../packages/session-client/src/stock-remote-registry.ts";
import { SEED_STATE, SEED_DM_SIGNALS } from "../../src/capture/seed.ts";
import { captureInvitations } from "../../src/capture/invitations.ts";
import {
  channelMentions, ComposerDraftStore, postSignalCommand,
  type MentionAdmission, type ChannelLead, type ChannelMemberTarget, type WorkspaceControllerState,
} from "../../../../packages/runtime/src/index.ts";
import type { ActiveFeedTarget, PinnedAccountContext, SignalAttachmentRecord } from "../../../../packages/contracts/src/index.ts";
import type { HostDeviceDescriptor } from "../../../../packages/session-client/src/types.ts";

let state: WorkspaceControllerState = {
  ...SEED_STATE,
  channelMembersLoaded: {},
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

  // Render the new login before account listeners can clear the old directory.
  flushSync(() => {
    patch({
      activeAccount: state.activeAccount
        ? { ...state.activeAccount, loginId: secondLoginId, userId: secondOwnerId, label: "Account B" }
        : null,
      activeWorkspaceId: sharedWorkspaceId,
      roster: state.roster.map((row) => row.principalId === builderId ? { ...row, ownerUserId: secondOwnerId } : row),
    });
  });
  for (const notify of accountListeners) notify();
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
      workspaces: state.workspaces.map((ws, idx) => idx === 0
        ? { ...ws, workspaceId, workspaceLeadAgentPrincipalId: builderId }
        : ws),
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

export function setChannelMessage(body: string, scope: "current" | "foreign", privateChannel: boolean | "general" = false) {
  const seed = SEED_STATE.signals[0]!;
  flushSync(() => patch({
    // Exercise the private channel's cross-owner mention and receipt boundary.
    roster: SEED_STATE.roster.map((agent) => privateChannel === true && agent.principalId === "a-ops"
      ? { ...agent, ownerUserId: "u-dev" } : agent),
    signals: [{
      ...seed,
      id: "channel-witness",
      body,
      workspaceId: scope === "current" ? state.activeWorkspaceId! : "other-workspace",
      channelId: privateChannel === "general" ? null : privateChannel ? "ch-hiring" : "ch-launch",
      mentions: [
        { kind: "agent", id: "a-builder", source: "author" },
        { kind: "agent", id: "a-reviewer", source: "author" },
        { kind: "agent", id: "a-ops", source: "author" },
        { kind: "user", id: "foreign-person", source: "author" },
      ],
    }],
  }));
}

/** Every row menu action that reached the controller, in order. */
const channelReads: string[] = [];
const menuCalls: Array<readonly [string, ...unknown[]]> = [];
const postAttempts: string[] = [];
const heldPosts: Record<string, unknown>[] = [];
const directCommands: unknown[] = [];
let heldAgentId: string | null = null;
const mentionAdds: Array<{ channelId: string; id: string }> = [];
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
function setChannelToolsFixture(mode: "review" | "reader" | "native" | "agentOnly" | "otherLead") {
  if (mode === "otherLead") {
    patch({ workspaces: state.workspaces.map((row) => ({ ...row, workspaceLeadAgentPrincipalId: "a-ops" })) });
    return;
  }
  if (mode === "agentOnly") {
    patch({
      channelMembersByChannel: { "ch-hiring": [
        { channelId: "ch-hiring", kind: "agent", id: "a-builder", isManager: false, createdAt: null },
      ] },
      waitingAsks: [{
        ...state.waitingAsks[0]!, conversation_kind: "private_channel", conversation_id: "ch-hiring",
        body: "hidden-request",
      }],
    });
    return;
  }
  if (mode === "native") {
    const deviceId = "11111111-1111-4111-8111-111111111111";
    const unused = async () => ({ ok: false });
    Object.assign(window, {
      commonswarmDesktop: {
        getLocalHostStatus: async () => ({ ok: true, data: { deviceId, deviceGeneration: 1, state: "running" } }),
        onLocalHostStatusChanged: () => () => {},
        detectLocalProviders: unused, setupLocalHost: unused, pairLocalHost: unused, launchNativeAgent: unused,
      },
      commonswarmStock: {
        onEvent: () => () => {},
        register: async (input: { seatId: string; threadId: string; foreground?: boolean }) => {
          if (input.seatId && input.foreground !== false) menuCalls.push(["open-thread", input.seatId, input.threadId]);
          return { ok: false };
        },
      },
    });
    setFixtureHostDirectory("unpaired-only");
    const owner = state.activeAccount!.userId;
    patch({
      members: [{ userId: owner, displayName: "The owner", role: "member", revokedAt: null, email: null }],
      channelMembersByChannel: {},
      channelMembersLoaded: {},
      roster: state.roster.map((agent) => ({
        ...agent, model: "private-model", threadTitle: "private-title", branchLabel: "private-branch",
        cwd: "/private/project", lastMessage: "private-message",
      })),
    });
    return;
  }
  if (mode === "reader") {
    patch({ members: state.members.map((member) => ({ ...member, role: "member" })) });
    return;
  }
  const from = { kind: "user" as const, id: "requester", name: "Requester" };
  const ask = { ...state.waitingAsks[0]!, signal_id: "owned-ask", from, body: "Check **this**\n  <exact> & reply" };
  patch({
    waitingAsks: [...state.waitingAsks, ask],
    signals: [...state.signals, {
      ...state.signals[0]!, kind: "ask", id: ask.signal_id, body: ask.body, channelId: "ch-launch",
      author: { ...from, displayName: from.name }, mentions: [{ kind: "agent", id: "a-builder", source: "lead" }],
    }],
    roster: state.roster.map((agent) => agent.principalId === "a-ops"
      ? { ...agent, ownerUserId: state.members[1]!.userId } : agent),
  });
}

function updateMembers(channelId: string, members: WorkspaceControllerState["channelMembersByChannel"][string]) {
  patch({
    channelMembersByChannel: { ...state.channelMembersByChannel, [channelId]: members },
    channelMembersLoaded: { ...state.channelMembersLoaded, [channelId]: true },
  });
  return { ok: true, members };
}

Object.assign(window, {
  setChannelToolsFixture,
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
  channelReads,
  postAttempts,
  heldPosts,
  directCommands,
  prepareHeldRequest: () => {
    const agent = state.roster.find((seat) => seat.name === "Scribe")!;
    const owner = "other-owner";
    heldAgentId = agent.principalId;
    const id = "ch-launch";
    flushSync(() => {
      patch({
        roster: state.roster.map((seat) => seat === agent ? { ...seat, ownerUserId: owner } : seat),
        members: [...state.members, { userId: owner, displayName: "Another owner", role: "member", revokedAt: null, email: null }],
      });
      updateMembers(id, [...(state.channelMembersByChannel[id] ?? []),
        { channelId: id, id: agent.principalId, kind: "agent", isManager: false, createdAt: null }]);
    });
  },
  mentionAdds,
  setMentionManager: (manager: boolean) => flushSync(() => patch({
    members: state.members.map((row) => row.userId === state.activeAccount?.userId
      ? { ...row, role: manager ? "owner" : "member" } : row),
  })),
  switchMentionFeed: (activeFeed: ActiveFeedTarget) => flushSync(() => patch({
    activeFeed, activeThreadRootId: null, signals: activeFeed.kind === "channel" ? SEED_STATE.signals : SEED_DM_SIGNALS,
  })),
  relayPairingChecks,
  relaySocketAttempts,
  installExternalBridge: () => {
    Object.assign(window, { commonswarmDesktop: { openExternal: (url: string) => launches.push(url) } });
  },
});

export const resolveWebOAuthCallbackUrl = () => location.href;

export async function bootstrapWebShell() {
  const params = new URLSearchParams(location.search);
  const empty = params.has("empty");
  const cold = params.get("cold");
  let holdPin = cold === "remote";
  let failRefresh = false;
  let throwRefresh = false;
  let localSync: Promise<void> | undefined;
  let needsVerification = cold === "verify" || cold === "verify-offline" || cold === "stopped";
  const verifyAccount = async (request: { purpose: string; provider: string }) => {
    menuCalls.push(["verify", request.purpose, request.provider]);
    await new Promise<void>((resolve, reject) => Object.assign(window, {
      finishVerification(outcome: "ok" | "wrong" | "reassigned") {
        if (outcome === "wrong") {
          reject(Object.assign(new Error("wrong account"), { code: "identity_mismatch" }));
          return;
        }
        if (outcome === "reassigned") directoryFixture = {
          ...directoryFixture!, bindings: directoryFixture!.bindings.map((row) => ({ ...row, binding_epoch: 2 })),
        };
        needsVerification = false;
        resolve();
      },
    }));
    return { callbackMode: "loopback" };
  };
  if (needsVerification || cold === "mixed-presence" || cold === "local-failure" || cold === "older-installation") {
    setFixtureHostDirectory("mixed");
    const initial = directoryFixture!;
    const localMini = cold === "stopped";
    const local = initial.devices[localMini ? 0 : 1]!;
    const host = {
      state: localMini ? "stopped" : "running", ownedByThisAccount: true, hostProfile: "embedded",
      deviceId: local.device_id, deviceGeneration: 1, pairingMode: "account_auto", pairingModeExplicit: true,
    };
    const events = new Set<() => void>();
    const unused = async () => ({ ok: false });
    let stale = localMini;
    localSync = localMini ? new Promise<void>((releaseBindings) => Object.assign(window, { releaseBindings })) : Promise.resolve();
    Object.assign(window, {
      commonswarmDesktop: {
        async getLocalHostStatus() {
          menuCalls.push(["read-host"]);
          if (stale) {
            stale = false;
            return { ok: false, error: { code: "stale_context" } };
          }
          const running = host.state === "running";
          return { ok: true, data: {
            mode: "embedded", state: running ? "running" : "error", engineBundled: true,
            hosting: { ...host }, deviceId: running ? local.device_id : null, deviceGeneration: running ? 1 : null,
            ownerUserId: local.owner_user_id, errorCode: running ? null : "embedded_bridge_start_failed",
          } };
        },
        onLocalHostStatusChanged(fn: () => void) { events.add(fn); return () => events.delete(fn); },
        detectLocalProviders: unused, setupLocalHost: unused, pairLocalHost: unused, launchNativeAgent: unused,
        async resumeHostingOnThisMac() {
          menuCalls.push(["resume"]);
          host.state = "running";
          for (const notify of events) notify();
          return { ok: true, data: { ...host } };
        },
      },
      commonswarmStock: {
        onEvent: () => () => {},
        http: unused, open: unused, close: unused, release: unused, cancel: unused, send: unused,
        async register({ threadId, foreground }: { threadId: string; foreground?: boolean }) {
          if (cold === "local-failure" && foreground !== false && threadId) menuCalls.push(["local-rejected", threadId]);
          return threadId === "thr-mac-mini-builder"
            ? { ok: true, data: { reference: "live", environmentId: "env-builder" } } : { ok: false };
        },
      },
    });
    const olderId = "44444444-4444-4444-8444-444444444444";
    const previous = cold === "older-installation";
    if (previous) patch({
      roster: state.roster.map((agent) => agent.name === "Scribe" ? { ...agent, isThreadAgent: true } : agent),
    });
    directoryFixture = {
      ...initial,
      ...(cold === "local-failure" ? { bindings: [
        initial.bindings[0]!, { ...initial.bindings[2]!, principal_id: initial.bindings[0]!.principal_id },
      ] } : {}),
      ...(previous ? { bindings: [
        ...initial.bindings, {
          ...initial.bindings[2], device_id: olderId, binding_id: "d5555555-5555-4555-8555-555555555555",
          principal_id: "c5555555-5555-4555-8555-555555555555", engine_thread_id: "thr-previous-scribe",
        },
      ] } : {}),
      devices: [
        { ...initial.devices[0], ...(cold === "verify-offline" ? { last_seen_at: null } : {}) },
        initial.devices[1]!,
        { ...initial.devices[1], device_id: olderId, label: previous ? "MacBook Pro" : "Old laptop",
          last_seen_at: previous ? "2025-12-05T14:00:00.000Z" : null, created_at: "2025-12-01T00:00:00.000Z" },
      ],
    };
    const gate = Promise.withResolvers<void>();
    let canRetry = false;
    if (cold === "mixed-presence" || cold === "local-failure") {
      Object.assign(window, {
        allowBuilderRetry() { canRetry = true; },
        switchConnectionWorkspace() {
          viewGeneration += 1;
          const workspaceId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbc";
          flushSync(() => patch({
            activeWorkspaceId: workspaceId,
            workspaces: [{ ...state.workspaces[0]!, workspaceId, name: "Next workspace" }],
          }));
          for (const notify of accountListeners) notify();
        },
        changeLocalAssignment() {
          const current = directoryFixture!;
          directoryFixture = { ...current, bindings: current.bindings.map((row) =>
            row.device_id === local.device_id ? { ...row, binding_epoch: 2 } : row) };
          for (const notify of events) notify();
        },
      });
    }
    StockRelayConnection.prototype.connect = async function () {
      Object.assign(window, { connectBuilder: gate.resolve });
      const { bindingId, bindingEpoch, deviceGeneration } = this["options"].target;
      if (cold === "mixed-presence") {
        if (bindingId === initial.bindings[0]!.binding_id) {
          if (!canRetry) throw new Error("Thread unavailable");
          await gate.promise;
        }
      } else if (cold !== "local-failure") await gate.promise;
      return { reference: "fixture", environmentId: `stock-${bindingId}-${bindingEpoch}-${deviceGeneration}` };
    };
  }
  if (cold === "signed-out") patch({ activeAccount: null, accounts: [] });
  let returned: string | undefined;
  if (cold === "remote" || cold === "held" || cold === "unbound" || cold === "stale" ||
      cold === "verified" || cold === "verified-stale") {
    setFixtureHostDirectory("mixed");
    const initial = directoryFixture!;
    const builder = initial.bindings[0]!;
    if (cold === "verified" || cold === "verified-stale") {
      const epoch = cold === "verified-stale" ? 2 : 1;
      returned = JSON.stringify([builder.principal_id, builder.device_id, builder.engine_thread_id,
        `stock-${builder.binding_id}-${epoch}-1`]);
    }
    const scout = initial.bindings[2]!;
    const all = state.roster;
    const setBuilderActive = (active: boolean) => flushSync(() => patch({
      roster: active ? all : all.filter((agent) => agent.principalId !== builder.principal_id),
    }));
    if (cold === "stale") setBuilderActive(false);
    directoryFixture = { ...initial, bindings: cold === "unbound" ? [scout] : [builder] };
    holdFixtureDirectoryReads();
    Object.assign(window, {
      setBuilderActive,
      holdRefresh(outcome: "keep" | "revoke" | "error" | "throw" = "keep") {
        holdFixtureDirectoryReads();
        failRefresh = outcome === "error";
        throwRefresh = outcome === "throw";
        directoryFixture = {
          ...initial,
          devices: initial.devices.map((host) =>
            host.device_id === builder.device_id ? { ...host, label: "Studio" } : host),
          bindings: [outcome === "revoke" ? { ...builder, revoked_at: new Date().toISOString() } : builder, scout],
        };
        Object.assign(window, { refreshStarted: false });
      },
      releasePin() {
        holdPin = false;
        for (const notify of accountListeners) notify();
      },
      hasBuilderRelay() {
        return remoteStockEnvironments().some((entry) => entry.threadId === "thr-mac-mini-builder");
      },
    });
    // The platform opens the relay automatically. Hold the first registration until the test releases it.
    StockRelayConnection.prototype.connect = () => new Promise((resolve, reject) => {
      Object.assign(window, {
        connectBuilder: () => resolve({ reference: "fixture", environmentId: "stock-" + builder.binding_id + "-1-1" }),
        failRelay: () => reject(new Error("Relay unavailable")),
      });
    });
  }
  if (cold === "local") {
    setChannelToolsFixture("native");
    localSync = new Promise<void>((releaseBindings) => Object.assign(window, { releaseBindings }));
    const registration = new Promise<void>((releasePool) => Object.assign(window, { releasePool }));
    const unused = async () => ({ ok: false });
    Object.assign(window, {
      commonswarmStock: {
        onEvent: () => () => {},
        http: unused, open: unused, close: unused, release: unused, cancel: unused, send: unused,
        async register({ threadId, foreground }: { threadId: string; foreground?: boolean }) {
          if (threadId !== "thr-mac-mini-builder") return { ok: false };
          Object.assign(window, { registering: true });
          await registration;
          return { ok: true, data: { reference: foreground === false ? "pool" : "live", environmentId: "env-builder" } };
        },
      },
    });
  }
  if (empty) {
    patch({
      workspaces: [], activeWorkspaceId: null, listsLoaded: false, channels: [],
      conversations: [], activeFeed: null, signals: [],
    });
  }
  const resolveFixturePairing = async (host: HostDeviceDescriptor, pinned: PinnedAccountContext) => {
    relayPairingChecks.push(host.deviceId);
    if (host.deviceId === "44444444-4444-4444-8444-444444444444") {
      return { kind: "host_update_required" as const };
    }
    if (needsVerification) return { kind: "sign_in_required" as const };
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
  };
  const result = {
    status: "ready" as const,
    runtime: {
      ...(localSync ? { desktopAuth: { waitForPendingSync: () => localSync, beginOAuthSignIn: verifyAccount } } : {}),
      takeVerifiedSelection() {
        const selection = returned;
        returned = undefined;
        return selection;
      },
      invitations: empty ? captureInvitations("none") : undefined,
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
            loginId: holdPin ? "previous-login" : account.loginId,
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
        command: async (_pinned: PinnedAccountContext, request: unknown) => {
          directCommands.push(request);
          throw new Error("Unexpected direct command in the Company fixture.");
        },
        read: async (_pinned: PinnedAccountContext, request: { readonly resource: string }) => {
          if (directoryReadGate) {
            if (request.resource === "my_host_devices") Object.assign(window, { refreshStarted: true });
            await directoryReadGate;
          }
          if (cold === "error" || failRefresh) throw new Error("Directory unavailable");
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
      stockRelayPairing: (host: HostDeviceDescriptor, pinned: PinnedAccountContext) => {
        if (throwRefresh) throw new Error("Pairing unavailable");
        return resolveFixturePairing(host, pinned);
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
        createWorkspace: async (name: string) => {
          if (name === "Disabled") throw new Error("Workspace creation is not enabled here.");
          const workspaceId = "created-workspace";
          const general = SEED_STATE.channels.find((channel) => channel.isGeneral)!;
          patch({
            activeWorkspaceId: workspaceId,
            workspaces: [{ workspaceId, name, role: "owner", orgId: null }],
            listsLoaded: true,
            channels: [general],
            activeFeed: { kind: "channel", channelId: general.channelId },
          });
          return workspaceId;
        },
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
        setActiveThreadRoot: (activeThreadRootId: string | null) => patch({ activeThreadRootId }),
        loadChannelAccess: async (id: string) => {
          channelReads.push(id);
          menuCalls.push(["read-channel-members", id]);
          if (id === "created") patch({
            channels: state.channels.map((row) => row.channelId === id
              ? { ...row, createdByKind: "user", createdByPrincipal: state.activeAccount!.userId } : row),
          });
          return updateMembers(id, state.channelMembersByChannel[id] ?? []).members;
        },
        createChannel: async ({ name }: { name: string }) => {
          const channel = { channelId: "created", conversationId: "created", name, slug: name,
            isPrivate: false, isGeneral: false, unreadCount: 0, archivedAt: null };
          menuCalls.push(["create-channel", name]);
          patch({ channels: [...state.channels, channel] });
          return channel;
        },
        admitChannelMembers: async (id: string, entries: readonly ChannelMemberTarget[], mention?: MentionAdmission) => {
          menuCalls.push(["add-to-channel", id, entries], ["admit", id, entries]);
          if (mention) for (const entry of entries) mentionAdds.push({ channelId: id, id: entry.id });
          return updateMembers(id, [
            ...(state.channelMembersByChannel[id] ?? []),
            ...entries.map((entry) => ({ ...entry, channelId: id, isManager: false, createdAt: null })),
          ]);
        },
        removeChannelMember: async (id: string, entry: ChannelMemberTarget) => {
          menuCalls.push(["remove", id, entry]);
          if (entry.kind === "agent") patch({
            channels: state.channels.map((row) => row.channelId === id && row.leadAgentPrincipalId === entry.id
              ? { ...row, leadMode: "workspace", leadAgentPrincipalId: null } : row),
          });
          return updateMembers(id, state.channelMembersByChannel[id]!.filter((row) =>
            row.kind !== entry.kind || row.id !== entry.id));
        },
        setChannelLead: async (id: string, lead: ChannelLead) => {
          menuCalls.push(["lead", id, lead]);
          patch({ channels: state.channels.map((row) => row.channelId === id ? {
            ...row, leadMode: lead.mode, leadAgentPrincipalId: lead.mode === "agent" ? lead.principalId : null,
          } : row) });
          return { ok: true };
        },
        answerPlainAsk: async (id: string, body: string) => {
          menuCalls.push(["reply", id, body]);
          return { ok: true };
        },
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
        postSignal: async ({ body }: { body: string }) => {
          postAttempts.push(body);
          const feed = state.activeFeed;
          if (!heldAgentId || feed?.kind !== "channel") throw new Error("Fixture send refused.");
          const channel = state.channels.find((row) => row.channelId === feed.channelId)!;
          const viewerUserId = state.activeAccount!.userId;
          const resolved = channelMentions({
            channel, viewerUserId, members: state.members, agents: state.roster,
            channelMembers: state.channelMembersByChannel[channel.channelId] ?? [],
          }).resolve(body);
          if (!resolved.ok ||
              state.roster.find((row) => row.principalId === heldAgentId)?.ownerUserId === viewerUserId) {
            throw new Error("Expected a post naming another owner’s agent.");
          }
          // Reflect only the authored mentions in the accepted public history row.
          heldPosts.push(postSignalCommand({
            body, place: { kind: "channel", conversationId: channel.channelId }, mentions: resolved.mentions,
          }));
          patch({ signals: [{
            ...SEED_STATE.signals[0]!, id: "held-post", body, workspaceId: state.activeWorkspaceId!,
            channelId: channel.channelId, author: { kind: "user", id: viewerUserId, displayName: "Teammate" },
            mentions: resolved.mentions.map((row) => ({ ...row, source: "author" as const })),
          }] });
          return true;
        },
        loadAttachmentMedia: async (input: SignalAttachmentRecord & { purpose?: string; forceFresh?: boolean }) => {
          attachmentReads.push({ fileId: input.fileId, purpose: input.purpose, forceFresh: input.forceFresh });
          if (input.fileId !== "fixture-png") throw new Error("Fixture preview unavailable.");
          return { blob: new Blob([imageBytes], { type: "image/png" }) };
        },
      },
    },
  };
  if (cold === "unbound") {
    Object.assign(window, {
      async observeFixtureDirectory() {
        // Keep one hook mounted across logins. The shell remounts its workspace and
        // Settings independently filters snapshots, masking a stale hook result.
        const { CompanyWorkspace } = await import("../../src/company/workspace.tsx");
        const { useStockRemoteDirectory } = await import("../../src/company/entry.tsx");
        const runtime = result.runtime as unknown as CompanyRuntime;
        const container = document.createElement("div");
        function DirectoryCount() {
          return String(useStockRemoteDirectory().snapshot.hosts.length);
        }
        function Observer() {
          const state = useSyncExternalStore(runtime.controller.subscribe, runtime.controller.getState);
          return createElement(CompanyWorkspace, { runtime, state, children: createElement(DirectoryCount) });
        }
        createRoot(container).render(createElement(Observer));
        Object.assign(window, { fixtureHostCount: () => Number.parseInt(container.textContent, 10) });
      },
    });
  }
  return result;
}
