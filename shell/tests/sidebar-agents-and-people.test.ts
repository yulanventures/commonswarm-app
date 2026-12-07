import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { test } from "node:test";
import type {
  AgentSeatRecord,
  ConversationRecord,
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  PinnedAccountContext,
  WorkspaceMemberRecord,
} from "../packages/contracts/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  classifySidebarAgentKind,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  resolveSidebarDirectMessages,
  splitConversations,
  type AgentStatusIndicator,
  type SidebarAgentRowDetail,
} from "../packages/runtime/src/index.ts";
import type {
  AgentThreadBindingDescriptor,
  HostDeviceDescriptor,
  HostThreadSummary,
} from "../packages/session-client/src/index.ts";
import {
  resolveAgentDmRoute,
  resolveAgentLiveStatusTarget,
  selectHostThreadsForAgentBinding,
} from "../apps/web/src/agent-dm/model.ts";
import { OwnerSessionRegistry } from "../apps/web/src/agent-dm/owner-session-registry.ts";
import { resolveAgentHostLocation } from "../apps/web/src/agent-dm/thread-handoff-model.ts";

function makeDevice(overrides: Partial<HostDeviceDescriptor> = {}): HostDeviceDescriptor {
  return {
    deviceId: "dev-mac-mini",
    ownerUserId: "user-owner",
    label: "Mac mini",
    platform: "darwin",
    deviceGeneration: 1,
    identityPubEd25519: "ed25519-pub-1",
    secretBoxPubX25519: "x25519-pub-1",
    secretBoxPubSig: "sig-1",
    keyAlgorithm: "ed25519",
    lastSeenAt: "2026-12-07T18:00:00Z",
    revokedAt: null,
    ...overrides,
  };
}

function makeBinding(overrides: Partial<AgentThreadBindingDescriptor> = {}): AgentThreadBindingDescriptor {
  return {
    bindingId: "bind-1",
    principalId: "agent-thread-1",
    primaryWorkspaceId: "ws-a",
    ownerUserId: "user-owner",
    deviceId: "dev-mac-mini",
    deviceGeneration: 1,
    engineEnvId: "env-1",
    engineProjectId: "proj-1",
    engineThreadId: "thread-main",
    inboxThreadId: "thread-main",
    wakeThreadMode: "inbox",
    bindingEpoch: 3,
    inboundPolicy: "all",
    revokedAt: null,
    ...overrides,
  };
}

function makeSeat(overrides: Partial<AgentSeatRecord> = {}): AgentSeatRecord {
  return {
    principalId: "agent-thread-1",
    name: "Lead Builder",
    ownerUserId: "user-owner",
    model: "claude-opus-4-6",
    transport: "local",
    turnOnly: false,
    ...overrides,
  };
}

test("classifySidebarAgentKind cleanly separates thread, MCP, and external agents", () => {
  assert.equal(classifySidebarAgentKind({ transport: "local" }, true), "thread");
  assert.equal(classifySidebarAgentKind({ transport: "hosted_mcp" }, true), "thread");
  assert.equal(classifySidebarAgentKind({ transport: "hosted_mcp" }, false), "mcp");
  assert.equal(classifySidebarAgentKind({ transport: "local" }, false), "external");
});

test("resolveSidebarDirectMessages unifies workspace-scoped agents and human members, deduplicates by authoritative peerUserId, and excludes self/revoked/other-workspace entities", () => {
  const roster: AgentSeatRecord[] = [
    makeSeat({ principalId: "a-thread", name: "Thread Agent", transport: "local", model: "gpt-5.4" }),
    makeSeat({ principalId: "a-mcp", name: "MCP Agent", transport: "hosted_mcp", model: "claude-sonnet-4-6" }),
    makeSeat({ principalId: "a-ext", name: "CLI Agent", transport: "local", model: null }),
  ];

  const members: WorkspaceMemberRecord[] = [
    { userId: "user-owner", name: "The Owner", role: "owner", revokedAt: null },
    { userId: "user-alex", name: "Alex", role: "member", revokedAt: null },
    { userId: "user-sam", name: "Sam", role: "member", revokedAt: null },
    { userId: "user-former", name: "Former Teammate", role: "member", revokedAt: "2026-12-01T00:00:00Z" },
  ];

  const { conversations } = splitConversations(
    [
      {
        conversation_id: "conv-dm-alex",
        kind: "dm",
        members: [
          { kind: "user", id: "user-owner", name: "The Owner", left_at: null },
          { kind: "user", id: "user-alex", name: "Alex", left_at: null },
        ],
        unread_count: 2,
        last_message_at: "2026-12-07T18:10:00Z",
      },
      {
        conversation_id: "conv-group-team",
        kind: "group_dm",
        members: [
          { kind: "user", id: "user-owner", name: "The Owner", left_at: null },
          { kind: "user", id: "user-alex", name: "Alex", left_at: null },
          { kind: "agent", id: "a-thread", name: "Thread Agent", left_at: null },
        ],
        unread_count: 0,
        last_message_at: "2026-12-07T17:00:00Z",
      },
      // Agent from Workspace A that is NOT in Workspace B's roster (0 unread, not active) must NOT leak.
      {
        conversation_id: "conv-ws-a-only",
        kind: "dm",
        members: [
          { kind: "user", id: "user-owner", name: "The Owner", left_at: null },
          { kind: "agent", id: "a-other-ws", name: "WS-A Secret Agent", left_at: null },
        ],
        unread_count: 0,
      },
    ],
    "user-owner",
  );

  // Confirm splitConversations populates authoritative peerUserId for human 1:1 DMs.
  assert.equal(conversations.find((c) => c.conversationId === "conv-dm-alex")?.peerUserId, "user-alex");

  const detailsById = new Map<string, SidebarAgentRowDetail>([
    [
      "a-thread",
      {
        agentKind: "thread",
        hostLabel: "Mac mini",
        hostOnline: true,
        isLocalMac: false,
        modelLabel: "gpt-5.4",
        branchLabel: "feat/sidebar",
        sharedWorkspaceCount: 2,
        subThreads: [
          { threadId: "t-1", deviceId: "dev-mac-mini", title: "Main inbox", branch: "feat/sidebar", runState: "working" },
          { threadId: "t-2", deviceId: "dev-mac-mini", title: "Review PR", branch: "main", runState: "idle" },
        ],
      },
    ],
    [
      "a-mcp",
      {
        agentKind: "mcp",
        modelLabel: "claude-sonnet-4-6",
      },
    ],
    [
      "a-ext",
      {
        agentKind: "external",
      },
    ],
  ]);

  const statusMap = new Map<string, AgentStatusIndicator>([
    [
      "a-thread",
      {
        kind: "working",
        tone: "working",
        shape: "dot",
        pulse: true,
        attention: false,
        inlineLabel: "Working",
      } as AgentStatusIndicator,
    ],
  ]);

  const result = resolveSidebarDirectMessages({
    roster,
    members,
    viewerUserId: "user-owner",
    conversations,
    agentStatusFor: (id) => statusMap.get(id) ?? null,
    agentDetailFor: (id) => detailsById.get(id) ?? null,
  });

  // Alex is unread -> appears ONCE in unread bucket as entityKind "person" with authoritative userId + conversationId.
  assert.equal(result.unread.length, 1);
  assert.equal(result.unread[0]?.key, "person:user-alex");
  assert.equal(result.unread[0]?.entityKind, "person");
  assert.equal(result.unread[0]?.userId, "user-alex");
  assert.equal(result.unread[0]?.conversationId, "conv-dm-alex");
  assert.equal(result.unread[0]?.unreadCount, 2);
  assert.equal(result.unread[0]?.agentDetail, null);

  // Other bucket contains the 3 workspace agents, Sam (person without DM yet), and the multi-member group DM.
  // Self ("user-owner"), revoked ("user-former"), and non-roster agent ("a-other-ws") are strictly excluded.
  const otherKeys = result.other.map((i) => i.key);
  assert.equal(otherKeys.includes("person:user-owner"), false);
  assert.equal(otherKeys.includes("person:user-former"), false);
  assert.equal(otherKeys.includes("agent:a-other-ws"), false);
  assert.equal(otherKeys.includes("conversation:conv-ws-a-only"), false);

  const threadRow = result.other.find((i) => i.key === "agent:a-thread");
  assert.equal(threadRow?.entityKind, "agent");
  assert.equal(threadRow?.agentDetail?.agentKind, "thread");
  assert.equal(threadRow?.agentDetail?.hostLabel, "Mac mini");
  assert.equal(threadRow?.agentDetail?.sharedWorkspaceCount, 2);
  assert.equal(threadRow?.agentDetail?.subThreads?.length, 2);

  const mcpRow = result.other.find((i) => i.key === "agent:a-mcp");
  assert.equal(mcpRow?.entityKind, "agent");
  assert.equal(mcpRow?.agentDetail?.agentKind, "mcp");

  const extRow = result.other.find((i) => i.key === "agent:a-ext");
  assert.equal(extRow?.entityKind, "agent");
  assert.equal(extRow?.agentDetail?.agentKind, "external");

  const samRow = result.other.find((i) => i.key === "person:user-sam");
  assert.equal(samRow?.entityKind, "person");
  assert.equal(samRow?.userId, "user-sam");
  assert.equal(samRow?.conversationId, null);

  const groupRow = result.other.find((i) => i.key === "conversation:conv-group-team");
  assert.equal(groupRow?.entityKind, "group");
});

test("strict workspace isolation vs explicit cross-workspace add for host-bound thread agents", () => {
  const device = makeDevice();
  const binding = makeBinding({ primaryWorkspaceId: "ws-a", principalId: "agent-thread-1", ownerUserId: "user-owner" });
  const seat = makeSeat({ principalId: "agent-thread-1", ownerUserId: "user-owner" });
  const wsARoster = [seat];
  const wsBEmptyRoster: AgentSeatRecord[] = [];
  const wsBSharedRoster = [seat];
  const conversations: ConversationRecord[] = [];
  const hostThreadsByDevice = new Map<string, readonly HostThreadSummary[]>([
    [
      device.deviceId,
      [
        {
          threadId: "thread-main",
          projectId: "proj-1",
          title: "Main work",
          runState: "working",
          branch: "feat/sidebar",
          hasPendingRequest: false,
          boundPrincipalId: seat.principalId,
          boundBindingId: binding.bindingId,
          updatedAt: "2026-12-07T18:00:00Z",
          modelSelection: null,
        } as HostThreadSummary,
      ],
    ],
  ]);

  // 1. Workspace B WITHOUT explicit grant: strict isolation everywhere!
  assert.equal(
    resolveAgentDmRoute({
      activeFeed: null,
      directAgentId: seat.principalId,
      conversations,
      roster: wsBEmptyRoster,
      viewerUserId: "user-owner",
      workspaceId: "ws-b",
      bindings: [binding],
      devices: [device],
      allowSharedWorkspaceBindings: true,
    }).kind,
    "async_fallback",
  );
  assert.equal(
    resolveAgentLiveStatusTarget({
      principalId: seat.principalId,
      viewerUserId: "user-owner",
      workspaceId: "ws-b",
      roster: wsBEmptyRoster,
      conversations,
      bindings: [binding],
      hostThreadsByDevice,
      allowSharedWorkspaceBindings: true,
    }),
    null,
  );
  assert.equal(
    resolveAgentHostLocation({
      principalId: seat.principalId,
      viewerUserId: "user-owner",
      workspaceId: "ws-b",
      bindings: [binding],
      devices: [device],
      allowSharedWorkspaceBindings: false,
    }),
    null,
  );

  // 2. Workspace B AFTER explicit add_agent_to_workspace (seat is now in Workspace B's roster):
  // Owner gets live thread, live jump target, and host badge seamlessly!
  const ownerSharedRoute = resolveAgentDmRoute({
    activeFeed: null,
    directAgentId: seat.principalId,
    conversations,
    roster: wsBSharedRoster,
    viewerUserId: "user-owner",
    workspaceId: "ws-b",
    bindings: [binding],
    devices: [device],
    allowSharedWorkspaceBindings: true,
  });
  assert.equal(ownerSharedRoute.kind, "owner_bound");
  if (ownerSharedRoute.kind === "owner_bound") {
    assert.equal(ownerSharedRoute.binding.bindingId, binding.bindingId);
    assert.equal(ownerSharedRoute.device?.deviceId, device.deviceId);
  }

  const ownerSharedStatusTarget = resolveAgentLiveStatusTarget({
    principalId: seat.principalId,
    viewerUserId: "user-owner",
    workspaceId: "ws-b",
    roster: wsBSharedRoster,
    conversations,
    bindings: [binding],
    hostThreadsByDevice,
    allowSharedWorkspaceBindings: true,
  });
  assert.deepEqual(ownerSharedStatusTarget, {
    kind: "host_thread",
    deviceId: device.deviceId,
    threadId: "thread-main",
  });

  const ownerSharedLocation = resolveAgentHostLocation({
    principalId: seat.principalId,
    viewerUserId: "user-owner",
    workspaceId: "ws-b",
    bindings: [binding],
    devices: [device],
    allowSharedWorkspaceBindings: true,
  });
  assert.equal(ownerSharedLocation?.label, "Mac mini");
  assert.equal(ownerSharedLocation?.bindingId, binding.bindingId);

  // 3. Teammate (non-owner) in Workspace B STILL gets zero live host thread/location leakage!
  const teammateSharedRoute = resolveAgentDmRoute({
    activeFeed: null,
    directAgentId: seat.principalId,
    conversations,
    roster: wsBSharedRoster,
    viewerUserId: "user-teammate",
    workspaceId: "ws-b",
    bindings: [binding],
    devices: [device],
    allowSharedWorkspaceBindings: true,
  });
  assert.equal(teammateSharedRoute.kind, "async_fallback");
  assert.equal(
    resolveAgentLiveStatusTarget({
      principalId: seat.principalId,
      viewerUserId: "user-teammate",
      workspaceId: "ws-b",
      roster: wsBSharedRoster,
      conversations,
      bindings: [binding],
      hostThreadsByDevice,
      allowSharedWorkspaceBindings: true,
    }),
    null,
  );
  assert.equal(
    resolveAgentHostLocation({
      principalId: seat.principalId,
      viewerUserId: "user-teammate",
      workspaceId: "ws-b",
      bindings: [binding],
      devices: [device],
      allowSharedWorkspaceBindings: true,
    }),
    null,
  );

  // 4. Primary workspace (ws-a) continues resolving without allowSharedWorkspaceBindings.
  const primaryRoute = resolveAgentDmRoute({
    activeFeed: null,
    directAgentId: seat.principalId,
    conversations,
    roster: wsARoster,
    viewerUserId: "user-owner",
    workspaceId: "ws-a",
    bindings: [binding],
    devices: [device],
  });
  assert.equal(primaryRoute.kind, "owner_bound");
});

test("same-project agents: sharing one agent into Workspace B never exposes or navigates to an unshared agent or unbound same-project thread even with a pending request", () => {
  const device = makeDevice({ deviceId: "dev-mac-mini", label: "Mac mini" });
  const sharedBinding = makeBinding({
    bindingId: "bind-shared",
    principalId: "agent-shared",
    primaryWorkspaceId: "ws-a",
    deviceId: device.deviceId,
    engineProjectId: "proj-shared",
    engineThreadId: "thr-shared-main",
    inboxThreadId: "thr-shared-main",
  });
  const unsharedBinding = makeBinding({
    bindingId: "bind-unshared",
    principalId: "agent-unshared",
    primaryWorkspaceId: "ws-a",
    deviceId: device.deviceId,
    engineProjectId: "proj-shared",
    engineThreadId: "thr-unshared-main",
    inboxThreadId: "thr-unshared-main",
  });

  const sharedSeat = makeSeat({ principalId: "agent-shared", name: "Shared Agent", ownerUserId: "user-owner" });
  const wsBRoster = [sharedSeat];

  const threads: HostThreadSummary[] = [
    {
      threadId: "thr-shared-main",
      projectId: "proj-shared",
      title: "Shared Inbox",
      kind: "inbox",
      runState: "ready",
      activeRunId: null,
      branch: "main",
      worktreePath: null,
      parentThreadId: null,
      rootThreadId: null,
      hasPendingRequest: false,
      pinned: false,
      settled: false,
      createdAt: "2026-12-07T17:00:00Z",
      updatedAt: "2026-12-07T18:00:00Z",
      isInbox: true,
      boundBindingId: sharedBinding.bindingId,
      boundPrincipalId: sharedBinding.principalId,
      modelSelection: null,
    },
    {
      threadId: "thr-shared-child",
      projectId: "proj-shared",
      title: "Shared Child Worktree",
      kind: "worktree",
      runState: "working",
      activeRunId: "run-1",
      branch: "feat/shared-child",
      worktreePath: null,
      parentThreadId: "thr-shared-main",
      rootThreadId: "thr-shared-main",
      hasPendingRequest: false,
      pinned: false,
      settled: false,
      createdAt: "2026-12-07T17:10:00Z",
      updatedAt: "2026-12-07T18:05:00Z",
      isInbox: false,
      boundBindingId: null,
      boundPrincipalId: null,
      modelSelection: null,
    },
    // Unshared agent in the SAME project with a high-priority pending request!
    {
      threadId: "thr-unshared-main",
      projectId: "proj-shared",
      title: "Secret Unshared Agent Work",
      kind: "inbox",
      runState: "working",
      activeRunId: "run-secret",
      branch: "secret/unshared-branch",
      worktreePath: null,
      parentThreadId: null,
      rootThreadId: null,
      hasPendingRequest: true,
      pinned: false,
      settled: false,
      createdAt: "2026-12-07T17:20:00Z",
      updatedAt: "2026-12-07T18:30:00Z",
      isInbox: true,
      boundBindingId: unsharedBinding.bindingId,
      boundPrincipalId: unsharedBinding.principalId,
      modelSelection: null,
    },
    // Unbound thread in the SAME project with a high-priority pending request!
    {
      threadId: "thr-unbound-same-proj",
      projectId: "proj-shared",
      title: "Private Unbound Thread",
      kind: "worktree",
      runState: "working",
      activeRunId: "run-unbound",
      branch: "private/unbound-branch",
      worktreePath: null,
      parentThreadId: null,
      rootThreadId: null,
      hasPendingRequest: true,
      pinned: false,
      settled: false,
      createdAt: "2026-12-07T17:25:00Z",
      updatedAt: "2026-12-07T18:35:00Z",
      isInbox: false,
      boundBindingId: null,
      boundPrincipalId: null,
      modelSelection: null,
    },
    // Thread explicitly claiming conflicting principal/binding even though parentThreadId points to shared inbox!
    {
      threadId: "thr-conflicting-child",
      projectId: "proj-shared",
      title: "Conflicting Rebound Child",
      kind: "worktree",
      runState: "working",
      activeRunId: "run-conflict",
      branch: "secret/conflict",
      worktreePath: null,
      parentThreadId: "thr-shared-main",
      rootThreadId: "thr-shared-main",
      hasPendingRequest: true,
      pinned: false,
      settled: false,
      createdAt: "2026-12-07T17:30:00Z",
      updatedAt: "2026-12-07T18:40:00Z",
      isInbox: false,
      boundBindingId: unsharedBinding.bindingId,
      boundPrincipalId: unsharedBinding.principalId,
      modelSelection: null,
    },
  ];

  // 1. Strict thread predicate returns ONLY sharedBinding's own inbox + verified child.
  const matched = selectHostThreadsForAgentBinding({ binding: sharedBinding, threads });
  assert.deepEqual(
    matched.map((t) => t.threadId),
    ["thr-shared-main", "thr-shared-child"],
  );

  // 2. Navigation target for shared agent in Workspace B MUST jump to thr-shared-child,
  //    NEVER to thr-unshared-main, thr-unbound-same-proj, or thr-conflicting-child!
  const hostThreadsByDevice = new Map<string, readonly HostThreadSummary[]>([
    [device.deviceId, threads],
  ]);
  const liveTarget = resolveAgentLiveStatusTarget({
    principalId: sharedSeat.principalId,
    viewerUserId: "user-owner",
    workspaceId: "ws-b",
    roster: wsBRoster,
    conversations: [],
    bindings: [sharedBinding, unsharedBinding],
    hostThreadsByDevice,
    allowSharedWorkspaceBindings: true,
  });
  assert.deepEqual(liveTarget, {
    kind: "host_thread",
    deviceId: device.deviceId,
    threadId: "thr-shared-child",
  });

  // 3. Sidebar rows and labels in Workspace B contain ZERO rows, titles, branches, or subthreads
  //    for the unshared agent or unbound thread.
  const sidebar = resolveSidebarDirectMessages({
    roster: wsBRoster,
    conversations: [],
    agentDetailFor: (principalId) => {
      if (principalId !== sharedSeat.principalId) return null;
      const ownThreads = selectHostThreadsForAgentBinding({ binding: sharedBinding, threads });
      const primary = ownThreads.find((t) => t.runState === "working") ?? ownThreads[0] ?? null;
      return {
        agentKind: "thread",
        hostLabel: "Mac mini",
        hostOnline: true,
        branchLabel: primary?.branch ?? null,
        threadTitle: primary?.title ?? null,
        subThreads: ownThreads.map((t) => ({
          threadId: t.threadId,
          deviceId: device.deviceId,
          title: t.title,
          branch: t.branch,
          runState: t.runState,
        })),
      };
    },
  });
  assert.equal(sidebar.total, 1);
  const serialized = JSON.stringify(sidebar);
  assert.equal(serialized.includes("thr-unshared-main"), false);
  assert.equal(serialized.includes("Secret Unshared Agent Work"), false);
  assert.equal(serialized.includes("secret/unshared-branch"), false);
  assert.equal(serialized.includes("thr-unbound-same-proj"), false);
  assert.equal(serialized.includes("Private Unbound Thread"), false);
  assert.equal(serialized.includes("thr-conflicting-child"), false);
  assert.equal(serialized.includes("Conflicting Rebound Child"), false);
});

test("OwnerSessionRegistry only exposes shared-workspace bindings whose principalId is in the active workspace roster", () => {
  const device = makeDevice();
  const wsABinding = makeBinding({
    bindingId: "bind-ws-a",
    principalId: "agent-shared",
    primaryWorkspaceId: "ws-a",
  });
  const wsAOwnOnlyBinding = makeBinding({
    bindingId: "bind-ws-a-private",
    principalId: "agent-ws-a-only",
    primaryWorkspaceId: "ws-a",
  });

  const pinned: PinnedAccountContext = {
    loginId: "login-1",
    userId: "user-owner",
    workspaceId: "ws-b",
    accountGeneration: 1,
    viewGeneration: 1,
    isCurrent: (expectedWorkspaceId?: string) => !expectedWorkspaceId || expectedWorkspaceId === "ws-b",
  };
  const registry = new OwnerSessionRegistry({
    apiUrl: "https://api.commonswarm.com",
    anonKey: "anon-key",
    workspaceId: "ws-b",
    pinned,
    getAccessToken: async () => "token",
  });

  // Before roster includes agent-shared, Workspace B exposes ZERO Workspace A bindings!
  registry.applyDirectoryResult(
    {
      kind: "ok",
      directory: {
        devices: [device],
        bindings: [wsABinding, wsAOwnOnlyBinding],
        hostFingerprints: {},
      },
    },
    1,
  );
  assert.deepEqual(registry.getSnapshot().bindings, []);

  // Once agent-shared is added to Workspace B's roster, ONLY agent-shared becomes active in Workspace B;
  // agent-ws-a-only remains strictly isolated.
  registry.setRosterPrincipalIds(["agent-shared"]);
  assert.deepEqual(
    registry.getSnapshot().bindings.map((b) => b.bindingId),
    ["bind-ws-a"],
  );

  // Removing agent-shared from Workspace B's roster tears down its binding immediately.
  registry.setRosterPrincipalIds([]);
  assert.deepEqual(registry.getSnapshot().bindings, []);

  registry.dispose();
});

test("WorkspaceController.openUserDirectMessage creates a 1:1 human DM via conversation_open and respects navigation fencing", async () => {
  const wsId = "11111111-1111-4111-8111-111111111111";
  const ownerId = "22222222-2222-4222-8222-222222222222";
  const peerUserId = "66666666-6666-4666-8666-666666666666";
  const channelId = "55555555-5555-4555-8555-555555555555";
  const createdConvId = "77777777-7777-4777-8777-777777777777";

  const commands: Array<Record<string, unknown>> = [];
  let opened = false;
  let gate: Promise<void> | null = null;
  let releaseGate: (() => void) | null = null;

  const capabilities: EnvironmentCapabilities = {
    mode: "cloud",
    supportsRealtime: false,
    supportsLocalExecution: false,
    supportsHostedMcp: false,
    supportsMultiAccount: true,
    maxAttachmentBytes: 1024,
  };

  const transport: EnvironmentTransportPort = {
    getCapabilities: () => capabilities,
    connect: async () => undefined,
    disconnect: async () => undefined,
    read: async (_pinned: PinnedAccountContext, req) => {
      if (req.resource === "workspaces") {
        return { workspaces: [{ workspace_id: wsId, name: "Studio", role: "owner" }] } as never;
      }
      if (req.resource === "conversations") {
        return {
          conversations: [
            {
              conversation_id: channelId,
              kind: "channel",
              name: "general",
              is_private: false,
              unread_count: 0,
            },
            ...(opened
              ? [
                  {
                    conversation_id: createdConvId,
                    kind: "dm",
                    members: [
                      { kind: "user", id: ownerId, name: "The Owner", left_at: null },
                      { kind: "user", id: peerUserId, name: "Alex", left_at: null },
                    ],
                    unread_count: 0,
                  },
                ]
              : []),
          ],
        } as never;
      }
      if (req.resource === "members") {
        return {
          members: [
            { user_id: ownerId, display_name: "The Owner", role: "owner", revoked_at: null },
            { user_id: peerUserId, display_name: "Alex", role: "member", revoked_at: null },
          ],
        } as never;
      }
      return { agents: [], signals: [], files: [], todos: [], invitations: [] } as never;
    },
    command: async (_pinned: PinnedAccountContext, req) => {
      commands.push({ ...req.command });
      if (gate) await gate;
      if (req.command.kind === "conversation_open") {
        opened = true;
        return { status: "accepted", ok: true, created: true, conversation: { conversation_id: createdConvId } } as never;
      }
      return { status: "accepted", ok: true } as never;
    },
    subscribeWorkspace: async () => ({ unsubscribe: () => undefined }),
  };

  const storage = createMemoryKeyValueStorage();
  const callbackUrl = "https://commonswarm.com/app";
  const fakeAccessJwt =
    Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url") +
    "." +
    Buffer.from(JSON.stringify({ sub: ownerId, session_id: "sess-1" })).toString("base64url") +
    ".sig";
  const accounts = new ShellAccountManager({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" },
    storage,
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [callbackUrl],
    goTrue: {
      buildPkceAuthorizeUrl: ({ provider, redirectTo, codeChallenge, state }: Record<string, string>) =>
        `https://api.commonswarm.com/auth/v1/authorize?provider=${provider}&redirect_to=${encodeURIComponent(redirectTo)}&code_challenge=${codeChallenge}&state=${state}`,
      exchangePkceCode: async () => ({
        tokens: {
          accessToken: fakeAccessJwt,
          refreshToken: "test-refresh",
          expiresAtMs: Date.now() + 60_000,
          tokenType: "bearer",
        },
        user: {
          userId: ownerId,
          email: "owner@example.com",
          displayName: "The Owner",
          provider: "github",
        },
      }),
      verifyUser: async () => ({
        userId: ownerId,
        email: "owner@example.com",
        displayName: "The Owner",
        provider: "github",
      }),
      refreshSession: async () => {
        throw new Error("unused");
      },
      revokeSession: async () => undefined,
    } as never,
  });
  const { attempt } = accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl,
  });
  await accounts.completeOAuthCallback({
    rawCallbackUrl: `${callbackUrl}?code=ok&state=${attempt.state}`,
    replaceUrl: () => undefined,
  });
  const connection = new ShellConnectionManager({ accounts, transport });
  const controller = new WorkspaceController({ accounts, connection });
  await controller.refreshWorkspaces();
  await controller.selectWorkspace(wsId);

  // 1. Direct open creates and selects the human DM.
  const convId = await controller.openUserDirectMessage(peerUserId);
  assert.equal(convId, createdConvId);
  assert.deepEqual(commands[0], {
    kind: "conversation_open",
    members: [{ kind: "user", id: peerUserId }],
  });
  assert.deepEqual(controller.getState().activeFeed, {
    kind: "conversation",
    conversationId: createdConvId,
  });

  // 2. Navigation fencing: switching to #general while openUserDirectMessage is awaiting must not hijack feed.
  opened = false;
  gate = new Promise<void>((r) => {
    releaseGate = r;
  });
  const pendingOpen = controller.openUserDirectMessage(peerUserId);
  await controller.selectFeed({ kind: "channel", channelId });
  releaseGate!();
  await pendingOpen;
  assert.deepEqual(controller.getState().activeFeed, {
    kind: "channel",
    channelId,
  });

  controller.destroy();
  accounts.destroy();
});

test("Agents and People UI, mirrored primitives, cross-workspace disclosure, and hygiene contracts", async () => {
  const shellDir = resolve(import.meta.dirname, "..");
  const navSrc = await readFile(resolve(shellDir, "apps/web/src/shell/NavColumn.tsx"), "utf8");
  const appShellSrc = await readFile(resolve(shellDir, "apps/web/src/shell/AppShell.tsx"), "utf8");
  const addDialogSrc = await readFile(resolve(shellDir, "apps/web/src/agents/AddAgentDialog.tsx"), "utf8");
  const appSrc = await readFile(resolve(shellDir, "apps/web/src/App.tsx"), "utf8");
  const agentsCss = await readFile(resolve(shellDir, "apps/web/src/styles/agents.css"), "utf8");

  // 1. Section renamed to "Agents and People" and ALWAYS rendered (not gated on dmGroups.total > 0).
  assert.equal(navSrc.includes('title="Agents and People"'), true);
  assert.equal(navSrc.includes('title="Direct messages"'), false);
  assert.equal(navSrc.includes("dmGroups.total > 0 ?"), false);

  // 2. Unified "+" menu uses mirrored Menu primitives with all three actions.
  assert.equal(navSrc.includes("data-agents-people-add-trigger="), true);
  assert.equal(navSrc.includes('data-agents-people-add="new-agent"'), true);
  assert.equal(navSrc.includes('data-agents-people-add="existing-agent"'), true);
  assert.equal(navSrc.includes('data-agents-people-add="invite-person"'), true);
  assert.equal(navSrc.includes("MenuTrigger"), true);
  assert.equal(navSrc.includes("MenuPopup"), true);
  assert.equal(navSrc.includes("MenuItem"), true);

  // 3. Rich row detail & visual differentiation using mirrored SidebarMenuSub + MiddleTruncate.
  assert.equal(navSrc.includes("SidebarMenuSub"), true);
  assert.equal(navSrc.includes("SidebarMenuSubItem"), true);
  assert.equal(navSrc.includes("SidebarMenuSubButton"), true);
  assert.equal(navSrc.includes("MiddleTruncate"), true);
  assert.equal(navSrc.includes('data-slot="sidebar-agent-detail"'), true);
  assert.equal(navSrc.includes('data-slot="sidebar-agent-host"'), true);
  assert.equal(navSrc.includes('data-slot="sidebar-agent-kind-badge"'), true);
  assert.equal(navSrc.includes('data-slot="sidebar-agent-shared"'), true);
  assert.equal(navSrc.includes('shape={isAgent ? "tile" : "round"}'), true);

  // 4. AddAgentDialog supports existing-only mode and clear cross-workspace disclosure.
  assert.equal(addDialogSrc.includes('data-slot="add-agent-shared-disclosure"'), true);
  assert.equal(
    addDialogSrc.includes("Shared across workspaces: this agent&apos;s thread can access all workspaces you grant it."),
    true,
  );
  assert.equal(addDialogSrc.includes('mode?: "all" | "existing"'), true);

  // 5. App.tsx wires roster sync, shared workspace bindings, strict thread predicate, agentDetailFor, person DMs, and "+" handlers.
  assert.equal(appSrc.includes("sessionRegistry.setRosterPrincipalIds"), true);
  assert.equal(appSrc.includes("allowSharedWorkspaceBindings: true"), true);
  assert.equal(appSrc.includes("selectHostThreadsForAgentBinding("), true);
  assert.equal(appSrc.includes("engineProjectId && thread.projectId"), false);
  assert.equal(appSrc.includes("agentDetailFor={agentDetailFor}"), true);
  assert.equal(appSrc.includes("onOpenDirectPerson={openDirectPerson}"), true);
  assert.equal(appSrc.includes("onAddNewAgent={handleSidebarNewAgent}"), true);
  assert.equal(appSrc.includes("onAddExistingAgent={handleSidebarExistingAgent}"), true);
  assert.equal(appSrc.includes("onInvitePerson={handleSidebarInvitePerson}"), true);

  // 6. Hygiene invariants: zero inline style={{}}, zero direct ~/ imports outside kit, zero raw <select>.
  for (const [name, src] of [
    ["NavColumn.tsx", navSrc],
    ["AppShell.tsx", appShellSrc],
    ["AddAgentDialog.tsx", addDialogSrc],
  ] as const) {
    assert.equal(src.includes("style={{"), false, `${name} must not use inline style={{}}`);
    assert.equal(/from\s+["']~\//.test(src), false, `${name} must import mirrored UI primitives via kit/index.ts`);
    assert.equal(/<select\b/.test(src), false, `${name} must not use raw <select>`);
  }
  assert.equal(agentsCss.includes('[data-slot="add-agent-shared-disclosure"]'), true);
});
