import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { test } from "node:test";
import type {
  AgentSeatRecord,
  ChannelMemberRecord,
  ChannelRecord,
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
  collectSidebarHostOptions,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  DEFAULT_SIDEBAR_AGENTS_PEOPLE_FILTER,
  filterSidebarDirectMessages,
  formatSidebarFilterSummary,
  isSidebarFilterActive,
  resolveEffectiveSidebarFilter,
  resolveSidebarDirectMessages,
  splitConversations,
  type AgentStatusIndicator,
  type SidebarAgentRowDetail,
  type WorkspaceControllerState,
} from "../packages/runtime/src/index.ts";
import type {
  AgentThreadBindingDescriptor,
  HostDeviceDescriptor,
  HostThreadSummary,
} from "../packages/session-client/src/index.ts";

import {
  agentChannels, agentRosterDetail, channelQuestion, needsManagerRead, readChannelPermissions, runChannelAction, type AgentChannelSession,
} from "../apps/web/src/agents/agent-channels.ts";
import { buildOwnerHostDirectory } from "../apps/web/src/company/host-directory-view.ts";
import { threadChannelMenu } from "../apps/web/src/upstream-shims/lib/agent-channel-menu.ts";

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

test("sidebar Agents and People filter supports kind, host machine, MCP, External, unread combinations, and reset", () => {
  const roster: AgentSeatRecord[] = [
    makeSeat({ principalId: "a-mini-1", name: "Builder", transport: "local" }),
    makeSeat({ principalId: "a-mini-2", name: "Ops", transport: "local" }),
    makeSeat({ principalId: "a-mbp-1", name: "Scout", transport: "local" }),
    makeSeat({ principalId: "a-mcp-1", name: "Reviewer", transport: "hosted_mcp" }),
    makeSeat({ principalId: "a-ext-1", name: "Scribe", transport: "local" }),
  ];
  const members: WorkspaceMemberRecord[] = [
    { userId: "user-owner", displayName: "The Owner", email: null, role: "owner", revokedAt: null },
    { userId: "user-alex", displayName: "Alex", email: null, role: "member", revokedAt: null },
  ];
  const conversations: ConversationRecord[] = [
    {
      conversationId: "conv-builder",
      kind: "dm",
      title: "Builder",
      peerAgentId: "a-mini-1",
      peerUserId: null,
      soleActiveAgentId: null,
      participantNames: ["Builder"],
      unreadCount: 2,
      lastActivityAt: "2026-12-09T12:00:00Z",
    },
    {
      conversationId: "conv-alex",
      kind: "dm",
      title: "Alex",
      peerAgentId: null,
      peerUserId: "user-alex",
      soleActiveAgentId: null,
      participantNames: ["Alex"],
      unreadCount: 1,
      lastActivityAt: "2026-12-09T11:00:00Z",
    },
  ];
  const detailsById = new Map<string, SidebarAgentRowDetail>([
    ["a-mini-1", { agentKind: "thread", hostId: "dev-mac-mini", hostLabel: "Mac mini", hostOnline: true, isLocalMac: true }],
    ["a-mini-2", { agentKind: "thread", hostId: "dev-mac-mini", hostLabel: "Mac mini", hostOnline: true, isLocalMac: true }],
    ["a-mbp-1", { agentKind: "thread", hostId: "dev-macbook-pro", hostLabel: "MacBook Pro", hostOnline: false, hostPresenceKind: "not_paired", hostPresenceLabel: "Pair host" }],
    ["a-mcp-1", { agentKind: "mcp" }],
    ["a-ext-1", { agentKind: "external" }],
  ]);

  const groups = resolveSidebarDirectMessages({
    roster,
    members,
    viewerUserId: "user-owner",
    conversations,
    agentDetailFor: (id) => detailsById.get(id) ?? null,
  });

  // Dynamic host options key by opaque hostId and place local Mac first then alphabetical remote hosts.
  const hostOptions = collectSidebarHostOptions(groups);
  assert.deepEqual(hostOptions, [
    { id: "dev-mac-mini", label: "Mac mini", isLocalMac: true },
    { id: "dev-macbook-pro", label: "MacBook Pro", isLocalMac: false },
  ]);

  assert.equal(isSidebarFilterActive(DEFAULT_SIDEBAR_AGENTS_PEOPLE_FILTER), false);
  assert.equal(filterSidebarDirectMessages(groups, DEFAULT_SIDEBAR_AGENTS_PEOPLE_FILTER, undefined, hostOptions).total, 6);

  // Kind: Agents only.
  const agentsOnly = filterSidebarDirectMessages(groups, { kindFilter: "agents", runtimeFilter: { kind: "all" } }, undefined, hostOptions);
  assert.equal(agentsOnly.total, 5);
  assert.equal([...agentsOnly.unread, ...agentsOnly.other].every((item) => item.entityKind === "agent"), true);

  // Kind: People only.
  const peopleOnly = filterSidebarDirectMessages(groups, { kindFilter: "people", runtimeFilter: { kind: "all" } }, undefined, hostOptions);
  assert.deepEqual([...peopleOnly.unread, ...peopleOnly.other].map((item) => item.title), ["Alex"]);

  // Kind: Unread only.
  const unreadOnly = filterSidebarDirectMessages(groups, { kindFilter: "unread", runtimeFilter: { kind: "all" } }, undefined, hostOptions);
  assert.deepEqual([...unreadOnly.unread, ...unreadOnly.other].map((item) => item.title), ["Builder", "Alex"]);

  // Host: opaque dev-mac-mini (summary resolves label strictly from current hostOptions).
  const miniFilter = { kindFilter: "all" as const, runtimeFilter: { kind: "host" as const, hostId: "dev-mac-mini" } };
  const miniOnly = filterSidebarDirectMessages(groups, miniFilter, undefined, hostOptions);
  assert.deepEqual([...miniOnly.unread, ...miniOnly.other].map((item) => item.title), ["Builder", "Ops"]);
  assert.equal(formatSidebarFilterSummary(miniFilter, hostOptions), "Mac mini");

  // Stale hostId not present in current scoped hostOptions synchronously drops to inactive with empty summary.
  assert.deepEqual(resolveEffectiveSidebarFilter(miniFilter, []), DEFAULT_SIDEBAR_AGENTS_PEOPLE_FILTER);
  assert.equal(formatSidebarFilterSummary(miniFilter, []), "");
  assert.equal(filterSidebarDirectMessages(groups, miniFilter, undefined, []).total, 6);

  // Host: opaque dev-macbook-pro.
  const mbpOnly = filterSidebarDirectMessages(
    groups,
    { kindFilter: "all", runtimeFilter: { kind: "host", hostId: "dev-macbook-pro" } },
    undefined,
    hostOptions,
  );
  assert.deepEqual([...mbpOnly.unread, ...mbpOnly.other].map((item) => item.title), ["Scout"]);

  // Runtime: MCP and External.
  const mcpOnly = filterSidebarDirectMessages(groups, { kindFilter: "all", runtimeFilter: { kind: "mcp" } }, undefined, hostOptions);
  assert.deepEqual([...mcpOnly.unread, ...mcpOnly.other].map((item) => item.title), ["Reviewer"]);
  const extOnly = filterSidebarDirectMessages(groups, { kindFilter: "all", runtimeFilter: { kind: "external" } }, undefined, hostOptions);
  assert.deepEqual([...extOnly.unread, ...extOnly.other].map((item) => item.title), ["Scribe"]);

  // Combined: Unread + dev-macbook-pro -> empty match.
  const emptyCombinedFilter = {
    kindFilter: "unread" as const,
    runtimeFilter: { kind: "host" as const, hostId: "dev-macbook-pro" },
  };
  const emptyCombined = filterSidebarDirectMessages(groups, emptyCombinedFilter, undefined, hostOptions);
  assert.equal(emptyCombined.total, 0);
  assert.equal(formatSidebarFilterSummary(emptyCombinedFilter, hostOptions), "Unread / MacBook Pro");
});

function channelFixture(role: WorkspaceMemberRecord["role"] = "admin", viewer = "user-owner") {
  const agent = makeSeat();
  const channel = (id: string, overrides: Partial<ChannelRecord> = {}): ChannelRecord => ({
    channelId: id, conversationId: id, slug: id, name: id, isGeneral: false, isPrivate: false,
    unreadCount: 0, archivedAt: null, leadMode: "workspace", ...overrides,
  });
  const member = (channelId: string, createdAt = "2026-12-01"): ChannelMemberRecord => ({
    channelId, kind: "agent", id: agent.principalId, createdAt, isManager: false,
  });
  const members: Record<string, ChannelMemberRecord[]> = {
    named: [member("named")], inherited: [member("inherited")], quiet: [member("quiet")], private: [], open: [],
  };
  const state = {
    listsLoaded: true, activeAccount: { loginId: "login", userId: viewer }, activeWorkspaceId: "ws-a",
    workspaces: [{ workspaceId: "ws-a", workspaceLeadAgentPrincipalId: agent.principalId }],
    roster: [agent, makeSeat({ principalId: "duplicate" })],
    members: [...new Set([viewer, agent.ownerUserId])].map((userId) => ({ userId, role, revokedAt: null })),
    channels: [
      channel("general", { isGeneral: true }),
      channel("named", { leadMode: "agent", leadAgentPrincipalId: agent.principalId }),
      channel("inherited"), channel("quiet", { leadMode: "none" }), channel("private", { isPrivate: true }),
      channel("open"), channel("unknown"), channel("archived", { archivedAt: "2026-12-02" }),
    ],
    channelMembersLoaded: Object.fromEntries(Object.keys(members).map((id) => [id, true])),
    channelMembersByChannel: members,
  } as unknown as WorkspaceControllerState;
  const calls: unknown[] = [];
  const session: AgentChannelSession = {
    principalId: agent.principalId, label: "Lead Builder · Mac mini",
    readPermissions: async () => assert.fail("Roster must not load access"),
    isCurrent: () => true,
    open: (id) => { calls.push(["open", id]); },
    controller: {
      getState: () => state,
      refreshPeople: async () => {},
      loadChannelAccess: async (id) => members[id]!,
      admitChannelMembers: async (id, targets) => {
        calls.push(["join", id, targets]);
        return { ok: true, members: [member(id)] };
      },
      removeChannelMember: async (id, target) => {
        calls.push(["remove", id, target]);
        return { ok: true, members: [] };
      },
    },
  };
  const row = (id: string) => agentChannels(state, agent.principalId).find((item) => item.id === id)!;
  return { agent, session, row, members, member, calls, state };
}

test("native Channels menu and roster agree on explicit, inherited, disabled and implicit leads", () => {
  const { agent, state, session } = channelFixture();
  const menu = threadChannelMenu(session, () => assert.fail(), assert.fail);
  assert.equal(menu.item.label, "Channels · Lead Builder · Mac mini");
  const labels = ["#general · Lead", "#named · Lead", "#inherited · Lead", "#quiet"];
  assert.deepEqual(menu.item.children?.map((item) => item.label), [...labels, "Join channel", "More"]);
  assert.deepEqual(agentRosterDetail(state, agent).channels.map((row) => row.label), labels);
  assert.deepEqual(agentRosterDetail(state, state.roster[1]!).channels, [{ label: "#general", lead: false }]);
  const revoked = { ...state, members: state.members.map((person) => ({ ...person, revokedAt: "2026-12-03" })) };
  assert.equal(agentRosterDetail(revoked, agent).channels.some((row) => row.lead), false);
});

test("opening needs ownership or management, mutations need a manager and a known admission", async () => {
  const owner = channelFixture("member");
  assert.equal(owner.row("named").canOpen, true);
  assert.equal(owner.row("named").canRemove, false);
  assert.equal(owner.row("private"), undefined);
  assert.equal(threadChannelMenu(owner.session, assert.fail, assert.fail).item.children?.some(
    (item) => item.id === "cs-channel-join"), false);
  await runChannelAction(owner.session, "open", owner.row("named"));
  assert.deepEqual(owner.calls, [["open", "named"]]);
  const peer = channelFixture("member", "peer");
  assert.equal(peer.row("named").canOpen, false);
  assert.equal(peer.row("named").canRemove, false);
  await assert.rejects(runChannelAction(peer.session, "open", peer.row("named")), /access changed/);
  assert.deepEqual(peer.calls, []);
  peer.members.private!.push({ kind: "user", id: "peer", channelId: "private", isManager: true, createdAt: null });
  assert.equal(peer.row("private").canJoin, true);
  assert.equal(peer.row("open"), undefined);
  assert.equal(channelQuestion("join", peer.row("private"), peer.agent.name)!.detail, null);
  const manager = channelFixture();
  assert.equal(manager.row("general").canRemove, false);
  assert.equal(manager.row("open").canJoin, true);
  assert.equal(manager.row("named").canJoin, false);
  assert.equal(manager.row("private").canOpen, false);
  assert.equal(manager.row("unknown"), undefined);
  assert.equal(manager.row("archived"), undefined);
  assert.equal(needsManagerRead(manager.state), false);
});

test("roster uses the existing conversations batch and an opened member picker reads at most two views", async () => {
  const { state, agent } = channelFixture("member");
  const summary = Array.from({ length: 80 }, (_, index) => ({
    conversation_id: `ch-${index}`, kind: index === 1 ? "private_channel" : "public_channel",
    slug: `ch-${index}`, joined: index !== 79, lead_mode: "workspace",
    members: [
      { kind: "agent", id: agent.principalId, left_at: index === 78 ? "2026-12-01" : null },
      { kind: "user", id: "other", name: "Private context" },
    ],
  }));
  const { channels } = splitConversations(summary, agent.ownerUserId);
  const batch = { ...state, channels, channelMembersLoaded: {}, channelMembersByChannel: {} };
  const detail = agentRosterDetail(batch, agent);
  assert.equal(detail.channels.length, 78);
  assert.ok(detail.channels.every((item) => item.lead));
  assert.doesNotMatch(JSON.stringify(channels), /Private context|ch-79/);
  assert.equal(needsManagerRead(batch), true);
  const calls: string[] = [];
  const permissions = await readChannelPermissions({
    async read<T>(_context: PinnedAccountContext, request: { resource: string; workspaceId?: string }) {
      calls.push(request.resource);
      assert.equal(request.workspaceId, "ws-a");
      return (request.resource === "channels" ? {
        channels: channels.map((item) => ({
          workspace_id: "ws-a", channel_id: item.channelId, created_by_kind: "user",
          created_by_principal: item.channelId === "ch-78" ? agent.ownerUserId : "other",
        })),
      } : {
        members: [{ channel_id: "ch-1", kind: "user", id: agent.ownerUserId, is_manager: true }],
      }) as T;
    },
  }, { userId: agent.ownerUserId, loginId: "login", viewGeneration: 1, workspaceId: "ws-a", isCurrent: () => true }, batch);
  assert.deepEqual(calls, ["channels", "channel_members"]);
  const rows = agentChannels(batch, agent.principalId, permissions);
  assert.deepEqual(rows.filter((item) => item.canJoin).map((item) => item.id), ["ch-78"]);
  assert.deepEqual(rows.filter((item) => item.canRemove).map((item) => item.id), ["ch-1"]);
  assert.deepEqual(batch.channelMembersLoaded, {});
});

test("sharing access requires confirmation and lead removal explains conditional inheritance", async () => {
  const { session, row, calls, agent } = channelFixture();
  const join = row("private");
  const question = channelQuestion("join", join, session.label)!;
  assert.match(question.title, /Mac mini.*private channel #private/);
  assert.equal(question.detail, null);
  await assert.rejects(runChannelAction(session, "join", join), /Confirm/);
  assert.deepEqual(calls, []);
  await runChannelAction(session, "join", join, true);
  const remove = row("named");
  const removal = channelQuestion("remove", remove, session.label)!;
  assert.match(removal.detail!, /inherit.*if.*access/);
  assert.doesNotMatch(JSON.stringify([question, removal]), /approv|review/i);
  await runChannelAction(session, "remove", remove, true);
  const target = { kind: "agent", id: agent.principalId };
  assert.deepEqual(calls, [["join", "private", [target]], ["remove", "named", target]]);
});

test("re-read rejects an intervening admission, rejoin, removal, lost permission or superseded response", async () => {
  const { session, row, calls, member, members } = channelFixture();
  const join = row("private");
  const named = row("named");
  members.private = [member("private")];
  members.named = [member("named", "2026-12-02")];
  await assert.rejects(runChannelAction(session, "join", join, true), /membership or access changed/);
  await assert.rejects(runChannelAction(session, "remove", named, true), /membership or access changed/);
  members.named = [];
  await assert.rejects(runChannelAction(session, "open", named), /membership or access changed/);
  const peer = channelFixture("member");
  await assert.rejects(runChannelAction(peer.session, "join", join, true), /access changed/);
  await assert.rejects(runChannelAction({
    ...session, controller: { ...session.controller, loadChannelAccess: async () => [] },
  }, "join", row("open"), true), /verify channel membership/);
  assert.deepEqual(calls, []);
  assert.deepEqual(peer.calls, []);
});

test("a workspace switch during a read refuses both opening and changing channel access", async () => {
  for (const action of ["open", "join", "remove"] as const) {
    const { session, row, calls } = channelFixture();
    let workspace = "ws-a";
    const switched = {
      ...session, isCurrent: () => workspace === "ws-a",
      controller: { ...session.controller, loadChannelAccess: async (id: string) => {
        workspace = "ws-b";
        return session.controller.loadChannelAccess(id);
      } },
    };
    await assert.rejects(runChannelAction(switched, action, row(action === "join" ? "private" : "named"), true), /workspace/);
    assert.deepEqual(calls, []);
  }
});

test("roster projects only safe host labels and availability by principal, owner and workspace", () => {
  const { state, agent } = channelFixture();
  const { snapshot } = buildOwnerHostDirectory({
    ownerUserId: agent.ownerUserId, workspaceId: "ws-a", pairedConfigsByDeviceId: new Map(),
    localDeviceId: "dev-mac-mini", localDeviceRunning: true,
    devices: [makeDevice(), makeDevice({ deviceId: "other", label: "Laptop" })],
    bindings: [
      makeBinding({ engineThreadId: "private-thread" }),
      makeBinding({ deviceId: "other", bindingId: "second", principalId: "duplicate" }),
    ],
  });
  const detail = agentRosterDetail(state, agent, snapshot);
  assert.deepEqual(detail.hosts, [{ label: "Mac mini", availability: "Online" }]);
  assert.deepEqual(agentRosterDetail(state, state.roster[1]!, snapshot).hosts, [{ label: "Laptop", availability: "Pair host" }]);
  assert.doesNotMatch(JSON.stringify(detail), /private-thread|dev-mac-mini|bind-1|proj-1|ed25519|ownerUserId/);
  assert.deepEqual(agentRosterDetail(channelFixture("member", "peer").state, agent, snapshot).hosts, []);
  assert.deepEqual(agentRosterDetail(state, agent, { ...snapshot, workspaceId: "ws-b" }).hosts, []);
});
