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
} from "../packages/runtime/src/index.ts";
import type {
  AgentThreadBindingDescriptor,
  HostDeviceDescriptor,
  HostThreadSummary,
} from "../packages/session-client/src/index.ts";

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
