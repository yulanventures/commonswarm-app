import assert from "node:assert/strict";
import { test } from "node:test";
import type {
  AgentSeatRecord,
  ConversationRecord,
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  PinnedAccountContext,
} from "../packages/contracts/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  resolveSidebarDirectMessages,
  splitConversations,
  type AgentStatusIndicator,
} from "../packages/runtime/src/index.ts";

function makeAgent(id: string, name: string): AgentSeatRecord {
  return {
    principalId: id,
    name,
    ownerUserId: "user-1",
    model: null,
    transport: "local",
    turnOnly: false,
  };
}

function makeConv(overrides: Partial<ConversationRecord> & { conversationId: string }): ConversationRecord {
  return {
    kind: "dm",
    title: "Peer",
    participantNames: ["Peer"],
    unreadCount: 0,
    readThroughAt: null,
    readThroughId: null,
    lastActivityAt: null,
    ...overrides,
  };
}

test("resolveSidebarDirectMessages lists every active workspace agent, deduplicates collapsed agent group_dms, hides ghost You rows, and splits unread vs other", () => {
  const roster: AgentSeatRecord[] = [
    makeAgent("a-lead", "Lead Bot"),
    makeAgent("a-builder", "Builder Bot"),
    makeAgent("a-ops", "Ops Bot"),
  ];

  const conversations: ConversationRecord[] = [
    // Primary 1:1 DM with Lead Bot (latest)
    makeConv({
      conversationId: "conv-hl-1",
      kind: "dm",
      title: "Lead Bot",
      participantNames: ["Lead Bot"],
      peerAgentId: "a-lead",
      unreadCount: 2,
      lastActivityAt: "2026-12-04T17:10:00Z",
    }),
    // Stale collapsed single-member group_dm with authoritative soleActiveAgentId -> should dedupe!
    makeConv({
      conversationId: "conv-hl-dup",
      kind: "group_dm",
      title: "Lead Bot",
      participantNames: ["Lead Bot"],
      soleActiveAgentId: "a-lead",
      unreadCount: 0,
      lastActivityAt: "2026-12-03T12:00:00Z",
    }),
    // Empty ghost self-DM ("You") -> should hide!
    makeConv({
      conversationId: "conv-ghost-you",
      kind: "dm",
      title: "You",
      participantNames: [],
      unreadCount: 0,
    }),
    // Human 1:1 DM -> preserved!
    makeConv({
      conversationId: "conv-human",
      kind: "dm",
      title: "Alex",
      participantNames: ["Alex"],
      unreadCount: 0,
      lastActivityAt: "2026-12-04T16:00:00Z",
    }),
    // Genuine multi-member group DM -> preserved!
    makeConv({
      conversationId: "conv-group",
      kind: "group_dm",
      title: "Lead Bot, Ops Bot",
      participantNames: ["Lead Bot", "Ops Bot"],
      unreadCount: 1,
      lastActivityAt: "2026-12-04T17:05:00Z",
    }),
    // Revoked agent DM with 0 unread and not active -> omitted!
    makeConv({
      conversationId: "conv-revoked",
      kind: "dm",
      title: "Old Bot",
      participantNames: ["Old Bot"],
      peerAgentId: "a-revoked",
      unreadCount: 0,
    }),
  ];

  const statusMap = new Map<string, AgentStatusIndicator>([
    [
      "a-lead",
      {
        kind: "waiting",
        tone: "needs-you",
        shape: "diamond",
        pulse: false,
        attention: true,
        inlineLabel: "Waiting",
      } as AgentStatusIndicator,
    ],
    [
      "a-builder",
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
    conversations,
    agentStatusFor: (id) => statusMap.get(id) ?? null,
  });

  // Unread/attention bucket: Lead Bot (waiting + 2 unread), group DM (1 unread).
  assert.deepEqual(
    result.unread.map((i) => ({ title: i.title, conversationId: i.conversationId, unreadCount: i.unreadCount })),
    [
      { title: "Lead Bot", conversationId: "conv-hl-1", unreadCount: 2 },
      { title: "Lead Bot, Ops Bot", conversationId: "conv-group", unreadCount: 1 },
    ],
  );

  // Other bucket: Builder Bot (working first!), Alex (recent DM), Ops Bot (no DM yet, still listed!).
  // Zero duplicate Lead Bot, zero ghost You, zero revoked Old Bot!
  assert.deepEqual(
    result.other.map((i) => ({ title: i.title, principalId: i.principalId, conversationId: i.conversationId })),
    [
      { title: "Builder Bot", principalId: "a-builder", conversationId: null },
      { title: "Alex", principalId: null, conversationId: "conv-human" },
      { title: "Ops Bot", principalId: "a-ops", conversationId: null },
    ],
  );
  assert.equal(result.total, 5);
});

test("resolveSidebarDirectMessages keeps a currently active ghost or revoked conversation visible while open", () => {
  const result = resolveSidebarDirectMessages({
    roster: [makeAgent("a-1", "Builder")],
    conversations: [
      makeConv({
        conversationId: "conv-ghost-open",
        kind: "dm",
        title: "You",
        participantNames: [],
        unreadCount: 0,
      }),
    ],
    activeFeed: { kind: "conversation", conversationId: "conv-ghost-open" },
  });

  assert.equal(result.unread.length, 0);
  assert.deepEqual(
    result.other.map((i) => i.title),
    ["Builder", "You"],
  );
});

test("resolveSidebarDirectMessages never matches group_dm by display name and keeps ambiguous or unread group_dms separate", () => {
  const roster: AgentSeatRecord[] = [
    makeAgent("a-1", "Helper"),
    makeAgent("a-2", "Helper"),
  ];

  // Authoritative parsing from splitConversations:
  const { conversations: parsed } = splitConversations(
    [
      {
        conversation_id: "conv-group-agent-1",
        kind: "group_dm",
        members: [
          { kind: "user", id: "user-1", name: "Owner", left_at: null },
          { kind: "agent", id: "a-1", name: "Helper", left_at: null },
          { kind: "user", id: "user-2", name: "Former", left_at: "2026-12-01T00:00:00Z" },
        ],
        unread_count: 0,
      },
      {
        conversation_id: "conv-group-human-same-name",
        kind: "group_dm",
        members: [
          { kind: "user", id: "user-1", name: "Owner", left_at: null },
          { kind: "user", id: "user-3", name: "Helper", left_at: null },
        ],
        unread_count: 0,
      },
    ],
    "user-1",
  );

  assert.equal(parsed.find((c) => c.conversationId === "conv-group-agent-1")?.soleActiveAgentId, "a-1");
  assert.equal(parsed.find((c) => c.conversationId === "conv-group-agent-1")?.peerAgentId, undefined);
  assert.equal(parsed.find((c) => c.conversationId === "conv-group-human-same-name")?.soleActiveAgentId, undefined);

  const result = resolveSidebarDirectMessages({
    roster,
    conversations: [
      ...parsed,
      // Ambiguous group_dm with matching display name but no authoritative soleActiveAgentId -> MUST stay separate!
      makeConv({
        conversationId: "conv-group-ambiguous",
        kind: "group_dm",
        title: "Helper",
        participantNames: ["Helper"],
        unreadCount: 0,
      }),
      // Unread collapsed group_dm with authoritative soleActiveAgentId -> MUST stay separate so unread is reachable!
      makeConv({
        conversationId: "conv-group-unread",
        kind: "group_dm",
        title: "Helper",
        participantNames: ["Helper"],
        soleActiveAgentId: "a-2",
        unreadCount: 3,
      }),
    ],
  });

  // Unread collapsed group_dm stays in unread as its own conversation row, NOT merged into a-2's DM target.
  assert.deepEqual(
    result.unread.map((i) => ({ key: i.key, conversationId: i.conversationId, unreadCount: i.unreadCount })),
    [{ key: "conversation:conv-group-unread", conversationId: "conv-group-unread", unreadCount: 3 }],
  );

  // conv-group-agent-1 (idle, authoritative soleActiveAgentId="a-1") is deduplicated without attaching to a-1's conversationId;
  // conv-group-human-same-name and conv-group-ambiguous MUST remain separate conversation rows!
  const otherKeys = result.other.map((i) => i.key).sort();
  assert.deepEqual(otherKeys, [
    "agent:a-1",
    "agent:a-2",
    "conversation:conv-group-ambiguous",
    "conversation:conv-group-human-same-name",
  ]);
  const a1Row = result.other.find((i) => i.key === "agent:a-1");
  assert.equal(a1Row?.conversationId, null);
});

test("WorkspaceController.openAgentDirectMessage creates a canonical 1:1 DM via conversation_open, refreshes conversations, and selects the feed", async () => {
  const wsId = "11111111-1111-4111-8111-111111111111";
  const userId = "22222222-2222-4222-8222-222222222222";
  const agentId = "33333333-3333-4333-8333-333333333333";
  const createdConvId = "44444444-4444-4444-8444-444444444444";

  const commands: Array<Record<string, unknown>> = [];
  let opened = false;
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
          conversations: opened
            ? [
                {
                  conversation_id: createdConvId,
                  kind: "dm",
                  members: [
                    { kind: "user", id: userId, name: "Owner", left_at: null },
                    { kind: "agent", id: agentId, name: "Ops Bot", left_at: null },
                  ],
                  unread_count: 0,
                },
              ]
            : [],
        } as never;
      }
      if (req.resource === "roster") {
        return {
          agents: [
            {
              principal_id: agentId,
              name: "Ops Bot",
              owner_user_id: userId,
              transport: "local",
              model: null,
            },
          ],
        } as never;
      }
      return { signals: [], members: [], files: [], todos: [], invitations: [] } as never;
    },
    command: async (_pinned: PinnedAccountContext, req) => {
      commands.push({ ...req.command });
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
    Buffer.from(JSON.stringify({ sub: userId, session_id: "sess-1" })).toString("base64url") +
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
          userId,
          email: "owner@example.com",
          displayName: "Owner",
          provider: "github",
        },
      }),
      verifyUser: async () => ({
        userId,
        email: "owner@example.com",
        displayName: "Owner",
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

  const convId = await controller.openAgentDirectMessage(agentId);
  assert.equal(convId, createdConvId);
  assert.deepEqual(commands[0], {
    kind: "conversation_open",
    members: [{ kind: "agent", id: agentId }],
  });
  assert.deepEqual(controller.getState().activeFeed, {
    kind: "conversation",
    conversationId: createdConvId,
  });
  assert.equal(controller.getState().conversations.length, 1);

  controller.destroy();
  accounts.destroy();
});

test("WorkspaceController.openAgentDirectMessage does not hijack selection when newer navigation occurs in the same workspace while awaiting", async () => {
  const wsId = "11111111-1111-4111-8111-111111111111";
  const userId = "22222222-2222-4222-8222-222222222222";
  const agentId = "33333333-3333-4333-8333-333333333333";
  const channelId = "55555555-5555-4555-8555-555555555555";
  const createdConvId = "44444444-4444-4444-8444-444444444444";

  let releaseOpenCommand!: () => void;
  const openCommandGate = new Promise<void>((resolve) => {
    releaseOpenCommand = resolve;
  });
  let opened = false;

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
            { conversation_id: channelId, kind: "general", slug: "general", joined: true, unread_count: 0 },
            ...(opened
              ? [
                  {
                    conversation_id: createdConvId,
                    kind: "dm",
                    members: [
                      { kind: "user", id: userId, name: "Owner", left_at: null },
                      { kind: "agent", id: agentId, name: "Ops Bot", left_at: null },
                    ],
                    unread_count: 0,
                  },
                ]
              : []),
          ],
        } as never;
      }
      if (req.resource === "roster") {
        return {
          agents: [
            {
              principal_id: agentId,
              name: "Ops Bot",
              owner_user_id: userId,
              transport: "local",
              model: null,
            },
          ],
        } as never;
      }
      return { signals: [], messages: [], members: [], files: [], todos: [], invitations: [] } as never;
    },
    command: async (_pinned: PinnedAccountContext, req) => {
      if (req.command.kind === "conversation_open") {
        await openCommandGate;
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
    Buffer.from(JSON.stringify({ sub: userId, session_id: "sess-2" })).toString("base64url") +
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
          userId,
          email: "owner@example.com",
          displayName: "Owner",
          provider: "github",
        },
      }),
      verifyUser: async () => ({
        userId,
        email: "owner@example.com",
        displayName: "Owner",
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

  // Start opening the agent DM, then navigate to #general and switch to roster before the server responds.
  const pendingOpen = controller.openAgentDirectMessage(agentId);
  await controller.selectFeed({ kind: "channel", channelId });
  controller.setSection("roster");

  releaseOpenCommand();
  const result = await pendingOpen;

  assert.equal(result, null);
  assert.equal(controller.getState().section, "roster");
  assert.deepEqual(controller.getState().activeFeed, { kind: "channel", channelId });
  // The conversation list still refreshes cleanly without hijacking activeFeed/section.
  assert.equal(controller.getState().conversations.length, 1);

  controller.destroy();
  accounts.destroy();
});
