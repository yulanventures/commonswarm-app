import assert from "node:assert/strict";
import { test } from "node:test";
import type {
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

test("an old agent DM, collapsed agent group or empty self conversation never becomes a People row", () => {
  const conversations = [
    makeConv({ conversationId: "dm-agent", peerAgentId: "a-1", unreadCount: 2 }),
    makeConv({ conversationId: "group-agent", kind: "group_dm", soleActiveAgentId: "a-1", unreadCount: 1 }),
    makeConv({ conversationId: "empty", participantNames: [] }),
    makeConv({ conversationId: "self", peerUserId: "ME", unreadCount: 3 }),
    makeConv({ conversationId: "former", peerUserId: "former", unreadCount: 1 }),
    makeConv({ conversationId: "empty-group", kind: "group_dm", participantNames: [] }),
  ];
  for (const { conversationId } of conversations) {
    assert.deepEqual(resolveSidebarDirectMessages({
      viewerUserId: "me", conversations, activeFeed: { kind: "conversation", conversationId },
      members: [{ userId: "former", displayName: "Former", email: null, role: "member", revokedAt: "yesterday" }],
    }), []);
  }
});

test("one human keeps their open DM, unread sum and all mark-read targets across duplicate rows", () => {
  const conversations = [
    makeConv({ conversationId: "old", peerUserId: "ALEX", unreadCount: 1 }),
    makeConv({ conversationId: "new", peerUserId: "alex", unreadCount: 3 }),
    makeConv({ conversationId: "unrelated", peerAgentId: "alex", unreadCount: 5 }),
    makeConv({ conversationId: "peer", peerUserId: "another", title: "Peer" }),
  ];
  const rows = resolveSidebarDirectMessages({ conversations, activeFeed: { kind: "conversation", conversationId: "old" } });
  assert.equal(rows.length, 2);
  assert.equal(rows[0]?.key, "person:alex");
  assert.equal(rows[0]?.conversationId, "old");
  assert.equal(rows[0]?.unreadCount, 4);
  assert.deepEqual(rows[0]?.unreadConversationIds, ["old", "new"]);
  assert.equal(resolveSidebarDirectMessages({ conversations })[0]?.conversationId, "new");
});

test("a real group with the same title as an agent stays separate by identity", () => {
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

  assert.deepEqual(resolveSidebarDirectMessages({ conversations: parsed }).map((row) => row.key),
    ["conversation:conv-group-human-same-name"]);
});

test("WorkspaceController.openUserDirectMessage does not hijack selection when newer navigation occurs in the same workspace while awaiting", async () => {
  const wsId = "11111111-1111-4111-8111-111111111111";
  const userId = "22222222-2222-4222-8222-222222222222";
  const peerId = "33333333-3333-4333-8333-333333333333";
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
                      { kind: "user", id: peerId, name: "Alex", left_at: null },
                    ],
                    unread_count: 0,
                  },
                ]
              : []),
          ],
        } as never;
      }
      if (req.resource === "roster") return { agents: [] } as never;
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

  // Start opening a human DM, then navigate to #general and switch to roster before the server responds.
  const pendingOpen = controller.openUserDirectMessage(peerId);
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
