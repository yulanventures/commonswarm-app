/**
 * What a navigation row's menu does to a channel or a direct message: star, mark read, rename,
 * archive and leave. Each is one command the server already accepts, and each tells the truth
 * about the result: a star the server refuses is taken back, and a refused rename changes
 * nothing.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import type {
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
} from "../packages/runtime/src/index.ts";
import { channelStarCommand, markReadNowCommand } from "../packages/runtime/src/chat-wire.ts";

const WS = "11111111-1111-4111-8111-111111111111";
const OWNER = "22222222-2222-4222-8222-222222222222";
const GENERAL = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const LAUNCH = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const HIRING = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const DM = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
const PEER = "66666666-6666-4666-8666-666666666666";

interface ServerChannel {
  readonly id: string;
  kind: "general" | "public_channel" | "private_channel";
  slug: string;
  starred: boolean;
  unread: number;
  archived: boolean;
  joined: boolean;
}

/** A server that keeps channels and answers the conversations read from them. */
function fakeServer() {
  const channels: ServerChannel[] = [
    { id: GENERAL, kind: "general", slug: "general", starred: false, unread: 0, archived: false, joined: true },
    { id: LAUNCH, kind: "public_channel", slug: "launch", starred: false, unread: 4, archived: false, joined: true },
    { id: HIRING, kind: "private_channel", slug: "hiring", starred: false, unread: 0, archived: false, joined: true },
  ];
  const state = { dmUnread: 2 };
  const commands: Array<Record<string, unknown>> = [];
  const refuse = new Set<string>();
  const byId = (id: unknown) => channels.find((channel) => channel.id === id);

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
        return { workspaces: [{ workspace_id: WS, name: "Studio", role: "owner" }] } as never;
      }
      if (req.resource === "conversations") {
        return {
          conversations: [
            ...channels
              .filter((channel) => !channel.archived && channel.joined)
              .map((channel) => ({
                conversation_id: channel.id,
                channel_id: channel.kind === "general" ? null : channel.id,
                kind: channel.kind,
                slug: channel.slug,
                archived_at: null,
                joined: true,
                members: [],
                starred: channel.starred,
                unread_count: channel.unread,
              })),
            {
              conversation_id: DM,
              channel_id: null,
              kind: "dm",
              slug: null,
              members: [
                { kind: "user", id: OWNER, name: "The Owner", left_at: null },
                { kind: "user", id: PEER, name: "Alex", left_at: null },
              ],
              unread_count: state.dmUnread,
            },
          ],
        } as never;
      }
      if (req.resource === "members") {
        return {
          members: [
            { user_id: OWNER, display_name: "The Owner", role: "owner", revoked_at: null },
            { user_id: PEER, display_name: "Alex", role: "member", revoked_at: null },
          ],
        } as never;
      }
      return { agents: [], signals: [], files: [], todos: [], invitations: [] } as never;
    },
    command: async (_pinned: PinnedAccountContext, req) => {
      const command = { ...req.command } as Record<string, unknown>;
      commands.push(command);
      const kind = String(command.kind);
      if (refuse.has(kind)) throw new Error(`Refused: ${kind}`);
      if (kind === "channel_preference_set") {
        const target = command.channel_id === null ? byId(GENERAL) : byId(command.channel_id);
        if (target) target.starred = command.starred === true;
      } else if (kind === "conversation_mark_read") {
        const target = byId(command.conversation_id);
        if (target) target.unread = 0;
        if (command.conversation_id === DM) state.dmUnread = 0;
      } else if (kind === "channel_rename") {
        const target = byId(command.channel_id);
        if (target) target.slug = String(command.slug);
      } else if (kind === "channel_archive") {
        const target = byId(command.channel_id);
        if (target) target.archived = true;
      } else if (kind === "channel_leave") {
        const target = byId(command.channel_id);
        if (target) target.joined = false;
      }
      return { status: "accepted", ok: true } as never;
    },
    subscribeWorkspaceSignals: async () => ({ unsubscribe: () => undefined }),
  } as EnvironmentTransportPort;
  return { transport, commands, refuse, channels };
}

async function signedInController(transport: EnvironmentTransportPort): Promise<WorkspaceController> {
  const callbackUrl = "https://commonswarm.com/app";
  const accessToken =
    Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url") +
    "." +
    Buffer.from(JSON.stringify({ sub: OWNER, session_id: "sess-1" })).toString("base64url") +
    ".sig";
  const user = { userId: OWNER, email: "owner@example.com", displayName: "The Owner", provider: "github" };
  const accounts = new ShellAccountManager({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" },
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [callbackUrl],
    goTrue: {
      buildPkceAuthorizeUrl: ({ provider, redirectTo, codeChallenge, state }: Record<string, string>) =>
        `https://api.commonswarm.com/auth/v1/authorize?provider=${provider}&redirect_to=${encodeURIComponent(redirectTo ?? "")}&code_challenge=${codeChallenge}&state=${state}`,
      exchangePkceCode: async () => ({
        tokens: { accessToken, refreshToken: "test-refresh", expiresAtMs: Date.now() + 60_000, tokenType: "bearer" },
        user,
      }),
      verifyUser: async () => user,
      refreshSession: async () => {
        throw new Error("unused");
      },
      revokeSession: async () => undefined,
    } as never,
  });
  const { attempt } = accounts.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl });
  await accounts.completeOAuthCallback({
    rawCallbackUrl: `${callbackUrl}?code=ok&state=${attempt.state}`,
    replaceUrl: () => undefined,
  });
  const controller = new WorkspaceController({
    accounts,
    connection: new ShellConnectionManager({ accounts, transport }),
  });
  await controller.refreshWorkspaces();
  await controller.selectWorkspace(WS);
  return controller;
}

const slugs = (controller: WorkspaceController) => controller.getState().channels.map((channel) => channel.slug);
const channelOf = (controller: WorkspaceController, id: string) =>
  controller.getState().channels.find((channel) => channel.channelId === id);

test("wire: a star addresses #general with null, and mark read names only the place", () => {
  assert.deepEqual(channelStarCommand({ channelId: LAUNCH.toUpperCase(), isGeneral: false }, true), {
    kind: "channel_preference_set",
    channel_id: LAUNCH,
    starred: true,
  });
  assert.deepEqual(channelStarCommand({ channelId: GENERAL, isGeneral: true }, false), {
    kind: "channel_preference_set",
    channel_id: null,
    starred: false,
  });
  // No message id: the server reads the place through whatever is newest by now.
  assert.deepEqual(markReadNowCommand(DM.toUpperCase()), { kind: "conversation_mark_read", conversation_id: DM });
});

test("wire: #general leads, then the person's starred channels, then the rest by name", () => {
  const row = (id: string, slug: string, over: Record<string, unknown> = {}) => ({
    conversation_id: id,
    channel_id: id,
    kind: "public_channel",
    slug,
    archived_at: null,
    joined: true,
    members: [],
    unread_count: 0,
    ...over,
  });
  const { channels } = splitConversations(
    [
      row("c-alpha", "alpha"),
      row("c-zulu", "zulu", { starred: true }),
      row("c-mike", "mike", { starred: "true" }),
      row("c-general", "general", { kind: "general", channel_id: null }),
      row("c-bravo", "bravo", { starred: true }),
    ],
    OWNER,
  );
  assert.deepEqual(channels.map((channel) => [channel.slug, channel.starred === true]), [
    ["general", false],
    ["bravo", true],
    ["zulu", true],
    ["alpha", false],
    // Only a boolean true is a star.
    ["mike", false],
  ]);
});

test("a star shows at once, survives the next read, and is taken back when the server refuses", async () => {
  const server = fakeServer();
  const controller = await signedInController(server.transport);
  assert.deepEqual(slugs(controller), ["general", "hiring", "launch"]);

  await controller.setChannelStarred(LAUNCH, true);
  assert.deepEqual(server.commands.at(-1), { kind: "channel_preference_set", channel_id: LAUNCH, starred: true });
  assert.equal(channelOf(controller, LAUNCH)?.starred, true);
  assert.deepEqual(slugs(controller), ["general", "launch", "hiring"], "a starred channel moves up");

  await controller.setChannelStarred(GENERAL, true);
  assert.deepEqual(server.commands.at(-1), { kind: "channel_preference_set", channel_id: null, starred: true });

  server.refuse.add("channel_preference_set");
  await assert.rejects(controller.setChannelStarred(LAUNCH, false), /Refused/);
  assert.equal(channelOf(controller, LAUNCH)?.starred, true, "a refused unstar leaves the star");
  await assert.rejects(controller.setChannelStarred(HIRING, true), /Refused/);
  assert.notEqual(channelOf(controller, HIRING)?.starred, true, "a refused star is taken back");

  // A channel that is not in the list sends nothing.
  const sent = server.commands.length;
  await controller.setChannelStarred("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", true);
  assert.equal(server.commands.length, sent);
  controller.destroy();
});

test("mark read clears each place the server accepted and reports the one it refused", async () => {
  const server = fakeServer();
  const controller = await signedInController(server.transport);
  assert.equal(channelOf(controller, LAUNCH)?.unreadCount, 4);
  assert.equal(controller.getState().conversations.find((entry) => entry.conversationId === DM)?.unreadCount, 2);

  // One row can stand for several conversations; a repeated id is sent once.
  await controller.markConversationsRead([LAUNCH, DM.toUpperCase(), LAUNCH]);
  assert.deepEqual(server.commands.slice(-2), [
    { kind: "conversation_mark_read", conversation_id: LAUNCH },
    { kind: "conversation_mark_read", conversation_id: DM },
  ]);
  assert.equal(channelOf(controller, LAUNCH)?.unreadCount, 0);
  assert.equal(controller.getState().conversations.find((entry) => entry.conversationId === DM)?.unreadCount, 0);

  const sent = server.commands.length;
  await controller.markConversationsRead([]);
  assert.equal(server.commands.length, sent, "nothing to mark sends nothing");

  server.refuse.add("conversation_mark_read");
  await assert.rejects(controller.markConversationsRead([HIRING]), /Refused/);
  controller.destroy();
});

test("rename sends the slug of what was typed and changes nothing when refused", async () => {
  const server = fakeServer();
  const controller = await signedInController(server.transport);

  await controller.renameChannel(LAUNCH, "  Launch Plan 2 ");
  assert.deepEqual(server.commands.at(-1), { kind: "channel_rename", channel_id: LAUNCH, slug: "launch-plan-2" });
  assert.equal(channelOf(controller, LAUNCH)?.slug, "launch-plan-2");

  // A name with nothing a slug can keep sends nothing.
  const sent = server.commands.length;
  await controller.renameChannel(LAUNCH, "   ");
  assert.equal(server.commands.length, sent);

  server.refuse.add("channel_rename");
  await assert.rejects(controller.renameChannel(LAUNCH, "taken"), /Refused/);
  assert.equal(channelOf(controller, LAUNCH)?.slug, "launch-plan-2");
  controller.destroy();
});

test("archiving or leaving the open channel puts the person in #general", async () => {
  const server = fakeServer();
  const controller = await signedInController(server.transport);

  await controller.selectFeed({ kind: "channel", channelId: LAUNCH });
  await controller.archiveChannel(LAUNCH);
  assert.deepEqual(server.commands.at(-1), { kind: "channel_archive", channel_id: LAUNCH });
  assert.deepEqual(slugs(controller), ["general", "hiring"]);
  assert.deepEqual(controller.getState().activeFeed, { kind: "channel", channelId: GENERAL });

  // Leaving a channel that is not open keeps the person where they are.
  await controller.leaveChannel(HIRING);
  assert.deepEqual(server.commands.at(-1), { kind: "channel_leave", channel_id: HIRING });
  assert.deepEqual(slugs(controller), ["general"]);
  assert.deepEqual(controller.getState().activeFeed, { kind: "channel", channelId: GENERAL });
  controller.destroy();
});

test("a refused archive or leave keeps the channel in the list", async () => {
  const server = fakeServer();
  const controller = await signedInController(server.transport);
  server.refuse.add("channel_archive");
  server.refuse.add("channel_leave");
  await assert.rejects(controller.archiveChannel(LAUNCH), /Refused/);
  await assert.rejects(controller.leaveChannel(HIRING), /Refused/);
  assert.deepEqual(slugs(controller), ["general", "hiring", "launch"]);
  controller.destroy();
});

test("a row that stands for several conversations names each unread one, so Mark read covers them all", () => {
  const { conversations } = splitConversations(
    [
      {
        conversation_id: "dm-alex",
        kind: "dm",
        members: [
          { kind: "user", id: OWNER, name: "The Owner", left_at: null },
          { kind: "user", id: PEER, name: "Alex", left_at: null },
        ],
        unread_count: 2,
        last_message_at: "2026-12-07T18:10:00Z",
      },
      {
        conversation_id: "dm-agent-a",
        kind: "dm",
        members: [
          { kind: "user", id: OWNER, name: "The Owner", left_at: null },
          { kind: "agent", id: "agent-1", name: "Scout", left_at: null },
        ],
        unread_count: 3,
        last_message_at: "2026-12-07T18:00:00Z",
      },
      {
        conversation_id: "dm-agent-b",
        kind: "dm",
        members: [
          { kind: "user", id: OWNER, name: "The Owner", left_at: null },
          { kind: "agent", id: "agent-1", name: "Scout", left_at: null },
        ],
        unread_count: 1,
        last_message_at: "2026-12-07T17:00:00Z",
      },
      {
        conversation_id: "dm-agent-read",
        kind: "dm",
        members: [
          { kind: "user", id: OWNER, name: "The Owner", left_at: null },
          { kind: "agent", id: "agent-2", name: "Builder", left_at: null },
        ],
        unread_count: 0,
        last_message_at: "2026-12-07T16:00:00Z",
      },
    ],
    OWNER,
  );
  const seat = (principalId: string, name: string) => ({
    principalId,
    name,
    ownerUserId: OWNER,
    model: null,
    transport: "hosted_mcp" as const,
    turnOnly: false,
  });
  const result = resolveSidebarDirectMessages({
    conversations,
    roster: [seat("agent-1", "Scout"), seat("agent-2", "Builder")],
    members: [
      { userId: OWNER, name: "The Owner", role: "owner", revokedAt: null },
      { userId: PEER, name: "Alex", role: "member", revokedAt: null },
    ],
    viewerUserId: OWNER,
  });
  const rows = [...result.unread, ...result.other];
  const scout = rows.find((row) => row.principalId === "agent-1");
  assert.equal(scout?.unreadCount, 4);
  assert.deepEqual([...(scout?.unreadConversationIds ?? [])].sort(), ["dm-agent-a", "dm-agent-b"]);
  assert.deepEqual(rows.find((row) => row.principalId === "agent-2")?.unreadConversationIds, []);
  assert.deepEqual(rows.find((row) => row.userId === PEER)?.unreadConversationIds, ["dm-alex"]);
});
