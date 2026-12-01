import assert from "node:assert/strict";
import { test } from "node:test";
import { CloudTransportAdapter } from "../packages/cloud-transport/src/index.ts";
import {
  authoredMentionTargets,
  ChatSendRefusedError,
  historyRequest,
  inServerOrder,
  laterCursor,
  markReadCommand,
  mentionEntity,
  mentionsForBody,
  mergeSignals,
  newerCursorOf,
  olderCursorOf,
  parseOlderCursor,
  postSignalCommand,
  signalFromRow,
  splitConversations,
  wireMentions,
  withReplyCounts,
  workspaceMentionTargets,
} from "../packages/runtime/src/chat-wire.ts";

const me = "00000000-0000-4000-8000-000000000001";
const ws = "10000000-0000-4000-8000-000000000001";

/**
 * Rows with exactly the fields the server builds: the conversation summary and the history
 * envelope in the conversation read migrations. Nothing here is a field the shell wishes for.
 */
const listRow = (over: Record<string, unknown>) => ({
  conversation_id: "c0000000-0000-4000-8000-000000000000",
  kind: "public_channel",
  channel_id: "c0000000-0000-4000-8000-000000000000",
  slug: "launch-plan",
  description: null,
  archived_at: null,
  joined: true,
  generation: 1,
  lead_mode: "none",
  lead_agent_principal_id: null,
  members: [],
  notify_level: "all",
  starred: false,
  star_rank: null,
  read_through_at: null,
  read_through_id: null,
  unread_count: 0,
  mention_count: 0,
  last_message_at: null,
  last_message_id: null,
  ...over,
});

test("conversations read: channels, #general and direct messages are told apart by kind", () => {
  const { channels, conversations } = splitConversations(
    [
      listRow({ conversation_id: "c2", channel_id: "c2", kind: "public_channel", slug: "on-call", unread_count: 12 }),
      listRow({ conversation_id: "g1", channel_id: null, kind: "general", slug: "general", unread_count: 1 }),
      listRow({ conversation_id: "c3", channel_id: "c3", kind: "private_channel", slug: "hiring" }),
      listRow({ conversation_id: "c4", channel_id: "c4", kind: "public_channel", slug: "old", archived_at: "2026-11-01T00:00:00Z" }),
      listRow({ conversation_id: "c5", channel_id: "c5", kind: "public_channel", slug: "not-mine", joined: false }),
      listRow({
        conversation_id: "d1", channel_id: null, kind: "dm", slug: null, last_message_at: "2026-11-30T10:00:00Z", unread_count: 2,
        members: [{ kind: "user", id: me, name: "Maya", left_at: null }, { kind: "user", id: "u2", name: "Dev Raman", left_at: null }],
      }),
      listRow({
        conversation_id: "d2", channel_id: null, kind: "group_dm", slug: null, last_message_at: "2026-11-30T11:00:00Z",
        members: [
          { kind: "user", id: me, name: "Maya", left_at: null },
          { kind: "agent", id: "a1", name: "Builder", left_at: null },
          { kind: "user", id: "u3", name: "Gone", left_at: "2026-11-01T00:00:00Z" },
          { kind: "user", id: "u2", name: "Dev Raman", left_at: null },
        ],
      }),
    ],
    me,
  );
  assert.deepEqual(channels.map((c) => [c.slug, c.isGeneral, c.isPrivate, c.unreadCount]), [
    ["general", true, false, 1],
    ["hiring", false, true, 0],
    ["on-call", false, false, 12],
  ]);
  // A channel is read and posted to by its conversation id; #general has no channel id at all.
  assert.ok(channels.every((c) => c.channelId === c.conversationId));
  assert.deepEqual(conversations.map((c) => [c.kind, c.title, c.unreadCount]), [
    ["group_dm", "Builder, Dev Raman", 0],
    ["dm", "Dev Raman", 2],
  ]);
});

test("history rows: names come from who is loaded, replies by thread root, counts from what is loaded", () => {
  const place = { kind: "channel" as const, conversationId: "c2" };
  const nameOf = (kind: "user" | "agent", id: string) => (kind === "agent" ? `agent:${id}` : `user:${id}`);
  const row = (over: Record<string, unknown>) => ({
    id: "s1", workspace_id: ws, from: "u2", from_kind: "user", kind: "note", body: "hello", created_at: "2026-11-30T10:00:00Z",
    channel_id: "c2", thread_root_id: null, attachments: [], recipients: [], audience: "public", ...over,
  });
  const signals = withReplyCounts(
    [
      row({}),
      row({ id: "s2", from: "a1", from_kind: "agent", thread_root_id: "s1", attachments: [{ file_id: "f1", version_n: 1, name: "x.txt", content_type: "text/plain", size_bytes: 3 }] }),
      row({ id: "s3", thread_root_id: "s1", mentions: [{ position: 0, kind: "agent", id: "a1", source: "author" }, { position: 1, kind: "agent", id: "a9", source: "lead" }] }),
      row({ id: "" }),
      row({ id: "s4", from: null }),
    ]
      .map((r) => signalFromRow(r, { workspaceId: ws, place, nameOf }))
      .filter((s) => s !== null),
  );
  assert.deepEqual(signals.map((s) => [s.id, s.parentSignalId, s.replyCount, s.author.displayName]), [
    ["s1", null, 2, "user:u2"],
    ["s2", "s1", 0, "agent:a1"],
    ["s3", "s1", 0, "user:u2"],
  ]);
  assert.deepEqual(signals[1]!.attachmentFileIds, ["f1"]);
  assert.deepEqual(signals[2]!.mentions, [{ kind: "agent", id: "a1", source: "author" }, { kind: "agent", id: "a9", source: "lead" }]);
  assert.equal(signals[0]!.channelId, "c2");
  assert.equal(signals[0]!.conversationId, null);

  // An accepted post returns the same row shape, so a new reply is counted on its root at once.
  const posted = signalFromRow(row({ id: "s5", thread_root_id: "s1" }), { workspaceId: ws, place, nameOf })!;
  assert.equal(withReplyCounts(mergeSignals(signals, [posted, posted]))[0]!.replyCount, 3);
});

test("history paging: the older-page cursor is the server's next_before, and only when there is more", () => {
  const next = { created_at: "2026-11-30T09:00:00.123Z", id: "s0" };
  assert.equal(olderCursorOf({ messages: [], has_more: false, next_before: next }), null);
  const cursor = olderCursorOf({ messages: [], has_more: true, next_before: next });
  assert.deepEqual(parseOlderCursor(cursor), next);
  assert.equal(parseOlderCursor("cursor-older-1"), null, "a made-up cursor string is not a cursor");
  assert.deepEqual(historyRequest("C2", { before: next }), {
    conversation_id: "c2", limit: 50, include_mentions: true, before_created_at: next.created_at, before_id: next.id,
  });
});

test("post command: a public message says so with an empty mention list; a direct message never carries one", () => {
  const channel = { kind: "channel" as const, conversationId: "c2" };
  const dm = { kind: "conversation" as const, conversationId: "d1" };
  const base = { kind: "post_signal", signal_kind: "note", body: "hi", to_user_id: null, to_agent_principal_id: null, in_reply_to: null, about: null };
  assert.deepEqual(postSignalCommand({ body: "hi", place: channel }), { ...base, mentions: [], conversation_id: "c2" });
  assert.deepEqual(postSignalCommand({ body: "hi", place: dm }), { ...base, conversation_id: "d1" });
  assert.deepEqual(markReadCommand("D1", "S9"), { kind: "conversation_mark_read", conversation_id: "d1", through_signal_id: "s9" });
  // In a channel the root places the reply; in a direct message the conversation still goes with it.
  assert.deepEqual(postSignalCommand({ body: "hi", place: channel, threadRootId: "s1" }), { ...base, mentions: [], thread_root_id: "s1" });
  assert.deepEqual(postSignalCommand({ body: "hi", place: dm, threadRootId: "s1" }), { ...base, conversation_id: "d1", thread_root_id: "s1" });
});

test("transport: a command answered 200 with status rejected is a failure, not a success", async () => {
  const b64 = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const replies: Array<Record<string, unknown>> = [
    { status: "rejected", reason: "name_taken", message: "That name is in use." },
    { status: "accepted", ok: true },
    { status: "refused", reason: "stale" },
  ];
  const transport = new CloudTransportAdapter({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: `${b64({ alg: "HS256" })}.${b64({ role: "anon" })}.sig` },
    getAccessToken: async () => "token",
    fetcher: (async () => Response.json(replies.shift())) as typeof fetch,
  });
  const pinned = { userId: me, loginId: "l", workspaceId: ws as string | null, viewGeneration: 1, isCurrent: () => true };
  const send = () => transport.command<Record<string, unknown>>(pinned, { commandId: "command-0001", workspaceId: ws, command: { kind: "rename_agent" } });
  await assert.rejects(send, (error: { status?: number; code?: string; message?: string }) =>
    error.code === "name_taken" && error.message === "That name is in use.");
  assert.equal((await send()).status, "accepted");
  // A household refusal is an answer the caller reads, not a transport failure.
  assert.equal((await send()).status, "refused");
});

test("server order: by time to the millisecond, then by id; the newer position comes from the page and only moves forward", () => {
  const at = (id: string, createdAt: string) => ({ id, createdAt }) as unknown as Parameters<typeof inServerOrder>[0][number];
  // The server truncates to milliseconds before it compares, so these two tie on time and go by id.
  const rows = [at("b", "2026-11-30T10:00:00.123999+00:00"), at("a", "2026-11-30T10:00:00.123001+00:00"), at("z", "2026-11-30T09:59:59Z")];
  assert.deepEqual(inServerOrder(rows).map((row) => row.id), ["z", "a", "b"]);

  const older = { created_at: "2026-11-30T10:00:00.100000+00:00", id: "a" };
  const newer = { created_at: "2026-11-30T10:00:00.200000+00:00", id: "a" };
  assert.deepEqual(newerCursorOf({ next_after: newer }), newer);
  assert.equal(newerCursorOf({ next_after: null }), null, "an empty page has no position");
  assert.deepEqual(laterCursor(newer, older), newer, "a position never moves back");
  assert.deepEqual(laterCursor(older, newer), newer);
  assert.deepEqual(laterCursor(newer, null), newer, "an empty page leaves the position where it was");
  assert.deepEqual(laterCursor(null, null), null);
});

// --- Mentions ---

const people = [
  { userId: "00000000-0000-4000-8000-0000000000A1", displayName: "Dev Raman" },
  { userId: "00000000-0000-4000-8000-0000000000a2", displayName: "Sam" },
  { userId: "00000000-0000-4000-8000-0000000000a3", displayName: "Sam" },
];
const seats = [{ principalId: "00000000-0000-4000-8000-0000000000b1", name: "Builder" }];

test("mentions: the wire says user where the parser says person, and this is the only conversion", () => {
  assert.deepEqual(
    wireMentions([{ kind: "person", id: "ABC" }, { kind: "agent", id: "DEF" }]),
    [{ kind: "user", id: "abc" }, { kind: "agent", id: "def" }],
  );
  assert.deepEqual(mentionEntity({ kind: "user", id: "abc" }), { kind: "person", id: "abc" });
  assert.deepEqual(mentionEntity({ kind: "agent", id: "def" }), { kind: "agent", id: "def" });
});

test("mentions: who a body names, in the order written, each once", () => {
  const targets = workspaceMentionTargets(people, seats);
  assert.deepEqual(mentionsForBody("@Builder and @Dev Raman, then @builder again", targets), {
    ok: true,
    mentions: [
      { kind: "agent", id: "00000000-0000-4000-8000-0000000000b1" },
      { kind: "user", id: "00000000-0000-4000-8000-0000000000a1" },
    ],
  });
  // A word after an at sign that names nobody is plain text, and an address is not a tag.
  assert.deepEqual(mentionsForBody("@nobody wrote to dev@example.test", targets), { ok: true, mentions: [] });
  assert.deepEqual(mentionsForBody("no tags here", targets), { ok: true, mentions: [] });
});

test("mentions: a tag is never dropped in silence", () => {
  const targets = workspaceMentionTargets(people, seats);
  // A name two people share names neither; the sentence says which name.
  const shared = mentionsForBody("@Sam can you look?", targets);
  assert.equal(shared.ok, false);
  assert.equal((shared as { reason: string }).reason, "More than one here is named @Sam. Pick one from the list.");
  // Either of them can still be named by the label the list offers.
  const labels = targets.filter((target) => target.name === "Sam").map((target) => target.label!);
  assert.equal(new Set(labels).size, 2);
  assert.deepEqual(mentionsForBody(`@${labels[1]} can you look?`, targets), {
    ok: true,
    mentions: [{ kind: "user", id: targets.find((target) => target.label === labels[1])!.entity.id.toLowerCase() }],
  });
  // A ninth mention stops the send.
  const crowd = Array.from({ length: 9 }, (_, n) => ({ userId: `00000000-0000-4000-8000-00000000010${n}`, displayName: `Person${n}` }));
  const ninth = mentionsForBody(crowd.map((p) => `@${p.displayName}`).join(" "), workspaceMentionTargets(crowd, []));
  assert.equal(ninth.ok, false);
  assert.equal((ninth as { reason: string }).reason, "A message mentions at most 8. Remove @Person8.");
  // People did not load: a body that may name someone is not sent; one that cannot is.
  assert.equal(mentionsForBody("@Builder hi", null).ok, false);
  assert.deepEqual(mentionsForBody("hi", null), { ok: true, mentions: [] });
  assert.equal(new ChatSendRefusedError("x").name, "ChatSendRefusedError");
});

test("post command: a channel carries the list, a channel thread reply too, a direct message never", () => {
  const mentions = [{ kind: "user" as const, id: "u1" }];
  const base = { kind: "post_signal", signal_kind: "note", body: "hi", to_user_id: null, to_agent_principal_id: null, in_reply_to: null, about: null };
  assert.deepEqual(postSignalCommand({ body: "hi", place: { kind: "channel", conversationId: "c2" }, mentions }), { ...base, mentions, conversation_id: "c2" });
  assert.deepEqual(postSignalCommand({ body: "hi", place: { kind: "channel", conversationId: "c2" }, threadRootId: "s1", mentions }), { ...base, mentions, thread_root_id: "s1" });
  assert.deepEqual(postSignalCommand({ body: "hi", place: { kind: "conversation", conversationId: "d1" }, mentions }), { ...base, conversation_id: "d1" });
});

test("mentions: only the rows the sender wrote can mark the body; the ones the server added cannot", () => {
  const targets = workspaceMentionTargets(people, seats);
  const stored = [
    { kind: "agent" as const, id: "00000000-0000-4000-8000-0000000000B1", source: "lead" },
    { kind: "user" as const, id: "00000000-0000-4000-8000-0000000000A1", source: "author" },
    { kind: "agent" as const, id: "00000000-0000-4000-8000-0000000000b1", source: "thread" },
  ];
  assert.deepEqual(authoredMentionTargets(stored, targets).map((target) => target.name), ["Dev Raman"]);
  assert.deepEqual(authoredMentionTargets(stored.filter((row) => row.source !== "author"), targets), []);
  assert.deepEqual(authoredMentionTargets(undefined, targets), []);
  // Someone mentioned who is no longer among the people loaded is simply not drawn.
  assert.deepEqual(authoredMentionTargets([{ kind: "user", id: "gone", source: "author" }], targets), []);
});
