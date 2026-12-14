import assert from "node:assert/strict";
import test from "node:test";
import {
  FILE_CONTENT_WARNING,
  type ChannelRecord,
  type ConversationRecord,
  type TodoItem,
  type WorkspaceFileRecord,
  type WorkspaceSummary,
} from "../packages/contracts/src/index.ts";
import {
  PALETTE_GROUP_ORDER,
  buildPaletteItems,
  filterPaletteGroups,
} from "../packages/runtime/src/index.ts";

const WORKSPACES: readonly WorkspaceSummary[] = [
  { workspaceId: "ws-1", name: "Northwind", role: "owner", orgId: "org-1" },
  { workspaceId: "ws-2", name: "Harbor Labs", role: "member", orgId: "org-2" },
];

const CHANNELS: readonly ChannelRecord[] = [
  { channelId: "ch-design", conversationId: "ch-design", name: "design-review", slug: "design-review", isGeneral: false, isPrivate: false, unreadCount: 0, archivedAt: null },
  { channelId: "ch-billing", conversationId: "ch-billing", name: "billing-migration", slug: "billing-migration", isGeneral: false, isPrivate: false, unreadCount: 4, archivedAt: null },
  { channelId: "ch-general", conversationId: "ch-general", name: "general", slug: "general", isGeneral: true, isPrivate: false, unreadCount: 0, archivedAt: null },
  { channelId: "ch-old", conversationId: "ch-old", name: "retired-channel", slug: "retired-channel", isGeneral: false, isPrivate: false, unreadCount: 0, archivedAt: "2026-10-01T00:00:00Z" },
  { channelId: "ch-hiring", conversationId: "ch-hiring", name: "hiring", slug: "hiring", isGeneral: false, isPrivate: true, unreadCount: 0, archivedAt: null },
];

const CONVERSATIONS: readonly ConversationRecord[] = [
  { conversationId: "dm-builder", kind: "dm", title: "Builder", participantNames: ["Builder"], peerAgentId: "a-builder", unreadCount: 0, lastActivityAt: null },
  { conversationId: "dm-dev", kind: "dm", peerUserId: "u-dev", title: "Dev Raman", participantNames: ["Dev Raman"], unreadCount: 2, lastActivityAt: null },
];

const MEMBERS = [
  { userId: "u-dev", displayName: "Dev Raman", role: "member", email: null, revokedAt: null },
  { userId: "u-sam", displayName: "Sam", role: "member", email: null, revokedAt: null },
] as const;

const FILES: readonly WorkspaceFileRecord[] = [
  {
    fileId: "f-1",
    name: "billing-lock-graph.png",
    contentType: "image/png",
    sizeBytes: 400_000,
    sha256: null,
    currentVersion: 2,
    uploadedByKind: "agent",
    uploadedBy: "a-builder",
    uploadedAt: "2026-11-30T17:00:00Z",
    downloadUrl: null,
    contentWarning: FILE_CONTENT_WARNING,
    scope: "workspace",
    channelId: null,
    channelSlug: null,
  },
];

const TODOS: readonly TodoItem[] = [
  {
    todoId: "t-1",
    version: 2,
    kind: "approval",
    title: "Approve production billing run",
    notes: "",
    hasNotes: false,
    notesTruncated: false,
    state: "open",
    dueOn: null,
    assignee: { kind: "user", id: "u-maya", label: "Maya Okafor" },
    gate: { kind: "none" },
    gateClear: true,
    offer: null,
    offerPrerequisite: null,
    decisionStatus: null,
    decision: null,
    placement: "channel",
    originChannelId: "ch-billing",
    originConversationId: null,
    commentCount: 0,
    stateAt: "2026-11-30T17:00:00Z",
  },
];

test("buildPaletteItems orders default jump list cleanly, hides archived channels, and omits workspaces when only one exists", () => {
  const items = buildPaletteItems({
    workspaces: WORKSPACES,
    activeWorkspaceId: "ws-1",
    section: "channels",
    activeFeed: { kind: "channel", channelId: "ch-general" },
    channels: CHANNELS,
    conversations: CONVERSATIONS,
    members: MEMBERS,
    files: FILES,
    todos: TODOS,
  });

  // Archived channel is excluded.
  assert.equal(items.some((i) => i.id === "channel:ch-old"), false);

  // Empty query returns only high-signal default groups (channels, conversations, workspaces, sections).
  const initial = filterPaletteGroups(items, "");
  assert.deepEqual(
    initial.groups.map((g) => g.kind),
    ["channels", "conversations", "workspaces", "sections"],
  );
  // General first, then unread channels, then alphabetical.
  assert.deepEqual(
    initial.groups[0]!.items.map((i) => i.label),
    ["general", "billing-migration", "design-review", "hiring"],
  );
  // Unread DM first.
  assert.deepEqual(
    initial.groups[1]!.items.map((i) => i.label),
    ["Dev Raman"],
  );
  assert.equal(filterPaletteGroups(items, "Builder").flat.length, 0);
  assert.equal(filterPaletteGroups(items, "Dev Raman").flat.length, 1);
  assert.deepEqual(filterPaletteGroups(items, "Sam").flat.map((item) => item.target), [
    { type: "person", userId: "u-sam" },
  ]);
  // Active markers set accurately.
  assert.equal(initial.groups[0]!.items[0]!.active, true);
  assert.equal(initial.groups[2]!.items[0]!.active, true);
  assert.equal(initial.groups[2]!.items[0]!.detail, "Current");
  // Flat list matches grouped traversal order.
  assert.deepEqual(
    initial.flat.map((i) => i.id),
    initial.groups.flatMap((g) => g.items.map((i) => i.id)),
  );

  // Single workspace omits workspace switcher entries.
  const singleWs = buildPaletteItems({
    workspaces: [WORKSPACES[0]!],
    activeWorkspaceId: "ws-1",
    section: "files",
    activeFeed: null,
    channels: [],
    conversations: [],
    files: [],
    todos: [],
  });
  assert.equal(singleWs.some((i) => i.group === "workspaces"), false);
});

test("filterPaletteGroups searches across all groups with multi-token matching and relevance ranking", () => {
  const items = buildPaletteItems({
    workspaces: WORKSPACES,
    activeWorkspaceId: "ws-1",
    section: "channels",
    activeFeed: null,
    channels: CHANNELS,
    conversations: CONVERSATIONS,
    members: MEMBERS,
    files: FILES,
    todos: TODOS,
  });

  // Cross-group search hits channel, file, and approval to-do in canonical group order.
  const billing = filterPaletteGroups(items, "billing");
  assert.deepEqual(
    billing.groups.map((g) => g.kind),
    ["channels", "files", "todos"],
  );
  assert.equal(billing.groups[0]!.items[0]!.label, "billing-migration");
  assert.equal(billing.groups[1]!.items[0]!.label, "billing-lock-graph.png");
  assert.equal(billing.groups[2]!.items[0]!.label, "Approve production billing run");

  // Multi-token search matches separated words and keywords (MIME / group / role).
  const multi = filterPaletteGroups(items, "lock png");
  assert.deepEqual(multi.flat.map((i) => i.id), ["file:f-1"]);

  // Exact / prefix / word-boundary matches rank above substring / keyword matches within a group.
  const rankedChannels = buildPaletteItems({
    workspaces: [],
    activeWorkspaceId: "ws-1",
    section: "channels",
    activeFeed: null,
    channels: [
      { channelId: "c1", conversationId: "c1", name: "super-plan-notes", slug: "super-plan-notes", isGeneral: false, isPrivate: false, unreadCount: 0, archivedAt: null },
      { channelId: "c2", conversationId: "c2", name: "airplanes", slug: "airplanes", isGeneral: false, isPrivate: false, unreadCount: 0, archivedAt: null },
      { channelId: "c3", conversationId: "c3", name: "planning", slug: "planning", isGeneral: false, isPrivate: false, unreadCount: 0, archivedAt: null },
      { channelId: "c4", conversationId: "c4", name: "plan", slug: "plan", isGeneral: false, isPrivate: false, unreadCount: 0, archivedAt: null },
    ],
    conversations: [],
    files: [],
    todos: [],
  });
  const planResults = filterPaletteGroups(rankedChannels, "plan");
  assert.deepEqual(
    planResults.groups[0]!.items.map((i) => i.label),
    ["plan", "planning", "super-plan-notes", "airplanes"],
  );

  // Empty result returns clean empty arrays and preserves PALETTE_GROUP_ORDER invariant.
  const none = filterPaletteGroups(items, "no-such-destination-xyz");
  assert.deepEqual(none, { groups: [], flat: [] });
  assert.equal(PALETTE_GROUP_ORDER.length, 7);
});
