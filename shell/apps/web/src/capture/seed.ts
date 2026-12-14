/**
 * Seeded workspace for captures. Realistic volume and wording, no real people or secrets.
 * The capture build is never part of a release artifact.
 */
import type { AgentWorkFacts, HomeOverview } from "../../../../../src/protocol/home-contract.ts";
import { workspaceOverviewFrom, type WorkspaceControllerState } from "../../../../packages/runtime/src/index.ts";
import {
  FILE_CONTENT_WARNING,
  type AskChoiceState,
  type DecisionAsk,
  type SignalRecord,
  type TodoItem,
  type WaitingTodoEntry,
} from "../../../../packages/contracts/src/index.ts";

const WS = "ws-northwind";
const at = (minutesAgo: number) => new Date(Date.UTC(2026, 10, 30, 17, 42) - minutesAgo * 60_000).toISOString();

function signal(id: string, author: [kind: "user" | "agent", id: string, name: string], minutesAgo: number, body: string, extra: Partial<SignalRecord> = {}): SignalRecord {
  return {
    id,
    workspaceId: WS,
    channelId: "ch-launch",
    conversationId: null,
    parentSignalId: null,
    kind: "note",
    body,
    author: { kind: author[0], id: author[1], displayName: author[2] },
    createdAt: at(minutesAgo),
    replyCount: 0,
    attachmentFileIds: [],
    ...extra,
  };
}

function todo(id: string, title: string, extra: Partial<TodoItem> = {}): TodoItem {
  return {
    todoId: id,
    version: 1,
    kind: "task",
    title,
    notes: "",
    hasNotes: false,
    notesTruncated: false,
    state: "open",
    dueOn: null,
    assignee: null,
    gate: { kind: "none" },
    gateClear: true,
    offer: null,
    offerPrerequisite: null,
    decisionStatus: null,
    decision: null,
    placement: "workspace",
    originChannelId: null,
    originConversationId: null,
    commentCount: 0,
    stateAt: at(30),
    ...extra,
  };
}

const maya: ["user", string, string] = ["user", "u-maya", "Maya Okafor"];
const dev: ["user", string, string] = ["user", "u-dev", "Dev Raman"];
const builder: ["agent", string, string] = ["agent", "a-builder", "Builder"];
const reviewer: ["agent", string, string] = ["agent", "a-reviewer", "Reviewer"];

const facts = (over: Partial<AgentWorkFacts>): AgentWorkFacts => ({
  transport: "local", turn_only: false, connection: "live", last_activity_at: null, messages_waiting_since: null,
  messages_waiting_count: 0, wake: { watcher_at: null, channel_at: null, listener_at: null, turn_at: null }, doing: null, working_on: null, ...over,
});
const listening = (minutesAgo: number) => ({ watcher_at: null, channel_at: null, listener_at: at(minutesAgo), turn_at: null });
const NO_QUEUE = { working: 0, up_next: 0, not_yet: 0, requests: 0 };

/**
 * The fleet the Agents page is captured on: seven agents of three people, one in each state the
 * shared status function tells apart. The roster is who is here; the overview below says what
 * each is doing.
 */
export const SEED_FLEET: WorkspaceControllerState["roster"] = [
  { principalId: "a-builder", isThreadAgent: true, name: "Builder", ownerUserId: "u-maya", transport: "local", turnOnly: false, model: "claude" },
  { principalId: "a-ops", isThreadAgent: true, name: "Ops", ownerUserId: "u-maya", transport: "local", turnOnly: false, model: null },
  { principalId: "a-reviewer", name: "Reviewer", ownerUserId: "u-dev", transport: "hosted_mcp", model: "claude" },
  { principalId: "a-runner", isThreadAgent: true, name: "Runner", ownerUserId: "u-dev", transport: "local", turnOnly: false, model: "codex" },
  { principalId: "a-scribe", isThreadAgent: true, name: "Scribe", ownerUserId: "u-dev", transport: "local", turnOnly: false, model: "claude" },
  { principalId: "a-notes", name: "Notetaker", ownerUserId: "u-priya", transport: "hosted_mcp", model: null },
  { principalId: "a-scout", isThreadAgent: true, name: "Scout", ownerUserId: "u-priya", transport: "local", turnOnly: false, model: "claude" },
];

/**
 * The home overview as the server answers it, typed by the shared contract so a field the
 * server does not send cannot be invented here. The page is drawn from what the app's own
 * parser makes of it.
 */
const RAW_OVERVIEW: HomeOverview = {
  viewer_user_id: "u-maya",
  generated_at: at(0),
  workspaces: [
    {
      workspace_id: WS, name: "Northwind", role: "owner", last_seen_at: at(30), new_messages: 3,
      content: { open_todos: 4, lists: 2, docs: 5, files: 3 },
      people: [
        {
          user_id: "u-maya", display_name: "Maya Okafor", role: "owner", is_viewer: true,
          agents: [
            // Working on a to-do the reader may see, with a listener verified a minute ago.
            { principal_id: "a-builder", name: "Builder", queue: { working: 1, up_next: 2, not_yet: 0, requests: 1 },
              status: { work: "working", facts: facts({ last_activity_at: at(4), wake: listening(1), doing: { todo_id: "t-migrate", title: "Batch the invoice backfill and rerun the dry run", since: at(38) } }) } },
            // Its key ended: a fault, whatever it last did.
            { principal_id: "a-ops", name: "Ops", queue: NO_QUEUE,
              status: { work: "disconnected", facts: facts({ connection: "key_ended", last_activity_at: at(2900) }) } },
          ],
        },
        {
          user_id: "u-dev", display_name: "Dev Raman", role: "admin", is_viewer: false,
          agents: [
            // A hosted agent with two messages waiting for it.
            { principal_id: "a-reviewer", name: "Reviewer", queue: { working: 0, up_next: 1, not_yet: 0, requests: 0 },
              status: { work: "idle", facts: facts({ transport: "hosted_mcp", turn_only: true, last_activity_at: at(39), messages_waiting_since: at(12), messages_waiting_count: 2 }) } },
            // Connected, with no listener heard from for hours.
            { principal_id: "a-runner", name: "Runner", queue: NO_QUEUE,
              status: { work: "idle", facts: facts({ last_activity_at: at(190), wake: listening(200) }) } },
            // Working on a to-do the reader may not see: the server sends no title.
            { principal_id: "a-scribe", name: "Scribe", queue: { working: 1, up_next: 0, not_yet: 0, requests: 0 },
              status: { work: "working", facts: facts({ last_activity_at: at(1), doing: { todo_id: "t-private", title: null, since: at(9) } }) } },
          ],
        },
        {
          user_id: "u-priya", display_name: "Priya Nair", role: "member", is_viewer: false,
          agents: [
            // A hosted agent that checks when it is opened.
            { principal_id: "a-notes", name: "Notetaker", queue: NO_QUEUE,
              status: { work: "idle", facts: facts({ transport: "hosted_mcp", turn_only: true, last_activity_at: at(125) }) } },
            // Idle, listening, verified half a minute ago.
            { principal_id: "a-scout", name: "Scout", queue: NO_QUEUE,
              status: { work: "idle", facts: facts({ last_activity_at: at(52), wake: listening(0.5) }) } },
          ],
        },
      ],
      needs_you: { asks: [], assigned: [], waiting: [] },
    },
  ],
};
export const SEED_OVERVIEW = workspaceOverviewFrom(RAW_OVERVIEW, WS)!;

/**
 * The same answer with what a real one can lack: Scout is not described (the overview stops at
 * fifty agents), and Runner comes with a state word this build does not know.
 */
export const SEED_OVERVIEW_PARTIAL = workspaceOverviewFrom(
  {
    ...RAW_OVERVIEW,
    workspaces: RAW_OVERVIEW.workspaces.map((workspace) => ({
      ...workspace,
      people: workspace.people.map((person) => ({
        ...person,
        agents: person.agents
          .filter((agent) => agent.principal_id !== "a-scout")
          .map((agent) => (agent.principal_id === "a-runner" ? { ...agent, status: { ...agent.status, work: "hibernating" } } : agent)),
      })),
    })),
  },
  WS,
)!;

const ASK_CHOICE_ID = "11111111-1111-4111-8111-111111111111";
const ASK_PLAIN_ID = "22222222-2222-4222-8222-222222222222";

export const SEED_WAITING_ASKS: readonly DecisionAsk[] = [
  {
    signal_id: ASK_CHOICE_ID,
    from: { kind: "agent", id: "a-builder", name: "Builder" },
    body: "Staging migration passed with 180ms max lock time.\n\nWhich deploy window should I schedule for the production backfill?",
    created_at: at(4),
    until: at(-120),
    conversation_id: "ch-launch",
    conversation_kind: "public_channel",
    reraised: null,
  },
  {
    signal_id: ASK_PLAIN_ID,
    from: { kind: "agent", id: "a-reviewer", name: "Reviewer" },
    body: "Should the billing runbook keep the legacy retry flag documented until January?",
    created_at: at(28),
    until: at(-240),
    conversation_id: "ch-billing",
    conversation_kind: "public_channel",
    reraised: { count: 1, last_at: at(9) },
  },
];

export const SEED_WAITING_ASK_CHOICES: Readonly<Record<string, AskChoiceState>> = {
  [ASK_CHOICE_ID]: {
    signalId: ASK_CHOICE_ID,
    multi: false,
    options: [
      {
        id: "tonight",
        label: "Tonight at 22:10 after the backup",
        description: "Low traffic window; Dev is already watching the lock graph.",
        recommended: true,
      },
      {
        id: "tomorrow",
        label: "Tomorrow morning at 09:00",
        description: "Full team awake, higher invoice write volume.",
      },
      {
        id: "hold",
        label: "Hold until pricing copy ships",
      },
    ],
    answer: null,
  },
};

export const SEED_WAITING_TODOS: readonly WaitingTodoEntry[] = [
  {
    todo_id: "t1",
    title: "Approve production run of the billing migration",
    state: "open",
    due_on: "2026-12-01",
    reason: "assigned",
    agent_id: null,
    state_at: at(12),
    placement: "channel",
    channel_id: "ch-launch",
    conversation_id: null,
    version: 3,
    kind: "approval",
    notes_preview: "Batches of 5,000 rows with 200ms pause; rollback script verified on staging.",
    notes_truncated: false,
    requested_by: { kind: "agent", id: "a-builder", name: "Builder" },
  },
  {
    todo_id: "t2",
    title: "Run nightly invoice reconciliation backfill",
    state: "open",
    due_on: "2026-12-02",
    reason: "request",
    agent_id: "a-builder",
    state_at: at(18),
    placement: "channel",
    channel_id: "ch-billing",
    conversation_id: null,
    offer_id: "offer-t2",
    version: 2,
    kind: "task",
    notes_preview: "Touches 2.1M historical rows and writes reconciliation totals to the archive table",
    notes_truncated: true,
    requested_by: { kind: "user", id: "u-dev", name: "Dev Raman" },
    offer_to: { kind: "agent", id: "a-builder", name: "Builder" },
    offer_start: "queue",
    offer_gate: { kind: "none" },
  },
  {
    todo_id: "t3",
    title: "Rotate the staging API token",
    state: "open",
    due_on: "2026-12-02",
    reason: "assigned",
    agent_id: null,
    state_at: at(45),
    placement: "workspace",
    channel_id: null,
    conversation_id: null,
    version: 1,
    kind: "task",
    requested_by: { kind: "user", id: "u-dev", name: "Dev Raman" },
  },
];

export const SEED_FILES: WorkspaceControllerState["files"] = [
  {
    fileId: "f1111111-1111-4111-8111-111111111111",
    name: "billing-lock-graph.png",
    contentType: "image/png",
    sizeBytes: 428_640,
    sha256: "a4f2c90b1d8e3f44556677889900aabbccddeeff00112233445566778899aabb",
    currentVersion: 2,
    uploadedByKind: "agent",
    uploadedBy: "a-builder",
    uploadedAt: at(14),
    downloadUrl: null,
    contentWarning: FILE_CONTENT_WARNING,
    scope: "channel",
    channelId: "ch-billing",
    channelSlug: "billing-migration",
  },
  {
    fileId: "f2222222-2222-4222-8222-222222222222",
    name: "december-launch-plan.pdf",
    contentType: "application/pdf",
    sizeBytes: 1_842_120,
    sha256: "b1e4d8c7a6f59483726150493827160594837261504938271605948372615049",
    currentVersion: 1,
    uploadedByKind: "user",
    uploadedBy: "u-maya",
    uploadedAt: at(52),
    downloadUrl: null,
    contentWarning: FILE_CONTENT_WARNING,
    scope: "channel",
    channelId: "ch-launch",
    channelSlug: "launch-plan",
  },
  {
    fileId: "f3333333-3333-4333-8333-333333333333",
    name: "staging-backfill-metrics.csv",
    contentType: "text/csv",
    sizeBytes: 94_310,
    sha256: "c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3",
    currentVersion: 1,
    uploadedByKind: "agent",
    uploadedBy: "a-reviewer",
    uploadedAt: at(185),
    downloadUrl: null,
    contentWarning: FILE_CONTENT_WARNING,
    scope: "channel",
    channelId: "ch-billing",
    channelSlug: "billing-migration",
  },
  {
    fileId: "f4444444-4444-4444-8444-444444444444",
    name: "architecture-diagram.svg",
    contentType: "image/svg+xml",
    sizeBytes: 18_420,
    sha256: "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5",
    currentVersion: 1,
    uploadedByKind: "user",
    uploadedBy: "u-dev",
    uploadedAt: at(420),
    downloadUrl: null,
    contentWarning: FILE_CONTENT_WARNING,
    scope: "workspace",
    channelId: null,
    channelSlug: null,
  },
  {
    fileId: "f5555555-5555-4555-8555-555555555555",
    name: "migration-dry-run-notes.md",
    contentType: "text/markdown",
    sizeBytes: 6_480,
    sha256: "e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6",
    currentVersion: 3,
    uploadedByKind: "user",
    uploadedBy: "u-priya",
    uploadedAt: at(1820),
    downloadUrl: null,
    contentWarning: FILE_CONTENT_WARNING,
    scope: "workspace",
    channelId: null,
    channelSlug: null,
  },
];

export const SEED_STATE: WorkspaceControllerState = {
  activeAccount: { userId: "u-maya", loginId: "login-maya", label: "Maya Okafor", email: "maya@northwind.example", addedAt: at(9000), lastUsedAt: at(1) },
  accounts: [
    { userId: "u-maya", loginId: "login-maya", label: "Maya Okafor", email: "maya@northwind.example", addedAt: at(9000), lastUsedAt: at(1) },
    { userId: "u-maya-2", loginId: "login-maya-2", label: "Maya (Harbor Labs)", email: "maya@harborlabs.example", addedAt: at(4000), lastUsedAt: at(600) },
  ],
  activeWorkspaceId: WS,
  workspaces: [
    { workspaceId: WS, workspaceLeadAgentPrincipalId: "a-builder", name: "Northwind", role: "owner", orgId: "org-northwind" },
    { workspaceId: "ws-harbor", name: "Harbor Labs", role: "member", orgId: "org-harbor" },
    { workspaceId: "ws-field", name: "Field Ops", role: "admin", orgId: "org-northwind" },
  ],
  section: "channels",
  connectionStatus: "connected",
  authRecoveryRequired: false,
  capabilities: {
    supportsCloudWorkspaces: true,
    supportsRealtimeSignals: true,
    supportsLocalWorktrees: false,
    supportsInlineDiffs: false,
    supportsTerminal: false,
    supportsAcpProviders: false,
  },
  loading: false,
  listsLoaded: true,
  error: null,
  channels: [
    { channelId: "ch-general", conversationId: "ch-general", name: "general", slug: "general", isGeneral: true, isPrivate: false, unreadCount: 0, archivedAt: null },
    { channelId: "ch-launch", conversationId: "ch-launch", name: "launch-plan", slug: "launch-plan", leadMode: "workspace", isGeneral: false, isPrivate: false, unreadCount: 0, archivedAt: null },
    { channelId: "ch-billing", conversationId: "ch-billing", name: "billing-migration", slug: "billing-migration", isGeneral: false, isPrivate: false, unreadCount: 4, archivedAt: null },
    { channelId: "ch-oncall", conversationId: "ch-oncall", name: "on-call", slug: "on-call", isGeneral: false, isPrivate: false, unreadCount: 12, archivedAt: null },
    { channelId: "ch-design", conversationId: "ch-design", name: "design-review", slug: "design-review", isGeneral: false, isPrivate: false, unreadCount: 0, archivedAt: null },
    { channelId: "ch-hiring", conversationId: "ch-hiring", name: "hiring", slug: "hiring", isGeneral: false, isPrivate: true, unreadCount: 0, archivedAt: null },
  ],
  conversations: [
    { conversationId: "dm-dev", kind: "dm", peerUserId: "u-dev", title: "Dev Raman", participantNames: ["Dev Raman"], unreadCount: 2, readThroughAt: at(21), readThroughId: "d2", lastActivityAt: at(6) },
    { conversationId: "dm-builder", kind: "dm", title: "Builder", participantNames: ["Builder"], peerAgentId: "a-builder", unreadCount: 0, lastActivityAt: at(18) },
    { conversationId: "dm-group", kind: "group_dm", title: "Dev, Reviewer, Priya", participantNames: ["Dev Raman", "Reviewer", "Priya Nair"], unreadCount: 0, lastActivityAt: at(140) },
  ],
  activeFeed: { kind: "channel", channelId: "ch-launch" },
  signals: [
    signal("s1", maya, 96, "Launch checklist is in the Brain under [[launch-plan]]. Two open items:\n\n- [ ] Pricing page copy\n- [x] Migration dry run on staging"),
    signal("s2", builder, 88, "Dry run finished on the staging copy.\n\n| Step | Rows | Time |\n|---|---|---|\n| Apply 41 migrations | n/a | 1m 36s |\n| Backfill invoice totals | 2.1M | 96s |\n\nThe backfill is the slow step.", {
      kind: "working-on",
      replyCount: 3,
      reactions: [
        { emoji: "👀", count: 2, actors: [{ kind: "user", id: "u-maya" }, { kind: "user", id: "u-dev" }] },
      ],
    }),
    signal("r1", dev, 84, "Does the backfill hold a lock?", { parentSignalId: "s2" }),
    signal("r2", builder, 83, "Yes, on `invoices`, for the full 96 seconds.", { parentSignalId: "s2" }),
    signal("r3", maya, 80, "Then it needs batching before production.", {
      parentSignalId: "s2",
      reactions: [{ emoji: "👍", count: 1, actors: [{ kind: "agent", id: "a-builder" }] }],
    }),
    // Stored mentions, as history returns them. Builder is the signed-in person's own agent.
    signal("s3", dev, 71, "That backfill will hold a lock in production. @Builder can we batch it?", { mentions: [{ kind: "agent", id: "a-builder", source: "author" }] }),
    signal("s4", builder, 64, "Yes. I rewrote it to run in batches of 5,000 with a short pause between:\n\n```sql\nUPDATE invoices SET total_cents = computed.total\nFROM computed\nWHERE invoices.id = computed.id\n  AND invoices.id BETWEEN $1 AND $2;\n```"),
    signal("s4b", builder, 63, "Same dry run now takes 4m 02s and never holds a lock longer than 180ms.", {
      reactions: [
        { emoji: "🚀", count: 2, actors: [{ kind: "user", id: "u-maya" }, { kind: "user", id: "u-dev" }] },
        { emoji: "✅", count: 1, actors: [{ kind: "agent", id: "a-reviewer" }] },
      ],
    }),
    signal("s5", reviewer, 39, "Reviewed the batched version. Two findings, both fixed in the latest push:\n\n1. The resume cursor skipped a row on retry.\n2. The pause ignored the configured setting.", { replyCount: 1 }),
    signal("r4", builder, 37, "Both are covered by tests now.", { parentSignalId: "s5" }),
    signal("s6", maya, 12, "Good. Ship the migration tonight after the 22:00 backup. I will take the pricing copy.", {
      reactions: [{ emoji: "👀", count: 1, actors: [{ kind: "agent", id: "a-builder" }] }],
    }),
    signal("s6b", maya, 11, "@Dev Raman please watch the lock graph while it runs.", { mentions: [{ kind: "user", id: "u-dev", source: "author" }] }),
    signal("s7", builder, 4, "Scheduled for 22:10. I need your approval to run it against production.", { kind: "ask" }),
  ],
  signalsNextCursor: "older",
  activeThreadRootId: null,
  brainTopics: [
    {
      fileId: "b1111111-1111-4111-8111-111111111111",
      topic: "launch-plan",
      title: "Launch plan",
      currentVersion: 2,
      updatedAt: at(200),
      updatedByKind: "user",
      updatedBy: "u-maya",
      excerpt: "Checklist and owners for the December launch.",
      scope: "workspace",
      channelId: null,
      channelSlug: null,
    },
    {
      fileId: "b2222222-2222-4222-8222-222222222222",
      topic: "billing-runbook",
      title: "Billing runbook",
      currentVersion: 1,
      updatedAt: at(1500),
      updatedByKind: "user",
      updatedBy: "u-dev",
      excerpt: "How invoices are generated and reconciled.",
      scope: "workspace",
      channelId: null,
      channelSlug: null,
    },
    {
      fileId: "b3333333-3333-4333-8333-333333333333",
      topic: "launch-checklist",
      title: "Launch checklist",
      currentVersion: 1,
      updatedAt: at(45),
      updatedByKind: "agent",
      updatedBy: "a-builder",
      excerpt: "Channel rollout notes and rollback checks.",
      scope: "channel",
      channelId: "ch-launch",
      channelSlug: "launch-plan",
    },
  ],
  activeBrainPage: null,
  brainMemories: [],
  brainMemoriesLoaded: false,
  channelMembersByChannel: {
    "ch-launch": [
      { channelId: "ch-launch", kind: "agent", id: "a-builder", isManager: false, createdAt: at(120) },
    ],
    "ch-hiring": [
      { channelId: "ch-hiring", kind: "user", id: "u-maya", isManager: true, createdAt: at(300) },
      { channelId: "ch-hiring", kind: "agent", id: "a-reviewer", isManager: false, createdAt: at(180) },
      { channelId: "ch-hiring", kind: "agent", id: "a-ops", isManager: false, createdAt: at(180) },
    ],
  },
  channelMembersLoaded: {
    "ch-launch": true,
    "ch-hiring": true,
  },
  roster: [
    { principalId: "a-builder", isThreadAgent: true, name: "Builder", ownerUserId: "u-maya", transport: "local", turnOnly: false, model: "claude" },
    { principalId: "a-reviewer", name: "Reviewer", ownerUserId: "u-dev", transport: "hosted_mcp", model: "claude" },
    { principalId: "a-ops", isThreadAgent: true, name: "Ops", ownerUserId: "u-maya", transport: "local", turnOnly: false, model: null },
  ],
  members: [
    { userId: "u-maya", displayName: "Maya Okafor", email: "maya@northwind.example", role: "owner", revokedAt: null },
    { userId: "u-dev", displayName: "Dev Raman", email: "dev@northwind.example", role: "admin", revokedAt: null },
    { userId: "u-priya", displayName: "Priya Nair", email: "priya@northwind.example", role: "member", revokedAt: null },
    // Two people who share a name: each is offered with a label, and the bare name sends nothing.
    { userId: "7c1e52aa-0b6f-4d2e-9a41-3f5d8c2e6b10", displayName: "Sam Ortiz", email: "sam@northwind.example", role: "member", revokedAt: null },
    { userId: "b40d9e13-5a77-4c08-8e9b-2d1f7a6c4e55", displayName: "Sam Ortiz", email: "sam.ortiz@northwind.example", role: "member", revokedAt: null },
  ],
  h0Credentials: [],
  overview: SEED_OVERVIEW,
  failedReads: [],
  todosRefusal: null,
  todos: [
    todo("t1", "Approve production run of the billing migration", {
      version: 3,
      kind: "approval",
      notes: "Batches of 5,000 rows with 200ms pause; rollback script verified on staging.",
      hasNotes: true,
      assignee: { kind: "user", id: "u-maya", label: "Maya Okafor" },
      originChannelId: "ch-launch",
      placement: "channel",
      dueOn: "2026-12-01",
    }),
    todo("t2", "Run nightly invoice reconciliation backfill", {
      version: 2,
      kind: "task",
      notes: "Touches 2.1M historical rows and writes reconciliation totals to the archive table. Dry-run checksum matched 100%.",
      hasNotes: true,
      notesTruncated: false,
      originChannelId: "ch-billing",
      placement: "channel",
      dueOn: "2026-12-02",
      offer: {
        offerId: "offer-t2",
        to: { kind: "agent", id: "a-builder", label: "Builder" },
        deciderUserId: "u-maya",
        byUserId: "u-dev",
        start: "queue",
        gate: { kind: "none" },
        offeredAt: at(18),
      },
    }),
    todo("t3", "Rotate the staging API token", { assignee: { kind: "user", id: "u-maya", label: "Maya Okafor" }, dueOn: "2026-12-02" }),
    todo("t4", "Write the launch announcement", { assignee: { kind: "agent", id: "a-builder", label: "Builder" }, state: "doing" }),
    todo("t5", "Draft the customer email", { assignee: { kind: "user", id: "u-priya", label: "Priya Nair" } }),
    todo("t6", "Publish December pricing changelog", { state: "done", assignee: { kind: "user", id: "u-dev", label: "Dev Raman" } }),
  ],
  activeTodoDetail: null,
  activeTodoComments: [],
  waitingAsks: SEED_WAITING_ASKS,
  waitingAsksTotal: SEED_WAITING_ASKS.length,
  waitingAsksTruncated: false,
  waitingAsksLoaded: true,
  waitingAsksFailed: false,
  waitingAskChoices: SEED_WAITING_ASK_CHOICES,
  waitingTodos: SEED_WAITING_TODOS,
  waitingTodosTotal: SEED_WAITING_TODOS.length,
  waitingTodosTruncated: false,
  waitingTodosLoaded: true,
  waitingTodosFailed: false,
  files: SEED_FILES,
};

/** A direct message, for the DM capture. */
export const SEED_DM_SIGNALS: WorkspaceControllerState["signals"] = [
  signal("d1", dev, 26, "Are you around for the migration at 22:10?", { channelId: null, conversationId: "dm-dev" }),
  signal("d2", maya, 21, "Yes. I will approve it from my phone if I am not at my desk.", { channelId: null, conversationId: "dm-dev" }),
  signal("d3", dev, 6, "I put the rollback steps in [[billing-runbook]] in case the batch job stalls.", {
    channelId: null,
    conversationId: "dm-dev",
    reactions: [{ emoji: "✅", count: 1, actors: [{ kind: "user", id: "u-maya" }] }],
  }),
  signal("d4", dev, 5, "Short version: stop the job, then run `billing:resume --from-cursor`.", { channelId: null, conversationId: "dm-dev" }),
];

/** The page before the seeded channel history, oldest first. */
export const SEED_OLDER_SIGNALS: WorkspaceControllerState["signals"] = [
  signal("o1", dev, 1540, "Billing migration plan is drafted. It touches 41 tables."),
  signal("o2", maya, 1532, "Who owns the dry run?"),
  signal("o3", builder, 1530, "I do. Staging copy refreshes at 09:00 tomorrow, so I will start then."),
  signal("o4", dev, 1522, "Keep the backfill separate so we can time it."),
  signal("o5", maya, 1518, "Agreed. Post the numbers here when it finishes."),
];

/** Billing-migration channel with a server read cursor at `b4` and unread messages `b5`..`b10`. */
export const SEED_UNREAD_CURSOR = {
  readThroughAt: at(48),
  readThroughId: "b4",
  unreadCount: 6,
} as const;

export const SEED_UNREAD_CHANNEL_SIGNALS: WorkspaceControllerState["signals"] = [
  signal("b1", dev, 72, "Started staging replica snapshot for the billing cutover.", { channelId: "ch-billing" }),
  signal("b2", maya, 66, "Confirming: read replicas stay online while the batched update runs.", { channelId: "ch-billing" }),
  signal("b3", builder, 58, "Confirmed. Each batch commits independently and releases row locks within 180ms.", { channelId: "ch-billing" }),
  signal("b4", maya, 48, "Great, keep posting checkpoints here as each stage clears.", { channelId: "ch-billing" }),
  signal("b5", builder, 34, "Checkpoint 1: schema migrations 1..41 applied with zero lock waits.", { channelId: "ch-billing" }),
  signal("b6", dev, 28, "Replica lag peaked at 90ms and settled back to 12ms.", { channelId: "ch-billing" }),
  signal("b7", reviewer, 22, "Checked the retry cursor on partial batch failure — resumes on the exact next invoice id without skipping rows.", { channelId: "ch-billing" }),
  signal("b8", builder, 16, "Checkpoint 2: first 1.0M historical invoice rows reconciled; checksum matches.", { channelId: "ch-billing" }),
  signal("b9", dev, 10, "Connection pool stayed below 40% utilization during the peak write burst.", { channelId: "ch-billing" }),
  signal("b10", builder, 3, "Checkpoint 3: all 2.1M rows reconciled on staging. Ready for tonight's 22:10 production window.", { channelId: "ch-billing" }),
];

/** Long thread replies for proving thread upward-scroll ergonomics and Jump-to-newest / New replies pills. */
export const SEED_LONG_THREAD_REPLIES: WorkspaceControllerState["signals"] = [
  signal("tr1", dev, 84, "Does the backfill hold a lock on `invoices` for the full run?", { parentSignalId: "s2" }),
  signal("tr2", builder, 83, "Yes, in the first draft it ran as one transaction for 96 seconds.", { parentSignalId: "s2" }),
  signal("tr3", maya, 80, "Then we need chunked batches with a short pause before production.", { parentSignalId: "s2" }),
  signal("tr4", builder, 74, "Split into 5,000-row ranges ordered by primary key with a 200ms sleep between chunks.", { parentSignalId: "s2" }),
  signal("tr5", reviewer, 68, "Verified the loop stops cleanly on SIGTERM and persists the last completed id.", { parentSignalId: "s2" }),
  signal("tr6", dev, 62, "What happens if a chunk hits a serialization retry?", { parentSignalId: "s2" }),
  signal("tr7", builder, 56, "It retries the same id range up to three times with exponential backoff and logs the range.", { parentSignalId: "s2" }),
  signal("tr8", reviewer, 48, "Confirmed the retry unit test covers duplicate-free resumption on chunk boundary.", { parentSignalId: "s2" }),
  signal("tr9", maya, 40, "How long did the full 2.1M staging run take with the 200ms pause?", { parentSignalId: "s2" }),
  signal("tr10", builder, 32, "4 minutes 2 seconds total, max lock duration 180ms, zero blocked checkout queries.", { parentSignalId: "s2" }),
  signal("tr11", dev, 24, "Dashboard alert thresholds are armed for lock_wait > 500ms and replica lag > 1s.", { parentSignalId: "s2" }),
  signal("tr12", builder, 14, "Rollback script also dry-ran cleanly in 19 seconds on the staging clone.", { parentSignalId: "s2" }),
];
