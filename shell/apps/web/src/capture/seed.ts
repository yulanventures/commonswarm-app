/**
 * Seeded workspace for captures. Realistic volume and wording, no real people or secrets.
 * The capture build is never part of a release artifact.
 */
import type { AgentWorkFacts, HomeOverview } from "../../../../../src/protocol/home-contract.ts";
import { workspaceOverviewFrom, type WorkspaceControllerState } from "../../../../packages/runtime/src/index.ts";
import type { SignalRecord, TodoItem } from "../../../../packages/contracts/src/index.ts";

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
  { principalId: "a-builder", name: "Builder", ownerUserId: "u-maya", transport: "local", model: "claude" },
  { principalId: "a-ops", name: "Ops", ownerUserId: "u-maya", transport: "local", model: null },
  { principalId: "a-reviewer", name: "Reviewer", ownerUserId: "u-dev", transport: "hosted_mcp", model: "claude" },
  { principalId: "a-runner", name: "Runner", ownerUserId: "u-dev", transport: "local", model: "codex" },
  { principalId: "a-scribe", name: "Scribe", ownerUserId: "u-dev", transport: "local", model: "claude" },
  { principalId: "a-notes", name: "Notetaker", ownerUserId: "u-priya", transport: "hosted_mcp", model: null },
  { principalId: "a-scout", name: "Scout", ownerUserId: "u-priya", transport: "local", model: "claude" },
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

export const SEED_STATE: WorkspaceControllerState = {
  activeAccount: { userId: "u-maya", loginId: "login-maya", label: "Maya Okafor", email: "maya@northwind.example", addedAt: at(9000), lastUsedAt: at(1) },
  accounts: [
    { userId: "u-maya", loginId: "login-maya", label: "Maya Okafor", email: "maya@northwind.example", addedAt: at(9000), lastUsedAt: at(1) },
    { userId: "u-maya-2", loginId: "login-maya-2", label: "Maya (Harbor Labs)", email: "maya@harborlabs.example", addedAt: at(4000), lastUsedAt: at(600) },
  ],
  activeWorkspaceId: WS,
  workspaces: [
    { workspaceId: WS, name: "Northwind", role: "owner", orgId: "org-northwind" },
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
    { channelId: "ch-launch", conversationId: "ch-launch", name: "launch-plan", slug: "launch-plan", isGeneral: false, isPrivate: false, unreadCount: 0, archivedAt: null },
    { channelId: "ch-billing", conversationId: "ch-billing", name: "billing-migration", slug: "billing-migration", isGeneral: false, isPrivate: false, unreadCount: 4, archivedAt: null },
    { channelId: "ch-oncall", conversationId: "ch-oncall", name: "on-call", slug: "on-call", isGeneral: false, isPrivate: false, unreadCount: 12, archivedAt: null },
    { channelId: "ch-design", conversationId: "ch-design", name: "design-review", slug: "design-review", isGeneral: false, isPrivate: false, unreadCount: 0, archivedAt: null },
    { channelId: "ch-hiring", conversationId: "ch-hiring", name: "hiring", slug: "hiring", isGeneral: false, isPrivate: true, unreadCount: 0, archivedAt: null },
  ],
  conversations: [
    { conversationId: "dm-dev", kind: "dm", title: "Dev Raman", participantNames: ["Dev Raman"], unreadCount: 2, lastActivityAt: at(6) },
    { conversationId: "dm-builder", kind: "dm", title: "Builder", participantNames: ["Builder"], unreadCount: 0, lastActivityAt: at(18) },
    { conversationId: "dm-group", kind: "group_dm", title: "Dev, Reviewer, Priya", participantNames: ["Dev Raman", "Reviewer", "Priya Nair"], unreadCount: 0, lastActivityAt: at(140) },
  ],
  activeFeed: { kind: "channel", channelId: "ch-launch" },
  signals: [
    signal("s1", maya, 96, "Launch checklist is in the Brain under [[launch-plan]]. Two open items:\n\n- [ ] Pricing page copy\n- [x] Migration dry run on staging"),
    signal("s2", builder, 88, "Dry run finished on the staging copy.\n\n| Step | Rows | Time |\n|---|---|---|\n| Apply 41 migrations | n/a | 1m 36s |\n| Backfill invoice totals | 2.1M | 96s |\n\nThe backfill is the slow step.", { kind: "working-on", replyCount: 3 }),
    signal("r1", dev, 84, "Does the backfill hold a lock?", { parentSignalId: "s2" }),
    signal("r2", builder, 83, "Yes, on `invoices`, for the full 96 seconds.", { parentSignalId: "s2" }),
    signal("r3", maya, 80, "Then it needs batching before production.", { parentSignalId: "s2" }),
    // Stored mentions, as history returns them. Builder is the signed-in person's own agent.
    signal("s3", dev, 71, "That backfill will hold a lock in production. @Builder can we batch it?", { mentions: [{ kind: "agent", id: "a-builder", source: "author" }] }),
    signal("s4", builder, 64, "Yes. I rewrote it to run in batches of 5,000 with a short pause between:\n\n```sql\nUPDATE invoices SET total_cents = computed.total\nFROM computed\nWHERE invoices.id = computed.id\n  AND invoices.id BETWEEN $1 AND $2;\n```"),
    signal("s4b", builder, 63, "Same dry run now takes 4m 02s and never holds a lock longer than 180ms."),
    signal("s5", reviewer, 39, "Reviewed the batched version. Two findings, both fixed in the latest push:\n\n1. The resume cursor skipped a row on retry.\n2. The pause ignored the configured setting.", { replyCount: 1 }),
    signal("r4", builder, 37, "Both are covered by tests now.", { parentSignalId: "s5" }),
    signal("s6", maya, 12, "Good. Ship the migration tonight after the 22:00 backup. I will take the pricing copy."),
    signal("s6b", maya, 11, "@Dev Raman please watch the lock graph while it runs.", { mentions: [{ kind: "user", id: "u-dev", source: "author" }] }),
    signal("s7", builder, 4, "Scheduled for 22:10. I need your approval to run it against production.", { kind: "ask" }),
  ],
  signalsNextCursor: "older",
  activeThreadRootId: null,
  brainTopics: [
    { topic: "launch-plan", title: "Launch plan", updatedAt: at(200), updatedBy: "Maya Okafor", excerpt: "Checklist and owners for the December launch." },
    { topic: "billing-runbook", title: "Billing runbook", updatedAt: at(1500), updatedBy: "Dev Raman", excerpt: "How invoices are generated and reconciled." },
  ],
  activeBrainPage: null,
  roster: [
    { principalId: "a-builder", name: "Builder", ownerUserId: "u-maya", transport: "local", model: "claude" },
    { principalId: "a-reviewer", name: "Reviewer", ownerUserId: "u-dev", transport: "hosted_mcp", model: "claude" },
    { principalId: "a-ops", name: "Ops", ownerUserId: "u-maya", transport: "local", model: null },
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
    todo("t1", "Approve production run of the billing migration", { kind: "approval", assignee: { kind: "user", id: "u-maya", label: "Maya Okafor" }, originChannelId: "ch-launch", placement: "channel" }),
    todo("t2", "Confirm the pricing page copy", { kind: "approval", assignee: { kind: "user", id: "u-maya", label: "Maya Okafor" } }),
    todo("t3", "Rotate the staging API token", { kind: "approval", assignee: { kind: "user", id: "u-maya", label: "Maya Okafor" }, dueOn: "2026-12-02" }),
    todo("t4", "Write the launch announcement", { assignee: { kind: "agent", id: "a-builder", label: "Builder" }, state: "doing" }),
    todo("t5", "Draft the customer email", { assignee: { kind: "user", id: "u-priya", label: "Priya Nair" } }),
  ],
  activeTodoDetail: null,
  activeTodoComments: [],
  files: [],
};

/** A direct message, for the DM capture. */
export const SEED_DM_SIGNALS: WorkspaceControllerState["signals"] = [
  signal("d1", dev, 26, "Are you around for the migration at 22:10?", { channelId: null, conversationId: "dm-dev" }),
  signal("d2", maya, 21, "Yes. I will approve it from my phone if I am not at my desk.", { channelId: null, conversationId: "dm-dev" }),
  signal("d3", dev, 6, "I put the rollback steps in [[billing-runbook]] in case the batch job stalls.", { channelId: null, conversationId: "dm-dev" }),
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
