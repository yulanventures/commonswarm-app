/** Wire contract for the consumer home server surface. UI lanes map FROM these types into
 * their own view models. Times are server time. No DOM, fetch or copy strings here. */
export type Uuid = string;
export type IsoTime = string;
export type LocalDate = string; // YYYY-MM-DD; a deadline only, never a wake

export type Party = { kind: 'user'; id: Uuid } | { kind: 'agent'; id: Uuid };
export interface Actor { user_id: Uuid; principal_id: Uuid | null }

export type TodoKind = 'task' | 'approval';
export type TodoDecisionStatus = 'approved' | 'declined';
export type TodoDecisionChoice = 'approve' | 'decline';
export interface TodoDecision {
  status: TodoDecisionStatus;
  by: Uuid;
  at: IsoTime;
  note: string | null;
}
export type TodoState = 'open' | 'doing' | 'done' | 'dropped';
export type TodoStart = 'queue' | 'now';
export type TodoGate =
  | { kind: 'none' } | { kind: 'hold'; note: string | null }
  | { kind: 'after'; todo_id: Uuid } | { kind: 'at'; at: IsoTime };

export interface TodoOffer {
  offer_id: Uuid; to: Party; decider_user_id: Uuid;
  start: TodoStart; gate: TodoGate; by: Actor; at: IsoTime;
}
export interface TodoOfferPrerequisite {
  todo_id: Uuid;
  title: string;
  state: TodoState;
}
export interface Todo {
  workspace_id: Uuid; todo_id: Uuid; version: number;
  kind?: TodoKind;
  title: string; notes: string; state: TodoState; due_on: LocalDate | null;
  created_by: Actor; created_at: IsoTime;
  assignee: Party | null; assigned_by: Actor | null; assigned_at: IsoTime | null;
  offer: TodoOffer | null;
  offer_prerequisite?: TodoOfferPrerequisite | null;
  gate: TodoGate; gate_clear: boolean;   // evaluated with the server clock at read time
  queue_position: number | null;         // 1-based within the agent's up_next; else null
  state_by: Actor; state_at: IsoTime; comment_count: number;
  decision_status?: TodoDecisionStatus | null;
  decision_by_user?: Uuid | null;
  decision_at?: IsoTime | null;
  decision_note?: string | null;
  decision?: TodoDecision | null;
}
export interface TodoRef { todo_id: Uuid; title: string; state: TodoState; due_on: LocalDate | null }
export interface TodoSummaryOffer {
  offer_id: Uuid;
  to: Party;
  decider_user_id: Uuid;
  start: TodoStart;
  gate?: TodoGate;
  by?: Actor;
  at?: IsoTime;
}
/** List/queue rows (SERVER-PLAN-AMENDMENTS AM3): no notes, no comments, no gate note; pages of <= 50 that the
 * store also truncates to a 48 KiB response budget. Details come only from readTodo. */
export interface TodoSummary {
  todo_id: Uuid; version: number; title: string; state: TodoState; due_on: LocalDate | null;
  kind?: TodoKind;
  decision_status?: TodoDecisionStatus | null;
  has_notes?: boolean;
  assignee: Party | null; offer: TodoSummaryOffer | null;
  gate: { kind: TodoGate['kind']; clear: boolean; todo_id?: Uuid | null; at?: IsoTime | null };
  queue_position: number | null; comment_count: number; state_at: IsoTime;
}
export type QueueSection = 'working' | 'up_next' | 'not_yet' | 'requests';

export type CommentTarget = { kind: 'todo'; id: Uuid } | { kind: 'list' | 'doc' | 'file'; id: string };
export interface Comment {
  comment_id: Uuid; target: CommentTarget; author: Actor;
  body: string; mentions: Party[]; created_at: IsoTime;
}
export type Notice =
  | { to: Party[]; status: 'sent'; signal_id: Uuid }
  | { to: Party[]; status: 'not_sent'; reason: 'signal_rate_limited' | 'recipient_not_live' | 'recipient_access_refused' };

export type AccessRefusal = 'workspace_access_refused' | 'content_consent_required'
  | 'content_read_only' | 'connection_access_refused' | 'human_confirmation_required';
export type TodoRefusal = AccessRefusal | 'todo_not_found' | 'target_not_found' | 'title_invalid'
  | 'notes_invalid' | 'due_invalid' | 'comment_invalid' | 'mentions_invalid' | 'assignee_not_member'
  | 'assignee_removed' | 'invalid_transition' | 'not_assignee' | 'not_permitted' | 'owner_only'
  | 'offer_not_pending' | 'not_decider' | 'not_in_queue' | 'gate_invalid' | 'gate_cycle'
  | 'queue_empty' | 'queue_full' | 'todo_limit_reached' | 'request_id_reused' | 'todo_write_rate_limited'
  | 'approval_origin_not_allowed' | 'approval_decided_frozen' | 'offer_pending_frozen';
export type WriteResult<T> =
  | { status: 'committed'; value: T; notices: Notice[]; replayed: boolean }
  | { status: 'conflict'; current: Todo }
  | { status: 'refused'; reason: TodoRefusal };

export type AgentWork = 'working' | 'idle' | 'disconnected';
export interface AgentWorkFacts {
  transport: 'local' | 'hosted_mcp'; turn_only: boolean;
  renewal_grant_id?: Uuid | null; // absent unknown; NULL is a known legacy bearer
  token_id?: Uuid;
  connection_expires_at?: IsoTime | null;
  connection_expired_at?: IsoTime | null;
  connection: 'live' | 'host_bound' | 'removed' | 'connection_off' | 'key_off' | 'key_ended' | 'paused';
  last_activity_at: IsoTime | null;            // latest server-recorded action by this agent
  messages_waiting_since: IsoTime | null;
  messages_waiting_count?: number;
  wake?: { watcher_at?: IsoTime | null; channel_at?: IsoTime | null; listener_at?: IsoTime | null; turn_at?: IsoTime | null } | null;
  doing: { todo_id: Uuid; title: string | null; since: IsoTime } | null; // title null without content access
  working_on: { signal_id: Uuid; at: IsoTime; until: IsoTime } | null;
}
export interface AgentWorkStatus { work: AgentWork; facts: AgentWorkFacts } // from agentWorkState()
export interface QueueCounts { working: number; up_next: number; not_yet: number; requests: number }

export interface AgentQueue {
  workspace_id: Uuid; principal_id: Uuid; owner_user_id: Uuid;
  accepts_from: 'anyone' | 'owner'; content_access: 'none' | 'read' | 'read_write';
  status: AgentWorkStatus;
  working: TodoSummary[]; up_next: TodoSummary[]; not_yet: TodoSummary[]; requests: TodoSummary[]; read_at: IsoTime;
  next_offset: Record<QueueSection, number | null>;
}

export interface WorkspaceCatchUp {
  workspace_id: Uuid; name: string; role: 'owner' | 'admin' | 'member';
  last_seen_at: IsoTime | null; new_messages: number;           // capped at 99
  content: { open_todos: number; lists: number; docs: number; files: number } | null;
  people: Array<{ user_id: Uuid; display_name: string; role: 'owner' | 'admin' | 'member'; is_viewer: boolean;
    agents: Array<{ principal_id: Uuid; name: string; status: AgentWorkStatus; queue: QueueCounts | null }> }>;
  needs_you: {
    asks: Array<{ signal_id: Uuid; from: Party; created_at: IsoTime; until: IsoTime }>;
    assigned: TodoRef[];
    waiting: Array<TodoRef & { reason: 'request' | 'after' | 'hold' | 'agent_removed'; agent_id: Uuid | null }>;
  };
}
export interface HomeOverview { viewer_user_id: Uuid; generated_at: IsoTime; workspaces: WorkspaceCatchUp[] }
/** One open ask addressed to the viewer. `body` is untrusted text. */
export type DecisionConversationKind = 'general' | 'public_channel' | 'private_channel' | 'dm' | 'group_dm';
export interface DecisionAsk {
  signal_id: Uuid; from: { kind: 'agent' | 'user'; id: Uuid; name: string | null };
  body: string; created_at: IsoTime; until: IsoTime;
  conversation_id?: Uuid | null;
  conversation_kind?: DecisionConversationKind | null;
  reraised: { count: number; last_at: IsoTime } | null;
}
/** The viewer's open asks in one workspace, oldest first, at most 100 (`truncated` when more). */
export interface DecisionQueue { workspace_id: Uuid; generated_at: IsoTime; total: number; truncated: boolean; asks: DecisionAsk[] }
/** Where a waiting/assigned to-do originated: a specific channel, #general, a DM/group DM, or workspace-only. */
export type WaitingTodoPlacement = 'channel' | 'general' | 'workspace' | 'dm' | 'group_dm';
export interface WaitingTodoParty {
  kind: 'user' | 'agent';
  id: Uuid;
  name: string | null;
}
export interface WaitingTodoEntry {
  todo_id: Uuid; title: string; state: 'open' | 'doing'; due_on: LocalDate | null;
  reason: 'assigned' | 'request' | 'after' | 'hold' | 'agent_removed';
  agent_id: Uuid | null; state_at: IsoTime;
  placement: WaitingTodoPlacement; channel_id: Uuid | null;
  conversation_id?: Uuid | null;
  offer_id?: Uuid | null;
  version?: number;
  kind?: TodoKind;
  notes_preview?: string | null;
  notes_truncated?: boolean;
  requested_by?: WaitingTodoParty | null;
  offer_to?: WaitingTodoParty | null;
  offer_start?: TodoStart | null;
  offer_gate?: TodoGate | null;
}
/** The viewer's open/doing assigned and waiting to-dos in one workspace (`truncated` when more pages remain). */
export interface WaitingTodosQueue {
  workspace_id: Uuid; generated_at: IsoTime; total: number; truncated: boolean; todos: WaitingTodoEntry[];
}
export type WaitingArchivedKind = 'ask' | 'todo' | 'review';
export type KnownWaitingArchivedOutcomeKind =
  | 'answered'
  | 'approved'
  | 'cleared_stale'
  | 'done'
  | 'dropped'
  | 'accepted'
  | 'declined'
  | 'dismissed'
  | 'agent_removed'
  | 'sender_left'
  | 'channel_archived'
  | 'withdrawn'
  | 'replaced'
  | 'seat_cleared'
  | 'expired';
export type WaitingArchivedOutcomeKind = KnownWaitingArchivedOutcomeKind | (string & {});
export type WaitingArchivedPlacement = 'channel' | 'general' | 'dm' | 'group_dm' | 'workspace' | 'redacted';
export interface WaitingArchivedActor {
  kind: 'agent' | 'user';
  id: Uuid;
  name: string | null;
  by_viewer?: boolean;
}
export interface WaitingArchivedEntry {
  item_key: string;
  kind: WaitingArchivedKind;
  id: Uuid;
  todo_id: Uuid | null;
  ask_kind: 'choice' | 'plain' | null;
  title: string;
  from: { kind: 'agent' | 'user'; id: Uuid; name: string | null } | null;
  outcome_kind: WaitingArchivedOutcomeKind;
  outcome_text: string;
  archived_at: IsoTime;
  answered_by: WaitingArchivedActor | null;
  placement: WaitingArchivedPlacement;
  channel_id: Uuid | null;
  conversation_id: Uuid | null;
  conversation_kind: DecisionConversationKind | null;
}
export interface WaitingArchivedCursor {
  archived_at: IsoTime;
  item_key: string;
}
export interface WaitingArchivedPage {
  workspace_id: Uuid;
  generated_at: IsoTime;
  total: number;
  truncated: boolean;
  items: WaitingArchivedEntry[];
}

export type ActivityEvent = 'created' | 'updated' | 'assigned' | 'requested' | 'accepted' | 'declined'
  | 'started' | 'done' | 'dropped' | 'reopened' | 'commented';
export interface ActivityItem {
  at: IsoTime; key: string; actor: Actor; event: ActivityEvent; title: string;
  object: { kind: 'todo'; id: Uuid } | { kind: 'list' | 'doc' | 'file'; id: string };
}

export interface AssignInput { to: Party; start?: TodoStart; gate?: TodoGate }
export type SteerAction = { kind: 'move'; after_todo_id: Uuid | null } | { kind: 'start_now' }
  | { kind: 'gate'; gate: TodoGate };

export interface HomeServer {
  overview(): Promise<HomeOverview>;                                   // rpc swarm_read.home_overview
  decisionQueue(workspaceId: Uuid, options?: { maxPages?: number }): Promise<DecisionQueue | null>;    // rpc swarm_read.decision_queue; null for a non-member
  waitingTodos(workspaceId: Uuid, options?: { maxPages?: number }): Promise<WaitingTodosQueue | null>; // rpc swarm_read.waiting_todos_page; null if missing/non-member
  waitingArchived(workspaceId: Uuid, options?: { limit?: number; after?: WaitingArchivedCursor | null }): Promise<WaitingArchivedPage | null>; // rpc swarm_read.waiting_archived_page
  activity(workspaceId: Uuid, since: IsoTime, limit: number): Promise<ActivityItem[]>; // newest first
  listTodos(workspaceId: Uuid, q: { scope: 'open' | 'all'; assignee?: Party; offset: number; limit: number /* <= 50 */ }):
    Promise<{ todos: TodoSummary[]; next_offset: number | null }>;
  readTodo(workspaceId: Uuid, todoId: Uuid, commentOffset?: number):
    Promise<{ todo: Todo; comments: Comment[]; next_comment_offset: number | null }>;
  listComments(workspaceId: Uuid, target: CommentTarget, offset: number, limit: number):
    Promise<{ comments: Comment[]; next_offset: number | null }>;
  agentQueue(workspaceId: Uuid, principalId: Uuid, q?: { section?: QueueSection; offset?: number; limit?: number /* <= 50 */ }): Promise<AgentQueue>;
  createTodo(workspaceId: Uuid, input: { title: string; notes?: string; due_on?: LocalDate | null;
    assign?: AssignInput; origin_placement?: WaitingTodoPlacement; origin_channel_id?: Uuid | null;
    origin_conversation_id?: Uuid | null }, requestId: string): Promise<WriteResult<Todo>>;
  updateTodo(workspaceId: Uuid, input: { todo_id: Uuid; base_version: number; title?: string;
    notes?: string; due_on?: LocalDate | null }, requestId: string): Promise<WriteResult<Todo>>;
  assignTodo(workspaceId: Uuid, input: { todo_id: Uuid; base_version: number }
    & ({ to: null } | AssignInput), requestId: string): Promise<WriteResult<Todo>>;
  setTodoState(workspaceId: Uuid, input: { todo_id: Uuid; base_version: number; state: TodoState },
    requestId: string): Promise<WriteResult<Todo>>;
  startTodo(workspaceId: Uuid, input: { todo_id: Uuid }, requestId: string): Promise<WriteResult<Todo>>;
  answerRequest(workspaceId: Uuid, input: { todo_id: Uuid; offer_id: Uuid; base_version: number;
    answer: 'accept' | 'decline' | 'withdraw' }, requestId: string): Promise<WriteResult<Todo>>;
  decideTodo(workspaceId: Uuid, input: { todo_id: Uuid; base_version: number;
    decision: TodoDecisionChoice; note?: string | null }, requestId: string): Promise<WriteResult<Todo>>;
  steerQueue(workspaceId: Uuid, input: { todo_id: Uuid; base_version: number; action: SteerAction },
    requestId: string): Promise<WriteResult<Todo>>;
  setWorkPolicy(workspaceId: Uuid, input: { principal_id: Uuid; accepts_from: 'anyone' | 'owner' },
    requestId: string): Promise<WriteResult<{ principal_id: Uuid; accepts_from: 'anyone' | 'owner' }>>;
  comment(workspaceId: Uuid, input: { target: CommentTarget; body: string; mentions: Party[] },
    requestId: string): Promise<WriteResult<Comment>>;
}
