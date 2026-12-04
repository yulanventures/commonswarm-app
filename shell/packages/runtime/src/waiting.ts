/**
 * Waiting on you domain helpers: wire commands, strict decider/offer safety gates,
 * sidebar count computation, and place/copy formatters.
 */
import {
  evaluateInlineOfferTerms,
  type ActiveFeedTarget,
  type AgentSeatRecord,
  type ChannelRecord,
  type ConversationRecord,
  type DecisionAsk,
  type InlineOfferTermsResult,
  type TodoItem,
  type TodoKind,
  type TodoParty,
  type WaitingTodoEntry,
  type WaitingTodoPlacement,
  type WorkspaceMemberRecord,
} from "../../contracts/src/index.ts";
import type { WorkspaceOverview } from "./overview.ts";

/** Wire body for a directed reply (`post_signal` with `in_reply_to`) answering or clearing a plain-text ask. */
export function plainAskReplyCommand(signalId: string, bodyText: string): Record<string, unknown> {
  return {
    kind: "post_signal",
    signal_kind: "note",
    body: bodyText,
    to_user_id: null,
    to_agent_principal_id: null,
    in_reply_to: signalId,
    about: null,
  };
}

const sameId = (a: string | null | undefined, b: string | null | undefined): boolean =>
  Boolean(a && b && a.toLowerCase() === b.toLowerCase());

/**
 * True only when the signed-in person is the assigned human decider of an open, undecided approval.
 * Matches `src/protocol/household-todos.ts` (`household_todo_decide`): not even workspace admins or
 * owners may decide an approval assigned to someone else.
 */
export function canDecideApproval(
  todo: Pick<TodoItem, "kind" | "state" | "decisionStatus" | "assignee">,
  viewerUserId: string | null,
): boolean {
  return (
    todo.kind === "approval" &&
    todo.state === "open" &&
    todo.decisionStatus === null &&
    todo.assignee?.kind === "user" &&
    sameId(todo.assignee.id, viewerUserId)
  );
}

/**
 * True only when the signed-in person is the designated decider for a pending offer on this to-do.
 * Matches `src/protocol/household-todos.ts` (`household_todo_answer` accept/decline).
 */
export function canAnswerOffer(
  todo: Pick<TodoItem, "offer">,
  viewerUserId: string | null,
): boolean {
  return Boolean(todo.offer && sameId(todo.offer.deciderUserId, viewerUserId));
}

/**
 * True when the signed-in person may withdraw a pending offer (the offerer, or workspace owner/admin).
 */
export function canWithdrawOffer(
  todo: Pick<TodoItem, "offer">,
  viewerUserId: string | null,
  viewerRole: "owner" | "admin" | "member" | null,
): boolean {
  if (!todo.offer || !viewerUserId) return false;
  if (viewerRole === "owner" || viewerRole === "admin") return true;
  return sameId(todo.offer.byUserId, viewerUserId);
}

/**
 * True when the signed-in person may assign or reassign this to-do (`todo_assign`).
 * Matches `src/protocol/household-todos.ts`:
 * - Closed to-dos (`done` / `dropped`) cannot be reassigned.
 * - Approvals can be reassigned only while open & undecided, by the current decider or a workspace owner/admin.
 * - Open/doing tasks can be assigned/reassigned/unassigned by any workspace member.
 */
export function canAssignTodo(
  todo: Pick<TodoItem, "kind" | "state" | "decisionStatus" | "assignee">,
  viewerUserId: string | null,
  viewerRole: "owner" | "admin" | "member" | null,
): boolean {
  if (!viewerUserId) return false;
  if (todo.state !== "open" && todo.state !== "doing") return false;
  if (todo.kind === "approval") {
    if (todo.state !== "open" || todo.decisionStatus !== null) return false;
    if (viewerRole === "owner" || viewerRole === "admin") return true;
    return todo.assignee?.kind === "user" && sameId(todo.assignee.id, viewerUserId);
  }
  return true;
}

/**
 * True only when the signed-in person owns the target agent seat and may request `start: "now"`
 * directly on `todo_assign` (matches `ownerStartNow` in `src/protocol/household-todos.ts`).
 */
export function canStartNowForAssignee(
  target: Pick<TodoParty, "kind" | "id"> | null,
  agents: readonly Pick<AgentSeatRecord, "principalId" | "ownerUserId">[],
  viewerUserId: string | null,
): boolean {
  if (!target || target.kind !== "agent" || !viewerUserId) return false;
  const seat = agents.find((agent) => sameId(agent.principalId, target.id));
  return Boolean(seat && sameId(seat.ownerUserId, viewerUserId));
}

/** Resolves a human or agent party label against live workspace members and agent roster. */
export function resolveTodoPartyLabel(
  party: TodoParty | null,
  members: readonly Pick<WorkspaceMemberRecord, "userId" | "displayName">[],
  agents: readonly Pick<AgentSeatRecord, "principalId" | "name">[],
): string | null {
  if (!party) return null;
  if (party.kind === "user") {
    const member = members.find((m) => sameId(m.userId, party.id));
    return member?.displayName ?? party.label ?? "Member";
  }
  const seat = agents.find((a) => sameId(a.principalId, party.id));
  return seat?.name ?? party.label ?? "Agent";
}

const validVersion = (version: number | undefined): version is number =>
  typeof version === "number" && Number.isInteger(version) && version >= 1;

/** A list row may be missing or older than its waiting entry. Read the exact item before editing. */
export async function assignmentSnapshot(
  todoId: string, minimumVersion: number, cached: TodoItem | null,
  read: (id: string) => Promise<TodoItem | null>,
): Promise<TodoItem | null> {
  const usable = (item: TodoItem | null): item is TodoItem => item?.todoId === todoId &&
    validVersion(item.version) && item.version >= minimumVersion;
  if (usable(cached)) return cached;
  const current = await read(todoId);
  return usable(current) ? current : null;
}

/**
 * Evaluates whether a `waiting_todos_page` approval row may show inline Approve/Decline buttons
 * versus requiring "Review & decide" in the detail panel.
 *
 * Requires an explicit `notes_truncated === false` marker on the queue row itself so partial
 * or legacy rows without a truncation marker fail closed to full detail.
 */
export function evaluateWaitingApproval(
  entry: WaitingTodoEntry,
  fullTodo: TodoItem | null,
  viewerUserId: string | null,
): { readonly isApproval: boolean; readonly canDecide: boolean; readonly canInline: boolean } {
  const isApproval = entry.reason === "assigned" && entry.kind === "approval";
  if (!isApproval || entry.state !== "open" || !viewerUserId) {
    return { isApproval, canDecide: false, canInline: false };
  }
  // Cross-check against fullTodo when loaded; server waiting_todos_page only returns assigned rows for viewer.
  const canDecide = fullTodo ? canDecideApproval(fullTodo, viewerUserId) : true;
  const hasUnshownNotes =
    entry.notes_truncated !== false ||
    Boolean(fullTodo && (fullTodo.notesTruncated || (fullTodo.hasNotes && fullTodo.notes.length === 0)));
  const canInline = canDecide && !hasUnshownNotes && validVersion(entry.version);
  return { isApproval, canDecide, canInline };
}

/**
 * Evaluates whether a `waiting_todos_page` request row may show inline Approve/Decline buttons
 * versus requiring "Review & decide" in the detail panel (enforcing `evaluateInlineOfferTerms`).
 *
 * Requires both an explicit `notes_truncated === false` marker and a present validated
 * `offer_gate` projected on the exact same queue row as `offer_id` and `version`. Never falls
 * back to `fullTodo?.offer?.gate` or coerces absent `offer_gate` into `null`; incomplete rows
 * fail closed to full detail ("Review & decide").
 */
export function evaluateWaitingOffer(
  entry: WaitingTodoEntry,
  fullTodo: TodoItem | null,
  viewerUserId: string | null,
  timeZone?: string,
): {
  readonly isRequest: boolean;
  readonly canAnswer: boolean;
  readonly canInline: boolean;
  readonly terms: InlineOfferTermsResult | null;
} {
  const isRequest = entry.reason === "request";
  if (!isRequest || !viewerUserId) {
    return { isRequest, canAnswer: false, canInline: false, terms: null };
  }
  const canAnswer = fullTodo ? canAnswerOffer(fullTodo, viewerUserId) : Boolean(entry.offer_id);
  const hasUnshownNotes =
    entry.notes_truncated !== false ||
    Boolean(fullTodo && (fullTodo.notesTruncated || (fullTodo.hasNotes && fullTodo.notes.length === 0)));
  const terms = evaluateInlineOfferTerms({
    hasUnshownNotes,
    offerGate: entry.offer_gate,
    ...(timeZone ? { timeZone } : {}),
  });
  const canInline = canAnswer && terms.eligible && Boolean(entry.offer_id) && validVersion(entry.version);
  return { isRequest, canAnswer, canInline, terms };
}

/**
 * Unified count for the "Waiting on you" sidebar and phone tab badges.
 * Combines open questions (`decision_queue`) and waiting to-dos (`waiting_todos_page`), falling back
 * to `home_overview.needs_you` before the queues finish loading.
 */
export function computeWaitingCount(input: {
  readonly waitingAsksLoaded: boolean;
  readonly waitingAsksTotal: number;
  readonly waitingAsksCount: number;
  readonly waitingTodosLoaded: boolean;
  readonly waitingTodosTotal: number;
  readonly waitingTodosCount: number;
  readonly overview: WorkspaceOverview | null;
  readonly todos: readonly TodoItem[];
  readonly viewerUserId: string | null;
}): number {
  if (input.waitingAsksLoaded || input.waitingTodosLoaded) {
    const asks = input.waitingAsksLoaded
      ? Math.max(input.waitingAsksTotal, input.waitingAsksCount)
      : (input.overview?.needsYou.asks ?? 0);
    const todos = input.waitingTodosLoaded
      ? Math.max(input.waitingTodosTotal, input.waitingTodosCount)
      : input.overview
        ? input.overview.needsYou.assigned + input.overview.needsYou.waiting
        : 0;
    return asks + todos;
  }
  if (input.overview) {
    const overviewTotal =
      input.overview.needsYou.asks + input.overview.needsYou.assigned + input.overview.needsYou.waiting;
    if (overviewTotal > 0) return overviewTotal;
  }
  return input.todos.filter(
    (todo) =>
      todo.state === "open" &&
      (canDecideApproval(todo, input.viewerUserId) || canAnswerOffer(todo, input.viewerUserId)),
  ).length;
}

export function waitingReasonLabel(reason: WaitingTodoEntry["reason"], kind?: TodoKind): string {
  if (reason === "assigned") return kind === "approval" ? "Approval" : "Assigned";
  if (reason === "request") return "Request";
  if (reason === "after") return "Blocked";
  if (reason === "hold") return "On hold";
  return "Agent removed";
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

export function formatTodoDue(dueOn: string | null): string | null {
  if (!dueOn) return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(dueOn.trim());
  if (!match) return `Due ${dueOn}`;
  const month = MONTHS[Number(match[2]) - 1];
  const day = Number(match[3]);
  return month && day ? `Due ${month} ${day}` : `Due ${dueOn}`;
}

export interface WaitingPlaceInfo {
  readonly label: string | null;
  readonly target: ActiveFeedTarget | null;
}

/** Resolves a conversation label (`#launch-plan`, `#general`, DM title) and navigable feed target. */
export function resolveAskPlace(
  ask: DecisionAsk,
  channels: readonly ChannelRecord[],
  conversations: readonly ConversationRecord[],
): WaitingPlaceInfo {
  const convId = ask.conversation_id?.toLowerCase() ?? null;
  if (ask.conversation_kind === "general") {
    const general = channels.find((c) => c.isGeneral) ?? (convId ? channels.find((c) => sameId(c.conversationId, convId)) : undefined);
    return {
      label: `#${general?.slug ?? "general"}`,
      target: general ? { kind: "channel", channelId: general.channelId } : null,
    };
  }
  if (convId) {
    const channel = channels.find((c) => sameId(c.conversationId, convId) || sameId(c.channelId, convId));
    if (channel) {
      return { label: `#${channel.slug}`, target: { kind: "channel", channelId: channel.channelId } };
    }
    const dm = conversations.find((c) => sameId(c.conversationId, convId));
    if (dm) {
      return { label: dm.title, target: { kind: "conversation", conversationId: dm.conversationId } };
    }
  }
  if (ask.conversation_kind === "dm") return { label: "Direct message", target: null };
  if (ask.conversation_kind === "group_dm") return { label: "Group message", target: null };
  return { label: null, target: null };
}

export function resolveTodoPlace(
  placement: WaitingTodoPlacement,
  channelId: string | null,
  conversationId: string | null,
  channels: readonly ChannelRecord[],
  conversations: readonly ConversationRecord[],
): WaitingPlaceInfo {
  if (placement === "general") {
    const general = channels.find((c) => c.isGeneral);
    return {
      label: `#${general?.slug ?? "general"}`,
      target: general ? { kind: "channel", channelId: general.channelId } : null,
    };
  }
  if (placement === "channel" && channelId) {
    const channel = channels.find((c) => sameId(c.channelId, channelId) || sameId(c.conversationId, channelId));
    return {
      label: channel ? `#${channel.slug}` : "Channel",
      target: channel ? { kind: "channel", channelId: channel.channelId } : null,
    };
  }
  if ((placement === "dm" || placement === "group_dm") && conversationId) {
    const dm = conversations.find((c) => sameId(c.conversationId, conversationId));
    return {
      label: dm ? dm.title : placement === "dm" ? "Direct message" : "Group message",
      target: dm ? { kind: "conversation", conversationId: dm.conversationId } : null,
    };
  }
  return { label: null, target: null };
}

export interface ChannelWaitingSlice {
  readonly asks: readonly DecisionAsk[];
  readonly todos: readonly WaitingTodoEntry[];
  readonly count: number;
}

function normalizedScopeId(value: string | null | undefined): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function channelIdentifierMatches(id: string, channel: ChannelRecord): boolean {
  return (
    sameId(id, channel.channelId) ||
    Boolean(channel.conversationId && sameId(id, channel.conversationId))
  );
}

/** True when a waiting question belongs to `channel` (rejects incompatible kinds and mismatched IDs). */
export function askBelongsToChannel(ask: DecisionAsk, channel: ChannelRecord): boolean {
  const kind = ask.conversation_kind ?? null;
  const convId = normalizedScopeId(ask.conversation_id);

  if (channel.isGeneral) {
    if (kind !== null && kind !== "general") return false;
    if (convId !== null) return channelIdentifierMatches(convId, channel);
    return kind === "general";
  }

  const expectedKind = channel.isPrivate ? "private_channel" : "public_channel";
  if (kind !== null && kind !== expectedKind) return false;
  if (convId === null) return false;
  return channelIdentifierMatches(convId, channel);
}

/** True when a waiting to-do belongs to `channel` (rejects incompatible placements and contradictory IDs). */
export function waitingTodoBelongsToChannel(entry: WaitingTodoEntry, channel: ChannelRecord): boolean {
  const entryChannelId = normalizedScopeId(entry.channel_id);
  const entryConvId = normalizedScopeId(entry.conversation_id);

  if (channel.isGeneral) {
    if (entry.placement !== "general") return false;
    if (entryChannelId !== null && !channelIdentifierMatches(entryChannelId, channel)) return false;
    if (entryConvId !== null && !channelIdentifierMatches(entryConvId, channel)) return false;
    return true;
  }

  if (entry.placement !== "channel") return false;
  if (entryChannelId === null && entryConvId === null) return false;
  if (entryChannelId !== null && !channelIdentifierMatches(entryChannelId, channel)) return false;
  if (entryConvId !== null && !channelIdentifierMatches(entryConvId, channel)) return false;
  return true;
}

/** Filters workspace waiting questions and to-dos down to one active channel. */
export function waitingForChannelView(
  channel: ChannelRecord,
  waitingAsks: readonly DecisionAsk[],
  waitingTodos: readonly WaitingTodoEntry[],
): ChannelWaitingSlice {
  const asks = waitingAsks.filter((ask) => askBelongsToChannel(ask, channel));
  const todos = waitingTodos.filter((entry) => waitingTodoBelongsToChannel(entry, channel));
  return {
    asks,
    todos,
    count: asks.length + todos.length,
  };
}

export function todoRefusalMessage(reason: string): string {
  switch (reason) {
    case "not_decider":
      return "Only the assigned decider can decide this.";
    case "approval_decided_frozen":
      return "This approval was already decided.";
    case "offer_not_pending":
      return "This request is no longer pending.";
    case "offer_pending_frozen":
      return "Answer or replace the pending request first.";
    case "review_required":
      return "Open this item to review the full details first.";
    case "notes_invalid":
      return "The note is too long or contains unsupported characters.";
    case "assignee_not_member":
      return "That person or agent is not in this workspace.";
    case "assignee_removed":
      return "That agent was removed from this workspace.";
    case "human_confirmation_required":
      return "Only a signed-in person can make that change.";
    case "not_permitted":
    case "owner_only":
    case "not_assignee":
      return "You cannot make that change on this to-do.";
    case "invalid_transition":
      return "This to-do has already moved to another state.";
    case "gate_invalid":
    case "gate_cycle":
      return "This to-do is waiting on its prerequisite or schedule.";
    case "queue_full":
      return "That agent's queue is full.";
    case "todo_not_found":
      return "This to-do could not be found.";
    case "request_id_reused":
      return "That change was already submitted. Try again.";
    case "todo_write_rate_limited":
      return "Too many changes at once. Try again in a moment.";
    default:
      return "That change could not be saved. Try again.";
  }
}
