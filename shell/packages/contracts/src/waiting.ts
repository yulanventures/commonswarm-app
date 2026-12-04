/**
 * Shared Waiting-on-you contracts and strict RPC response parsers.
 *
 * Matches the server contracts in `src/protocol/home-contract.ts` and the fail-closed
 * validation rules in `site/src/lib/home/client.ts` (`parseDecisionQueue`,
 * `parseWaitingTodosQueue`). Any malformed field throws so neither transport nor runtime
 * turns corrupt data into an empty queue.
 */
import type {
  DecisionAsk,
  DecisionConversationKind,
  DecisionQueue,
  TodoGate,
  TodoKind,
  TodoStart,
  WaitingTodoEntry,
  WaitingTodoParty,
  WaitingTodoPlacement,
  WaitingTodosQueue,
} from "../../../../src/protocol/home-contract.ts";

export type {
  DecisionAsk,
  DecisionConversationKind,
  DecisionQueue,
  WaitingTodoEntry,
  WaitingTodoParty,
  WaitingTodoPlacement,
  WaitingTodosQueue,
};

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const isIsoTime = (value: unknown): value is string =>
  typeof value === "string" && Number.isFinite(Date.parse(value));
const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0;

const DECISION_CONVERSATION_KINDS = new Set<string>([
  "general",
  "public_channel",
  "private_channel",
  "dm",
  "group_dm",
]);

function parseDecisionAsk(value: unknown): DecisionAsk {
  if (
    !isRecord(value) ||
    typeof value.signal_id !== "string" ||
    !isRecord(value.from) ||
    (value.from.kind !== "agent" && value.from.kind !== "user") ||
    typeof value.from.id !== "string" ||
    (value.from.name !== null && typeof value.from.name !== "string") ||
    typeof value.body !== "string" ||
    !isIsoTime(value.created_at) ||
    !isIsoTime(value.until)
  ) {
    throw new Error("home_decision_queue_malformed");
  }
  const reraised = value.reraised;
  if (
    reraised !== null &&
    !(isRecord(reraised) && isCount(reraised.count) && reraised.count > 0 && isIsoTime(reraised.last_at))
  ) {
    throw new Error("home_decision_queue_malformed");
  }
  let conversationId: string | null | undefined;
  if (value.conversation_id !== undefined) {
    if (value.conversation_id !== null && typeof value.conversation_id !== "string") {
      throw new Error("home_decision_queue_malformed");
    }
    conversationId =
      typeof value.conversation_id === "string" && value.conversation_id.trim()
        ? value.conversation_id.trim().toLowerCase()
        : null;
  }
  let conversationKind: DecisionAsk["conversation_kind"];
  if (value.conversation_kind !== undefined) {
    if (
      value.conversation_kind !== null &&
      (typeof value.conversation_kind !== "string" || !DECISION_CONVERSATION_KINDS.has(value.conversation_kind))
    ) {
      throw new Error("home_decision_queue_malformed");
    }
    conversationKind = value.conversation_kind as DecisionAsk["conversation_kind"];
  }
  return {
    signal_id: value.signal_id,
    from: { kind: value.from.kind, id: value.from.id, name: value.from.name },
    body: value.body,
    created_at: value.created_at,
    until: value.until,
    ...(conversationId !== undefined ? { conversation_id: conversationId } : {}),
    ...(conversationKind !== undefined ? { conversation_kind: conversationKind } : {}),
    reraised:
      reraised === null ? null : { count: reraised.count as number, last_at: reraised.last_at as string },
  };
}

/** Validates `swarm_read.decision_queue` / `decision_queue_page`. `null` stays `null`; malformed throws. */
export function parseDecisionQueue(data: unknown, workspaceId: string): DecisionQueue | null {
  if (data === null) return null;
  if (
    !isRecord(data) ||
    typeof data.workspace_id !== "string" ||
    data.workspace_id.toLowerCase() !== workspaceId.toLowerCase() ||
    !isIsoTime(data.generated_at) ||
    !isCount(data.total) ||
    typeof data.truncated !== "boolean" ||
    !Array.isArray(data.asks) ||
    data.asks.length > data.total
  ) {
    throw new Error("home_decision_queue_malformed");
  }
  return {
    workspace_id: data.workspace_id,
    generated_at: data.generated_at,
    total: data.total,
    truncated: data.truncated,
    asks: data.asks.map(parseDecisionAsk),
  };
}

const WAITING_TODO_REASONS = new Set<string>(["assigned", "request", "after", "hold", "agent_removed"]);
const WAITING_TODO_PLACEMENTS = new Set<WaitingTodoPlacement>([
  "channel",
  "general",
  "workspace",
  "dm",
  "group_dm",
]);

function parseWaitingTodoParty(value: unknown): WaitingTodoParty | null {
  if (value === null) return null;
  if (
    !isRecord(value) ||
    (value.kind !== "user" && value.kind !== "agent") ||
    typeof value.id !== "string" ||
    !value.id ||
    (value.name !== null && typeof value.name !== "string")
  ) {
    throw new Error("home_waiting_todos_malformed");
  }
  return { kind: value.kind, id: value.id, name: value.name };
}

function parseWaitingTodoEntry(value: unknown): WaitingTodoEntry {
  if (
    !isRecord(value) ||
    typeof value.todo_id !== "string" ||
    typeof value.title !== "string" ||
    (value.state !== "open" && value.state !== "doing") ||
    (value.due_on !== null && typeof value.due_on !== "string") ||
    typeof value.reason !== "string" ||
    !WAITING_TODO_REASONS.has(value.reason) ||
    (value.agent_id !== null && typeof value.agent_id !== "string") ||
    !isIsoTime(value.state_at) ||
    typeof value.placement !== "string" ||
    !WAITING_TODO_PLACEMENTS.has(value.placement as WaitingTodoPlacement) ||
    (value.channel_id !== null && typeof value.channel_id !== "string") ||
    (value.conversation_id !== undefined && value.conversation_id !== null && typeof value.conversation_id !== "string") ||
    (value.offer_id !== undefined && value.offer_id !== null && typeof value.offer_id !== "string") ||
    (value.version !== undefined &&
      (typeof value.version !== "number" || !Number.isInteger(value.version) || value.version < 1)) ||
    (value.kind !== undefined && value.kind !== "task" && value.kind !== "approval") ||
    (value.notes_preview !== undefined && value.notes_preview !== null && typeof value.notes_preview !== "string") ||
    (value.notes_truncated !== undefined && typeof value.notes_truncated !== "boolean") ||
    (value.offer_start !== undefined &&
      value.offer_start !== null &&
      value.offer_start !== "queue" &&
      value.offer_start !== "now") ||
    (value.offer_gate !== undefined && value.offer_gate !== null && !isRecord(value.offer_gate))
  ) {
    throw new Error("home_waiting_todos_malformed");
  }
  const placement = value.placement as WaitingTodoPlacement;
  const rawConvId =
    typeof value.conversation_id === "string" && value.conversation_id.trim()
      ? value.conversation_id.trim().toLowerCase()
      : null;
  const rawOfferId =
    typeof value.offer_id === "string" && value.offer_id.trim() ? value.offer_id.trim() : null;
  if (placement === "channel" && (!value.channel_id || rawConvId !== null)) {
    throw new Error("home_waiting_todos_malformed");
  }
  if ((placement === "dm" || placement === "group_dm") && (!rawConvId || value.channel_id !== null)) {
    throw new Error("home_waiting_todos_malformed");
  }
  const requestedBy = value.requested_by !== undefined ? parseWaitingTodoParty(value.requested_by) : undefined;
  const offerTo = value.offer_to !== undefined ? parseWaitingTodoParty(value.offer_to) : undefined;
  return {
    todo_id: value.todo_id,
    title: value.title,
    state: value.state,
    due_on: value.due_on,
    reason: value.reason as WaitingTodoEntry["reason"],
    agent_id: value.agent_id,
    state_at: value.state_at,
    placement,
    channel_id: placement === "channel" ? value.channel_id : null,
    conversation_id: placement === "dm" || placement === "group_dm" ? rawConvId : null,
    ...(rawOfferId !== null ? { offer_id: rawOfferId } : {}),
    ...(value.version !== undefined ? { version: value.version } : {}),
    ...(value.kind !== undefined ? { kind: value.kind as TodoKind } : {}),
    ...(value.notes_preview !== undefined ? { notes_preview: value.notes_preview } : {}),
    ...(value.notes_truncated !== undefined ? { notes_truncated: value.notes_truncated } : {}),
    ...(requestedBy !== undefined ? { requested_by: requestedBy } : {}),
    ...(offerTo !== undefined ? { offer_to: offerTo } : {}),
    ...(value.offer_start !== undefined ? { offer_start: value.offer_start as TodoStart | null } : {}),
    ...(value.offer_gate !== undefined ? { offer_gate: value.offer_gate as TodoGate | null } : {}),
  };
}

/** Validates `swarm_read.waiting_todos_page`. `null` stays `null`; malformed throws. */
export function parseWaitingTodosQueue(data: unknown, workspaceId: string): WaitingTodosQueue | null {
  if (data === null) return null;
  if (
    !isRecord(data) ||
    typeof data.workspace_id !== "string" ||
    data.workspace_id.toLowerCase() !== workspaceId.toLowerCase() ||
    !isIsoTime(data.generated_at) ||
    !isCount(data.total) ||
    typeof data.truncated !== "boolean" ||
    !Array.isArray(data.todos) ||
    data.todos.length > data.total
  ) {
    throw new Error("home_waiting_todos_malformed");
  }
  return {
    workspace_id: data.workspace_id,
    generated_at: data.generated_at,
    total: data.total,
    truncated: data.truncated,
    todos: data.todos.map(parseWaitingTodoEntry),
  };
}
