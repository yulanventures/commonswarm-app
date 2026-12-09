/**
 * Phase A -> Phase B unified WorkspaceController in @commonswarm/shell-runtime.
 *
 * All UI shells (Web, Electron Desktop, Expo Mobile) read state and dispatch commands
 * exclusively through this controller -> ShellConnectionManager -> EnvironmentTransportPort.
 *
 * Security & state-machine invariants enforced here:
 * - F-05 fencing: every read, write, H0 link-join mint/revoke, and Realtime event is bound
 *   to an immutable PinnedAccountContext and dropped immediately on account/workspace switch.
 * - F-09 + R4 approval/offer safety: uses canonical evaluateInlineOfferTerms (from
 *   @commonswarm/shell-contracts -> site/src/lib/todo-offer-terms.ts), blocks unsafe inline
 *   offer acceptance unless reviewed in full detail, always sends base_version on todo_start,
 *   supports all 5 placements (workspace/general/channel/dm/group_dm) and kind='approval'.
 * - Untrusted file handling: every file record carries FILE_CONTENT_WARNING.
 * - AuthRecoveryRequired preservation: auth_expired sets authRecoveryRequired without wiping
 *   account context or entering a retry loop.
 */
import {
  CHOICE_ANSWER_FAILED,
  CHOICE_ANSWER_UNSUPPORTED,
  ChatImagePreviewCache,
  FILE_CONTENT_WARNING,
  TODO_CONFLICT_MESSAGE,
  TODO_DECISION_NOTE_LIMIT,
  answerChoiceCommand,
  answerNeedsV2,
  evaluateInlineOfferTerms,
  parseDecisionQueue,
  parseWaitingTodosQueue,
  type ActiveFeedTarget,
  type AgentSeatRecord,
  type ArtifactReadScope,
  type AskChoiceState,
  type BrainMemoryRecord,
  type BrainPageDetail,
  type BrainTopicSummary,
  type ChannelMemberRecord,
  type ChannelRecord,
  type ChoiceSubmission,
  type ConnectionStatus,
  type ConversationRecord,
  type DecisionAsk,
  type EnvironmentCapabilities,
  type H0LinkJoinCredential,
  type InlineOfferTermsResult,
  type PinnedAccountContext,
  type ShellAccountRecord,
  type ShellWorkspaceSection,
  type SignalRecord,
  type TodoCommandResult,
  type TodoCommentRecord,
  type TodoGate,
  type TodoItem,
  type TodoKind,
  type TodoParty,
  type TodoPlacement,
  type TodoState,
  type WaitingTodoEntry,
  type WorkspaceFileRecord,
  type WorkspaceMemberRecord,
  type WorkspaceSignalEvent,
  type WorkspaceSummary,
} from "../../contracts/src/index.ts";
import type { ShellAccountManager } from "./account-manager.ts";
import { StaleContextError, type ShellConnectionManager } from "./connection-manager.ts";
import { plainAskReplyCommand } from "./waiting.ts";
import { resolveRestoredFeed } from "./view-state.ts";

import {
  CHAT_ATTACHMENT_MAX,
  CHAT_ATTACHMENT_MAX_BYTES,
  STORAGE_TRANSFER_TIMEOUT_MS,
  attachmentFallbackBody,
  attachmentStageCreateCommand,
  feedAttachmentEligibility,
  fileDownloadUrlCommand,
  resolveSafeStorageUrl,
  type StagedChatAttachment,
  type StagedChatAttachmentRef,
} from "./chat-attachments.ts";
import {
  SIGNAL_REACTIONS_BATCH,
  addReactionCommand,
  applyReactionToggle,
  groupSignalReactionRows,
  hasViewerReacted,
  isReactionSignalUuid,
  reactionErrorMessage,
  removeReactionCommand,
} from "./chat-reactions.ts";
import {
  fileActionErrorMessage,
  fileTombstoneCommand,
  fileVersionCommitCommand,
  fileVersionCreateCommand,
  isChannelScopedArtifact,
  isValidArtifactChannelUuid,
  isWorkspaceFileUuid,
  isWorkspaceScopedArtifact,
  parseArtifactScopeProvenance,
  validateWorkspaceUploadFile,
  type WorkspaceFileRemoveResult,
  type WorkspaceFileUploadResult,
} from "./workspace-files.ts";
import {
  brainFileName,
  brainPageTitleFromMarkdown,
  brainTopicsFromFiles,
  canonicalBrainTopic,
  normalizeBrainMemory,
  resolveBrainLinkTarget,
} from "./brain.ts";
import {
  channelAccessErrorMessage,
  channelMemberAddCommand,
  parseChannelLead,
  type ChannelLead,
  channelMemberRemoveCommand,
  normalizeChannelMemberRow,
  type ChannelAccessActionResult,
  type ChannelMemberTarget,
} from "./channel-access.ts";
import {
  CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE,
  attachmentScopeMatchesPlacement,
} from "../../../../src/protocol/channel-scope.ts";
import { normalizeReactionEmoji } from "../../../../src/protocol/signal-reactions.ts";
import {
  channelSlugFrom,
  ChatSendRefusedError,
  conversationsRequest,
  historyRequest,
  inServerOrder,
  laterCursor,
  markReadCommand,
  mentionsForBody,
  mergeSignals,
  newerCursorOf,
  olderCursorOf,
  parseOlderCursor,
  postSignalCommand,
  signalFromRow,
  splitConversations,
  withReplyCounts,
  workspaceMentionTargets,
  type HistoryCursor,
  type PostPlace,
} from "./chat-wire.ts";
import { accountAgentFromRow, addableAccountAgents, isLiveInWorkspace, type AccountAgent } from "../../../../src/protocol/account-agents.ts";
import { addAgentCommand } from "./agent-add.ts";
import { joinAttemptMatch } from "../../../../src/protocol/agent-join-match.ts";
import type { HouseholdContentRole } from "../../../../src/protocol/household-object-policy.ts";
import { listsAccessAnswer, listsAccessCommand } from "./lists-access.ts";
import { removalCommand, removalScopeFrom, type AgentRemovalScope } from "./agent-removal.ts";
import { workspaceOverviewFrom, type WorkspaceOverview } from "./overview.ts";

/** The lists a workspace loads beside its channels. */
/** One opening of "add an agent", bound to the context it was opened in (`beginAgentAdd`). */
export interface AgentAddQuestion {
  /** Still the account, the view and the workspace it was opened in. */
  isCurrent(): boolean;
  /**
   * The person's own agents that could be added to this workspace. Rejects when that cannot be
   * known (the read failed, or the workspace's organization is not known): never an empty list
   * in its place.
   */
  list(): Promise<readonly AccountAgent[]>;
  /** Add one. For one agent, the same opening sends the same request id every time. */
  add(principalId: string): Promise<void>;
  /**
   * Whether the directory shows this agent as a live member of this workspace now. `not_member`
   * only when a row shows it out (the agent itself removed, or its place here marked removed);
   * `unknown` when there is no row or no entry for this workspace. Used after an add whose
   * answer nobody could read: only `member` means it is here. Rejects when the directory cannot
   * be read.
   */
  membership(principalId: string): Promise<"member" | "not_member" | "unknown">;
}

/**
 * One opening of "confirm my access to Lists & docs" (`beginListsAccess`), bound to the context it
 * was opened in. Nothing is read or sent once the account, the view or the workspace has changed.
 */
export interface ListsAccessQuestion {
  /** Still the account, the view and the workspace it was opened in. */
  isCurrent(): boolean;
  /**
   * Confirm the person's own access with this role. One request id per role for this opening, so
   * sending the same role again is the same request. Resolves when the server committed it; throws
   * `HouseholdRefusedError` with the server's reason when it refused; throws anything else when the
   * answer could not be read.
   */
  confirm(role: HouseholdContentRole): Promise<void>;
  /**
   * Read the to-do list back, as the page reads it. `confirmed` when the page would show a list
   * (the person can read Lists & docs here now), `not_confirmed` when it is refused. Rejects when
   * it cannot be read.
   */
  readBack(): Promise<"confirmed" | "not_confirmed">;
}

/**
 * One watch for an agent the person is connecting from its own app (`beginAgentConnect`), bound
 * to the context it was opened in. Nothing is sent: the agent joins by itself, and this reads
 * the person's own agents in the workspace to notice it.
 */
export interface AgentConnectQuestion {
  /** Still the account, the view and the workspace it was opened in. */
  isCurrent(): boolean;
  /**
   * Read the person's own agents here and remember the ones that are live now. A join is an
   * agent that is not among them. Rejects when they cannot be read: then nothing is being
   * watched, and `joined` rejects too. A failed read is never "none were here".
   */
  begin(): Promise<void>;
  /**
   * The agent that has joined since `begin`: the person's own, connected through an app, live
   * now and not live then, and named as typed when a name was typed. Null when there is none
   * yet. Rejects when the read fails, or when `begin` has not succeeded.
   */
  joined(name: string): Promise<AgentSeatRecord | null>;
}

/** One opened removal question, bound to the context it was opened in (`beginAgentRemoval`). */
export interface AgentRemovalQuestion {
  readonly principalId: string;
  /** Still the account, the view and the workspace it was opened in. */
  isCurrent(): boolean;
  /** Ask the server what removing this agent would do. */
  readScope(): Promise<AgentRemovalScope | null>;
  /** Remove, by the scope that was read out. The same question sends the same request id every time. */
  remove(scope: AgentRemovalScope): Promise<void>;
  /**
   * What the roster shows for this agent now, asked for by its id: `removed` when its row is
   * there and marked removed, `still_here` when its row is there and live, `unknown` when there
   * is no row. Used after a removal from this workspace whose answer nobody could read: only
   * `removed` means it happened. No row proves nothing. It is not proof of a permanent removal
   * either way (the row is marked removed just the same after a workspace-only removal).
   * Rejects when the roster cannot be read.
   */
  outcome(): Promise<"removed" | "still_here" | "unknown">;
}

export const WORKSPACE_LISTS = ["members", "roster", "todos", "files", "overview"] as const;
export type WorkspaceListName = (typeof WORKSPACE_LISTS)[number];

/** What an optimistic agent removal took out of the open workspace, and where each row was. */
interface TakenOutAgent {
  readonly idLower: string;
  readonly roster: readonly { readonly index: number; readonly agent: AgentSeatRecord }[];
  readonly conversations: readonly { readonly index: number; readonly conversation: ConversationRecord }[];
  readonly overviewAgent?: WorkspaceOverview["agents"][string];
  /** The agent's DM, when it was the open feed. */
  readonly openFeed: Extract<ActiveFeedTarget, { kind: "conversation" }> | null;
}

export interface WorkspaceControllerState {
  readonly activeAccount: ShellAccountRecord | null;
  readonly accounts: readonly ShellAccountRecord[];
  readonly activeWorkspaceId: string | null;
  readonly workspaces: readonly WorkspaceSummary[];
  readonly section: ShellWorkspaceSection;
  readonly connectionStatus: ConnectionStatus;
  readonly authRecoveryRequired: boolean;
  readonly capabilities: EnvironmentCapabilities;
  readonly loading: boolean;
  /**
   * The lists below have been read for the open workspace. False from the moment the account or
   * the workspace changes (the lists are emptied then) until that workspace's load has answered.
   * A page asks this before it says a list is empty: an empty list that has not been read is
   * not "none".
   */
  readonly listsLoaded: boolean;
  readonly error: string | null;

  // Channels, DMs & Threads
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly activeFeed: ActiveFeedTarget | null;
  readonly signals: readonly SignalRecord[];
  readonly signalsNextCursor: string | null;
  readonly activeThreadRootId: string | null;

  // Brain / Wiki
  readonly brainTopics: readonly BrainTopicSummary[];
  readonly activeBrainPage: BrainPageDetail | null;
  readonly brainMemories: readonly BrainMemoryRecord[];
  readonly brainMemoriesLoaded: boolean;

  // Channel membership / explicit agent admission cache (keyed by lowercase channelId)
  readonly channelMembersByChannel: Readonly<Record<string, readonly ChannelMemberRecord[]>>;
  readonly channelMembersLoaded: Readonly<Record<string, boolean>>;

  // Roster, Members & H0 Link-Join
  readonly roster: readonly AgentSeatRecord[];
  readonly members: readonly WorkspaceMemberRecord[];
  readonly h0Credentials: readonly H0LinkJoinCredential[];
  /**
   * What the server's home overview says each agent of the open workspace is doing. Null until
   * it has loaded, and when its read failed: the roster above is still the list of agents.
   */
  readonly overview: WorkspaceOverview | null;
  /** Lists whose read failed when the workspace loaded. An empty list here is not "none". */
  readonly failedReads: readonly WorkspaceListName[];
  /**
   * Why the server refused the to-do list, when it did: its reason code, for example
   * `content_consent_required`. Null when the list loaded or failed some other way. A refusal is
   * an answer, not an outage: the page says what it is instead of offering to try again.
   */
  readonly todosRefusal: string | null;

  // Todos & Waiting-on-You
  readonly todos: readonly TodoItem[];
  readonly activeTodoDetail: TodoItem | null;
  readonly activeTodoComments: readonly TodoCommentRecord[];
  readonly waitingAsks: readonly DecisionAsk[];
  readonly waitingAsksTotal: number;
  readonly waitingAsksTruncated: boolean;
  readonly waitingAsksLoaded: boolean;
  readonly waitingAsksFailed: boolean;
  readonly waitingAskChoices: Readonly<Record<string, AskChoiceState>>;
  readonly waitingTodos: readonly WaitingTodoEntry[];
  readonly waitingTodosTotal: number;
  readonly waitingTodosTruncated: boolean;
  readonly waitingTodosLoaded: boolean;
  readonly waitingTodosFailed: boolean;

  // Files
  readonly files: readonly WorkspaceFileRecord[];

  // Human Invitations
}

export interface WorkspaceControllerOptions {
  readonly accounts: ShellAccountManager;
  readonly connection: ShellConnectionManager;
  readonly generateId?: () => string;
  readonly now?: () => number;
}

export type ReactionToggleResult =
  | { readonly ok: true; readonly changed: boolean; readonly pending?: boolean }
  | { readonly ok: false; readonly message: string };

/** A person's household tool calls carry this fixed seat; the server refuses any other value. */
const HOUSEHOLD_HUMAN_SEAT = "seat_0000000000000000000000";
/** Seven days, the lifetime the site gives an invitation. */
const INVITE_TTL_MS = 604_800_000;

const VALID_PLACEMENTS = new Set<TodoPlacement>(["workspace", "general", "channel", "dm", "group_dm"]);
const VALID_STATES = new Set<TodoState>(["open", "doing", "done", "dropped"]);

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function asString(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

function asNullableString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function asNumber(value: unknown, fallback = 0): number {
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

function parseParty(raw: unknown): TodoParty | null {
  const obj = asRecord(raw);
  if ((obj.kind === "user" || obj.kind === "agent") && typeof obj.id === "string" && obj.id.length > 0) {
    const label = asNullableString(obj.label ?? obj.name);
    return label ? { kind: obj.kind, id: obj.id, label } : { kind: obj.kind, id: obj.id };
  }
  return null;
}

function parseGate(raw: unknown): TodoGate {
  const obj = asRecord(raw);
  if (obj.kind === "hold") {
    return {
      kind: "hold",
      note: typeof obj.note === "string" ? obj.note : null,
      ...(obj.truncated === true ? { truncated: true } : {}),
    };
  }
  if (obj.kind === "after" && typeof obj.todo_id === "string") {
    return { kind: "after", todo_id: obj.todo_id };
  }
  if (obj.kind === "at" && typeof obj.at === "string") {
    return { kind: "at", at: obj.at };
  }
  return { kind: "none" };
}

export function normalizeTodoItem(raw: unknown): TodoItem | null {
  const r = asRecord(raw);
  const todoId = asString(r.todo_id ?? r.todoId);
  if (!todoId) return null;
  const rawState = asString(r.state, "open") as TodoState;
  const state: TodoState = VALID_STATES.has(rawState) ? rawState : "open";
  const kind: TodoKind = r.kind === "approval" ? "approval" : "task";
  const rawPlacement = asString(r.origin_placement ?? r.placement, "workspace") as TodoPlacement;
  const placement: TodoPlacement = VALID_PLACEMENTS.has(rawPlacement) ? rawPlacement : "workspace";
  const notes = asString(r.notes, "");
  const hasNotes = typeof r.has_notes === "boolean" ? r.has_notes : notes.length > 0;
  const notesTruncated = r.notes_truncated === true || r.notesTruncated === true || (hasNotes && notes.length === 0);

  const rawOffer = r.offer ? asRecord(r.offer) : null;
  const offerTo = rawOffer ? parseParty(rawOffer.to) : null;
  const offerByUserId = rawOffer && rawOffer.by ? asString(asRecord(rawOffer.by).user_id) || null : null;
  const offer =
    rawOffer && typeof rawOffer.offer_id === "string" && offerTo
      ? {
          offerId: rawOffer.offer_id,
          to: offerTo,
          deciderUserId: asString(rawOffer.decider_user_id),
          ...(offerByUserId ? { byUserId: offerByUserId } : {}),
          start: rawOffer.start === "now" ? ("now" as const) : ("queue" as const),
          gate: parseGate(rawOffer.gate),
          offeredAt: asString(rawOffer.at),
        }
      : null;

  const rawPrereq = r.offer_prerequisite ? asRecord(r.offer_prerequisite) : null;
  const offerPrerequisite =
    rawPrereq && typeof rawPrereq.todo_id === "string"
      ? {
          todoId: rawPrereq.todo_id,
          title: asString(rawPrereq.title),
          state: VALID_STATES.has(asString(rawPrereq.state) as TodoState)
            ? (asString(rawPrereq.state) as TodoState)
            : "open",
        }
      : null;

  const rawDecision = r.decision ? asRecord(r.decision) : null;
  const decisionStatus: "approved" | "declined" | null =
    r.decision_status === "approved" || r.decision_status === "declined"
      ? r.decision_status
      : rawDecision?.status === "approved" || rawDecision?.status === "declined"
        ? rawDecision.status
        : null;
  const decision =
    decisionStatus !== null && rawDecision
      ? {
          status: decisionStatus,
          byUserId: asString(rawDecision.by),
          at: asString(rawDecision.at),
          note: asNullableString(rawDecision.note),
        }
      : null;

  const gateObj = asRecord(r.gate);
  const gateClear = typeof r.gate_clear === "boolean" ? r.gate_clear
    : typeof gateObj.clear === "boolean" ? gateObj.clear : gateObj.kind === "none";

  return {
    todoId,
    version: asNumber(r.version, 0),
    kind,
    title: asString(r.title),
    notes,
    hasNotes,
    notesTruncated,
    state,
    dueOn: asNullableString(r.due_on),
    assignee: parseParty(r.assignee),
    gate: parseGate(r.gate),
    gateClear,
    offer,
    offerPrerequisite,
    decisionStatus,
    decision,
    placement,
    originChannelId: placement === "channel" ? asNullableString(r.origin_channel_id) : null,
    originConversationId: placement === "dm" || placement === "group_dm" ? asNullableString(r.origin_conversation_id) : null,
    commentCount: asNumber(r.comment_count, 0),
    stateAt: asString(r.state_at),
  };
}

/** One roster row, and whether the agent was removed. A removed agent is kept only for its name. */
function normalizeAgentSeat(raw: unknown): { readonly seat: AgentSeatRecord; readonly removed: boolean } | null {
  const r = asRecord(raw);
  const principalId = asString(r.principal_id ?? r.id);
  if (!principalId) return null;
  return {
    seat: {
      principalId,
      name: asString(r.name, "Agent"),
      ownerUserId: asString(r.owner_user_id),
      transport: r.transport === "hosted_mcp" ? "hosted_mcp" : "local",
      ...(r.transport === "local" && typeof r.turn_only === "boolean" ? { turnOnly: r.turn_only } : {}),
      model: asNullableString(r.model ?? r.declared_model),
    },
    removed: asNullableString(r.revoked_at) !== null,
  };
}

function normalizeMember(raw: unknown): WorkspaceMemberRecord | null {
  const r = asRecord(raw);
  const userId = asString(r.user_id ?? r.id);
  if (!userId) return null;
  const role = r.role === "owner" || r.role === "admin" ? r.role : "member";
  return {
    userId,
    displayName: asString(r.display_name ?? r.name, asString(r.email, userId.slice(0, 8))),
    email: asNullableString(r.email),
    role,
    revokedAt: asNullableString(r.revoked_at),
  };
}

function safeHttpsDownloadUrl(raw: unknown): string | null {
  const url = asNullableString(raw);
  if (!url) return null;
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "https:") return parsed.toString();
    if (parsed.protocol === "http:" && (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost")) {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function normalizeFile(raw: unknown): WorkspaceFileRecord | null {
  const r = asRecord(raw);
  const fileId = asString(r.file_id ?? r.id);
  // The view keeps a removed file's row until it is purged; a removed file is not listed.
  if (!fileId || asNullableString(r.tombstoned_at) !== null) return null;
  // Uncommitted pending rows carry current_version = 0 (or non-positive); never list them.
  let currentVersion: number | undefined;
  if (r.current_version !== undefined && r.current_version !== null) {
    const parsedVersion = typeof r.current_version === "number" ? r.current_version : Number(r.current_version);
    if (!Number.isSafeInteger(parsedVersion) || parsedVersion < 1) return null;
    currentVersion = parsedVersion;
  }
  const uploadedByKind =
    r.uploaded_by_kind === "agent" ? "agent" : r.uploaded_by_kind === "user" ? "user" : null;
  const provenance = parseArtifactScopeProvenance(r);
  if (provenance === null) return null;
  return {
    fileId,
    name: asString(r.name ?? r.filename, "file"),
    contentType: asString(r.content_type, "application/octet-stream"),
    sizeBytes: asNumber(r.size_bytes, 0),
    sha256: asNullableString(r.sha256),
    ...(currentVersion !== undefined ? { currentVersion } : {}),
    ...(uploadedByKind !== null ? { uploadedByKind } : {}),
    uploadedBy: asNullableString(r.uploaded_by_name ?? r.uploaded_by),
    uploadedAt: asNullableString(r.committed_at ?? r.created_at ?? r.uploaded_at),
    downloadUrl: safeHttpsDownloadUrl(r.download_url ?? r.signed_url),
    contentWarning: FILE_CONTENT_WARNING,
    ...provenance,
  };
}

/**
 * The household surface (to-dos, lists and docs) answers a read it will not serve with HTTP 200
 * and `status: "refused"` plus a reason. That is not a list with nothing in it.
 */
export class HouseholdRefusedError extends Error {
  override readonly name = "HouseholdRefusedError";
  readonly reason: string;
  constructor(reason: string) {
    super(`The server refused this read (${reason}).`);
    this.reason = reason;
  }
}

export const WORKSPACE_NAME_MAX_LENGTH = 80;

export function normalizeWorkspaceNameInput(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    throw new Error("Enter a workspace name.");
  }
  if (trimmed.length > WORKSPACE_NAME_MAX_LENGTH) {
    throw new Error(`Workspace name must be ${WORKSPACE_NAME_MAX_LENGTH} characters or fewer.`);
  }
  if (/[\x00-\x1f\x7f]/.test(trimmed)) {
    throw new Error("Workspace name contains invalid control characters.");
  }
  return trimmed;
}

export function canRenameWorkspace(workspace: Pick<WorkspaceSummary, "role">): boolean {
  return workspace.role === "owner" || workspace.role === "admin";
}

export function canArchiveWorkspace(workspace: Pick<WorkspaceSummary, "role">): boolean {
  return workspace.role === "owner";
}

export function resolveNextWorkspaceAfterArchive(
  workspaces: readonly WorkspaceSummary[],
  archivedWorkspaceId: string,
  previousWorkspaceId: string | null,
): string | null {
  const remaining = workspaces.filter(
    (workspace) => !workspace.archivedAt && workspace.workspaceId !== archivedWorkspaceId,
  );
  if (
    previousWorkspaceId &&
    previousWorkspaceId !== archivedWorkspaceId &&
    remaining.some((workspace) => workspace.workspaceId === previousWorkspaceId)
  ) {
    return previousWorkspaceId;
  }
  return remaining[0]?.workspaceId ?? null;
}

function workspacesFrom(res: Record<string, unknown>): WorkspaceSummary[] {
  return asArray(res.workspaces ?? res.items)
    .map((w): WorkspaceSummary | null => {
      const r = asRecord(w);
      const workspaceId = asString(r.workspace_id ?? r.id);
      if (!workspaceId) return null;
      const role = r.role === "owner" || r.role === "admin" ? r.role : "member";
      return { workspaceId, ...(Object.hasOwn(r, "lead_agent_principal_id") ? { workspaceLeadAgentPrincipalId: asNullableString(r.lead_agent_principal_id) } : {}), name: asString(r.name, "Workspace"), role, orgId: asNullableString(r.org_id), archivedAt: asNullableString(r.archived_at) };
    })
    .filter((w): w is WorkspaceSummary => w !== null);
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== "object" || typeof b !== "object" || a === null || b === null) return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!deepEqual(a[i], b[i])) return false;
    }
    return true;
  }
  const aRec = a as Record<string, unknown>;
  const bRec = b as Record<string, unknown>;
  const aKeys = Object.keys(aRec);
  const bKeys = Object.keys(bRec);
  if (aKeys.length !== bKeys.length) return false;
  for (const key of aKeys) {
    if (!Object.hasOwn(bRec, key) || !deepEqual(aRec[key], bRec[key])) return false;
  }
  return true;
}

export interface AttachmentMediaResult {
  /** Validated same-origin `/storage/v1/` signed URL (preferred in browser to avoid cross-origin storage CORS). */
  readonly url?: string;
  /** Raw blob fallback for transports/harnesses without direct storage URL resolution. */
  readonly blob?: Blob;
  readonly contentWarning: string;
}

/**
 * True when a `post_signal` failure leaves delivery uncertain (the server may already have
 * committed the message even though the client did not receive the HTTP 200 response).
 * Never treats auth expiry, stale context, or definitive 4xx refusals as uncertain.
 */
export function isUncertainPostDeliveryError(error: unknown): boolean {
  if (!error || typeof error !== "object") return false;
  if (error instanceof StaleContextError || error instanceof ChatSendRefusedError) return false;
  const name = error instanceof Error ? error.name : "";
  if (name === "CloudAuthExpiredError" || name === "ShellAuthError") return false;
  if (name === "CloudRequestTimeoutError" || name === "AbortError") return true;
  if (error instanceof TypeError) return true;
  const status = (error as { readonly status?: unknown }).status;
  if (typeof status === "number") {
    return status === 408 || status === 502 || status === 503 || status === 504 || status === 524;
  }
  return false;
}

/**
 * Computes a safe timeout floor for `post_signal` when promoting multiple staged attachments
 * (each staged object requires server-side SHA-256 verification and R2 copyObject).
 */
export function stagedPostSignalTimeoutMs(stagedCount: number): number | undefined {
  if (stagedCount <= 0) return undefined;
  return Math.min(120_000, Math.max(STORAGE_TRANSFER_TIMEOUT_MS, 30_000 + stagedCount * 15_000));
}

export class WorkspaceController {
  private readonly accounts: ShellAccountManager;
  private readonly connection: ShellConnectionManager;
  private readonly generateId: () => string;
  private readonly now: () => number;
  private readonly listeners = new Set<() => void>();
  private readonly unsubAccounts: () => void;
  private readonly unsubConnection: () => void;
  private readonly previewUrlCache = new ChatImagePreviewCache();

  private lastSeenLoginId: string | null;
  private lastSeenWorkspaceId: string | null;
  private activeAbort: AbortController | null = null;
  private state: WorkspaceControllerState;

  constructor(options: WorkspaceControllerOptions) {
    this.accounts = options.accounts;
    this.connection = options.connection;
    this.generateId = options.generateId ?? (() => globalThis.crypto.randomUUID());
    this.now = options.now ?? (() => Date.now());

    const activeAccount = this.accounts.getActiveAccount();
    this.lastSeenLoginId = activeAccount?.loginId ?? null;
    this.lastSeenWorkspaceId = this.accounts.getActiveWorkspaceId();

    this.state = {
      activeAccount,
      accounts: this.accounts.getAccounts(),
      activeWorkspaceId: this.lastSeenWorkspaceId,
      workspaces: [],
      section: "channels",
      connectionStatus: this.connection.getStatus(),
      authRecoveryRequired: this.connection.getStatus() === "auth_expired",
      capabilities: this.connection.getCapabilities(),
      loading: false,
      error: null,
      channels: [],
      listsLoaded: false,
      conversations: [],
      activeFeed: null,
      signals: [],
      signalsNextCursor: null,
      activeThreadRootId: null,
      brainTopics: [],
      activeBrainPage: null,
      brainMemories: [],
      brainMemoriesLoaded: false,
      channelMembersByChannel: {},
      channelMembersLoaded: {},
      roster: [],
      members: [],
      h0Credentials: [],
      overview: null,
      failedReads: [],
      todosRefusal: null,
      todos: [],
      activeTodoDetail: null,
      activeTodoComments: [],
      waitingAsks: [],
      waitingAsksTotal: 0,
      waitingAsksTruncated: false,
      waitingAsksLoaded: false,
      waitingAsksFailed: false,
      waitingAskChoices: {},
      waitingTodos: [],
      waitingTodosTotal: 0,
      waitingTodosTruncated: false,
      waitingTodosLoaded: false,
      waitingTodosFailed: false,
      files: [],
    };

    this.unsubAccounts = this.accounts.onChange(() => this.handleAccountManagerChange());
    this.unsubConnection = this.connection.onStatusChange((ev) => {
      this.patch({
        connectionStatus: ev.status,
        ...(ev.status === "auth_expired" ? { authRecoveryRequired: true } : {}),
        ...(ev.status === "connected" ? { authRecoveryRequired: false } : {}),
      });
    });
  }

  getState(): WorkspaceControllerState {
    return this.state;
  }

  subscribe(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emit(): void {
    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // Isolate subscriber errors.
      }
    }
  }

  private patch(partial: Partial<WorkspaceControllerState>): void {
    this.state = { ...this.state, ...partial };
    this.emit();
  }

  /** Apply only fields whose values changed, skipping emission when a background poll is a no-op. */
  private patchIfChanged(partial: Partial<WorkspaceControllerState>): void {
    const delta: Partial<WorkspaceControllerState> = {};
    let changed = false;
    for (const key of Object.keys(partial) as Array<keyof WorkspaceControllerState>) {
      const next = partial[key];
      if (!deepEqual(this.state[key], next)) {
        (delta as Record<string, unknown>)[key] = next;
        changed = true;
      }
    }
    if (!changed) return;
    this.patch(delta);
  }

  private clearBackgroundRefreshTokens(): void {
    this.feedRefreshToken = null;
    this.conversationsRefreshToken = null;
    this.peopleRefreshToken = null;
    this.overviewRefreshToken = null;
    this.overviewRefreshSeq += 1;
    this.filesRefreshSeq += 1;
    this.brainOpenSeq += 1;
    this.memoriesRefreshSeq += 1;
    this.channelAccessReads.clear();
    this.leadAttempts.clear();
    this.retryRefreshToken = null;
    this.waitingRefreshToken = null;
    this.pendingReactions.clear();
    this.reactionMutationSeq += 1;
    this.navigationSeq += 1;
    this.previewUrlCache.clear();
  }

  private abortPending(): AbortSignal {
    if (this.activeAbort) {
      this.activeAbort.abort();
    }
    this.activeAbort = new AbortController();
    return this.activeAbort.signal;
  }

  private handleAccountManagerChange(): void {
    const activeAccount = this.accounts.getActiveAccount();
    const loginId = activeAccount?.loginId ?? null;
    const workspaceId = this.accounts.getActiveWorkspaceId();
    const loginChanged = loginId !== this.lastSeenLoginId;
    const workspaceChanged = workspaceId !== this.lastSeenWorkspaceId;
    this.lastSeenLoginId = loginId;
    this.lastSeenWorkspaceId = workspaceId;

    if (loginChanged || workspaceChanged) {
      if (this.activeAbort) {
        this.activeAbort.abort();
        this.activeAbort = null;
      }
      void this.connection.disconnect("context_changed");
      this.newerCursor = null;
      this.clearBackgroundRefreshTokens();
      this.patch({
        activeAccount,
        accounts: this.accounts.getAccounts(),
        activeWorkspaceId: workspaceId,
        ...(loginChanged ? { workspaces: [], authRecoveryRequired: false } : {}),
        loading: false,
        error: null,
        channels: [],
        listsLoaded: false,
        conversations: [],
        activeFeed: null,
        signals: [],
        signalsNextCursor: null,
        activeThreadRootId: null,
        brainTopics: [],
        activeBrainPage: null,
        brainMemories: [],
        brainMemoriesLoaded: false,
        channelMembersByChannel: {},
        channelMembersLoaded: {},
        roster: [],
        members: [],
        h0Credentials: [],
        overview: null,
        failedReads: [],
        todosRefusal: null,
        todos: [],
        activeTodoDetail: null,
        activeTodoComments: [],
        waitingAsks: [],
        waitingAsksTotal: 0,
        waitingAsksTruncated: false,
        waitingAsksLoaded: false,
        waitingAsksFailed: false,
        waitingAskChoices: {},
        waitingTodos: [],
        waitingTodosTotal: 0,
        waitingTodosTruncated: false,
        waitingTodosLoaded: false,
        waitingTodosFailed: false,
        files: [],
      });
    } else {
      this.patch({
        activeAccount,
        accounts: this.accounts.getAccounts(),
      });
    }
  }

  setSection(section: ShellWorkspaceSection): void {
    this.navigationSeq += 1;
    this.patch({ section, error: null });
  }

  setActiveThreadRoot(signalId: string | null): void {
    this.navigationSeq += 1;
    this.patch({ activeThreadRootId: signalId });
  }

  private requirePinned(expectedWorkspaceId?: string | null): PinnedAccountContext {
    const pinned = this.accounts.pinContext();
    if (!pinned) {
      throw new StaleContextError("No active signed-in account.");
    }
    if (expectedWorkspaceId !== undefined && !pinned.isCurrent(expectedWorkspaceId)) {
      throw new StaleContextError("Workspace context does not match pinned account.");
    }
    return pinned;
  }

  private handleError(error: unknown, pinned: PinnedAccountContext, workspaceId?: string | null): void {
    if (!pinned.isCurrent(workspaceId)) return;
    if (error instanceof StaleContextError) return;
    const name = error instanceof Error ? error.name : "";
    if (name === "CloudAuthExpiredError" || name === "ShellAuthError") {
      this.patch({ loading: false, authRecoveryRequired: true, error: error instanceof Error ? error.message : String(error) });
      return;
    }
    this.patch({ loading: false, error: error instanceof Error ? error.message : String(error) });
  }

  /**
   * A request made outside the connection (the invitation review has its own client) found the
   * session expired. The app shows the same sign-in-again state as for any other request.
   */
  noteSessionExpired(): void {
    if (!this.state.authRecoveryRequired) this.patch({ authRecoveryRequired: true });
  }

  /**
   * A failure of work the person did not ask for (a timed re-read, a read marker). An expired
   * session still has to be shown; anything else is left for the next attempt, so a moment
   * offline does not put an error over a page that is otherwise fine.
   */
  private handleBackgroundError(error: unknown, pinned: PinnedAccountContext, workspaceId?: string | null): void {
    const name = error instanceof Error ? error.name : "";
    if (name === "CloudAuthExpiredError" || name === "ShellAuthError") this.handleError(error, pinned, workspaceId);
  }

  /**
   * Load the workspaces this account is in. Invitations waiting for this person are not read
   * here: the invitation review (`invitation-review.ts`) owns that list, and says so when its
   * read fails instead of showing none.
   */
  async loadAccountOverview(): Promise<void> {
    const pinned = this.requirePinned();
    const signal = this.abortPending();
    this.patch({ loading: true, error: null });
    try {
      const wsRes = await this.connection.read<Record<string, unknown>>(pinned, { resource: "workspaces" }, signal);
      if (!pinned.isCurrent()) return;
      this.patch({
        workspaces: workspacesFrom(wsRes).filter((workspace) => !workspace.archivedAt),
        loading: false,
        authRecoveryRequired: false,
      });
    } catch (error) {
      this.handleError(error, pinned);
    }
  }

  /**
   * Read the list of workspaces again, and nothing else. For when the person has just joined
   * one: the open workspace, the open place and any request in flight are left as they are, so
   * the page that reported the join stays where it is.
   */
  async refreshWorkspaces(): Promise<void> {
    const login = this.state.activeAccount?.loginId ?? null;
    if (!login || this.state.authRecoveryRequired) return;
    const pinned = this.requirePinned();
    try {
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "workspaces" });
      if (this.state.activeAccount?.loginId !== login) return;
      this.patch({ workspaces: workspacesFrom(res).filter((workspace) => !workspace.archivedAt) });
    } catch (error) {
      this.handleBackgroundError(error, pinned, this.state.activeWorkspaceId);
    }
  }

  /** Go to a workspace's channels: used after joining one from the Invitations page. */
  async openWorkspace(workspaceId: string): Promise<void> {
    this.setSection("channels");
    await this.selectWorkspace(workspaceId);
  }

  /**
   * Select and hydrate a workspace across all Phase A surfaces + connect Realtime signals.
   */
  async selectWorkspace(
    workspaceId: string,
    options: {
      readonly preferredFeed?: ActiveFeedTarget | null;
      readonly preferredSection?: ShellWorkspaceSection | null;
    } = {},
  ): Promise<void> {
    this.accounts.setActiveWorkspace(workspaceId);
    const pinned = this.requirePinned(workspaceId);
    const signal = this.abortPending();
    const overviewSeq = ++this.overviewRefreshSeq;
    const filesSeq = ++this.filesRefreshSeq;
    this.navigationSeq += 1;
    this.patch({
      loading: true,
      error: null,
      ...(options.preferredSection ? { section: options.preferredSection } : {}),
    });

    // A list that fails to load is recorded, so its section says it did not load. Turning the
    // failure into an empty list would tell the person there is nothing there. An expired
    // session is not a list failing: it goes to the catch below like any other.
    const failed: WorkspaceListName[] = [];
    const orRecord = (list: WorkspaceListName) => (error: unknown): Partial<WorkspaceControllerState> => {
      const name = error instanceof Error ? error.name : "";
      if (name === "CloudAuthExpiredError" || name === "ShellAuthError" || error instanceof StaleContextError) throw error;
      failed.push(list);
      // A refusal is kept with its reason; any other failure of that list clears an old one.
      if (list === "todos") return { todos: [], todosRefusal: error instanceof HouseholdRefusedError ? error.reason : null };
      if (list === "overview") return { overview: null };
      if (list === "files") return { files: [], brainTopics: [] };
      return { [list]: [] };
    };
    try {
      const [convRes, lists, waitingPatch] = await Promise.all([
        // Channels, #general, direct messages and groups all come from this one read. A failure
        // here is the workspace failing to load, so it is not turned into an empty list.
        this.connection.read<Record<string, unknown>>(pinned, { resource: "conversations", workspaceId, payload: conversationsRequest() }, signal),
        Promise.all(WORKSPACE_LISTS.map((list) => this.readList(list, pinned, workspaceId, signal).catch(orRecord(list)))),
        this.readWaitingQueues(pinned, workspaceId, signal),
      ]);
      if (!pinned.isCurrent(workspaceId)) return;

      const { channels, conversations } = splitConversations(asArray(convRes.conversations), pinned.userId);

      const activeFeed: ActiveFeedTarget | null = resolveRestoredFeed(
        channels,
        conversations,
        options.preferredFeed ?? null,
      );

      const listPatch: Partial<WorkspaceControllerState> = Object.assign({}, ...lists);
      const overviewSuperseded = overviewSeq !== this.overviewRefreshSeq;
      const filesSuperseded = filesSeq !== this.filesRefreshSeq;
      if (overviewSuperseded) {
        delete (listPatch as { overview?: WorkspaceOverview | null }).overview;
      }
      if (filesSuperseded) {
        delete (listPatch as { files?: readonly WorkspaceFileRecord[] }).files;
        delete (listPatch as { brainTopics?: readonly BrainTopicSummary[] }).brainTopics;
      }
      let failedReads: WorkspaceListName[] = [...failed];
      if (overviewSuperseded) {
        failedReads = [
          ...failedReads.filter((list) => list !== "overview"),
          ...(this.state.failedReads.includes("overview") ? (["overview"] as const) : []),
        ];
      }
      if (filesSuperseded) {
        failedReads = [
          ...failedReads.filter((list) => list !== "files"),
          ...(this.state.failedReads.includes("files") ? (["files"] as const) : []),
        ];
      }

      this.patch({
        channels,
        conversations,
        ...listPatch,
        ...waitingPatch,
        failedReads,
        activeFeed,
        loading: false,
        listsLoaded: true,
      });

      await this.connection.connectWorkspace(pinned, workspaceId, (event: WorkspaceSignalEvent) => {
        this.handleRealtimeSignal(pinned, workspaceId, event);
      });

      if (activeFeed && pinned.isCurrent(workspaceId)) {
        await this.selectFeed(activeFeed);
      }
    } catch (error) {
      this.handleError(error, pinned, workspaceId);
    }
  }

  /** One of the lists a workspace loads beside its channels, read and mapped. */
  private async readList(
    list: WorkspaceListName,
    pinned: PinnedAccountContext,
    workspaceId: string,
    signal?: AbortSignal,
  ): Promise<Partial<WorkspaceControllerState>> {
    if (list === "members") {
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "members", workspaceId }, signal);
      return { members: asArray(res.members ?? res.items).map(normalizeMember).filter((x): x is WorkspaceMemberRecord => x !== null) };
    }
    if (list === "roster") {
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "roster", workspaceId }, signal);
      const everyAgent = asArray(res.agents ?? res.roster ?? res.items).map(normalizeAgentSeat).filter((x) => x !== null);
      // A removed agent is off the roster, but its old messages still carry its name.
      if (pinned.isCurrent(workspaceId)) this.agentNames = new Map(everyAgent.map((agent) => [agent.seat.principalId, agent.seat.name]));
      return { roster: everyAgent.filter((agent) => !agent.removed).map((agent) => agent.seat) };
    }
    if (list === "todos") {
      const res = await this.connection.read<Record<string, unknown>>(
        pinned,
        { resource: "household", workspaceId, payload: { tool: "todo_list", arguments: { seat: HOUSEHOLD_HUMAN_SEAT, scope: "all", offset: 0, limit: 50 } } },
        signal,
      );
      if (res.status === "refused") throw new HouseholdRefusedError(asString(res.reason, "refused"));
      // Only a list is a list. An answer without one is a failed read, never "no to-dos": the page
      // would otherwise say there is nothing, and a confirmation would take it as proof.
      const rows = res.todos ?? res.items;
      if (!Array.isArray(rows)) throw new Error("The to-do list did not answer with a list.");
      return { todos: rows.map(normalizeTodoItem).filter((x): x is TodoItem => x !== null), todosRefusal: null };
    }
    if (list === "overview") {
      // One function answers for every workspace the person is in; this takes the open one. An
      // answer that is malformed, or does not hold this workspace, is a failed read.
      // Stamp client clock before awaiting so slow responses never overstate freshness.
      const requestedAtMs = this.now();
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "home_overview" }, signal);
      const overview = workspaceOverviewFrom(res, workspaceId, requestedAtMs);
      if (!overview) throw new Error("The home overview did not describe this workspace.");
      return { overview };
    }
    const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "files", workspaceId }, signal);
    const files = asArray(res.files ?? res.items).map(normalizeFile).filter((x): x is WorkspaceFileRecord => x !== null);
    return { files, brainTopics: brainTopicsFromFiles(files) };
  }

  /**
   * Read the people and the agents again. Someone who joins while the app is open can then be
   * named: a tag is read against the people and the agents, and a name that is not in them goes
   * out as plain words. A failure says nothing and leaves what was shown as it was.
   *
   * What the agents are doing is a separate, heavier read (`refreshOverview`).
   */
  async refreshPeople(options: { readonly ifIdle?: boolean } = {}): Promise<void> {
    if (options.ifIdle && this.peopleRefreshToken !== null) return;
    const token = Symbol("peopleRefresh");
    this.peopleRefreshToken = token;
    try {
      await this.refreshLists(["members", "roster"]);
    } finally {
      if (this.peopleRefreshToken === token) this.peopleRefreshToken = null;
    }
  }

  /**
   * Read again what the agents are doing. The server works this out for every workspace the
   * person is in, not only the open one, so it is asked only by sections that surface live
   * agent status (`sectionKeepsOverviewLive`). A failed refresh invalidates the matching
   * workspace's cached overview and records `"overview"` in `failedReads` so stale `Working`
   * indicators and cached `Doing` titles cannot persist across outages or revoked access.
   */
  async refreshOverview(options: { readonly ifIdle?: boolean } = {}): Promise<void> {
    if (options.ifIdle && this.overviewRefreshToken !== null) return;
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || this.state.authRecoveryRequired) return;
    const pinned = this.requirePinned(workspaceId);
    const token = Symbol("overviewRefresh");
    const seq = ++this.overviewRefreshSeq;
    this.overviewRefreshToken = token;
    try {
      const patch = await this.readList("overview", pinned, workspaceId);
      if (!pinned.isCurrent(workspaceId) || seq !== this.overviewRefreshSeq) return;
      this.patchIfChanged({
        ...patch,
        failedReads: this.state.failedReads.filter((list) => list !== "overview"),
      });
    } catch (error) {
      this.handleBackgroundError(error, pinned, workspaceId);
      if (!pinned.isCurrent(workspaceId) || error instanceof StaleContextError || seq !== this.overviewRefreshSeq) return;
      const matchesWorkspace =
        this.state.overview !== null &&
        this.state.overview.workspaceId.toLowerCase() === workspaceId.toLowerCase();
      const failedReads: readonly WorkspaceListName[] = this.state.failedReads.includes("overview")
        ? this.state.failedReads
        : [...this.state.failedReads, "overview"];
      this.patchIfChanged({
        ...(matchesWorkspace ? { overview: null } : {}),
        failedReads,
      });
    } finally {
      if (this.overviewRefreshToken === token) this.overviewRefreshToken = null;
    }
  }

  private async refreshLists(lists: readonly WorkspaceListName[]): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || this.state.authRecoveryRequired) return;
    const pinned = this.requirePinned(workspaceId);
    const results = await Promise.all(
      lists.map(async (list) => {
        try {
          return { list, patch: await this.readList(list, pinned, workspaceId) };
        } catch (error) {
          this.handleBackgroundError(error, pinned, workspaceId);
          return null;
        }
      }),
    );
    if (!pinned.isCurrent(workspaceId)) return;
    const loaded = results.filter((r): r is { list: WorkspaceListName; patch: Partial<WorkspaceControllerState> } => r !== null);
    if (loaded.length === 0) return;
    this.patchIfChanged({
      ...Object.assign({}, ...loaded.map((r) => r.patch)),
      failedReads: this.state.failedReads.filter((list) => !loaded.some((r) => r.list === list)),
    });
  }

  /**
   * Read again the lists that failed when the workspace loaded. The open place, its messages
   * and any open thread are left as they are: only the lists that failed are touched.
   */
  async retryFailedReads(options: { readonly except?: readonly WorkspaceListName[]; readonly ifIdle?: boolean } = {}): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    // `except`: lists the caller does not want asked for now (the timer leaves the heavy
    // overview alone unless its page is open).
    const failed = this.state.failedReads.filter((list) => !options.except?.includes(list));
    if (!workspaceId || failed.length === 0 || this.state.authRecoveryRequired) return;
    if (options.ifIdle && this.retryRefreshToken !== null) return;
    const token = Symbol("retryRefresh");
    this.retryRefreshToken = token;
    const overviewSeq = failed.includes("overview") ? ++this.overviewRefreshSeq : null;
    const filesSeq = failed.includes("files") ? ++this.filesRefreshSeq : null;
    const pinned = this.requirePinned(workspaceId);
    try {
      const results = await Promise.all(
        failed.map(async (list) => {
          try {
            return { list, patch: await this.readList(list, pinned, workspaceId) };
          } catch (error) {
            // Refused again: the reason may have changed, and it is not an outage.
            if (error instanceof HouseholdRefusedError && list === "todos" && pinned.isCurrent(workspaceId) && this.state.todosRefusal !== error.reason) {
              this.patch({ todosRefusal: error.reason });
            }
            if (
              list === "overview" &&
              overviewSeq === this.overviewRefreshSeq &&
              pinned.isCurrent(workspaceId) &&
              !(error instanceof StaleContextError) &&
              this.state.overview !== null &&
              this.state.overview.workspaceId.toLowerCase() === workspaceId.toLowerCase()
            ) {
              this.patchIfChanged({ overview: null });
            }
            this.handleBackgroundError(error, pinned, workspaceId);
            return null;
          }
        }),
      );
      if (!pinned.isCurrent(workspaceId)) return;
      const loaded = results.filter(
        (r): r is { list: WorkspaceListName; patch: Partial<WorkspaceControllerState> } =>
          r !== null &&
          (r.list !== "overview" || overviewSeq === this.overviewRefreshSeq) &&
          (r.list !== "files" || filesSeq === this.filesRefreshSeq),
      );
      if (loaded.length === 0) return;
      this.patchIfChanged({
        ...Object.assign({}, ...loaded.map((r) => r.patch)),
        failedReads: this.state.failedReads.filter((list) => !loaded.some((r) => r.list === list)),
      });
      if (loaded.some((r) => r.list === "todos")) {
        void this.refreshWaiting();
      }
    } finally {
      if (this.retryRefreshToken === token) this.retryRefreshToken = null;
    }
  }

  /**
   * A realtime event says only that something was posted. The message itself is read from
   * history, so what appears is the real row and never a placeholder.
   */
  private handleRealtimeSignal(pinned: PinnedAccountContext, workspaceId: string, event: WorkspaceSignalEvent): void {
    if (!pinned.isCurrent(workspaceId) || event.workspaceId !== workspaceId) return;
    // Member-topic realtime frames announce new channels, invites, DMs, and unread changes in
    // addition to feed posts — refresh the sidebar conversation list right away so newly created
    // or invited channels appear live with zero manual browser reload.
    void this.refreshConversations();
    if (event.id && this.state.signals.some((s) => s.id === event.id)) return;
    const place = this.activePlace();
    if (!place) return;
    if (event.conversationId !== null && event.conversationId !== place.conversationId) return;
    void this.readNewerSignals(pinned, workspaceId, place);
  }

  /** The active channel or direct message as a place to read from and post to. */
  private activePlace(): PostPlace | null {
    const feed = this.state.activeFeed;
    if (!feed) return null;
    return feed.kind === "channel"
      ? { kind: "channel", conversationId: feed.channelId }
      : { kind: "conversation", conversationId: feed.conversationId };
  }

  /** One timed re-read per background surface at a time; cleared on account/workspace switch. */
  private feedRefreshToken: symbol | null = null;
  private conversationsRefreshToken: symbol | null = null;
  private peopleRefreshToken: symbol | null = null;
  private overviewRefreshToken: symbol | null = null;
  private overviewRefreshSeq = 0;
  private filesRefreshSeq = 0;
  private brainOpenSeq = 0;
  private memoriesRefreshSeq = 0;
  private channelAccessReads = new Map<string, symbol>();
  private leadAttempts = new Map<string, { selection: string; commandId: string; pending: boolean }>();
  private retryRefreshToken: symbol | null = null;
  private waitingRefreshToken: symbol | null = null;
  /** In-flight reaction toggles keyed by `workspaceId:signalId:emoji`, overlaid over reads and cleared on context switch. */
  private readonly pendingReactions = new Map<
    string,
    {
      readonly workspaceId: string;
      readonly signalIdLower: string;
      readonly emoji: string;
      readonly viewerUserId: string;
      readonly mode: "add" | "remove";
      readonly token: symbol;
    }
  >();
  /** Monotonic fence incremented on every reaction mutation and feed/context switch so stale polls never overwrite newer state. */
  private reactionMutationSeq = 0;
  /** Monotonic fence incremented on every navigation/section/feed/context switch so delayed async opens cannot hijack composer destination. */
  private navigationSeq = 0;
  /** The newest row the server has paged for the open place; newer rows are asked for from here. */
  private newerCursor: HistoryCursor | null = null;
  /** The newest position already reported as read: workspace, place and message. */
  private lastReadPosition: string | null = null;
  private agentNames = new Map<string, string>();

  /** A person's or an agent's name from what is loaded; history rows carry only ids. */
  private nameOf = (kind: "user" | "agent", id: string): string => {
    if (kind === "agent") return this.agentNames.get(id) ?? "Agent";
    return this.state.members.find((member) => member.userId === id)?.displayName ?? "Member";
  };

  /** Re-apply any in-flight optimistic reaction toggles for `(workspaceId, signal.id)` onto a server copy. */
  private overlayPendingReactions(workspaceId: string, signal: SignalRecord): SignalRecord {
    if (this.pendingReactions.size === 0) return signal;
    const wsLower = workspaceId.toLowerCase();
    const signalLower = signal.id.toLowerCase();
    let nextGroups = signal.reactions;
    let touched = false;
    for (const pending of this.pendingReactions.values()) {
      if (pending.workspaceId !== wsLower || pending.signalIdLower !== signalLower) continue;
      nextGroups = applyReactionToggle(nextGroups, {
        emoji: pending.emoji,
        viewerUserId: pending.viewerUserId,
        mode: pending.mode,
      });
      touched = true;
    }
    if (!touched) return signal;
    if (nextGroups && nextGroups.length > 0) {
      return { ...signal, reactions: nextGroups };
    }
    if (signal.reactions === undefined) return signal;
    const { reactions: _removed, ...rest } = signal;
    return rest;
  }

  /** Replace reactions on one signal while preserving all other fields cleanly. */
  private withSignalReactions(signal: SignalRecord, reactions: SignalRecord["reactions"]): SignalRecord {
    if (reactions && reactions.length > 0) {
      return { ...signal, reactions };
    }
    if (signal.reactions === undefined) return signal;
    const { reactions: _removed, ...rest } = signal;
    return rest;
  }

  /** Read messages newer than the last one shown in the open place, plus live reactions on visible messages. Safe to call on a timer. */
  async refreshActiveFeed(): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    const place = this.activePlace();
    if (!workspaceId || !place || this.state.section !== "channels") return;
    if (this.state.authRecoveryRequired || this.feedRefreshToken !== null) return;
    const token = Symbol("feedRefresh");
    this.feedRefreshToken = token;
    try {
      const pinned = this.requirePinned(workspaceId);
      await this.readNewerSignals(pinned, workspaceId, place);
      if (!pinned.isCurrent(workspaceId) || this.activePlace()?.conversationId !== place.conversationId) return;
      await this.refreshActiveReactions(pinned, workspaceId, place);
    } finally {
      if (this.feedRefreshToken === token) this.feedRefreshToken = null;
    }
  }

  /**
   * Re-read reactions for the newest loaded page of the open conversation plus any open thread.
   * Because `readNewerSignals` only fetches newer rows, this keeps reactions on older visible
   * messages (such as an agent's automatic 👀 seen-ack or teammate reactions) live without
   * reloading full history or overwriting older unqueried pages.
   */
  private async refreshActiveReactions(
    pinned: PinnedAccountContext,
    workspaceId: string,
    place: PostPlace,
  ): Promise<void> {
    const loaded = this.state.signals;
    if (loaded.length === 0) return;
    const idSet = new Set<string>();
    const recentStart = Math.max(0, loaded.length - SIGNAL_REACTIONS_BATCH);
    for (let i = recentStart; i < loaded.length; i += 1) {
      const id = loaded[i]!.id;
      if (isReactionSignalUuid(id)) idSet.add(id.toLowerCase());
    }
    const threadRootId = this.state.activeThreadRootId;
    if (threadRootId) {
      if (isReactionSignalUuid(threadRootId)) idSet.add(threadRootId.toLowerCase());
      for (const signal of loaded) {
        if (signal.parentSignalId === threadRootId && isReactionSignalUuid(signal.id)) {
          idSet.add(signal.id.toLowerCase());
        }
      }
    }
    const signalIds = [...idSet];
    if (signalIds.length === 0) return;

    const seq = this.reactionMutationSeq;
    try {
      const res = await this.connection.read<Record<string, unknown>>(pinned, {
        resource: "signal_reactions",
        workspaceId,
        payload: { signalIds },
      });
      if (
        !pinned.isCurrent(workspaceId) ||
        this.activePlace()?.conversationId !== place.conversationId ||
        seq !== this.reactionMutationSeq
      ) {
        return;
      }
      if (!Array.isArray(res.reactions)) return;
      const truncated = res.truncated === true;
      const grouped = groupSignalReactionRows(res.reactions);
      const updated = this.state.signals.map((signal) => {
        const lower = signal.id.toLowerCase();
        if (!idSet.has(lower)) return signal;
        const fetched = grouped.get(lower);
        if (fetched === undefined && truncated) return signal;
        const base = this.withSignalReactions(signal, fetched);
        return this.overlayPendingReactions(workspaceId, base);
      });
      this.patchIfChanged({ signals: updated });
    } catch (error) {
      this.handleBackgroundError(error, pinned, workspaceId);
    }
  }

  /**
   * Tell the server the person has read the open place through the newest message the server
   * has paged for it. The caller decides when that is true (the tab is visible and the reader
   * is at the newest message); this sends each position once.
   */
  async markActiveRead(): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    const place = this.activePlace();
    const newest = this.newerCursor;
    if (!workspaceId || !place || !newest || this.state.section !== "channels" || this.state.authRecoveryRequired) return;
    const position = `${workspaceId}:${place.conversationId}:${newest.id}`;
    if (this.lastReadPosition === position) return;
    this.lastReadPosition = position;
    const pinned = this.requirePinned(workspaceId);
    try {
      await this.connection.command<Record<string, unknown>>(pinned, {
        commandId: this.generateId(),
        workspaceId,
        command: markReadCommand(place.conversationId, newest.id),
      });
      if (!pinned.isCurrent(workspaceId)) return;
      if (place.kind === "channel") {
        this.patchIfChanged({
          channels: this.state.channels.map((c) =>
            c.conversationId === place.conversationId
              ? { ...c, unreadCount: 0, readThroughAt: newest.created_at, readThroughId: newest.id }
              : c,
          ),
        });
      } else {
        this.patchIfChanged({
          conversations: this.state.conversations.map((c) =>
            c.conversationId === place.conversationId
              ? { ...c, unreadCount: 0, readThroughAt: newest.created_at, readThroughId: newest.id }
              : c,
          ),
        });
      }
    } catch (error) {
      // Not sent, so the same position may be tried again when the person next looks.
      if (this.lastReadPosition === position) this.lastReadPosition = null;
      this.handleBackgroundError(error, pinned, workspaceId);
    }
  }

  private preserveChannelMetadata(channels: ChannelRecord[]): ChannelRecord[] {
    const existing = new Map(this.state.channels.map((channel) => [channel.channelId, channel]));
    return channels.map((channel) => ({ ...existing.get(channel.channelId), ...channel }));
  }

  /** Read the channel and direct-message lists again, for unread counts and new places. */
  async refreshConversations(): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || this.state.authRecoveryRequired || this.conversationsRefreshToken !== null) return;
    const token = Symbol("conversationsRefresh");
    this.conversationsRefreshToken = token;
    const pinned = this.requirePinned(workspaceId);
    try {
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "conversations", workspaceId, payload: conversationsRequest() });
      if (!pinned.isCurrent(workspaceId)) return;
      const { channels, conversations } = splitConversations(asArray(res.conversations), pinned.userId);
      this.patchIfChanged({ channels: this.preserveChannelMetadata(channels), conversations });
    } catch (error) {
      this.handleBackgroundError(error, pinned, workspaceId);
    } finally {
      if (this.conversationsRefreshToken === token) this.conversationsRefreshToken = null;
    }
  }

  /**
   * Read the rows after the newest one the server has paged for this place. The position comes
   * from the server's pages and never from the list on screen: this person's own message can be
   * on screen ahead of one that landed a moment before it, and asking from there would step
   * over that one for good.
   */
  private async readNewerSignals(pinned: PinnedAccountContext, workspaceId: string, place: PostPlace): Promise<void> {
    const after = this.newerCursor;
    try {
      const res = await this.connection.read<Record<string, unknown>>(pinned, {
        resource: "conversation_history",
        workspaceId,
        payload: historyRequest(place.conversationId, after ? { after } : {}),
      });
      if (!pinned.isCurrent(workspaceId) || this.activePlace()?.conversationId !== place.conversationId) return;
      const incoming = asArray(res.messages)
        .map((row) => signalFromRow(row, { workspaceId, place, nameOf: this.nameOf }))
        .filter((s): s is SignalRecord => s !== null)
        .map((signal) => this.overlayPendingReactions(workspaceId, signal));
      // An empty page has no position, so the one held stands.
      this.newerCursor = laterCursor(this.newerCursor, newerCursorOf(res));
      if (incoming.length === 0) return;
      this.patch({
        // The server's copy comes first, so it replaces a row shown from an accepted reply: the
        // stored mentions are on the server's copy.
        signals: withReplyCounts(inServerOrder(mergeSignals(incoming, this.state.signals))),
        // Asked with no position, this was the newest page, so it also says whether older ones exist.
        ...(after ? {} : { signalsNextCursor: olderCursorOf(res) }),
      });
    } catch (error) {
      this.handleBackgroundError(error, pinned, workspaceId);
    }
  }

  // --- Channels, DMs & Threads ---

  /**
   * Open a channel or a direct message, or load the page before `cursor`.
   * Both read `conversation_history`: a channel is a conversation, and its id is the channel's.
   */
  async selectFeed(target: ActiveFeedTarget, cursor?: string | null): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return;
    const pinned = this.requirePinned(workspaceId);
    const place: PostPlace =
      target.kind === "channel"
        ? { kind: "channel", conversationId: target.channelId }
        : { kind: "conversation", conversationId: target.conversationId };
    const before = parseOlderCursor(cursor);
    if (!before) {
      this.newerCursor = null;
      this.reactionMutationSeq += 1;
      this.navigationSeq += 1;
    }
    this.patch({
      activeFeed: target,
      ...(before ? {} : { signals: [], signalsNextCursor: null, activeThreadRootId: null }),
      error: null,
    });
    try {
      const res = await this.connection.read<Record<string, unknown>>(pinned, {
        resource: "conversation_history",
        workspaceId,
        payload: historyRequest(place.conversationId, before ? { before } : {}),
      });
      if (!pinned.isCurrent(workspaceId) || this.activePlace()?.conversationId !== place.conversationId) return;
      const page = asArray(res.messages)
        .map((row) => signalFromRow(row, { workspaceId, place, nameOf: this.nameOf }))
        .filter((s): s is SignalRecord => s !== null)
        .map((signal) => this.overlayPendingReactions(workspaceId, signal));
      // A page is oldest first, so an older page goes on top.
      const signals = withReplyCounts(before ? inServerOrder(mergeSignals(page, this.state.signals)) : page);
      if (!before) this.newerCursor = laterCursor(this.newerCursor, newerCursorOf(res));
      this.patch({ signals, signalsNextCursor: olderCursorOf(res) });
    } catch (error) {
      this.handleError(error, pinned, workspaceId);
    }
  }

  /**
   * Toggle one emoji reaction by the signed-in person on a visible message (channel, thread, or DM).
   *
   * Optimistically applies the single `(signalId, emoji)` delta, serializes per `(signalId, emoji)`
   * while in flight so rapid clicks never race, pins the command to the active account and workspace,
   * and rolls back only that single emoji delta if the server refuses (for example at the 64-emoji
   * per-actor limit) or fails.
   */
  async toggleReaction(signalId: string, emoji: string): Promise<ReactionToggleResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { ok: false, message: "No active workspace." };
    const pinned = this.requirePinned(workspaceId);
    const normalizedEmoji = normalizeReactionEmoji(emoji);
    if (normalizedEmoji === null) {
      return { ok: false, message: "That reaction is not valid." };
    }
    if (!isReactionSignalUuid(signalId)) {
      return { ok: false, message: "That message is no longer available." };
    }
    const signalLower = signalId.toLowerCase();
    const target = this.state.signals.find((signal) => signal.id.toLowerCase() === signalLower);
    if (!target) {
      return { ok: false, message: "That message is no longer available." };
    }

    const key = `${workspaceId.toLowerCase()}:${signalLower}:${normalizedEmoji}`;
    if (this.pendingReactions.has(key)) {
      return { ok: true, changed: false, pending: true };
    }

    const existing = target.reactions?.find((group) => group.emoji === normalizedEmoji);
    const mode: "add" | "remove" = existing && hasViewerReacted(existing, pinned.userId) ? "remove" : "add";
    const inverseMode: "add" | "remove" = mode === "add" ? "remove" : "add";
    const token = Symbol("reactionToggle");
    this.reactionMutationSeq += 1;
    this.pendingReactions.set(key, {
      workspaceId: workspaceId.toLowerCase(),
      signalIdLower: signalLower,
      emoji: normalizedEmoji,
      viewerUserId: pinned.userId,
      mode,
      token,
    });

    this.patch({
      signals: this.state.signals.map((signal) =>
        signal.id.toLowerCase() === signalLower
          ? this.withSignalReactions(
              signal,
              applyReactionToggle(signal.reactions, {
                emoji: normalizedEmoji,
                viewerUserId: pinned.userId,
                mode,
              }),
            )
          : signal,
      ),
    });

    try {
      const command =
        mode === "add"
          ? addReactionCommand(target.id, normalizedEmoji)
          : removeReactionCommand(target.id, normalizedEmoji);
      const res = await this.connection.command<Record<string, unknown>>(pinned, {
        commandId: this.generateId(),
        workspaceId,
        command,
      });
      if (!pinned.isCurrent(workspaceId)) {
        return { ok: true, changed: false };
      }
      const changed = mode === "add" ? res.added === true : res.removed === true;
      return { ok: true, changed };
    } catch (error) {
      if (!pinned.isCurrent(workspaceId) || error instanceof StaleContextError) {
        return { ok: false, message: "Context changed." };
      }
      this.patch({
        signals: this.state.signals.map((signal) =>
          signal.id.toLowerCase() === signalLower
            ? this.withSignalReactions(
                signal,
                applyReactionToggle(signal.reactions, {
                  emoji: normalizedEmoji,
                  viewerUserId: pinned.userId,
                  mode: inverseMode,
                }),
              )
            : signal,
        ),
      });
      const name = error instanceof Error ? error.name : "";
      if (name === "CloudAuthExpiredError" || name === "ShellAuthError") {
        this.handleError(error, pinned, workspaceId);
      }
      return { ok: false, message: reactionErrorMessage(error) };
    } finally {
      if (this.pendingReactions.get(key)?.token === token) {
        this.pendingReactions.delete(key);
        this.reactionMutationSeq += 1;
      }
    }
  }

  /**
   * Post to the active channel or direct message, or reply in a thread there.
   *
   * When `attachments` are included, uploads go ONLY through the server-authorized staged path
   * (`attachment_stage_create` -> PUT to private `staged/` storage -> atomic promotion inside
   * `post_signal` under the server's `swarm.channels FOR SHARE` visibility lock). Staged bytes
   * stay invisible to workspace readers until `post_signal` verifies channel visibility, bytes,
   * and SHA-256 and commits in one transaction. Each staged file keeps stable ids across retries.
   *
   * Resolves true once the server has accepted the message, whatever happens next: if the reply
   * cannot be read as a message, or the person has moved to another place, the message is still
   * posted and must not be offered for sending again. Resolves false only when nothing was sent.
   * Rejects when the server refuses or cannot be reached, so the caller keeps the text and files.
   */
  async postSignal(input: {
    body: string;
    parentSignalId?: string | null;
    inReplyToId?: string | null;
    broadcastToChannel?: boolean;
    kind?: "note" | "ask";
    commandId?: string;
    attachments?: readonly StagedChatAttachment[];
    existingAttachments?: ReadonlyArray<{
      readonly fileId: string;
      readonly versionN: number;
      readonly name?: string;
      readonly contentType?: string;
      readonly sizeBytes?: number;
      readonly channelId?: string | null;
    }>;
    onProgress?: (status: string) => void;
  }): Promise<boolean> {
    const workspaceId = this.state.activeWorkspaceId;
    const place = this.activePlace();
    const staged = input.attachments ?? [];
    const existing = input.existingAttachments ?? [];
    const inReplyToId =
      typeof input.inReplyToId === "string" && input.inReplyToId.trim().length > 0
        ? input.inReplyToId.trim()
        : null;
    const trimmed = input.body.trim();
    const fallbackNames = [
      ...staged.map((item) => ({ name: item.name })),
      ...existing.map((item) => ({ name: item.name ?? "file" })),
    ];
    const body = trimmed || attachmentFallbackBody(fallbackNames);
    if (!workspaceId || !place || !body) return false;
    const pinned = this.requirePinned(workspaceId);
    if (inReplyToId && (staged.length > 0 || existing.length > 0)) {
      throw new ChatSendRefusedError("Attachments aren't available on private replies.");
    }
    // Who the body names, read against the people and agents loaded. Only a public channel post
    // carries a mention list (private `in_reply_to` replies forbid mentions on the server).
    let mentions: Awaited<ReturnType<typeof mentionsForBody>> = { ok: true, mentions: [] };
    if (place.kind === "channel" && !inReplyToId) {
      const namesLoaded = !this.state.failedReads.includes("members") && !this.state.failedReads.includes("roster");
      mentions = mentionsForBody(body, namesLoaded ? workspaceMentionTargets(this.state.members, this.state.roster) : null);
      if (!mentions.ok) throw new ChatSendRefusedError(mentions.reason);
    }

    const existingRefs: Array<{ readonly fileId: string; readonly versionN: number }> = [];
    const stagedRefs: StagedChatAttachmentRef[] = [];
    if (staged.length > 0 || existing.length > 0) {
      const eligibility = feedAttachmentEligibility({
        activeFeed: this.state.activeFeed,
        channels: this.state.channels,
      });
      if (!eligibility.enabled) {
        throw new ChatSendRefusedError(eligibility.reason);
      }
      if (staged.length + existing.length > CHAT_ATTACHMENT_MAX) {
        throw new ChatSendRefusedError(`You can attach up to ${CHAT_ATTACHMENT_MAX} files to one message.`);
      }

      if (existing.length > 0) {
        const activeChannelFeed = this.state.activeFeed?.kind === "channel" ? this.state.activeFeed : null;
        const activeChannel = activeChannelFeed
          ? (this.state.channels.find((c) => c.channelId === activeChannelFeed.channelId) ?? null)
          : null;
        const placementChannelId = activeChannel && !activeChannel.isGeneral ? activeChannel.channelId : null;
        const seenIds = new Set<string>();
        for (const item of existing) {
          if (!isWorkspaceFileUuid(item.fileId)) {
            throw new ChatSendRefusedError("Each attached file must identify a valid file.");
          }
          const normalizedId = item.fileId.toLowerCase();
          if (seenIds.has(normalizedId)) continue;
          seenIds.add(normalizedId);
          const knownFile = this.state.files.find((f) => f.fileId.toLowerCase() === normalizedId) ?? null;
          if (knownFile && !isWorkspaceScopedArtifact(knownFile) && !isChannelScopedArtifact(knownFile)) {
            throw new ChatSendRefusedError("That file has invalid channel scope metadata and cannot be attached.");
          }
          if (item.channelId !== undefined && item.channelId !== null && !isValidArtifactChannelUuid(item.channelId)) {
            throw new ChatSendRefusedError("That file has invalid channel scope metadata and cannot be attached.");
          }
          const fileChannelId = item.channelId !== undefined ? item.channelId : (knownFile?.channelId ?? null);
          if (!attachmentScopeMatchesPlacement(fileChannelId, placementChannelId)) {
            throw new ChatSendRefusedError("That file belongs to another channel and cannot be attached here.");
          }
          const versionN =
            Number.isSafeInteger(item.versionN) && item.versionN >= 1
              ? item.versionN
              : (knownFile?.currentVersion ?? 1);
          existingRefs.push({ fileId: normalizedId, versionN });
        }
      }

      for (let i = 0; i < staged.length; i += 1) {
        const item = staged[i]!;
        if (!pinned.isCurrent(workspaceId)) {
          throw new StaleContextError("Upload cancelled because account or workspace changed.");
        }
        input.onProgress?.(
          staged.length === 1
            ? `Uploading ${item.name}…`
            : `Uploading ${i + 1} of ${staged.length}: ${item.name}…`,
        );
        // If this attachment was staged for a different channel earlier, mint fresh ids for this channel.
        if (item.staged && item.staged.conversationId !== place.conversationId) {
          item.staged = undefined;
          item.uploaded = undefined;
          item.uploadId = this.generateId();
          item.stageCommandId = this.generateId();
        }
        if (!item.staged) {
          const created = await this.connection.command<Record<string, unknown>>(pinned, {
            commandId: item.stageCommandId,
            workspaceId,
            command: attachmentStageCreateCommand({
              uploadId: item.uploadId,
              conversationId: place.conversationId,
              name: item.name,
              declaredSizeBytes: item.sizeBytes,
              contentType: item.contentType,
            }),
          });
          const uploadPath = typeof created.upload_path === "string" ? created.upload_path : "";
          try {
            resolveSafeStorageUrl("https://storage.local", uploadPath);
          } catch {
            throw new ChatSendRefusedError(`Could not start upload for ${item.name}.`);
          }
          item.staged = {
            uploadId: asString(created.upload_id, item.uploadId),
            conversationId: place.conversationId,
            uploadPath,
          };
        }
        if (!item.uploaded) {
          const putRes = await this.connection.uploadStorageBytes(pinned, {
            workspaceId,
            uploadPath: item.staged.uploadPath,
            contentType: item.contentType,
            body: item.file,
          });
          if (putRes.ok) {
            item.uploaded = true;
          } else if (putRes.status === 413) {
            throw new ChatSendRefusedError(`${item.name} is larger than the 25 MB file limit.`);
          } else if (putRes.status === 409) {
            // A retry PUT can legitimately return 409 "already exists" if an earlier response was lost;
            // proceed to post_signal which authoritatively verifies stored bytes and SHA-256.
          } else {
            const statusSuffix =
              Number.isFinite(putRes.status) && putRes.status > 0 ? ` (HTTP ${putRes.status})` : "";
            throw new ChatSendRefusedError(
              `Could not upload ${item.name}${statusSuffix}. Retry uploading before posting.`,
            );
          }
        }
        if (!item.sha256) {
          const buffer = await item.file.arrayBuffer();
          if (!pinned.isCurrent(workspaceId)) {
            throw new StaleContextError("Upload cancelled because account or workspace changed.");
          }
          const digest = await globalThis.crypto.subtle.digest("SHA-256", buffer);
          item.sha256 = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
        }
        stagedRefs.push({
          uploadId: item.staged.uploadId,
          sha256: item.sha256,
        });
      }
      input.onProgress?.("Posting message…");
    }

    const postCommandId =
      typeof input.commandId === "string" && input.commandId.trim().length > 0
        ? input.commandId.trim()
        : this.generateId();
    const commandTimeoutMs = stagedPostSignalTimeoutMs(stagedRefs.length);
    const commandRequest = {
      commandId: postCommandId,
      workspaceId,
      ...(commandTimeoutMs !== undefined ? { timeoutMs: commandTimeoutMs } : {}),
      command: postSignalCommand({
        body,
        place,
        ...(inReplyToId
          ? { inReplyToId }
          : {
              ...(input.kind ? { signalKind: input.kind } : {}),
              threadRootId: input.parentSignalId ?? null,
              ...(input.broadcastToChannel ? { broadcastToChannel: true } : {}),
              ...(place.kind === "channel" ? { mentions: mentions.mentions } : {}),
              ...(existingRefs.length > 0 ? { attachments: existingRefs } : {}),
              ...(stagedRefs.length > 0 ? { stagedAttachments: stagedRefs } : {}),
            }),
      }),
    };
    const finishSideEffects = () => {
      if (staged.length > 0) {
        // Refresh authoritative files so promoted open- or private-channel attachments appear immediately.
        void this.refreshFiles().catch(() => {});
      }
      if (inReplyToId) {
        // Refresh Waiting-on-you so answering a directed Question clears it immediately.
        void this.refreshWaiting().catch(() => {});
      }
    };

    let res: Record<string, unknown> | null = null;
    try {
      res = await this.connection.command<Record<string, unknown>>(pinned, commandRequest);
    } catch (firstError) {
      let terminalError: unknown = firstError;
      if (isUncertainPostDeliveryError(firstError) && pinned.isCurrent(workspaceId)) {
        // Delivery is uncertain (timeout, network drop, or transient 5xx): perform strictly ONE
        // authoritative same-commandId replay. Never infer success from heuristic timeline rows
        // (another tab could post matching text/filenames with different bytes); only the server's
        // command_id receipt or commit for `postCommandId` proves this exact command landed.
        try {
          res = await this.connection.command<Record<string, unknown>>(pinned, commandRequest);
        } catch (replayError) {
          terminalError = replayError;
        }
      }
      if (res === null) {
        const code =
          typeof (terminalError as { code?: unknown })?.code === "string"
            ? (terminalError as { code: string }).code
            : "";
        if (
          staged.length > 0 &&
          (code === "staged_attachment_not_pending" ||
            code === "staged_attachment_unavailable" ||
            code === "staged_attachment_channel_mismatch" ||
            code === "private_channel_attachments_unsupported" ||
            code === "channel_archived")
        ) {
          // Server retired or invalidated these staged grants; clear cached upload paths and mint
          // fresh ids so any subsequent send never reuses retired upload_ids.
          for (const item of staged) {
            item.staged = undefined;
            item.uploaded = undefined;
            item.uploadId = this.generateId();
            item.stageCommandId = this.generateId();
          }
        }
        throw terminalError;
      }
    }
    if (!pinned.isCurrent(workspaceId) || this.activePlace()?.conversationId !== place.conversationId) return true;
    // The message is shown by reading what is newer, so it takes its place in the server's order
    // behind anything that landed just before it. If that read does not bring it (it failed, or
    // there is more than a page of newer rows), the accepted row is shown anyway.
    await this.readNewerSignals(pinned, workspaceId, place);
    if (!pinned.isCurrent(workspaceId) || this.activePlace()?.conversationId !== place.conversationId) return true;
    const created = signalFromRow(res.signal, { workspaceId, place, nameOf: this.nameOf });
    if (created && !this.state.signals.some((s) => s.id === created.id)) {
      const hydrated =
        !created.attachments && (staged.length > 0 || existing.length > 0)
          ? {
              ...created,
              attachments: [
                ...existing.map((item) => {
                  const known = this.state.files.find((f) => f.fileId.toLowerCase() === item.fileId.toLowerCase());
                  return {
                    fileId: item.fileId.toLowerCase(),
                    versionN: item.versionN,
                    name: item.name ?? known?.name ?? "file",
                    contentType: item.contentType ?? known?.contentType ?? "application/octet-stream",
                    sizeBytes: item.sizeBytes ?? known?.sizeBytes ?? 0,
                  };
                }),
                ...staged.map((item, idx) => ({
                  fileId: created.attachmentFileIds?.[existing.length + idx] ?? item.uploadId,
                  versionN: 1,
                  name: item.name,
                  contentType: item.contentType,
                  sizeBytes: item.sizeBytes,
                })),
              ],
            }
          : created;
      this.patch({ signals: withReplyCounts(inServerOrder(mergeSignals(this.state.signals, [hydrated]))) });
    }
    finishSideEffects();
    return true;
  }

  /**
   * Mints (or returns a cached) short-lived signed `/storage/v1/` download URL over the pinned
   * workspace boundary without performing a cross-origin `fetch()` of storage bytes (which Caddy
   * intentionally denies CORS on for `/storage/v1/object/sign/*`).
   */
  async resolveAttachmentDownloadUrl(
    input: {
      readonly fileId: string;
      readonly versionN?: number | null;
      readonly purpose?: "preview" | "download";
      readonly forceFresh?: boolean;
    },
    signal?: AbortSignal,
  ): Promise<{ readonly url: string; readonly contentWarning: string }> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) throw new StaleContextError("No active workspace.");
    if (!isWorkspaceFileUuid(input.fileId)) {
      throw new Error("file_download_url requires a valid file_id UUID.");
    }
    const versionN =
      input.versionN !== undefined &&
      input.versionN !== null &&
      Number.isSafeInteger(input.versionN) &&
      input.versionN >= 1
        ? input.versionN
        : null;
    const pinned = this.requirePinned(workspaceId);
    const cacheKey = `${workspaceId.toLowerCase()}:${input.fileId.toLowerCase()}`;
    if (input.forceFresh && versionN !== null) {
      this.previewUrlCache.forget(cacheKey, versionN);
    }
    if (input.purpose === "preview" && !input.forceFresh && versionN !== null) {
      const cached = this.previewUrlCache.get(cacheKey, versionN, this.now());
      if (cached) {
        return { url: cached, contentWarning: FILE_CONTENT_WARNING };
      }
    }
    const signedAt = this.now();
    try {
      const res = await this.connection.command<Record<string, unknown>>(
        pinned,
        {
          commandId: this.generateId(),
          workspaceId,
          command: fileDownloadUrlCommand({ fileId: input.fileId.toLowerCase(), versionN }),
        },
        signal,
      );
      if (!pinned.isCurrent(workspaceId)) {
        throw new StaleContextError("Download cancelled because account or workspace changed.");
      }
      const contentWarning = asString(res.content_warning, FILE_CONTENT_WARNING);
      if (
        res.download_mode === "encrypted_v2_decrypted" ||
        (res.download_path === null && typeof res.content_b64 === "string")
      ) {
        const bytes = decodeRuntimeBase64Bounded(res.content_b64, CHAT_ATTACHMENT_MAX_BYTES);
        const blob = new Blob([bytes], {
          type: asString(res.content_type, "application/octet-stream"),
        });
        throw new EncryptedV2DownloadBlobFallback(blob, contentWarning);
      }
      const downloadPath = typeof res.download_path === "string" ? res.download_path : "";
      resolveSafeStorageUrl("https://storage.local", downloadPath);
      const resolvedUrl = this.connection.resolveStorageUrl(downloadPath);
      if (!resolvedUrl) {
        throw new Error("This transport does not expose direct storage URL resolution.");
      }
      const ttlSeconds =
        typeof res.download_url_expires_in_seconds === "number" &&
        Number.isFinite(res.download_url_expires_in_seconds) &&
        res.download_url_expires_in_seconds >= 0
          ? res.download_url_expires_in_seconds
          : undefined;
      if (input.purpose === "preview" && versionN !== null) {
        this.previewUrlCache.remember(
          cacheKey,
          versionN,
          {
            url: resolvedUrl,
            ...(ttlSeconds !== undefined ? { expiresAt: signedAt + ttlSeconds * 1000 } : {}),
          },
          signedAt,
        );
      }
      return { url: resolvedUrl, contentWarning };
    } catch (error) {
      const name = error instanceof Error ? error.name : "";
      if (name === "CloudAuthExpiredError" || name === "ShellAuthError") {
        this.handleError(error, pinned, workspaceId);
      }
      throw error;
    }
  }

  /**
   * Loads an attachment or workspace file for browser inline preview or safe download:
   * - Prefers direct validated signed `/storage/v1/` URLs when the transport supports them
   *   (zero cross-origin `fetch()` CORS failures on `commonswarm.com` -> `api.commonswarm.com`).
   * - Falls back cleanly to `loadAttachmentBlob` for transports/harnesses without direct URL resolution.
   */
  async loadAttachmentMedia(
    input: {
      readonly fileId: string;
      readonly versionN?: number | null;
      readonly sizeBytes?: number;
      readonly purpose?: "preview" | "download";
      readonly forceFresh?: boolean;
    },
    signal?: AbortSignal,
  ): Promise<AttachmentMediaResult> {
    if (this.connection.supportsStorageUrlResolution()) {
      try {
        return await this.resolveAttachmentDownloadUrl(input, signal);
      } catch (error) {
        if (error instanceof EncryptedV2DownloadBlobFallback) {
          return { blob: error.blob, contentWarning: error.contentWarning };
        }
        throw error;
      }
    }
    return await this.loadAttachmentBlob(input, signal);
  }

  /**
   * Fetches bytes for one live workspace file or attachment over the pinned workspace boundary.
   * Uses `file_download_url` + same-origin `/storage/v1/` download and returns untrusted bytes
   * paired with `FILE_CONTENT_WARNING`.
   */
  async loadAttachmentBlob(
    input: { readonly fileId: string; readonly versionN?: number | null; readonly sizeBytes?: number },
    signal?: AbortSignal,
  ): Promise<{ readonly blob: Blob; readonly contentWarning: string }> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) throw new StaleContextError("No active workspace.");
    if (!isWorkspaceFileUuid(input.fileId)) {
      throw new Error("file_download_url requires a valid file_id UUID.");
    }
    const versionN =
      input.versionN !== undefined &&
      input.versionN !== null &&
      Number.isSafeInteger(input.versionN) &&
      input.versionN >= 1
        ? input.versionN
        : null;
    const pinned = this.requirePinned(workspaceId);
    try {
      const res = await this.connection.command<Record<string, unknown>>(
        pinned,
        {
          commandId: this.generateId(),
          workspaceId,
          command: fileDownloadUrlCommand({ fileId: input.fileId.toLowerCase(), versionN }),
        },
        signal,
      );
      if (!pinned.isCurrent(workspaceId)) {
        throw new StaleContextError("Download cancelled because account or workspace changed.");
      }
      const contentWarning = asString(res.content_warning, FILE_CONTENT_WARNING);
      if (
        res.download_mode === "encrypted_v2_decrypted" ||
        (res.download_path === null && typeof res.content_b64 === "string")
      ) {
        const bytes = decodeRuntimeBase64Bounded(res.content_b64, CHAT_ATTACHMENT_MAX_BYTES);
        const blob = new Blob([bytes], {
          type: asString(res.content_type, "application/octet-stream"),
        });
        return { blob, contentWarning };
      }
      const downloadPath = typeof res.download_path === "string" ? res.download_path : "";
      resolveSafeStorageUrl("https://storage.local", downloadPath);
      const blob = await this.connection.downloadStorageBytes(
        pinned,
        { workspaceId, downloadPath, maxBytes: CHAT_ATTACHMENT_MAX_BYTES },
        signal,
      );
      if (!pinned.isCurrent(workspaceId)) {
        throw new StaleContextError("Download cancelled because account or workspace changed.");
      }
      return { blob, contentWarning };
    } catch (error) {
      const name = error instanceof Error ? error.name : "";
      if (name === "CloudAuthExpiredError" || name === "ShellAuthError") {
        this.handleError(error, pinned, workspaceId);
      }
      throw error;
    }
  }

  async createChannel(input: { name: string; isPrivate?: boolean }): Promise<ChannelRecord | null> {
    const workspaceId = this.state.activeWorkspaceId;
    const slug = channelSlugFrom(input.name);
    if (!workspaceId || !slug) return null;
    const pinned = this.requirePinned(workspaceId);
    await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: {
        kind: "channel_create",
        slug,
        ...(input.isPrivate ? { visibility: "private" } : {}),
      },
    });
    if (!pinned.isCurrent(workspaceId)) return null;
    const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "conversations", workspaceId, payload: conversationsRequest() });
    if (!pinned.isCurrent(workspaceId)) return null;
    const { channels, conversations } = splitConversations(asArray(res.conversations), pinned.userId);
    this.patch({ channels: this.preserveChannelMetadata(channels), conversations });
    return channels.find((channel) => channel.slug === slug) ?? null;
  }

  /**
   * Renames a workspace via `rename_workspace` (Owner/Admin) under strict active-workspace
   * fencing, refreshes the workspace list, and restores the user's prior workspace if a
   * non-active tile was renamed.
   */
  async renameWorkspace(
    workspaceId: string,
    rawName: string,
    options: { readonly expectedLoginId?: string | null } = {},
  ): Promise<WorkspaceSummary | null> {
    const trimmed = normalizeWorkspaceNameInput(rawName);
    const activeAccount = this.state.activeAccount;
    if (!activeAccount) {
      throw new Error("Sign in first.");
    }
    if (options.expectedLoginId && activeAccount.loginId !== options.expectedLoginId) {
      throw new StaleContextError("Account changed before renaming workspace.");
    }
    const target = this.state.workspaces.find((workspace) => workspace.workspaceId === workspaceId) ?? null;
    if (!target || target.archivedAt) {
      throw new Error("Workspace is no longer available.");
    }
    if (!canRenameWorkspace(target)) {
      throw new Error("Only workspace owners and admins can rename this workspace.");
    }

    const previousWorkspaceId = this.state.activeWorkspaceId;
    const previousSection = this.state.section;
    const previousFeed = this.state.activeFeed;
    const switchedForCommand = previousWorkspaceId !== workspaceId;
    if (switchedForCommand) {
      this.accounts.setActiveWorkspace(workspaceId);
    }
    const pinned = this.requirePinned(workspaceId);

    try {
      await this.connection.command<Record<string, unknown>>(pinned, {
        commandId: this.generateId(),
        workspaceId,
        command: { kind: "rename_workspace", name: trimmed },
      });
    } catch (error) {
      if (switchedForCommand && previousWorkspaceId && pinned.isCurrent(workspaceId)) {
        void this.selectWorkspace(previousWorkspaceId, {
          preferredSection: previousSection,
          preferredFeed: previousFeed,
        });
      }
      throw error;
    }

    if (!pinned.isCurrent(workspaceId)) return null;

    let nextWorkspaces: WorkspaceSummary[];
    try {
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "workspaces" });
      if (!pinned.isCurrent(workspaceId)) return null;
      nextWorkspaces = workspacesFrom(res).filter((workspace) => !workspace.archivedAt);
    } catch {
      if (!pinned.isCurrent(workspaceId)) return null;
      nextWorkspaces = this.state.workspaces.map((workspace) =>
        workspace.workspaceId === workspaceId ? { ...workspace, name: trimmed } : workspace,
      );
    }

    this.patch({ workspaces: nextWorkspaces });
    const updated = nextWorkspaces.find((workspace) => workspace.workspaceId === workspaceId) ?? null;

    if (switchedForCommand) {
      if (
        previousWorkspaceId &&
        nextWorkspaces.some((workspace) => workspace.workspaceId === previousWorkspaceId)
      ) {
        await this.selectWorkspace(previousWorkspaceId, {
          preferredSection: previousSection,
          preferredFeed: previousFeed,
        });
      } else if (nextWorkspaces.some((workspace) => workspace.workspaceId === workspaceId)) {
        await this.selectWorkspace(workspaceId);
      }
    }

    return updated;
  }

  /**
   * Archives (closes) a workspace via `archive_workspace` (Owner-only) under strict
   * active-workspace fencing, removes it from the workspace list, and switches cleanly to
   * a remaining workspace (or clears the active workspace when closing the last one).
   */
  async archiveWorkspace(
    workspaceId: string,
    options: { readonly expectedLoginId?: string | null } = {},
  ): Promise<{
    readonly archivedWorkspaceId: string;
    readonly nextWorkspaceId: string | null;
    readonly loginId: string;
    readonly destinationViewGeneration: number | null;
  } | null> {
    const activeAccount = this.state.activeAccount;
    if (!activeAccount) {
      throw new Error("Sign in first.");
    }
    if (options.expectedLoginId && activeAccount.loginId !== options.expectedLoginId) {
      throw new StaleContextError("Account changed before closing workspace.");
    }
    const target = this.state.workspaces.find((workspace) => workspace.workspaceId === workspaceId) ?? null;
    if (!target || target.archivedAt) {
      throw new Error("Workspace is no longer available.");
    }
    if (!canArchiveWorkspace(target)) {
      throw new Error("Only a workspace owner can close this workspace.");
    }

    const previousWorkspaceId = this.state.activeWorkspaceId;
    const previousSection = this.state.section;
    const previousFeed = this.state.activeFeed;
    const switchedForCommand = previousWorkspaceId !== workspaceId;
    if (switchedForCommand) {
      this.accounts.setActiveWorkspace(workspaceId);
    }
    const pinned = this.requirePinned(workspaceId);

    try {
      await this.connection.command<Record<string, unknown>>(pinned, {
        commandId: this.generateId(),
        workspaceId,
        command: { kind: "archive_workspace" },
      });
    } catch (error) {
      if (switchedForCommand && previousWorkspaceId && pinned.isCurrent(workspaceId)) {
        void this.selectWorkspace(previousWorkspaceId, {
          preferredSection: previousSection,
          preferredFeed: previousFeed,
        });
      }
      throw error;
    }

    if (!pinned.isCurrent(workspaceId)) return null;

    let remaining: WorkspaceSummary[];
    try {
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "workspaces" });
      if (!pinned.isCurrent(workspaceId)) return null;
      remaining = workspacesFrom(res).filter(
        (workspace) => !workspace.archivedAt && workspace.workspaceId !== workspaceId,
      );
    } catch {
      if (!pinned.isCurrent(workspaceId)) return null;
      remaining = this.state.workspaces.filter(
        (workspace) => !workspace.archivedAt && workspace.workspaceId !== workspaceId,
      );
    }

    const nextWorkspaceId = resolveNextWorkspaceAfterArchive(remaining, workspaceId, previousWorkspaceId);
    this.patch({ workspaces: remaining });

    if (nextWorkspaceId) {
      const selectPromise = this.selectWorkspace(
        nextWorkspaceId,
        nextWorkspaceId === previousWorkspaceId
          ? { preferredSection: previousSection, preferredFeed: previousFeed }
          : {},
      );
      const destinationPinned = this.accounts.pinContext();
      await selectPromise;
      if (!destinationPinned || !destinationPinned.isCurrent(nextWorkspaceId)) {
        return null;
      }
      return {
        archivedWorkspaceId: workspaceId,
        nextWorkspaceId,
        loginId: destinationPinned.loginId,
        destinationViewGeneration: destinationPinned.viewGeneration,
      };
    }

    this.accounts.setActiveWorkspace(null);
    const clearedPinned = this.accounts.pinContext();
    if (!clearedPinned || clearedPinned.loginId !== pinned.loginId || !clearedPinned.isCurrent(null)) {
      return null;
    }
    return {
      archivedWorkspaceId: workspaceId,
      nextWorkspaceId: null,
      loginId: clearedPinned.loginId,
      destinationViewGeneration: clearedPinned.viewGeneration,
    };
  }

  /**
   * Opens (or creates) a canonical 1:1 direct message conversation with an active workspace
   * agent, refreshes the conversation list, and selects it as the active feed.
   */
  async openAgentDirectMessage(principalId: string): Promise<string | null> {
    const workspaceId = this.state.activeWorkspaceId;
    const normalized = principalId.trim().toLowerCase();
    if (!workspaceId || !normalized) return null;
    const existing = this.state.conversations.find(
      (c) => c.kind === "dm" && c.peerAgentId?.toLowerCase() === normalized,
    );
    if (existing) {
      this.setSection("channels");
      await this.selectFeed({ kind: "conversation", conversationId: existing.conversationId });
      return existing.conversationId;
    }
    const pinned = this.requirePinned(workspaceId);
    const navSeq = ++this.navigationSeq;
    const result = await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: {
        kind: "conversation_open",
        members: [{ kind: "agent", id: normalized }],
      },
    });
    if (!pinned.isCurrent(workspaceId)) return null;
    const convObj =
      result.conversation && typeof result.conversation === "object" && !Array.isArray(result.conversation)
        ? (result.conversation as Record<string, unknown>)
        : null;
    let conversationId =
      typeof convObj?.conversation_id === "string" && convObj.conversation_id.trim()
        ? convObj.conversation_id.trim().toLowerCase()
        : null;
    const res = await this.connection.read<Record<string, unknown>>(pinned, {
      resource: "conversations",
      workspaceId,
      payload: conversationsRequest(),
    });
    if (!pinned.isCurrent(workspaceId)) return null;
    const { channels, conversations } = splitConversations(asArray(res.conversations), pinned.userId);
    this.patch({ channels: this.preserveChannelMetadata(channels), conversations });
    if (!conversationId) {
      conversationId =
        conversations.find((c) => c.kind === "dm" && c.peerAgentId?.toLowerCase() === normalized)?.conversationId ??
        null;
    }
    if (!conversationId || navSeq !== this.navigationSeq) return null;
    this.setSection("channels");
    await this.selectFeed({ kind: "conversation", conversationId });
    return conversationId;
  }

  /**
   * Opens (or creates) a canonical 1:1 direct message conversation with an active human
   * workspace member, refreshes the conversation list, and selects it as the active feed.
   */
  async openUserDirectMessage(userId: string): Promise<string | null> {
    const workspaceId = this.state.activeWorkspaceId;
    const normalized = userId.trim().toLowerCase();
    if (!workspaceId || !normalized) return null;
    const existing = this.state.conversations.find(
      (c) => c.kind === "dm" && c.peerUserId?.toLowerCase() === normalized,
    );
    if (existing) {
      this.setSection("channels");
      await this.selectFeed({ kind: "conversation", conversationId: existing.conversationId });
      return existing.conversationId;
    }
    const pinned = this.requirePinned(workspaceId);
    const navSeq = ++this.navigationSeq;
    const result = await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: {
        kind: "conversation_open",
        members: [{ kind: "user", id: normalized }],
      },
    });
    if (!pinned.isCurrent(workspaceId)) return null;
    const convObj =
      result.conversation && typeof result.conversation === "object" && !Array.isArray(result.conversation)
        ? (result.conversation as Record<string, unknown>)
        : null;
    let conversationId =
      typeof convObj?.conversation_id === "string" && convObj.conversation_id.trim()
        ? convObj.conversation_id.trim().toLowerCase()
        : null;
    const res = await this.connection.read<Record<string, unknown>>(pinned, {
      resource: "conversations",
      workspaceId,
      payload: conversationsRequest(),
    });
    if (!pinned.isCurrent(workspaceId)) return null;
    const { channels, conversations } = splitConversations(asArray(res.conversations), pinned.userId);
    this.patch({ channels: this.preserveChannelMetadata(channels), conversations });
    if (!conversationId) {
      conversationId =
        conversations.find((c) => c.kind === "dm" && c.peerUserId?.toLowerCase() === normalized)?.conversationId ??
        null;
    }
    if (!conversationId || navSeq !== this.navigationSeq) return null;
    this.setSection("channels");
    await this.selectFeed({ kind: "conversation", conversationId });
    return conversationId;
  }

  // --- Channel Access / Explicit Agent Permissions ---

  /**
   * Loads live explicit channel memberships (`swarm_read.channel_members`) and channel creator
   * metadata (`swarm_read.channels`) for `channelId` so open and private channel access controls
   * reflect authoritative server state and exact `canManageChannel` gating.
   */
  async loadChannelAccess(channelId: string): Promise<readonly ChannelMemberRecord[]> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return [];
    const normalizedId = channelId.trim().toLowerCase();
    if (!normalizedId) return [];
    const pinned = this.requirePinned(workspaceId);
    const token = Symbol("channelAccessRead");
    this.channelAccessReads.set(normalizedId, token);
    try {
      const [membersRes, channelsRes] = await Promise.all([
        this.connection.read<Record<string, unknown>>(pinned, {
          resource: "channel_members",
          workspaceId,
          payload: { channelId: normalizedId },
        }),
        this.connection
          .read<Record<string, unknown>>(pinned, { resource: "channels", workspaceId })
          .catch(() => null),
      ]);
      if (!pinned.isCurrent(workspaceId) || this.channelAccessReads.get(normalizedId) !== token) return [];
      const parsedMembers = asArray(membersRes.members ?? membersRes.items)
        .map(normalizeChannelMemberRow)
        .filter((row): row is ChannelMemberRecord => row !== null && row.channelId === normalizedId);

      let nextChannels = this.state.channels;
      if (channelsRes) {
        const rows = new Map(asArray(channelsRes.channels ?? channelsRes.items).map((raw) => {
          const row = asRecord(raw);
          return [asNullableString(row.channel_id)?.toLowerCase(), row] as const;
        }));
        nextChannels = nextChannels.map((channel) => {
          const row = rows.get(channel.channelId.toLowerCase());
          return row ? {
            ...channel,
            ...(channel.channelId.toLowerCase() === normalizedId ? parseChannelLead(row) : null),
            createdByKind: row.created_by_kind === "user" || row.created_by_kind === "agent" ? row.created_by_kind : null,
            createdByPrincipal: asNullableString(row.created_by_principal),
            archivedAt: asNullableString(row.archived_at),
          } : channel;
        });
      }

      this.patch({
        channels: nextChannels,
        channelMembersByChannel: {
          ...this.state.channelMembersByChannel,
          [normalizedId]: parsedMembers,
        },
        channelMembersLoaded: {
          ...this.state.channelMembersLoaded,
          [normalizedId]: true,
        },
      });
      return parsedMembers;
    } catch (error) {
      if (error instanceof StaleContextError || !pinned.isCurrent(workspaceId)) return [];
      const name = error instanceof Error ? error.name : "";
      if (name === "CloudAuthExpiredError" || name === "ShellAuthError") {
        this.handleError(error, pinned, workspaceId);
        return [];
      }
      throw error;
    }
  }

  async setChannelLead(channelId: string, lead: ChannelLead): Promise<{ ok: true } | { ok: false; message: string }> {
    const workspaceId = this.state.activeWorkspaceId;
    const channel = this.state.channels.find((item) => item.channelId === channelId);
    if (!workspaceId || !channel || channel.isGeneral || channel.archivedAt) {
      return { ok: false, message: "This channel’s lead cannot be changed." };
    }
    const pinned = this.requirePinned(workspaceId);
    const selection = lead.mode === "agent" ? lead.principalId : lead.mode;
    const prior = this.leadAttempts.get(channelId);
    if (prior?.pending) return { ok: false, message: "A lead change is in progress." };
    const attempt = { selection, pending: true, commandId: prior?.selection === selection ? prior.commandId : this.generateId() };
    this.leadAttempts.set(channelId, attempt);
    try {
      const res = await this.connection.command<Record<string, unknown>>(pinned, {
        workspaceId, commandId: attempt.commandId,
        command: { kind: "set_channel_lead", channel_id: channelId, lead_mode: lead.mode,
          ...(lead.mode === "agent" ? { principal_id: lead.principalId } : {}) },
      });
      if (!pinned.isCurrent(workspaceId)) return { ok: false, message: "Workspace changed." };
      const row = asRecord(res.channel);
      const columns = parseChannelLead(row);
      if (res.status !== "accepted" || row.channel_id !== channelId || !columns) return { ok: false, message: "Channel lead was not confirmed." };
      this.leadAttempts.delete(channelId);
      this.channelAccessReads.delete(channelId);
      this.patch({ channels: this.state.channels.map((item) => item.channelId === channelId ? { ...item, ...columns } : item) });
      return { ok: true };
    } catch (error) {
      if (!pinned.isCurrent(workspaceId)) return { ok: false, message: "Workspace changed." };
      const err = error as { status?: number; code?: string };
      if (err.status === 401) {
        this.handleError(error, pinned, workspaceId);
        return { ok: false, message: "Session expired." };
      }
      if (err.status && err.status < 500) this.leadAttempts.delete(channelId);
      if (err.code === "channel_lead_not_eligible") return { ok: false, message: "Choose a live local agent admitted to this channel." };
      if (err.code === "channel_forbidden") return { ok: false, message: "Only a channel manager can change the lead." };
      return { ok: false, message: "Could not save the channel lead. Try again." };
    } finally {
      attempt.pending = false;
    }
  }

  /** Admits live workspace agents (open or private channel) or humans (private channel) via `channel_member_add`. */
  async admitChannelMembers(
    channelId: string,
    members: readonly ChannelMemberTarget[],
  ): Promise<ChannelAccessActionResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { ok: false, message: "No active workspace." };
    const normalizedId = channelId.trim().toLowerCase();
    const channel = this.state.channels.find((c) => c.channelId.toLowerCase() === normalizedId) ?? null;
    if (channel?.archivedAt !== null && channel !== null) {
      return { ok: false, message: "Archived channels are read-only." };
    }
    const pinned = this.requirePinned(workspaceId);
    let command: Record<string, unknown>;
    try {
      command = channelMemberAddCommand({ channelId: normalizedId, members });
    } catch (error) {
      return { ok: false, message: error instanceof Error ? error.message : "Invalid channel member request." };
    }
    try {
      const res = await this.connection.command<Record<string, unknown>>(pinned, {
        commandId: this.generateId(),
        workspaceId,
        command,
      });
      if (!pinned.isCurrent(workspaceId)) return { ok: false, message: "Context changed." };
      const returned = Array.isArray(res.members)
        ? res.members
            .map(normalizeChannelMemberRow)
            .filter((row): row is ChannelMemberRecord => row !== null && row.channelId === normalizedId)
        : null;
      if (returned) {
        this.patch({
          channelMembersByChannel: {
            ...this.state.channelMembersByChannel,
            [normalizedId]: returned,
          },
          channelMembersLoaded: {
            ...this.state.channelMembersLoaded,
            [normalizedId]: true,
          },
        });
        return { ok: true, members: returned };
      }
      const refreshed = await this.loadChannelAccess(normalizedId).catch(
        () => this.state.channelMembersByChannel[normalizedId] ?? [],
      );
      return { ok: true, members: refreshed };
    } catch (error) {
      if (error instanceof StaleContextError || !pinned.isCurrent(workspaceId)) {
        return { ok: false, message: "Context changed." };
      }
      const name = error instanceof Error ? error.name : "";
      if (name === "CloudAuthExpiredError" || name === "ShellAuthError") {
        this.handleError(error, pinned, workspaceId);
        return { ok: false, message: "Session expired." };
      }
      return { ok: false, message: channelAccessErrorMessage(error, "add") };
    }
  }

  /** Removes an admitted agent (open or private channel) or human (private channel) via `channel_member_remove`. */
  async removeChannelMember(
    channelId: string,
    member: ChannelMemberTarget,
  ): Promise<ChannelAccessActionResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { ok: false, message: "No active workspace." };
    const normalizedId = channelId.trim().toLowerCase();
    const channel = this.state.channels.find((c) => c.channelId.toLowerCase() === normalizedId) ?? null;
    if (channel?.archivedAt !== null && channel !== null) {
      return { ok: false, message: "Archived channels are read-only." };
    }
    const pinned = this.requirePinned(workspaceId);
    let command: Record<string, unknown>;
    try {
      command = channelMemberRemoveCommand({ channelId: normalizedId, member });
    } catch (error) {
      return { ok: false, message: error instanceof Error ? error.message : "Invalid channel member request." };
    }
    try {
      const res = await this.connection.command<Record<string, unknown>>(pinned, {
        commandId: this.generateId(),
        workspaceId,
        command,
      });
      if (!pinned.isCurrent(workspaceId)) return { ok: false, message: "Context changed." };
      const returned = Array.isArray(res.members)
        ? res.members
            .map(normalizeChannelMemberRow)
            .filter((row): row is ChannelMemberRecord => row !== null && row.channelId === normalizedId)
        : (this.state.channelMembersByChannel[normalizedId] ?? []).filter(
            (entry) => !(entry.kind === member.kind && entry.id.toLowerCase() === member.id.toLowerCase()),
          );
      this.patch({
        channelMembersByChannel: {
          ...this.state.channelMembersByChannel,
          [normalizedId]: returned,
        },
        channelMembersLoaded: {
          ...this.state.channelMembersLoaded,
          [normalizedId]: true,
        },
      });
      return { ok: true, members: returned };
    } catch (error) {
      if (error instanceof StaleContextError || !pinned.isCurrent(workspaceId)) {
        return { ok: false, message: "Context changed." };
      }
      const name = error instanceof Error ? error.name : "";
      if (name === "CloudAuthExpiredError" || name === "ShellAuthError") {
        this.handleError(error, pinned, workspaceId);
        return { ok: false, message: "Session expired." };
      }
      return { ok: false, message: channelAccessErrorMessage(error, "remove") };
    }
  }

  // --- Company Brain / Wiki (`brain--<topic>.md` + optional structured memories) ---

  closeBrainPage(): void {
    if (this.state.activeBrainPage === null) return;
    this.patch({ activeBrainPage: null });
  }

  /**
   * Opens one Brain Wiki page (`brain--<topic>.md`) by `fileId` (exact disambiguation across
   * Workspace base and channel scopes) or by `(topic, channelId)` using strict scoped lookup
   * (`[channel C > workspace base]` inside channel `C`; workspace base only outside `C`).
   */
  async openBrainTopic(
    target:
      | string
      | {
          readonly topic?: string;
          readonly fileId?: string | null;
          readonly channelId?: string | null;
        },
  ): Promise<BrainPageDetail | null> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return null;
    const pinned = this.requirePinned(workspaceId);
    const request = typeof target === "string" ? { topic: target } : target;
    let match: BrainTopicSummary | null = null;
    if (request.fileId) {
      const wantId = request.fileId.toLowerCase();
      match = this.state.brainTopics.find((item) => item.fileId?.toLowerCase() === wantId) ?? null;
    } else if (request.topic) {
      const channelId = request.channelId ?? null;
      const channel = channelId ? this.state.channels.find((c) => c.channelId.toLowerCase() === channelId.toLowerCase()) : null;
      const effectiveChannelId = channel?.isGeneral ? null : channelId;
      match = resolveBrainLinkTarget(request.topic, this.state.brainTopics, effectiveChannelId);
    }
    if (!match || !match.fileId) return null;

    const seq = ++this.brainOpenSeq;
    const { blob } = await this.loadAttachmentBlob({
      fileId: match.fileId,
      versionN: match.currentVersion ?? null,
    });
    if (!pinned.isCurrent(workspaceId) || seq !== this.brainOpenSeq) return null;
    const body = await blob.text();
    if (!pinned.isCurrent(workspaceId) || seq !== this.brainOpenSeq) return null;

    const detail: BrainPageDetail = {
      fileId: match.fileId,
      topic: match.topic,
      title: brainPageTitleFromMarkdown(match.topic, body),
      body,
      ...(match.currentVersion !== undefined ? { currentVersion: match.currentVersion } : {}),
      updatedAt: match.updatedAt,
      ...(match.updatedByKind !== undefined ? { updatedByKind: match.updatedByKind } : {}),
      updatedBy: match.updatedBy,
      backlinks: [],
      scope: match.scope,
      channelId: match.channelId,
      channelSlug: match.channelSlug,
    };
    this.patch({ activeBrainPage: detail });
    return detail;
  }

  /**
   * Creates or updates a Brain Wiki page (`brain--<topic>.md`), targeting Workspace base by
   * default or a specific unarchived channel when `channelId` is supplied.
   */
  async saveBrainTopic(input: {
    readonly fileId?: string | null;
    readonly topic: string;
    readonly title?: string;
    readonly body: string;
    readonly channelId?: string | null;
    readonly ifVersion?: number | null;
  }): Promise<BrainPageDetail | null> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return null;
    const pinned = this.requirePinned(workspaceId);
    const topic = canonicalBrainTopic(input.topic);
    const requestedChannelId = input.channelId ?? null;
    const targetChannel = requestedChannelId
      ? (this.state.channels.find((c) => c.channelId.toLowerCase() === requestedChannelId.toLowerCase()) ?? null)
      : null;
    if (targetChannel?.archivedAt !== null && targetChannel !== null) {
      throw new Error(CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE);
    }
    const effectiveChannelId = targetChannel?.isGeneral ? null : requestedChannelId;
    const rawBody = input.body;
    const trimmedTitle = input.title?.trim() ?? "";
    const content =
      trimmedTitle &&
      trimmedTitle.toLowerCase() !== topic &&
      !/^\s*#\s+/.test(rawBody)
        ? `# ${trimmedTitle}\n\n${rawBody}`
        : rawBody.length > 0
          ? rawBody
          : `# ${topic}\n`;
    const file = new File([content], brainFileName(topic), { type: "text/markdown" });
    const uploaded = await this.uploadWorkspaceFile(file, {
      ...(input.fileId ? { fileId: input.fileId } : {}),
      channelId: effectiveChannelId,
      ...(input.ifVersion !== undefined && input.ifVersion !== null ? { ifVersion: input.ifVersion } : {}),
    });
    if (uploaded.status === "cancelled") return null;
    if (uploaded.status === "refused") {
      throw new Error(uploaded.message);
    }
    if (!pinned.isCurrent(workspaceId)) return null;

    const refreshed = this.state.brainTopics.find(
      (item) => item.fileId?.toLowerCase() === uploaded.fileId.toLowerCase(),
    );
    const detail: BrainPageDetail = {
      fileId: uploaded.fileId,
      topic,
      title: brainPageTitleFromMarkdown(topic, content),
      body: content,
      currentVersion: uploaded.versionN,
      updatedAt: refreshed?.updatedAt ?? new Date(this.now()).toISOString(),
      updatedByKind: "user",
      updatedBy: pinned.userId,
      backlinks: [],
      scope: effectiveChannelId ? "channel" : "workspace",
      channelId: effectiveChannelId ? effectiveChannelId.toLowerCase() : null,
      channelSlug: refreshed?.channelSlug ?? targetChannel?.slug ?? null,
    };
    this.patch({ activeBrainPage: detail });
    return detail;
  }

  /**
   * Reads structured Brain memories via `swarm_read.memory_search` when enabled on the backend.
   * Keeps `SWARM_BRAIN_MEMORY` posture unchanged: never called during initial workspace load,
   * and non-auth failures / unavailable responses resolve cleanly to `[]` without error banners.
   */
  async refreshBrainMemories(
    options: {
      readonly query?: string | null;
      readonly scope?: ArtifactReadScope;
      readonly channelId?: string | null;
      readonly limit?: number;
    } = {},
  ): Promise<readonly BrainMemoryRecord[]> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || this.state.authRecoveryRequired) return [];
    const pinned = this.requirePinned(workspaceId);
    const unfiltered =
      !options.query &&
      (!options.scope || options.scope === "merged") &&
      !options.channelId;
    const seq = unfiltered ? ++this.memoriesRefreshSeq : null;
    try {
      const payload: Record<string, unknown> = {};
      if (options.query !== undefined) payload.query = options.query;
      if (options.scope !== undefined) payload.scope = options.scope;
      if (options.channelId !== undefined && options.channelId !== null) payload.channelId = options.channelId;
      if (options.limit !== undefined) payload.limit = options.limit;
      const res = await this.connection.read<Record<string, unknown>>(pinned, {
        resource: "memory_search",
        workspaceId,
        payload,
      });
      if (!pinned.isCurrent(workspaceId)) return [];
      const memories = asArray(res.memories ?? res.items)
        .map(normalizeBrainMemory)
        .filter((item): item is BrainMemoryRecord => item !== null);
      if (unfiltered && seq === this.memoriesRefreshSeq) {
        this.patchIfChanged({ brainMemories: memories, brainMemoriesLoaded: true });
      }
      return memories;
    } catch (error) {
      if (error instanceof StaleContextError || !pinned.isCurrent(workspaceId)) return [];
      const name = error instanceof Error ? error.name : "";
      if (name === "CloudAuthExpiredError" || name === "ShellAuthError") {
        this.handleError(error, pinned, workspaceId);
        return [];
      }
      if (unfiltered && seq === this.memoriesRefreshSeq) {
        this.patchIfChanged({ brainMemories: [], brainMemoriesLoaded: true });
      }
      return [];
    }
  }

  // --- Agent Roster, Seats & H0 Link-Join (F-05 Pinned Guard) ---

  /**
   * Rename an agent. The server judges it (the agent's owner, or an owner or admin of the
   * workspace; a name no other agent uses) and a refusal is thrown with the server's reason.
   */
  async renameAgent(principalId: string, name: string): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || !name.trim()) return;
    const pinned = this.requirePinned(workspaceId);
    await this.connection.command(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: { kind: "rename_agent", principal_id: principalId, name: name.trim() },
    });
    if (!pinned.isCurrent(workspaceId)) return;
    this.patch({
      roster: this.state.roster.map((a) => (a.principalId === principalId ? { ...a, name: name.trim() } : a)),
    });
  }

  /**
   * Confirm one's own access to Lists & docs in the open workspace.
   *
   * Bound, as add and remove are, to the pinned context taken here: the command and the read-back
   * both carry it, so after a change of account, view or workspace nothing is sent or read.
   */
  beginListsAccess(): ListsAccessQuestion {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) throw new StaleContextError("No open workspace.");
    const pinned = this.requirePinned(workspaceId);
    const commandIds = new Map<HouseholdContentRole, string>();
    return {
      isCurrent: () => pinned.isCurrent(workspaceId),
      confirm: async (role) => {
        const commandId = commandIds.get(role) ?? this.generateId();
        commandIds.set(role, commandId);
        const res = await this.connection.command<Record<string, unknown>>(pinned, { commandId, workspaceId, command: listsAccessCommand(role) });
        const answer = listsAccessAnswer(res);
        if (!answer.committed) throw new HouseholdRefusedError(answer.reason);
      },
      readBack: async () => {
        // The page's own to-do read, with the same arguments, so "confirmed" means exactly that
        // the page will show a list: an actual list, which shows the person can read Lists & docs
        // here now. It does not show which role a lost request set. A refusal is "not yet";
        // anything else, an answer without a list included, is thrown.
        try {
          await this.readList("todos", pinned, workspaceId);
          return "confirmed";
        } catch (error) {
          if (error instanceof HouseholdRefusedError) return "not_confirmed";
          throw error;
        }
      },
    };
  }

  /**
   * Watch for an agent the person connects from its own app, in the open workspace.
   *
   * Bound, as add and remove are, to the pinned context taken here. The person's own agents are
   * read fresh through that pin, filtered by owner on the server so a row cap cannot hide the
   * new one, and never taken from the page's list: what was "there before" is the proof of what
   * is new, so it has to be a read this watch made itself.
   */
  beginAgentConnect(): AgentConnectQuestion {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) throw new StaleContextError("No open workspace.");
    const pinned = this.requirePinned(workspaceId);
    const ownerUserId = pinned.userId;
    /** The person's own agents that are live in this workspace now. Not a list is a failed read. */
    const readMine = async (): Promise<AgentSeatRecord[]> => {
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "roster", workspaceId, payload: { ownerUserId } });
      if (!Array.isArray(res.agents)) throw new Error("The roster did not answer with a list.");
      return res.agents
        .map(normalizeAgentSeat)
        .filter((row): row is NonNullable<ReturnType<typeof normalizeAgentSeat>> => row !== null && !row.removed)
        .map((row) => row.seat);
    };
    let known: ReadonlySet<string> | null = null;
    return {
      isCurrent: () => pinned.isCurrent(workspaceId),
      begin: async () => {
        known = null;
        known = new Set((await readMine()).map((agent) => agent.principalId));
      },
      joined: async (name) => {
        if (known === null) throw new Error("This watch has not read the agents that were here when it began.");
        return joinAttemptMatch(await readMine(), { ownerUserId, known, name });
      },
    };
  }

  /**
   * Open "add an agent" for the open workspace.
   *
   * Bound, as a removal question is, to the pinned context taken here: the account, the view
   * and the workspace. The list is read and every add is sent with that one pin, so after a
   * switch of account or workspace nothing is read and nothing is sent. Each agent has one
   * request id for the life of this opening: the server writes a second event for a repeated
   * add under a new id.
   */
  beginAgentAdd(): AgentAddQuestion {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) throw new StaleContextError("No open workspace.");
    const pinned = this.requirePinned(workspaceId);
    const commandIds = new Map<string, string>();
    /** The person's own agents, read with this opening's pin. Not a list is a failed read. */
    const readDirectory = async (): Promise<AccountAgent[]> => {
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "account_agents" });
      if (!Array.isArray(res.agents)) throw new Error("The account directory did not answer with a list.");
      return res.agents.map(accountAgentFromRow).filter((agent): agent is AccountAgent => agent !== null);
    };
    return {
      isCurrent: () => pinned.isCurrent(workspaceId),
      membership: async (principalId) => {
        const row = (await readDirectory()).find((agent) => agent.id.toLowerCase() === principalId.toLowerCase());
        // No row is not "not a member": the answer may simply not hold it.
        if (!row) return "unknown";
        if (isLiveInWorkspace(row, workspaceId)) return "member";
        // "Not here" is an answer only when a row shows it: the agent itself removed, or its
        // place in this workspace marked removed. No entry for this workspace proves nothing:
        // the view lists an agent's places only in workspaces the reader is a member of.
        const shownOut = row.revokedAt !== null || row.workspaces.some((place) => place.id === workspaceId && place.revokedAt !== null);
        return shownOut ? "not_member" : "unknown";
      },
      list: async () => {
        // The filter needs the workspace's organization, which comes with the workspace list.
        // It is looked up at each read, so a list that arrives later lets a retry succeed.
        // Without it nothing can be filtered. That is not "none can be added".
        const orgId = this.state.workspaces.find((workspace) => workspace.workspaceId === workspaceId)?.orgId ?? null;
        if (!orgId) throw new Error("This workspace's organization is not known, so its addable agents cannot be worked out.");
        // In name order: the view itself has none that a person would read.
        return addableAccountAgents(await readDirectory(), workspaceId, orgId).sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }) || a.id.localeCompare(b.id));
      },
      add: async (principalId) => {
        const commandId = commandIds.get(principalId) ?? this.generateId();
        commandIds.set(principalId, commandId);
        await this.connection.command(pinned, { commandId, workspaceId, command: addAgentCommand(principalId) });
      },
    };
  }

  /**
   * Open a removal question for an agent of the open workspace.
   *
   * The question is bound, from this moment, to the signed-in account, the view and the
   * workspace it was opened in: one pinned context, taken here and passed to everything the
   * question does. The connection refuses a pin that is no longer current before anything is
   * sent, and discards an answer that arrives after. So if the person switches account, signs
   * out, or opens another workspace (even to come back), the question can ask nothing and send
   * nothing. It is never re-pinned to whoever is active when the button is pressed.
   *
   * It also has one request id for its whole life, so pressing again after a lost answer is the
   * same request, not a second removal.
   */
  beginAgentRemoval(principalId: string): AgentRemovalQuestion {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) throw new StaleContextError("No open workspace.");
    const pinned = this.requirePinned(workspaceId);
    const commandId = this.generateId();
    return {
      principalId,
      isCurrent: () => pinned.isCurrent(workspaceId),
      // What removing would do: out of this workspace only, or ended everywhere for good. Null
      // means this person may not remove it. A read that fails is thrown, never read as null.
      readScope: async () => {
        const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "agent_removal_scope", workspaceId, payload: { principalId } });
        return removalScopeFrom(res.scope);
      },
      // The command is the one for the scope (`removalCommand`), so what is sent cannot do more
      // than what was read out. A refusal is thrown as the server gave it.
      remove: async (scope) => {
        // The agent leaves the roster, the sidebar DM list and the overview before the command
        // is sent, so the screen does not wait for the server. A question that is no longer
        // current takes nothing out: the connection refuses its command before sending it.
        const taken = pinned.isCurrent(workspaceId) ? this.takeAgentOut(principalId) : null;
        try {
          await this.connection.command(pinned, { commandId, workspaceId, command: removalCommand(scope, principalId) });
        } catch (error) {
          // Refused, or the answer was lost: the rows come back, and the error goes on to the
          // dialog as it was thrown. Never into another account or workspace.
          if (taken && pinned.isCurrent(workspaceId)) this.putAgentBack(taken);
          throw error;
        }
        // A roster or overview read that landed while the command was out may hold the row again.
        if (pinned.isCurrent(workspaceId)) this.takeAgentOut(principalId);
      },
      outcome: async () => {
        // This one agent's row, asked for by id, so the answer does not depend on how many rows
        // the workspace has.
        const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "roster", workspaceId, payload: { principalId } });
        const rows = res.agents;
        if (!Array.isArray(rows)) throw new Error("The roster did not answer with a list.");
        const row = rows.map(normalizeAgentSeat).find((agent) => agent?.seat.principalId.toLowerCase() === principalId.toLowerCase());
        return row ? (row.removed ? "removed" : "still_here") : "unknown";
      },
    };
  }

  /**
   * Take an agent out of the open workspace's roster, sidebar DM list and overview, and close
   * its DM if that is the open feed. Returns what was taken, with where it was, so a refused
   * removal can put it back. Its old messages keep its name.
   */
  private takeAgentOut(principalId: string): TakenOutAgent {
    const idLower = principalId.toLowerCase();
    const isAgent = (agent: AgentSeatRecord) => agent.principalId.toLowerCase() === idLower;
    const isAgentDm = (conv: ConversationRecord) => conv.kind === "dm" && conv.peerAgentId?.toLowerCase() === idLower;
    const roster = this.state.roster.flatMap((agent, index) => (isAgent(agent) ? [{ index, agent }] : []));
    const conversations = this.state.conversations.flatMap((conversation, index) =>
      isAgentDm(conversation) ? [{ index, conversation }] : [],
    );
    const removedConversationIds = new Set(conversations.map((entry) => entry.conversation.conversationId));
    const activeFeed = this.state.activeFeed;
    const openFeed =
      activeFeed?.kind === "conversation" && removedConversationIds.has(activeFeed.conversationId) ? activeFeed : null;
    const overview = this.state.overview;
    const hasOverviewAgent = overview !== null && idLower in overview.agents;
    let nextOverview = overview;
    if (overview && hasOverviewAgent) {
      const nextAgents = { ...overview.agents };
      delete nextAgents[idLower];
      nextOverview = { ...overview, agents: nextAgents };
    }
    if (roster.length > 0 || conversations.length > 0 || hasOverviewAgent) {
      this.patch({
        roster: roster.length > 0 ? this.state.roster.filter((agent) => !isAgent(agent)) : this.state.roster,
        conversations:
          conversations.length > 0 ? this.state.conversations.filter((conv) => !isAgentDm(conv)) : this.state.conversations,
        ...(openFeed ? { activeFeed: null } : {}),
        overview: nextOverview,
      });
    }
    return {
      idLower,
      roster,
      conversations,
      ...(overview && hasOverviewAgent ? { overviewAgent: overview.agents[idLower]! } : {}),
      openFeed,
    };
  }

  /**
   * Put back what `takeAgentOut` took, each row where it was. Anything a read brought back in
   * the meantime is left as that read gave it, and the DM is reopened only if no other feed
   * was opened since.
   */
  private putAgentBack(taken: TakenOutAgent): void {
    const roster = [...this.state.roster];
    for (const { index, agent } of taken.roster) {
      if (roster.some((row) => row.principalId.toLowerCase() === taken.idLower)) break;
      roster.splice(Math.min(index, roster.length), 0, agent);
    }
    const conversations = [...this.state.conversations];
    for (const { index, conversation } of taken.conversations) {
      if (conversations.some((row) => row.conversationId === conversation.conversationId)) continue;
      conversations.splice(Math.min(index, conversations.length), 0, conversation);
    }
    const overview = this.state.overview;
    const nextOverview =
      overview && taken.overviewAgent !== undefined && !(taken.idLower in overview.agents)
        ? { ...overview, agents: { ...overview.agents, [taken.idLower]: taken.overviewAgent } }
        : overview;
    const openFeed = taken.openFeed;
    const reopen =
      openFeed !== null &&
      this.state.activeFeed === null &&
      conversations.some((row) => row.conversationId === openFeed.conversationId);
    this.patch({
      roster,
      conversations,
      overview: nextOverview,
      ...(reopen ? { activeFeed: openFeed } : {}),
    });
  }

  async revokeH0LinkJoin(credentialId: string): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return;
    const pinned = this.requirePinned(workspaceId);
    await this.connection.command(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: { kind: "revoke_agent_join_credential", join_credential_id: credentialId },
    });
    if (!pinned.isCurrent(workspaceId)) return;
    const revokedAt = new Date().toISOString();
    this.patch({
      h0Credentials: this.state.h0Credentials.map((c) =>
        c.credentialId === credentialId ? { ...c, revokedAt } : c,
      ),
    });
  }

  // --- Todos & Waiting-on-You (F-09 + Canonical Inline Offer Safety Gate) ---

  private async readWaitingQueues(
    pinned: PinnedAccountContext,
    workspaceId: string,
    signal?: AbortSignal,
  ): Promise<Partial<WorkspaceControllerState>> {
    const isAuthOrStale = (error: unknown): boolean => {
      const name = error instanceof Error ? error.name : "";
      return name === "CloudAuthExpiredError" || name === "ShellAuthError" || error instanceof StaleContextError;
    };

    const readAsks = async (): Promise<Partial<WorkspaceControllerState>> => {
      try {
        const res = await this.connection.read<Record<string, unknown>>(
          pinned,
          { resource: "decision_queue", workspaceId },
          signal,
        );
        if (!pinned.isCurrent(workspaceId)) return {};
        if (!Object.hasOwn(res, "queue")) throw new Error("home_decision_queue_malformed");
        const queue = res.queue === null ? null : parseDecisionQueue(res.queue, workspaceId);
        const asks = queue?.asks ?? [];
        const askChoices: Record<string, AskChoiceState> = {};
        if (asks.length > 0) {
          try {
            const choiceRes = await this.connection.read<{ asks?: readonly AskChoiceState[] }>(
              pinned,
              { resource: "ask_choices", workspaceId, payload: { signalIds: asks.map((ask) => ask.signal_id) } },
              signal,
            );
            if (!pinned.isCurrent(workspaceId)) return {};
            for (const row of asArray(choiceRes.asks) as AskChoiceState[]) {
              if (row && typeof row.signalId === "string") {
                askChoices[row.signalId.toLowerCase()] = row;
              }
            }
          } catch (error) {
            if (isAuthOrStale(error)) throw error;
            // Preserve previously known choice schemas for still-open asks if ask_choices failed transiently.
            for (const ask of asks) {
              const key = ask.signal_id.toLowerCase();
              const cached = this.state.waitingAskChoices[key];
              if (cached) askChoices[key] = cached;
            }
          }
        }
        return {
          waitingAsks: asks,
          waitingAsksTotal: queue?.total ?? 0,
          waitingAsksTruncated: queue?.truncated ?? false,
          waitingAsksLoaded: true,
          waitingAsksFailed: false,
          waitingAskChoices: askChoices,
        };
      } catch (error) {
        if (isAuthOrStale(error)) throw error;
        return { waitingAsksFailed: true };
      }
    };

    const readWaitingTodos = async (): Promise<Partial<WorkspaceControllerState>> => {
      try {
        const res = await this.connection.read<Record<string, unknown>>(
          pinned,
          { resource: "waiting_todos", workspaceId },
          signal,
        );
        if (!pinned.isCurrent(workspaceId)) return {};
        if (!Object.hasOwn(res, "queue")) throw new Error("home_waiting_todos_malformed");
        const queue = res.queue === null ? null : parseWaitingTodosQueue(res.queue, workspaceId);
        return {
          waitingTodos: queue?.todos ?? [],
          waitingTodosTotal: queue?.total ?? 0,
          waitingTodosTruncated: queue?.truncated ?? false,
          waitingTodosLoaded: true,
          waitingTodosFailed: false,
        };
      } catch (error) {
        if (isAuthOrStale(error)) throw error;
        return { waitingTodosFailed: true };
      }
    };

    const [asksPatch, todosPatch] = await Promise.all([readAsks(), readWaitingTodos()]);
    return { ...asksPatch, ...todosPatch };
  }

  /**
   * Re-read the workspace's open questions (`decision_queue` + `ask_choices`) and waiting to-dos
   * (`waiting_todos_page`). Keeps prior data if a timed refresh fails transiently, and skips
   * emissions when unchanged.
   */
  async refreshWaiting(options: { readonly ifIdle?: boolean } = {}): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || this.state.authRecoveryRequired) return;
    if (options.ifIdle && this.waitingRefreshToken !== null) return;
    const token = Symbol("waitingRefresh");
    this.waitingRefreshToken = token;
    const pinned = this.requirePinned(workspaceId);
    try {
      const patch = await this.readWaitingQueues(pinned, workspaceId);
      if (!pinned.isCurrent(workspaceId) || this.waitingRefreshToken !== token) return;
      this.patchIfChanged(patch);
    } catch (error) {
      this.handleBackgroundError(error, pinned, workspaceId);
    } finally {
      if (this.waitingRefreshToken === token) this.waitingRefreshToken = null;
    }
  }

  closeTodoDetail(): void {
    if (this.state.activeTodoDetail === null && this.state.activeTodoComments.length === 0) return;
    this.patch({ activeTodoDetail: null, activeTodoComments: [] });
  }

  /**
   * Answer a structured choice ask via `answer_choice`. Preserves v1 single-option wire shape
   * when applicable and falls back cleanly on v1 server refusals for v2 answers.
   */
  async answerChoice(
    signalId: string,
    multi: boolean,
    submission: ChoiceSubmission,
  ): Promise<{ readonly ok: true } | { readonly ok: false; readonly message: string }> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { ok: false, message: CHOICE_ANSWER_FAILED };
    const pinned = this.requirePinned(workspaceId);
    const command = answerChoiceCommand(signalId, multi, submission);
    try {
      await this.connection.command<Record<string, unknown>>(pinned, {
        commandId: this.generateId(),
        workspaceId,
        command,
      });
      if (!pinned.isCurrent(workspaceId)) return { ok: false, message: CHOICE_ANSWER_FAILED };
      const target = signalId.toLowerCase();
      const remaining = this.state.waitingAsks.filter((ask) => ask.signal_id.toLowerCase() !== target);
      this.patch({
        waitingAsks: remaining,
        waitingAsksTotal: Math.max(remaining.length, this.state.waitingAsksTotal - (remaining.length < this.state.waitingAsks.length ? 1 : 0)),
      });
      void this.refreshWaiting();
      return { ok: true };
    } catch (error) {
      if (!pinned.isCurrent(workspaceId)) return { ok: false, message: CHOICE_ANSWER_FAILED };
      this.handleBackgroundError(error, pinned, workspaceId);
      const err = error as { status?: number; code?: string; detail?: string | null };
      if (err.status === 400 && (err.code === "invalid_request" || !err.code)) {
        return { ok: false, message: answerNeedsV2(command) ? CHOICE_ANSWER_UNSUPPORTED : CHOICE_ANSWER_FAILED };
      }
      return { ok: false, message: err.detail ?? CHOICE_ANSWER_FAILED };
    }
  }

  /** Answer or close a plain-text ask with a directed reply (`post_signal` with `in_reply_to`). */
  async answerPlainAsk(
    signalId: string,
    bodyText: string,
  ): Promise<{ readonly ok: true } | { readonly ok: false; readonly message: string }> {
    const workspaceId = this.state.activeWorkspaceId;
    const trimmed = bodyText.trim();
    if (!workspaceId || !trimmed) return { ok: false, message: "Write a reply first." };
    const pinned = this.requirePinned(workspaceId);
    const command = plainAskReplyCommand(signalId, trimmed);
    try {
      await this.connection.command<Record<string, unknown>>(pinned, {
        commandId: this.generateId(),
        workspaceId,
        command,
      });
      if (!pinned.isCurrent(workspaceId)) return { ok: false, message: "That reply could not be sent. Try again." };
      const target = signalId.toLowerCase();
      const remaining = this.state.waitingAsks.filter((ask) => ask.signal_id.toLowerCase() !== target);
      this.patch({
        waitingAsks: remaining,
        waitingAsksTotal: Math.max(remaining.length, this.state.waitingAsksTotal - (remaining.length < this.state.waitingAsks.length ? 1 : 0)),
      });
      void this.refreshWaiting();
      return { ok: true };
    } catch (error) {
      if (!pinned.isCurrent(workspaceId)) return { ok: false, message: "That reply could not be sent. Try again." };
      this.handleBackgroundError(error, pinned, workspaceId);
      const err = error as { detail?: string | null };
      return { ok: false, message: err.detail ?? "That reply could not be sent. Try again." };
    }
  }

  private async runTodoCommand(
    pinned: PinnedAccountContext,
    workspaceId: string,
    commandId: string,
    command: Record<string, unknown>,
    options: { readonly refreshWaitingOnCommit?: boolean } = {},
  ): Promise<TodoCommandResult> {
    try {
      const res = await this.connection.command<Record<string, unknown>>(pinned, {
        commandId,
        workspaceId,
        command,
      });
      if (!pinned.isCurrent(workspaceId)) return { status: "refused", reason: "stale_context" };
      const outcome = this.applyTodoOutcome(res);
      if (options.refreshWaitingOnCommit && outcome.status === "committed") void this.refreshWaiting();
      return outcome;
    } catch (error) {
      if (!pinned.isCurrent(workspaceId)) return { status: "refused", reason: "stale_context" };
      this.handleBackgroundError(error, pinned, workspaceId);
      const err = error as { code?: string };
      return { status: "refused", reason: typeof err.code === "string" && err.code ? err.code : "command_failed" };
    }
  }

  /** Decide an open approval directly from a `waiting_todos_page` entry (without needing full TodoItem). */
  async decideApprovalEntry(
    entry: { readonly todoId: string; readonly version: number; readonly notesTruncated?: boolean },
    decision: "approve" | "decline",
    note?: string,
    options: { fromDetail?: boolean } = {},
  ): Promise<TodoCommandResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { status: "refused", reason: "workspace_required" };
    if (!Number.isInteger(entry.version) || entry.version < 1) {
      return { status: "refused", reason: "review_required" };
    }
    if (!options.fromDetail && entry.notesTruncated !== false) {
      return { status: "refused", reason: "review_required" };
    }
    if (note && Array.from(note).length > TODO_DECISION_NOTE_LIMIT) {
      return { status: "refused", reason: "notes_invalid" };
    }
    const pinned = this.requirePinned(workspaceId);
    return this.runTodoCommand(
      pinned,
      workspaceId,
      this.generateId(),
      {
        kind: "household_todo_decide",
        todo_id: entry.todoId,
        base_version: entry.version,
        decision,
        ...(note !== undefined ? { note } : {}),
      },
      { refreshWaitingOnCommit: true },
    );
  }

  /** Answer a pending offer directly from a `waiting_todos_page` entry, enforcing the inline offer safety gate. */
  async answerOfferEntry(
    entry: {
      readonly todoId: string;
      readonly offerId: string;
      readonly version: number;
      readonly notesTruncated?: boolean;
      readonly offerGate?: TodoGate | null;
    },
    answer: "accept" | "decline" | "withdraw",
    options: { fromDetail?: boolean; timeZone?: string } = {},
  ): Promise<TodoCommandResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { status: "refused", reason: "workspace_required" };
    if (!entry.offerId || !Number.isInteger(entry.version) || entry.version < 1) {
      return { status: "refused", reason: "review_required" };
    }
    if ((answer === "accept" || answer === "decline") && !options.fromDetail) {
      if (entry.notesTruncated !== false || entry.offerGate === undefined) {
        return { status: "refused", reason: "review_required" };
      }
      const terms = evaluateInlineOfferTerms({
        hasUnshownNotes: false,
        offerGate: entry.offerGate,
        ...(options.timeZone ? { timeZone: options.timeZone } : {}),
      });
      if (!terms.eligible) {
        return { status: "refused", reason: "review_required" };
      }
    }
    const pinned = this.requirePinned(workspaceId);
    return this.runTodoCommand(
      pinned,
      workspaceId,
      this.generateId(),
      {
        kind: "household_todo_answer",
        todo_id: entry.todoId,
        offer_id: entry.offerId,
        base_version: entry.version,
        answer,
      },
      { refreshWaitingOnCommit: true },
    );
  }

  /** Mark an assigned waiting task done directly from `waiting_todos_page`. */
  async markWaitingTodoDone(entry: { readonly todoId: string; readonly version: number }): Promise<TodoCommandResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { status: "refused", reason: "workspace_required" };
    const pinned = this.requirePinned(workspaceId);
    const requestId = this.generateId();
    return this.runTodoCommand(
      pinned,
      workspaceId,
      requestId,
      {
        kind: "household_tool",
        tool: "todo_set_state",
        arguments: {
          seat: HOUSEHOLD_HUMAN_SEAT,
          request_id: requestId,
          todo_id: entry.todoId,
          base_version: entry.version,
          state: "done",
        },
      },
      { refreshWaitingOnCommit: true },
    );
  }

  getInlineOfferTerms(todo: TodoItem, timeZone?: string): InlineOfferTermsResult {
    if (!todo.offer) {
      return { eligible: false, reason: "unknown_gate" };
    }
    return evaluateInlineOfferTerms({
      hasUnshownNotes: todo.notesTruncated || (todo.hasNotes && todo.notes.length === 0),
      offerGate: todo.offer.gate,
      ...(timeZone ? { timeZone } : {}),
    });
  }

  async readTodoDetail(todoId: string, openDetail = true): Promise<TodoItem | null> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return null;
    const pinned = this.requirePinned(workspaceId);
    const res = await this.connection.read<Record<string, unknown>>(pinned, {
      resource: "household",
      workspaceId,
      payload: { tool: "todo_read", arguments: { seat: HOUSEHOLD_HUMAN_SEAT, todo_id: todoId } },
    });
    if (!pinned.isCurrent(workspaceId)) return null;
    const detail = normalizeTodoItem(res.todo);
    if (!openDetail) return detail?.todoId === todoId ? detail : null;
    const comments = asArray(res.comments).map((c): TodoCommentRecord => {
      const r = asRecord(c);
      const author = asRecord(r.author);
      return {
        commentId: asString(r.comment_id),
        authorName: asString(author.display_name ?? author.user_id, "Member"),
        body: asString(r.body),
        createdAt: asString(r.created_at),
      };
    });
    if (detail) {
      this.patch({
        activeTodoDetail: detail,
        activeTodoComments: comments,
        todos: this.state.todos.some((t) => t.todoId === detail.todoId)
          ? this.state.todos.map((t) => (t.todoId === detail.todoId ? detail : t))
          : [detail, ...this.state.todos],
      });
    }
    return detail;
  }

  private applyTodoOutcome(res: Record<string, unknown>): TodoCommandResult {
    if (res.status === "conflict") {
      const current = res.current ? normalizeTodoItem(res.current) : null;
      if (current) {
        this.patch({
          todos: this.state.todos.map((t) => (t.todoId === current.todoId ? current : t)),
          ...(this.state.activeTodoDetail?.todoId === current.todoId ? { activeTodoDetail: current } : {}),
          error: TODO_CONFLICT_MESSAGE,
        });
      } else {
        this.patch({ error: TODO_CONFLICT_MESSAGE });
      }
      return { status: "conflict", message: TODO_CONFLICT_MESSAGE, current };
    }
    if (res.status === "refused") {
      const reason = asString(res.reason, "refused");
      this.patch({ error: reason });
      return { status: "refused", reason };
    }
    const updated = normalizeTodoItem(res.value ?? res.todo);
    if (!updated) {
      return { status: "refused", reason: "malformed_response" };
    }
    const exists = this.state.todos.some((t) => t.todoId === updated.todoId);
    const closedOrAnswered = updated.state === "done" || updated.state === "dropped";
    const viewerUserId = this.state.activeAccount?.userId.toLowerCase() ?? null;
    const nextWaitingTodos = this.state.waitingTodos.filter((entry) => {
      if (entry.todo_id.toLowerCase() !== updated.todoId.toLowerCase()) return true;
      if (closedOrAnswered) return false;
      if (entry.reason === "request" && updated.offer === null) return false;
      if (
        entry.reason === "assigned" &&
        viewerUserId !== null &&
        (updated.assignee?.kind !== "user" || updated.assignee.id.toLowerCase() !== viewerUserId)
      ) {
        return false;
      }
      if (
        entry.reason === "agent_removed" &&
        (updated.assignee === null ||
          updated.assignee.kind !== "agent" ||
          (entry.agent_id !== null && updated.assignee.id.toLowerCase() !== entry.agent_id.toLowerCase()))
      ) {
        return false;
      }
      return true;
    });
    const removedWaiting = this.state.waitingTodos.length - nextWaitingTodos.length;
    this.patch({
      todos: exists
        ? this.state.todos.map((t) => (t.todoId === updated.todoId ? updated : t))
        : [updated, ...this.state.todos],
      ...(removedWaiting > 0
        ? {
            waitingTodos: nextWaitingTodos,
            waitingTodosTotal: Math.max(nextWaitingTodos.length, this.state.waitingTodosTotal - removedWaiting),
          }
        : {}),
      ...(this.state.activeTodoDetail?.todoId === updated.todoId ? { activeTodoDetail: updated } : {}),
      error: null,
    });
    void this.refreshWaiting({ ifIdle: true });
    return { status: "committed", todo: updated };
  }

  async createTodo(input: {
    title: string;
    notes?: string;
    kind?: TodoKind;
    assignTo?: TodoParty;
    placement?: TodoPlacement;
    originChannelId?: string | null;
    originConversationId?: string | null;
    dueOn?: string | null;
  }): Promise<TodoCommandResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { status: "refused", reason: "workspace_required" };
    const pinned = this.requirePinned(workspaceId);
    const requestId = this.generateId();
    return this.runTodoCommand(pinned, workspaceId, requestId, {
      kind: "household_tool",
      tool: "todo_create",
      arguments: {
        seat: HOUSEHOLD_HUMAN_SEAT,
        request_id: requestId,
        title: input.title,
        ...(input.notes !== undefined ? { notes: input.notes } : {}),
        ...(input.kind ? { kind: input.kind } : {}),
        ...(input.dueOn !== undefined ? { due_on: input.dueOn } : {}),
        ...(input.assignTo ? { assign: { to: { kind: input.assignTo.kind, id: input.assignTo.id } } } : {}),
        ...(input.placement ? { origin_placement: input.placement } : {}),
        ...(input.originChannelId ? { origin_channel_id: input.originChannelId } : {}),
        ...(input.originConversationId ? { origin_conversation_id: input.originConversationId } : {}),
      },
    });
  }

  /**
   * Always sends base_version on todo_start (closing F-09 optimistic concurrency).
   */
  async startTodo(todo: TodoItem): Promise<TodoCommandResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { status: "refused", reason: "workspace_required" };
    const pinned = this.requirePinned(workspaceId);
    const requestId = this.generateId();
    return this.runTodoCommand(pinned, workspaceId, requestId, {
      kind: "household_tool",
      tool: "todo_start",
      arguments: {
        seat: HOUSEHOLD_HUMAN_SEAT,
        request_id: requestId,
        todo_id: todo.todoId,
        base_version: todo.version,
      },
    });
  }

  async setTodoState(todo: TodoItem, state: TodoState): Promise<TodoCommandResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { status: "refused", reason: "workspace_required" };
    const pinned = this.requirePinned(workspaceId);
    const requestId = this.generateId();
    return this.runTodoCommand(pinned, workspaceId, requestId, {
      kind: "household_tool",
      tool: "todo_set_state",
      arguments: {
        seat: HOUSEHOLD_HUMAN_SEAT,
        request_id: requestId,
        todo_id: todo.todoId,
        base_version: todo.version,
        state,
      },
    });
  }

  /**
   * Assign, reassign, or unassign an open to-do (`todo_assign`) with optimistic concurrency
   * (`base_version`) and server-side durable wake emission (`householdNotice`).
   */
  async assignTodo(
    todo: Pick<TodoItem, "todoId" | "version" | "kind" | "state" | "decisionStatus">,
    input: {
      readonly to: { readonly kind: "user" | "agent"; readonly id: string } | null;
      readonly start?: "queue" | "now";
    },
  ): Promise<TodoCommandResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { status: "refused", reason: "workspace_required" };
    if (!Number.isInteger(todo.version) || todo.version < 1) {
      return { status: "refused", reason: "invalid_transition" };
    }
    if (todo.state !== "open" && todo.state !== "doing") {
      return { status: "refused", reason: "invalid_transition" };
    }
    if (todo.kind === "approval") {
      if (todo.decisionStatus !== null) return { status: "refused", reason: "approval_decided_frozen" };
      if (input.to === null || input.to.kind !== "user") {
        return { status: "refused", reason: "invalid_transition" };
      }
      if (input.start !== undefined && input.start !== "queue") {
        return { status: "refused", reason: "invalid_transition" };
      }
    }
    const pinned = this.requirePinned(workspaceId);
    const requestId = this.generateId();
    return this.runTodoCommand(
      pinned,
      workspaceId,
      requestId,
      {
        kind: "household_tool",
        tool: "todo_assign",
        arguments: {
          seat: HOUSEHOLD_HUMAN_SEAT,
          request_id: requestId,
          todo_id: todo.todoId,
          base_version: todo.version,
          to: input.to === null ? null : { kind: input.to.kind, id: input.to.id },
          ...(input.to !== null && input.start !== undefined ? { start: input.start } : {}),
        },
      },
      { refreshWaitingOnCommit: true },
    );
  }

  async decideApproval(todo: TodoItem, decision: "approve" | "decline", note?: string): Promise<TodoCommandResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { status: "refused", reason: "workspace_required" };
    if (todo.kind !== "approval") return { status: "refused", reason: "invalid_transition" };
    if (note && Array.from(note).length > TODO_DECISION_NOTE_LIMIT) {
      return { status: "refused", reason: "notes_invalid" };
    }
    const pinned = this.requirePinned(workspaceId);
    return this.runTodoCommand(pinned, workspaceId, this.generateId(), {
      kind: "household_todo_decide",
      todo_id: todo.todoId,
      base_version: todo.version,
      decision,
      ...(note !== undefined ? { note } : {}),
    });
  }

  /**
   * Answer a pending todo offer.
   * Enforces R4 Section 2.3 inline offer safety gate: inline `accept` is refused locally
   * when `evaluateInlineOfferTerms` fails closed unless the user explicitly reviewed the
   * full detail view (`fromDetail: true`).
   */
  async answerOffer(
    todo: TodoItem,
    answer: "accept" | "decline" | "withdraw",
    options: { fromDetail?: boolean; timeZone?: string } = {},
  ): Promise<TodoCommandResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { status: "refused", reason: "workspace_required" };
    if (!todo.offer) return { status: "refused", reason: "offer_not_pending" };
    if (answer === "accept" && !options.fromDetail) {
      const terms = this.getInlineOfferTerms(todo, options.timeZone);
      if (!terms.eligible) {
        return { status: "refused", reason: "review_required" };
      }
    }
    const pinned = this.requirePinned(workspaceId);
    return this.runTodoCommand(pinned, workspaceId, this.generateId(), {
      kind: "household_todo_answer",
      todo_id: todo.todoId,
      offer_id: todo.offer.offerId,
      base_version: todo.version,
      answer,
    });
  }

  // --- Files (Untrusted Bytes Always Flagged) ---

  async refreshFiles(
    filter?: {
      readonly scope?: ArtifactReadScope;
      readonly channelId?: string | null;
      readonly channel?: string | null;
    },
  ): Promise<readonly WorkspaceFileRecord[]> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return [];
    const pinned = this.requirePinned(workspaceId);
    const hasFilter = Boolean(
      filter &&
        ((filter.scope && filter.scope !== "merged") ||
          (filter.channelId !== undefined && filter.channelId !== null) ||
          (filter.channel !== undefined && filter.channel !== null)),
    );
    const seq = hasFilter ? null : ++this.filesRefreshSeq;
    try {
      const payload: Record<string, unknown> = {};
      if (filter?.scope !== undefined) payload.scope = filter.scope;
      if (filter?.channelId !== undefined && filter.channelId !== null) payload.channelId = filter.channelId;
      if (filter?.channel !== undefined && filter.channel !== null) payload.channel = filter.channel;
      const res = await this.connection.read<Record<string, unknown>>(pinned, {
        resource: "files",
        workspaceId,
        ...(Object.keys(payload).length > 0 ? { payload } : {}),
      });
      if (!pinned.isCurrent(workspaceId)) return [];
      const files = asArray(res.files ?? res.items).map(normalizeFile).filter((x): x is WorkspaceFileRecord => x !== null);
      if (!hasFilter && seq === this.filesRefreshSeq) {
        this.patch({
          files,
          brainTopics: brainTopicsFromFiles(files),
          failedReads: this.state.failedReads.filter((list) => list !== "files"),
        });
      }
      return files;
    } catch (error) {
      if (error instanceof StaleContextError || !pinned.isCurrent(workspaceId)) return [];
      const name = error instanceof Error ? error.name : "";
      if (name === "CloudAuthExpiredError" || name === "ShellAuthError") {
        this.handleError(error, pinned, workspaceId);
        return [];
      }
      throw error;
    }
  }

  /**
   * Uploads one local file into Workspace base (default) or a specific channel using the standard
   * 3-step file artifact protocol: `file_version_create` -> same-origin storage PUT -> SHA-256 ->
   * `file_version_commit`. Re-checks pinned account/workspace context before and after every boundary.
   */
  async uploadWorkspaceFile(
    file: File,
    options: {
      readonly fileId?: string | null;
      readonly channelId?: string | null;
      readonly channel?: string | null;
      readonly ifVersion?: number | null;
      readonly onProgress?: (status: string) => void;
    } = {},
  ): Promise<WorkspaceFileUploadResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { status: "cancelled" };
    const validated = validateWorkspaceUploadFile(file);
    if (!validated.ok) return { status: "refused", message: validated.message };
    const requestedChannelId = options.channelId ?? null;
    const requestedChannelSlug = options.channel ?? null;
    const matchedChannel = requestedChannelId
      ? (this.state.channels.find((c) => c.channelId.toLowerCase() === requestedChannelId.toLowerCase()) ?? null)
      : requestedChannelSlug
        ? (this.state.channels.find((c) => c.slug.toLowerCase() === requestedChannelSlug.trim().toLowerCase()) ?? null)
        : null;
    if (matchedChannel?.archivedAt !== null && matchedChannel !== null) {
      return { status: "refused", message: CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE };
    }
    const effectiveChannelId = matchedChannel?.isGeneral ? null : requestedChannelId;
    const effectiveChannelSlug = matchedChannel?.isGeneral ? null : requestedChannelSlug;
    const pinned = this.requirePinned(workspaceId);

    try {
      options.onProgress?.(`Preparing ${validated.name}…`);
      const fileId =
        options.fileId && isWorkspaceFileUuid(options.fileId)
          ? options.fileId.toLowerCase()
          : this.generateId();
      const versionId = this.generateId();
      const created = await this.connection.command<Record<string, unknown>>(pinned, {
        commandId: this.generateId(),
        workspaceId,
        command: fileVersionCreateCommand({
          fileId,
          versionId,
          name: validated.name,
          declaredSizeBytes: validated.sizeBytes,
          contentType: validated.contentType,
          ...(options.ifVersion !== undefined && options.ifVersion !== null ? { ifVersion: options.ifVersion } : {}),
          ...(effectiveChannelId !== null ? { channelId: effectiveChannelId } : {}),
          ...(effectiveChannelSlug !== null ? { channel: effectiveChannelSlug } : {}),
        }),
      });
      if (!pinned.isCurrent(workspaceId)) return { status: "cancelled" };

      const isEncryptedV2Upload = created.upload_mode === "encrypted_v2";
      const uploadPath = typeof created.upload_path === "string" ? created.upload_path : "";
      if (!isEncryptedV2Upload) {
        try {
          resolveSafeStorageUrl("https://storage.local", uploadPath);
        } catch {
          return { status: "refused", message: `Could not start upload for ${validated.name}.` };
        }
      }
      // Uploading a new version of an existing name reuses the existing server file_id.
      const serverFileId =
        typeof created.file_id === "string" && isWorkspaceFileUuid(created.file_id)
          ? created.file_id.toLowerCase()
          : null;
      const serverVersionId =
        typeof created.version_id === "string" && isWorkspaceFileUuid(created.version_id)
          ? created.version_id.toLowerCase()
          : versionId.toLowerCase();
      if (!serverFileId) {
        return { status: "refused", message: `Could not start upload for ${validated.name}.` };
      }

      if (!isEncryptedV2Upload) {
        options.onProgress?.(`Uploading ${validated.name}…`);
        const putRes = await this.connection.uploadStorageBytes(pinned, {
          workspaceId,
          uploadPath,
          contentType: validated.contentType,
          body: file,
        });
        if (!pinned.isCurrent(workspaceId)) return { status: "cancelled" };
        if (!putRes.ok) {
          return {
            status: "refused",
            message:
              putRes.status === 413
                ? `${validated.name} is larger than the ${CHAT_ATTACHMENT_MAX_BYTES / 1024 / 1024} MB file limit.`
                : "File upload failed.",
          };
        }
      }

      const buffer = await file.arrayBuffer();
      if (!pinned.isCurrent(workspaceId)) return { status: "cancelled" };
      const digest = await globalThis.crypto.subtle.digest("SHA-256", buffer);
      if (!pinned.isCurrent(workspaceId)) return { status: "cancelled" };
      const sha256 = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
      const plaintextBytesB64 = isEncryptedV2Upload
        ? encodeRuntimeBytesBase64(new Uint8Array(buffer))
        : undefined;

      options.onProgress?.(`Finishing ${validated.name}…`);
      const committed = await this.connection.command<Record<string, unknown>>(pinned, {
        commandId: this.generateId(),
        workspaceId,
        command: fileVersionCommitCommand({
          fileId: serverFileId,
          versionId: serverVersionId,
          sha256,
          ...(plaintextBytesB64 !== undefined ? { plaintextBytesB64 } : {}),
        }),
      });
      if (!pinned.isCurrent(workspaceId)) return { status: "cancelled" };

      const versionN = asNumber(committed.version_n, asNumber(created.version_n, 1));
      // Refresh authoritative server rows; a transient read blip never turns a committed upload into a failure.
      await this.refreshFiles().catch(() => {});
      return { status: "uploaded", fileId: serverFileId, versionN, name: validated.name };
    } catch (error) {
      if (error instanceof StaleContextError || !pinned.isCurrent(workspaceId)) {
        return { status: "cancelled" };
      }
      const name = error instanceof Error ? error.name : "";
      if (name === "CloudAuthExpiredError" || name === "ShellAuthError") {
        this.handleError(error, pinned, workspaceId);
        return { status: "cancelled" };
      }
      return { status: "refused", message: fileActionErrorMessage(error, "upload") };
    }
  }

  /**
   * Tombstones one workspace or channel file (`file_tombstone`).
   * It stays restorable for 30 days on the server.
   */
  async tombstoneWorkspaceFile(fileId: string): Promise<WorkspaceFileRemoveResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { status: "cancelled" };
    if (!isWorkspaceFileUuid(fileId)) {
      return { status: "refused", message: "Could not remove that file." };
    }
    const pinned = this.requirePinned(workspaceId);
    const normalizedId = fileId.toLowerCase();
    const pruneFile = () => {
      this.filesRefreshSeq += 1;
      const nextFiles = this.state.files.filter((file) => file.fileId.toLowerCase() !== normalizedId);
      this.patch({
        files: nextFiles,
        brainTopics: brainTopicsFromFiles(nextFiles),
        ...(this.state.activeBrainPage?.fileId?.toLowerCase() === normalizedId ? { activeBrainPage: null } : {}),
      });
    };
    try {
      const res = await this.connection.command<Record<string, unknown>>(pinned, {
        commandId: this.generateId(),
        workspaceId,
        command: fileTombstoneCommand(normalizedId),
      });
      if (!pinned.isCurrent(workspaceId)) return { status: "cancelled" };
      pruneFile();
      return {
        status: "removed",
        fileId: normalizedId,
        restorableUntil: asNullableString(res.restorable_until),
      };
    } catch (error) {
      if (error instanceof StaleContextError || !pinned.isCurrent(workspaceId)) {
        return { status: "cancelled" };
      }
      const name = error instanceof Error ? error.name : "";
      if (name === "CloudAuthExpiredError" || name === "ShellAuthError") {
        this.handleError(error, pinned, workspaceId);
        return { status: "cancelled" };
      }
      const code = typeof (error as { code?: unknown })?.code === "string" ? (error as { code: string }).code : "";
      if (code === "file_tombstoned") {
        pruneFile();
        return { status: "removed", fileId: normalizedId, restorableUntil: null };
      }
      if (code === "file_not_found") {
        pruneFile();
      }
      return { status: "refused", message: fileActionErrorMessage(error, "remove") };
    }
  }

  // --- Human Invitations ---

  /** Every invitation is for a member; the server takes no role. */
  async inviteMember(email: string): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || !email.trim()) return;
    const pinned = this.requirePinned(workspaceId);
    await this.connection.command(pinned, {
      commandId: this.generateId(),
      workspaceId,
      // The server takes an email and a lifetime; the role is not a key, and every invite is for a member.
      command: { kind: "invite_member", email: email.trim(), ttl_ms: INVITE_TTL_MS },
    });
  }

  destroy(): void {
    if (this.activeAbort) {
      this.activeAbort.abort();
      this.activeAbort = null;
    }
    this.unsubAccounts();
    this.unsubConnection();
    this.listeners.clear();
  }
}

class EncryptedV2DownloadBlobFallback extends Error {
  constructor(
    readonly blob: Blob,
    readonly contentWarning: string,
  ) {
    super("v2 encrypted file download returned decrypted blob");
  }
}

const RUNTIME_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function encodeRuntimeBytesBase64(bytes: Uint8Array): string {
  const chunkSize = 0x8000;
  let bin = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    bin += String.fromCharCode(...slice);
  }
  return btoa(bin);
}

function decodeRuntimeBase64Bounded(input: unknown, maxBytes: number): Uint8Array<ArrayBuffer> {
  if (typeof input !== "string") {
    throw new Error("Encrypted v2 download response is missing content_b64.");
  }
  const maxEncodedLen = Math.ceil(maxBytes / 3) * 4;
  if (
    input.length > maxEncodedLen ||
    input.length % 4 !== 0 ||
    !RUNTIME_BASE64_RE.test(input)
  ) {
    throw new Error("Encrypted v2 download response carried malformed content_b64.");
  }
  const bin = atob(input);
  if (bin.length > maxBytes) {
    throw new Error("Encrypted v2 download exceeded the maximum file size.");
  }
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}
