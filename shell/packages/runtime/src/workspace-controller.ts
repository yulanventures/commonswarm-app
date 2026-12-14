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
  type KeyValueStoragePort,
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
import { channelMentions, MENTION_UNAVAILABLE, ownedAgentIdsForViewer, type MentionAdmission } from "./channel-mentions.ts";
import { mentionProse } from "./mention-prose.ts";
import { bodyMayMention } from "../../../../src/protocol/mention-address.ts";
import { normalizeReactionEmoji } from "../../../../src/protocol/signal-reactions.ts";
import {
  channelSlugFrom,
  ChatSendRefusedError,
  conversationsRequest,
  historyRequest,
  inServerOrder,
  laterCursor,
  channelStarCommand,
  markReadCommand,
  markReadNowCommand,
  type MentionOutcome,
  mergeSignals,
  newerCursorOf,
  olderCursorOf,
  parseOlderCursor,
  postSignalCommand,
  signalFromRow,
  splitConversations,
  withReplyCounts,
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

/**
 * Requires an affirmative `{ status: "accepted", ok: true }` receipt from the command Edge
 * function before treating a cloud agent mutation as committed. Empty, malformed, or ambiguous
 * HTTP 2xx payloads throw TypeError so rename refuses to touch local/engine state and removal
 * routes through the unknown-outcome roster settlement path.
 */
function assertAcceptedCommandReceipt(body: unknown, label: string): void {
  const record =
    body !== null && typeof body === "object" && !Array.isArray(body)
      ? (body as Record<string, unknown>)
      : null;
  if (!record || record.status !== "accepted" || record.ok !== true) {
    throw new TypeError(`The ${label} answer was not one this app can read.`);
  }
}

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
  readonly storage?: KeyValueStoragePort;
  readonly generateId?: () => string;
  readonly now?: () => number;
}

const MAX_CACHED_WORKSPACES = 8;
const MAX_CACHED_FEEDS_PER_WORKSPACE = 24;
const MAX_CACHED_BRAIN_PAGES = 30;
const MAX_CACHED_TODO_DETAILS = 40;
const MAX_CACHED_ATTACHMENT_BLOBS = 16;
const MAX_CACHED_ATTACHMENT_BLOB_BYTES = 24 * 1024 * 1024;
const PERSISTED_SWR_PREFIX = "cs:swr:v1:";
const PERSISTED_SWR_GLOBAL_INDEX_KEY = `${PERSISTED_SWR_PREFIX}index`;
const PERSISTED_SWR_SCHEMA_VERSION = 3;
const MAX_PERSISTED_SWR_ITEMS = 500;
const FEED_REVALIDATE_MIN_AGE_MS = 2_000;

interface PersistedChannelMetadata {
  readonly channelId: string;
  readonly conversationId: string;
  readonly name: string;
  readonly slug: string;
  readonly isGeneral: boolean;
  readonly isPrivate: boolean;
  readonly unreadCount: number;
  readonly starred: boolean;
  readonly readThroughAt: string | null;
  readonly readThroughId: string | null;
  readonly archivedAt: string | null;
  readonly leadMode: "workspace" | "agent" | "none";
  readonly leadAgentPrincipalId: string | null;
  readonly createdByKind: "user" | "agent" | null;
  readonly createdByPrincipal: string | null;
}

interface PersistedConversationMetadata {
  readonly conversationId: string;
  readonly kind: "dm" | "group_dm";
  readonly peerAgentId: string | null;
  readonly peerUserId: string | null;
  readonly soleActiveAgentId: string | null;
  readonly unreadCount: number;
  readonly readThroughAt: string | null;
  readonly readThroughId: string | null;
  readonly lastActivityAt: string | null;
}

interface PersistedMemberMetadata {
  readonly userId: string;
  readonly role: "owner" | "admin" | "member";
  readonly revokedAt: string | null;
}

interface PersistedAgentSeatMetadata {
  readonly principalId: string;
  readonly name: string;
  readonly ownerUserId: string;
  readonly turnOnly: boolean;
  readonly transport: "local" | "hosted_mcp";
  readonly model: string | null;
}

/**
 * Strict closed metadata-only schema written to durable browser storage (`cs:swr:v1:*`).
 * Contains workspace/channel/conversation/member/roster structural metadata and badge counts ONLY:
 * zero free-text message bodies, Brain topics/memories, waiting item content, todos, file URLs,
 * emails, or live overview payloads are ever persisted to disk.
 */
interface PersistedWorkspaceSwrMetadata {
  readonly schemaVersion: typeof PERSISTED_SWR_SCHEMA_VERSION;
  readonly loginId: string;
  readonly userId: string;
  readonly workspaceId: string;
  readonly savedAtMs: number;
  readonly channels: readonly PersistedChannelMetadata[];
  readonly conversations: readonly PersistedConversationMetadata[];
  readonly members: readonly PersistedMemberMetadata[];
  readonly roster: readonly PersistedAgentSeatMetadata[];
  readonly agentNames: readonly (readonly [string, string])[];
  readonly activeFeed: ActiveFeedTarget | null;
  readonly waitingAsksTotal: number;
  readonly waitingTodosTotal: number;
}

const PERSISTED_SWR_ROOT_KEYS = new Set<string>([
  "schemaVersion",
  "loginId",
  "userId",
  "workspaceId",
  "savedAtMs",
  "channels",
  "conversations",
  "members",
  "roster",
  "agentNames",
  "activeFeed",
  "waitingAsksTotal",
  "waitingTodosTotal",
]);

const PERSISTED_CHANNEL_KEYS = new Set<string>([
  "channelId",
  "conversationId",
  "name",
  "slug",
  "isGeneral",
  "isPrivate",
  "unreadCount",
  "starred",
  "readThroughAt",
  "readThroughId",
  "archivedAt",
  "leadMode",
  "leadAgentPrincipalId",
  "createdByKind",
  "createdByPrincipal",
]);

const PERSISTED_CONVERSATION_KEYS = new Set<string>([
  "conversationId",
  "kind",
  "peerAgentId",
  "peerUserId",
  "soleActiveAgentId",
  "unreadCount",
  "readThroughAt",
  "readThroughId",
  "lastActivityAt",
]);

const PERSISTED_MEMBER_KEYS = new Set<string>(["userId", "role", "revokedAt"]);

const PERSISTED_AGENT_SEAT_KEYS = new Set<string>([
  "principalId",
  "name",
  "ownerUserId",
  "turnOnly",
  "transport",
  "model",
]);

const PERSISTED_ACTIVE_CHANNEL_KEYS = new Set<string>(["kind", "channelId"]);
const PERSISTED_ACTIVE_CONVERSATION_KEYS = new Set<string>(["kind", "conversationId"]);

function isPlainObjectWithExactKeys(
  value: unknown,
  allowedKeys: ReadonlySet<string>,
): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return false;
  const keys = Object.keys(value);
  if (keys.length !== allowedKeys.size) return false;
  for (const key of keys) {
    if (!allowedKeys.has(key)) return false;
  }
  return true;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isNullableStringValue(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isNonNegativeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function parsePersistedChannelMetadata(raw: unknown): ChannelRecord | null {
  if (!isPlainObjectWithExactKeys(raw, PERSISTED_CHANNEL_KEYS)) return null;
  if (
    !isNonEmptyString(raw.channelId) ||
    !isNonEmptyString(raw.conversationId) ||
    typeof raw.name !== "string" ||
    typeof raw.slug !== "string" ||
    typeof raw.isGeneral !== "boolean" ||
    typeof raw.isPrivate !== "boolean" ||
    !isNonNegativeInt(raw.unreadCount) ||
    typeof raw.starred !== "boolean" ||
    !isNullableStringValue(raw.readThroughAt) ||
    !isNullableStringValue(raw.readThroughId) ||
    !isNullableStringValue(raw.archivedAt) ||
    (raw.leadMode !== "workspace" && raw.leadMode !== "agent" && raw.leadMode !== "none") ||
    !isNullableStringValue(raw.leadAgentPrincipalId) ||
    (raw.createdByKind !== null && raw.createdByKind !== "user" && raw.createdByKind !== "agent") ||
    !isNullableStringValue(raw.createdByPrincipal)
  ) {
    return null;
  }
  return {
    channelId: raw.channelId,
    conversationId: raw.conversationId,
    name: raw.name,
    slug: raw.slug,
    isGeneral: raw.isGeneral,
    isPrivate: raw.isPrivate,
    unreadCount: raw.unreadCount,
    starred: raw.starred,
    readThroughAt: raw.readThroughAt,
    readThroughId: raw.readThroughId,
    archivedAt: raw.archivedAt,
    leadMode: raw.leadMode,
    leadAgentPrincipalId: raw.leadAgentPrincipalId,
    createdByKind: raw.createdByKind,
    createdByPrincipal: raw.createdByPrincipal,
  };
}

function parsePersistedConversationMetadata(raw: unknown): ConversationRecord | null {
  if (!isPlainObjectWithExactKeys(raw, PERSISTED_CONVERSATION_KEYS)) return null;
  if (
    !isNonEmptyString(raw.conversationId) ||
    (raw.kind !== "dm" && raw.kind !== "group_dm") ||
    !isNullableStringValue(raw.peerAgentId) ||
    !isNullableStringValue(raw.peerUserId) ||
    !isNullableStringValue(raw.soleActiveAgentId) ||
    !isNonNegativeInt(raw.unreadCount) ||
    !isNullableStringValue(raw.readThroughAt) ||
    !isNullableStringValue(raw.readThroughId) ||
    !isNullableStringValue(raw.lastActivityAt)
  ) {
    return null;
  }
  return {
    conversationId: raw.conversationId,
    kind: raw.kind,
    title: raw.kind === "group_dm" ? "Group message" : "Direct message",
    participantNames: [],
    peerAgentId: raw.peerAgentId,
    peerUserId: raw.peerUserId,
    soleActiveAgentId: raw.soleActiveAgentId,
    unreadCount: raw.unreadCount,
    readThroughAt: raw.readThroughAt,
    readThroughId: raw.readThroughId,
    lastActivityAt: raw.lastActivityAt,
  };
}

function parsePersistedMemberMetadata(raw: unknown): WorkspaceMemberRecord | null {
  if (!isPlainObjectWithExactKeys(raw, PERSISTED_MEMBER_KEYS)) return null;
  if (
    !isNonEmptyString(raw.userId) ||
    (raw.role !== "owner" && raw.role !== "admin" && raw.role !== "member") ||
    !isNullableStringValue(raw.revokedAt)
  ) {
    return null;
  }
  return {
    userId: raw.userId,
    displayName: "Member",
    email: null,
    role: raw.role,
    revokedAt: raw.revokedAt,
  };
}

function parsePersistedAgentSeatMetadata(raw: unknown): AgentSeatRecord | null {
  if (!isPlainObjectWithExactKeys(raw, PERSISTED_AGENT_SEAT_KEYS)) return null;
  if (
    !isNonEmptyString(raw.principalId) ||
    typeof raw.name !== "string" ||
    !isNonEmptyString(raw.ownerUserId) ||
    typeof raw.turnOnly !== "boolean" ||
    (raw.transport !== "local" && raw.transport !== "hosted_mcp") ||
    !isNullableStringValue(raw.model)
  ) {
    return null;
  }
  return {
    principalId: raw.principalId,
    name: raw.name,
    ownerUserId: raw.ownerUserId,
    turnOnly: raw.turnOnly,
    transport: raw.transport,
    model: raw.model,
  };
}

function parsePersistedActiveFeed(raw: unknown): ActiveFeedTarget | null | undefined {
  if (raw === null) return null;
  if (isPlainObjectWithExactKeys(raw, PERSISTED_ACTIVE_CHANNEL_KEYS)) {
    if (raw.kind === "channel" && isNonEmptyString(raw.channelId)) {
      return { kind: "channel", channelId: raw.channelId };
    }
    return undefined;
  }
  if (isPlainObjectWithExactKeys(raw, PERSISTED_ACTIVE_CONVERSATION_KEYS)) {
    if (raw.kind === "conversation" && isNonEmptyString(raw.conversationId)) {
      return { kind: "conversation", conversationId: raw.conversationId };
    }
    return undefined;
  }
  return undefined;
}

function parsePersistedWorkspaceSwrMetadata(
  raw: unknown,
  expectedLoginId: string,
  expectedUserId: string,
  expectedWorkspaceId: string,
): CachedWorkspaceSnapshot | null {
  if (!isPlainObjectWithExactKeys(raw, PERSISTED_SWR_ROOT_KEYS)) return null;
  if (
    raw.schemaVersion !== PERSISTED_SWR_SCHEMA_VERSION ||
    raw.loginId !== expectedLoginId ||
    raw.userId !== expectedUserId ||
    !isNonEmptyString(raw.workspaceId) ||
    raw.workspaceId.toLowerCase() !== expectedWorkspaceId.toLowerCase() ||
    !isNonNegativeInt(raw.savedAtMs) ||
    !isNonNegativeInt(raw.waitingAsksTotal) ||
    !isNonNegativeInt(raw.waitingTodosTotal) ||
    !Array.isArray(raw.channels) ||
    raw.channels.length > MAX_PERSISTED_SWR_ITEMS ||
    !Array.isArray(raw.conversations) ||
    raw.conversations.length > MAX_PERSISTED_SWR_ITEMS ||
    !Array.isArray(raw.members) ||
    raw.members.length > MAX_PERSISTED_SWR_ITEMS ||
    !Array.isArray(raw.roster) ||
    raw.roster.length > MAX_PERSISTED_SWR_ITEMS ||
    !Array.isArray(raw.agentNames) ||
    raw.agentNames.length > MAX_PERSISTED_SWR_ITEMS
  ) {
    return null;
  }
  const activeFeed = parsePersistedActiveFeed(raw.activeFeed);
  if (activeFeed === undefined) return null;

  const channels: ChannelRecord[] = [];
  for (const item of raw.channels) {
    const parsed = parsePersistedChannelMetadata(item);
    if (!parsed) return null;
    channels.push(parsed);
  }
  const conversations: ConversationRecord[] = [];
  for (const item of raw.conversations) {
    const parsed = parsePersistedConversationMetadata(item);
    if (!parsed) return null;
    conversations.push(parsed);
  }
  const members: WorkspaceMemberRecord[] = [];
  for (const item of raw.members) {
    const parsed = parsePersistedMemberMetadata(item);
    if (!parsed) return null;
    members.push(parsed);
  }
  const roster: AgentSeatRecord[] = [];
  for (const item of raw.roster) {
    const parsed = parsePersistedAgentSeatMetadata(item);
    if (!parsed) return null;
    roster.push(parsed);
  }
  const agentNames: [string, string][] = [];
  for (const entry of raw.agentNames) {
    if (
      !Array.isArray(entry) ||
      entry.length !== 2 ||
      !isNonEmptyString(entry[0]) ||
      typeof entry[1] !== "string"
    ) {
      return null;
    }
    agentNames.push([entry[0], entry[1]]);
  }

  return {
    loginId: raw.loginId,
    userId: raw.userId,
    workspaceId: raw.workspaceId,
    savedAtMs: raw.savedAtMs,
    channels,
    conversations,
    members,
    roster,
    agentNames,
    // Full content surfaces remain strictly in memory and are re-fetched authoritatively on cold start.
    files: [],
    brainTopics: [],
    brainMemories: [],
    brainMemoriesLoaded: false,
    todos: [],
    todosRefusal: null,
    overview: null,
    waitingAsks: [],
    waitingAsksTotal: raw.waitingAsksTotal,
    waitingAsksTruncated: false,
    waitingAsksLoaded: false,
    waitingAskChoices: {},
    waitingTodos: [],
    waitingTodosTotal: raw.waitingTodosTotal,
    waitingTodosTruncated: false,
    waitingTodosLoaded: false,
    activeFeed,
    activeSignals: [],
    activeSignalsNextCursor: null,
    activeNewerCursor: null,
  };
}

interface CachedFeedSnapshot {
  readonly place: PostPlace;
  readonly signals: readonly SignalRecord[];
  readonly signalsNextCursor: string | null;
  readonly newerCursor: HistoryCursor | null;
  readonly fetchedAtMs: number;
  needsRevalidate: boolean;
}

interface CachedWorkspaceSnapshot {
  readonly loginId: string;
  readonly userId: string;
  readonly workspaceId: string;
  readonly savedAtMs: number;
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly members: readonly WorkspaceMemberRecord[];
  readonly roster: readonly AgentSeatRecord[];
  readonly agentNames: readonly (readonly [string, string])[];
  readonly files: readonly WorkspaceFileRecord[];
  readonly brainTopics: readonly BrainTopicSummary[];
  readonly brainMemories: readonly BrainMemoryRecord[];
  readonly brainMemoriesLoaded: boolean;
  readonly todos: readonly TodoItem[];
  readonly todosRefusal: string | null;
  readonly overview: WorkspaceOverview | null;
  readonly waitingAsks: readonly DecisionAsk[];
  readonly waitingAsksTotal: number;
  readonly waitingAsksTruncated: boolean;
  readonly waitingAsksLoaded: boolean;
  readonly waitingAskChoices: Readonly<Record<string, AskChoiceState>>;
  readonly waitingTodos: readonly WaitingTodoEntry[];
  readonly waitingTodosTotal: number;
  readonly waitingTodosTruncated: boolean;
  readonly waitingTodosLoaded: boolean;
  readonly activeFeed: ActiveFeedTarget | null;
  readonly activeSignals: readonly SignalRecord[];
  readonly activeSignalsNextCursor: string | null;
  readonly activeNewerCursor: HistoryCursor | null;
}

interface CachedTodoDetailEntry {
  readonly version: number;
  readonly detail: TodoItem;
  readonly comments: readonly TodoCommentRecord[];
}

interface CachedAttachmentBlobEntry {
  readonly blob: Blob;
  readonly contentWarning: string;
  readonly bytes: number;
  objectUrl?: string;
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

function creationRefusal(error: unknown): string | null {
  const { status, code, detail } = asRecord(error);
  if (status === 403) {
    if (code === "email_not_verified") return "Verify your email before creating a workspace.";
    if (code === "email_domain_not_accepted") return "This email domain cannot create workspaces.";
    if (code === "workspace_limit_reached") return "You reached the workspace limit.";
    return asNullableString(detail) ?? "Workspace creation is not enabled here.";
  }
  if (status === 503 && code === "signup_paused") return "Workspace creation is paused. Try again later.";
  if (status === 426) return "Update CommonSwarm to create a workspace.";
  if (status === 429) return "Too many attempts. Try again later.";
  if (status === 400 || status === 409) return asNullableString(detail) ?? "The server refused to create this workspace.";
  return null;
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
  private readonly storage: KeyValueStoragePort | null;
  private readonly generateId: () => string;
  private readonly now: () => number;
  private readonly listeners = new Set<() => void>();
  private readonly unsubAccounts: () => void;
  private readonly unsubConnection: () => void;
  private readonly previewUrlCache = new ChatImagePreviewCache();
  /** Strictly account-and-workspace-scoped warm snapshots; cleared on account switch, sign-out, or auth expiry. */
  private readonly workspaceSnapshots = new Map<string, CachedWorkspaceSnapshot>();
  /** Workspace-and-account-scoped LRU caches; cleared synchronously on workspace/account switch, sign-out, or auth expiry. */
  private readonly feedCache = new Map<string, CachedFeedSnapshot>();
  private readonly brainPageCache = new Map<string, BrainPageDetail>();
  private readonly todoDetailCache = new Map<string, CachedTodoDetailEntry>();
  private readonly attachmentBlobCache = new Map<string, CachedAttachmentBlobEntry>();
  private attachmentBlobCacheBytes = 0;
  private readonly touchedSwrKeys = new Set<string>();
  private readonly memberNames = new Map<string, string>();
  private filesLoadedAtMs = 0;
  private brainMemoriesLoadedAtMs = 0;
  private waitingLoadedAtMs = 0;
  private overviewLoadedAtMs = 0;
  private workspaceBootstrapUnsupported = false;

  private knownLoginIds: Set<string>;
  private lastSeenLoginId: string | null;
  private lastSeenWorkspaceId: string | null;
  private activeAbort: AbortController | null = null;
  private accountOverviewAbort: AbortController | null = null;
  private pendingCreation: { commandId: string; workspaceId: string; name: string; sending: boolean } | null = null;
  private state: WorkspaceControllerState;

  constructor(options: WorkspaceControllerOptions) {
    this.accounts = options.accounts;
    this.connection = options.connection;
    this.storage = options.storage ?? null;
    this.generateId = options.generateId ?? (() => globalThis.crypto.randomUUID());
    this.now = options.now ?? (() => Date.now());

    const activeAccount = this.accounts.getActiveAccount();
    this.knownLoginIds = new Set(this.accounts.getAccounts().map((account) => account.loginId));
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
      if (ev.status === "auth_expired") {
        this.wasRealtimeDisconnected = false;
        this.clearAllAccountCaches(this.lastSeenLoginId);
      } else if (ev.status === "reconnecting" || ev.status === "error") {
        this.wasRealtimeDisconnected = true;
      }
      const shouldCatchup = ev.status === "connected" && this.wasRealtimeDisconnected;
      if (ev.status === "connected") {
        this.wasRealtimeDisconnected = false;
      }
      this.patch({
        connectionStatus: ev.status,
        ...(ev.status === "auth_expired" ? { authRecoveryRequired: true } : {}),
        ...(ev.status === "connected" ? { authRecoveryRequired: false } : {}),
      });
      if (shouldCatchup) {
        const activeWs = this.state.activeWorkspaceId;
        if (activeWs) {
          const pinned = this.accounts.pinContext();
          if (pinned && pinned.isCurrent(activeWs)) {
            this.triggerRealtimeCatchup(pinned, activeWs);
          }
        }
      }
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
    const previous = this.state.activeFeed;
    const next = partial.activeFeed;
    if (previous?.kind === "channel" && next !== undefined &&
        (next?.kind !== "channel" || next.channelId !== previous.channelId)) {
      // Drop the full roster and fence late responses on both cached and cold navigation.
      // The conversation summary is sufficient for the sidebar.
      const id = previous.channelId.toLowerCase();
      this.channelAccessReads.delete(id);
      const channelMembersByChannel = { ...this.state.channelMembersByChannel };
      const channelMembersLoaded = { ...this.state.channelMembersLoaded };
      delete channelMembersByChannel[id];
      delete channelMembersLoaded[id];
      partial = { channelMembersByChannel, channelMembersLoaded, ...partial };
    }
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

  private revokeBlobObjectUrl(url?: string | null): void {
    if (!url || !url.startsWith("blob:")) return;
    if (typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") {
      try {
        URL.revokeObjectURL(url);
      } catch {
        // Best-effort revocation.
      }
    }
  }

  private clearAttachmentBlobCache(): void {
    for (const entry of this.attachmentBlobCache.values()) {
      this.revokeBlobObjectUrl(entry.objectUrl);
    }
    this.attachmentBlobCache.clear();
    this.attachmentBlobCacheBytes = 0;
  }

  private clearWorkspaceLocalCaches(): void {
    this.feedCache.clear();
    this.brainPageCache.clear();
    this.todoDetailCache.clear();
    this.clearAttachmentBlobCache();
    this.previewUrlCache.clear();
    this.memberNames.clear();
    this.filesLoadedAtMs = 0;
    this.brainMemoriesLoadedAtMs = 0;
    this.waitingLoadedAtMs = 0;
    this.overviewLoadedAtMs = 0;
  }

  private enumeratePersistedSwrKeys(): string[] {
    if (!this.storage) return [];
    const found = new Set<string>(this.touchedSwrKeys);
    const readIndex = (indexKey: string) => {
      try {
        const raw = this.storage!.getItem(indexKey);
        if (!raw) return;
        const parsed = JSON.parse(raw) as unknown;
        if (Array.isArray(parsed)) {
          for (const entry of parsed) {
            if (typeof entry === "string" && entry.startsWith(PERSISTED_SWR_PREFIX)) {
              found.add(entry);
            }
          }
        }
      } catch {
        // Ignore corrupted index; best-effort sweep continues below.
      }
    };
    readIndex(PERSISTED_SWR_GLOBAL_INDEX_KEY);
    const maybeStorage = this.storage as KeyValueStoragePort & {
      readonly length?: number;
      key?: (index: number) => string | null;
      keys?: () => Iterable<string>;
    };
    try {
      if (typeof maybeStorage.keys === "function") {
        for (const k of maybeStorage.keys()) {
          if (typeof k === "string" && k.startsWith(PERSISTED_SWR_PREFIX)) found.add(k);
        }
      } else if (typeof maybeStorage.length === "number" && typeof maybeStorage.key === "function") {
        for (let i = 0; i < maybeStorage.length; i += 1) {
          const k = maybeStorage.key(i);
          if (typeof k === "string" && k.startsWith(PERSISTED_SWR_PREFIX)) found.add(k);
        }
      }
    } catch {
      // Storage enumeration is best-effort.
    }
    return [...found];
  }

  private purgeAllPersistedSwr(extraLoginIds: readonly (string | null | undefined)[] = []): void {
    if (!this.storage) {
      this.touchedSwrKeys.clear();
      return;
    }
    const keysToRemove = new Set<string>(this.enumeratePersistedSwrKeys());
    const loginIds = new Set<string>([
      ...this.knownLoginIds,
      ...this.accounts.getAccounts().map((account) => account.loginId),
    ]);
    if (this.lastSeenLoginId) loginIds.add(this.lastSeenLoginId);
    for (const id of extraLoginIds) {
      if (id) loginIds.add(id);
    }
    for (const loginId of loginIds) {
      const loginIndexKey = `${PERSISTED_SWR_PREFIX}index:${loginId}`;
      keysToRemove.add(loginIndexKey);
      try {
        const raw = this.storage.getItem(loginIndexKey);
        if (raw) {
          const parsed = JSON.parse(raw) as unknown;
          if (Array.isArray(parsed)) {
            for (const entry of parsed) {
              if (typeof entry === "string" && entry.startsWith(PERSISTED_SWR_PREFIX)) {
                keysToRemove.add(entry);
              }
            }
          }
        }
      } catch {
        // Best-effort cleanup of corrupted per-login index.
      }
    }
    keysToRemove.add(PERSISTED_SWR_GLOBAL_INDEX_KEY);
    for (const key of keysToRemove) {
      try {
        this.storage.removeItem(key);
      } catch {
        // Best-effort cleanup.
      }
    }
    this.touchedSwrKeys.clear();
  }

  private clearAllAccountCaches(previousLoginId?: string | null): void {
    this.clearWorkspaceLocalCaches();
    this.workspaceSnapshots.clear();
    this.purgeAllPersistedSwr([previousLoginId]);
    this.connection.invalidateReadCache(true);
  }

  private scopeCachePrefix(pinned: PinnedAccountContext, workspaceId: string): string {
    return `${pinned.loginId}::${pinned.userId}::${workspaceId.toLowerCase()}::`;
  }

  private feedCacheKey(pinned: PinnedAccountContext, workspaceId: string, conversationId: string): string {
    return `${this.scopeCachePrefix(pinned, workspaceId)}${conversationId.toLowerCase()}`;
  }

  private brainPageCacheKey(pinned: PinnedAccountContext, workspaceId: string, fileId: string, version: number): string {
    return `${this.scopeCachePrefix(pinned, workspaceId)}${fileId.toLowerCase()}:${version}`;
  }

  private todoDetailCacheKey(pinned: PinnedAccountContext, workspaceId: string, todoId: string, version: number): string {
    return `${this.scopeCachePrefix(pinned, workspaceId)}${todoId.toLowerCase()}:${version}`;
  }

  private attachmentBlobCacheKey(pinned: PinnedAccountContext, workspaceId: string, fileId: string, versionN: number): string {
    return `${this.scopeCachePrefix(pinned, workspaceId)}${fileId.toLowerCase()}:${versionN}`;
  }

  private workspaceSnapshotKey(loginId: string, userId: string, workspaceId: string): string {
    return `${loginId}::${userId}::${workspaceId.toLowerCase()}`;
  }

  private persistedSwrKey(loginId: string, userId: string, workspaceId: string): string {
    return `${PERSISTED_SWR_PREFIX}${loginId}:${userId}:${workspaceId.toLowerCase()}`;
  }

  private hasDurableAccountOwnership(loginId: string, userId: string): boolean {
    return this.accounts
      .getAccounts()
      .some((account) => account.loginId === loginId && account.userId === userId);
  }

  private projectSnapshotForPersistence(snapshot: CachedWorkspaceSnapshot): PersistedWorkspaceSwrMetadata {
    const channels: PersistedChannelMetadata[] = snapshot.channels.slice(0, MAX_PERSISTED_SWR_ITEMS).map((ch) => ({
      channelId: ch.channelId,
      conversationId: ch.conversationId,
      name: ch.name,
      slug: ch.slug,
      isGeneral: Boolean(ch.isGeneral),
      isPrivate: Boolean(ch.isPrivate),
      unreadCount: Number.isInteger(ch.unreadCount) && ch.unreadCount >= 0 ? ch.unreadCount : 0,
      starred: Boolean(ch.starred),
      readThroughAt: typeof ch.readThroughAt === "string" ? ch.readThroughAt : null,
      readThroughId: typeof ch.readThroughId === "string" ? ch.readThroughId : null,
      archivedAt: typeof ch.archivedAt === "string" ? ch.archivedAt : null,
      leadMode: ch.leadMode === "agent" || ch.leadMode === "none" ? ch.leadMode : "workspace",
      leadAgentPrincipalId: typeof ch.leadAgentPrincipalId === "string" ? ch.leadAgentPrincipalId : null,
      createdByKind: ch.createdByKind === "user" || ch.createdByKind === "agent" ? ch.createdByKind : null,
      createdByPrincipal: typeof ch.createdByPrincipal === "string" ? ch.createdByPrincipal : null,
    }));
    const conversations: PersistedConversationMetadata[] = snapshot.conversations
      .slice(0, MAX_PERSISTED_SWR_ITEMS)
      .map((conv) => ({
        conversationId: conv.conversationId,
        kind: conv.kind === "group_dm" ? "group_dm" : "dm",
        peerAgentId: typeof conv.peerAgentId === "string" ? conv.peerAgentId : null,
        peerUserId: typeof conv.peerUserId === "string" ? conv.peerUserId : null,
        soleActiveAgentId: typeof conv.soleActiveAgentId === "string" ? conv.soleActiveAgentId : null,
        unreadCount: Number.isInteger(conv.unreadCount) && conv.unreadCount >= 0 ? conv.unreadCount : 0,
        readThroughAt: typeof conv.readThroughAt === "string" ? conv.readThroughAt : null,
        readThroughId: typeof conv.readThroughId === "string" ? conv.readThroughId : null,
        lastActivityAt: typeof conv.lastActivityAt === "string" ? conv.lastActivityAt : null,
      }));
    const members: PersistedMemberMetadata[] = snapshot.members.slice(0, MAX_PERSISTED_SWR_ITEMS).map((member) => ({
      userId: member.userId,
      role: member.role === "owner" || member.role === "admin" ? member.role : "member",
      revokedAt: typeof member.revokedAt === "string" ? member.revokedAt : null,
    }));
    const roster: PersistedAgentSeatMetadata[] = snapshot.roster.slice(0, MAX_PERSISTED_SWR_ITEMS).map((seat) => ({
      principalId: seat.principalId,
      name: seat.name,
      ownerUserId: seat.ownerUserId,
      turnOnly: Boolean(seat.turnOnly),
      transport: seat.transport === "hosted_mcp" ? "hosted_mcp" : "local",
      model: typeof seat.model === "string" ? seat.model : null,
    }));
    const agentNames: readonly (readonly [string, string])[] = snapshot.agentNames
      .filter((entry) => isNonEmptyString(entry[0]) && typeof entry[1] === "string")
      .slice(0, MAX_PERSISTED_SWR_ITEMS)
      .map(([id, name]) => [id, name] as const);
    const activeFeed: ActiveFeedTarget | null =
      snapshot.activeFeed?.kind === "channel" && isNonEmptyString(snapshot.activeFeed.channelId)
        ? { kind: "channel", channelId: snapshot.activeFeed.channelId }
        : snapshot.activeFeed?.kind === "conversation" && isNonEmptyString(snapshot.activeFeed.conversationId)
          ? { kind: "conversation", conversationId: snapshot.activeFeed.conversationId }
          : null;
    return {
      schemaVersion: PERSISTED_SWR_SCHEMA_VERSION,
      loginId: snapshot.loginId,
      userId: snapshot.userId,
      workspaceId: snapshot.workspaceId,
      savedAtMs: Math.max(0, Math.floor(snapshot.savedAtMs)),
      channels,
      conversations,
      members,
      roster,
      agentNames,
      activeFeed,
      waitingAsksTotal:
        Number.isInteger(snapshot.waitingAsksTotal) && snapshot.waitingAsksTotal >= 0 ? snapshot.waitingAsksTotal : 0,
      waitingTodosTotal:
        Number.isInteger(snapshot.waitingTodosTotal) && snapshot.waitingTodosTotal >= 0 ? snapshot.waitingTodosTotal : 0,
    };
  }

  private saveCurrentWorkspaceSnapshot(pinned: PinnedAccountContext, workspaceId: string): void {
    if (
      !pinned.isCurrent(workspaceId) ||
      !this.hasDurableAccountOwnership(pinned.loginId, pinned.userId) ||
      !this.state.listsLoaded ||
      this.state.authRecoveryRequired
    ) {
      return;
    }
    const key = this.workspaceSnapshotKey(pinned.loginId, pinned.userId, workspaceId);
    const snapshot: CachedWorkspaceSnapshot = {
      loginId: pinned.loginId,
      userId: pinned.userId,
      workspaceId,
      savedAtMs: this.now(),
      channels: this.state.channels,
      conversations: this.state.conversations,
      members: this.state.members,
      roster: this.state.roster,
      agentNames: [...this.agentNames.entries()],
      files: this.state.files,
      brainTopics: this.state.brainTopics,
      brainMemories: this.state.brainMemories,
      brainMemoriesLoaded: this.state.brainMemoriesLoaded,
      todos: this.state.todos,
      todosRefusal: this.state.todosRefusal,
      overview: this.state.overview,
      waitingAsks: this.state.waitingAsks,
      waitingAsksTotal: this.state.waitingAsksTotal,
      waitingAsksTruncated: this.state.waitingAsksTruncated,
      waitingAsksLoaded: this.state.waitingAsksLoaded,
      waitingAskChoices: this.state.waitingAskChoices,
      waitingTodos: this.state.waitingTodos,
      waitingTodosTotal: this.state.waitingTodosTotal,
      waitingTodosTruncated: this.state.waitingTodosTruncated,
      waitingTodosLoaded: this.state.waitingTodosLoaded,
      activeFeed: this.state.activeFeed,
      activeSignals: this.state.signals,
      activeSignalsNextCursor: this.state.signalsNextCursor,
      activeNewerCursor: this.newerCursor,
    };
    this.workspaceSnapshots.delete(key);
    this.workspaceSnapshots.set(key, snapshot);
    while (this.workspaceSnapshots.size > MAX_CACHED_WORKSPACES) {
      const oldest = this.workspaceSnapshots.keys().next().value;
      if (oldest === undefined) break;
      this.workspaceSnapshots.delete(oldest);
    }

    if (
      this.storage &&
      (this.state.channels.length > 0 ||
        this.state.conversations.length > 0 ||
        this.state.members.length > 0 ||
        this.state.roster.length > 0)
    ) {
      try {
        const persistKey = this.persistedSwrKey(pinned.loginId, pinned.userId, workspaceId);
        const metadataOnly = this.projectSnapshotForPersistence(snapshot);
        this.storage.setItem(persistKey, JSON.stringify(metadataOnly));
        this.touchedSwrKeys.add(persistKey);
        const updateIndex = (indexKey: string, limit: number) => {
          const existingRaw = this.storage!.getItem(indexKey);
          const existing = existingRaw ? (JSON.parse(existingRaw) as unknown) : [];
          const keys = Array.isArray(existing)
            ? existing.filter((k): k is string => typeof k === "string" && k.startsWith(PERSISTED_SWR_PREFIX))
            : [];
          const nextKeys = [...keys.filter((k) => k !== persistKey), persistKey];
          while (nextKeys.length > limit) {
            const evicted = nextKeys.shift();
            if (evicted && evicted !== persistKey) {
              this.storage!.removeItem(evicted);
              this.touchedSwrKeys.delete(evicted);
            }
          }
          this.storage!.setItem(indexKey, JSON.stringify(nextKeys));
          this.touchedSwrKeys.add(indexKey);
        };
        updateIndex(`${PERSISTED_SWR_PREFIX}index:${pinned.loginId}`, MAX_CACHED_WORKSPACES);
        updateIndex(PERSISTED_SWR_GLOBAL_INDEX_KEY, MAX_CACHED_WORKSPACES * 2);
      } catch {
        // Ignore storage quota errors; in-memory SWR still works.
      }
    }
  }

  private readWorkspaceSnapshot(pinned: PinnedAccountContext, workspaceId: string): CachedWorkspaceSnapshot | null {
    if (!pinned.isCurrent() || !this.hasDurableAccountOwnership(pinned.loginId, pinned.userId)) {
      return null;
    }
    const wsLower = workspaceId.toLowerCase();
    const key = this.workspaceSnapshotKey(pinned.loginId, pinned.userId, workspaceId);
    const mem = this.workspaceSnapshots.get(key);
    if (
      mem &&
      mem.loginId === pinned.loginId &&
      mem.userId === pinned.userId &&
      mem.workspaceId.toLowerCase() === wsLower
    ) {
      return mem;
    }
    if (!this.storage) return null;
    const persistKey = this.persistedSwrKey(pinned.loginId, pinned.userId, workspaceId);
    try {
      const raw = this.storage.getItem(persistKey);
      if (!raw) return null;
      const parsed = JSON.parse(raw) as unknown;
      const restored = parsePersistedWorkspaceSwrMetadata(parsed, pinned.loginId, pinned.userId, workspaceId);
      if (!restored) {
        this.storage.removeItem(persistKey);
        return null;
      }
      this.touchedSwrKeys.add(persistKey);
      return restored;
    } catch {
      try {
        this.storage.removeItem(persistKey);
      } catch {
        // Best-effort cleanup of corrupted entry.
      }
      return null;
    }
  }

  private putFeedCache(
    pinned: PinnedAccountContext,
    workspaceId: string,
    conversationId: string,
    entry: CachedFeedSnapshot,
  ): void {
    if (!pinned.isCurrent(workspaceId)) return;
    const key = this.feedCacheKey(pinned, workspaceId, conversationId);
    this.feedCache.delete(key);
    this.feedCache.set(key, entry);
    while (this.feedCache.size > MAX_CACHED_FEEDS_PER_WORKSPACE) {
      const oldest = this.feedCache.keys().next().value;
      if (oldest === undefined) break;
      this.feedCache.delete(oldest);
    }
  }

  private getFeedCache(
    pinned: PinnedAccountContext,
    workspaceId: string,
    conversationId: string,
  ): CachedFeedSnapshot | undefined {
    if (!pinned.isCurrent(workspaceId)) return undefined;
    const key = this.feedCacheKey(pinned, workspaceId, conversationId);
    const entry = this.feedCache.get(key);
    if (!entry) return undefined;
    this.feedCache.delete(key);
    this.feedCache.set(key, entry);
    return entry;
  }

  private putBrainPageCache(
    pinned: PinnedAccountContext,
    workspaceId: string,
    fileId: string,
    version: number | undefined,
    detail: BrainPageDetail,
  ): void {
    if (version === undefined || !pinned.isCurrent(workspaceId)) return;
    const key = this.brainPageCacheKey(pinned, workspaceId, fileId, version);
    this.brainPageCache.delete(key);
    this.brainPageCache.set(key, detail);
    while (this.brainPageCache.size > MAX_CACHED_BRAIN_PAGES) {
      const oldest = this.brainPageCache.keys().next().value;
      if (oldest === undefined) break;
      this.brainPageCache.delete(oldest);
    }
  }

  private getBrainPageCache(
    pinned: PinnedAccountContext,
    workspaceId: string,
    fileId: string,
    version: number,
  ): BrainPageDetail | undefined {
    if (!pinned.isCurrent(workspaceId)) return undefined;
    const key = this.brainPageCacheKey(pinned, workspaceId, fileId, version);
    const detail = this.brainPageCache.get(key);
    if (!detail) return undefined;
    this.brainPageCache.delete(key);
    this.brainPageCache.set(key, detail);
    return detail;
  }

  private invalidateFileCaches(pinned: PinnedAccountContext, workspaceId: string, fileId: string): void {
    const prefix = `${this.scopeCachePrefix(pinned, workspaceId)}${fileId.toLowerCase()}:`;
    for (const key of [...this.brainPageCache.keys()]) {
      if (key.startsWith(prefix)) this.brainPageCache.delete(key);
    }
    for (const [key, entry] of [...this.attachmentBlobCache.entries()]) {
      if (key.startsWith(prefix)) {
        this.revokeBlobObjectUrl(entry.objectUrl);
        this.attachmentBlobCacheBytes = Math.max(0, this.attachmentBlobCacheBytes - entry.bytes);
        this.attachmentBlobCache.delete(key);
      }
    }
  }

  private putTodoDetailCache(
    pinned: PinnedAccountContext,
    workspaceId: string,
    detail: TodoItem,
    comments: readonly TodoCommentRecord[],
  ): void {
    if (!pinned.isCurrent(workspaceId)) return;
    const key = this.todoDetailCacheKey(pinned, workspaceId, detail.todoId, detail.version);
    this.todoDetailCache.delete(key);
    this.todoDetailCache.set(key, { version: detail.version, detail, comments });
    while (this.todoDetailCache.size > MAX_CACHED_TODO_DETAILS) {
      const oldest = this.todoDetailCache.keys().next().value;
      if (oldest === undefined) break;
      this.todoDetailCache.delete(oldest);
    }
  }

  private getTodoDetailCache(
    pinned: PinnedAccountContext,
    workspaceId: string,
    todoId: string,
    version: number,
  ): CachedTodoDetailEntry | undefined {
    if (!pinned.isCurrent(workspaceId)) return undefined;
    const key = this.todoDetailCacheKey(pinned, workspaceId, todoId, version);
    const entry = this.todoDetailCache.get(key);
    if (!entry) return undefined;
    this.todoDetailCache.delete(key);
    this.todoDetailCache.set(key, entry);
    return entry;
  }

  private invalidateTodoDetailCache(todoId?: string): void {
    if (!todoId) {
      this.todoDetailCache.clear();
      return;
    }
    const marker = `::${todoId.toLowerCase()}:`;
    for (const key of [...this.todoDetailCache.keys()]) {
      if (key.includes(marker)) this.todoDetailCache.delete(key);
    }
  }

  private putAttachmentBlobCache(
    pinned: PinnedAccountContext,
    workspaceId: string,
    fileId: string,
    versionN: number,
    blob: Blob,
    contentWarning: string,
  ): void {
    if (!pinned.isCurrent(workspaceId)) return;
    const bytes = blob.size;
    if (bytes > MAX_CACHED_ATTACHMENT_BLOB_BYTES / 2) return;
    const cacheKey = this.attachmentBlobCacheKey(pinned, workspaceId, fileId, versionN);
    const existing = this.attachmentBlobCache.get(cacheKey);
    if (existing) {
      this.revokeBlobObjectUrl(existing.objectUrl);
      this.attachmentBlobCacheBytes = Math.max(0, this.attachmentBlobCacheBytes - existing.bytes);
      this.attachmentBlobCache.delete(cacheKey);
    }
    while (
      this.attachmentBlobCache.size >= MAX_CACHED_ATTACHMENT_BLOBS ||
      this.attachmentBlobCacheBytes + bytes > MAX_CACHED_ATTACHMENT_BLOB_BYTES
    ) {
      const oldest = this.attachmentBlobCache.entries().next().value as [string, CachedAttachmentBlobEntry] | undefined;
      if (!oldest) break;
      this.revokeBlobObjectUrl(oldest[1].objectUrl);
      this.attachmentBlobCacheBytes = Math.max(0, this.attachmentBlobCacheBytes - oldest[1].bytes);
      this.attachmentBlobCache.delete(oldest[0]);
    }
    this.attachmentBlobCache.set(cacheKey, { blob, contentWarning, bytes });
    this.attachmentBlobCacheBytes += bytes;
  }

  /**
   * Associates a `blob:` object URL with a cached attachment blob so LRU eviction, file
   * invalidation, workspace/account switch, sign-out, auth expiry, or controller destroy
   * synchronously calls `URL.revokeObjectURL`.
   */
  registerAttachmentObjectUrl(fileId: string, versionN: number, objectUrl: string): void {
    if (!objectUrl.startsWith("blob:")) return;
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) {
      this.revokeBlobObjectUrl(objectUrl);
      return;
    }
    let pinned: PinnedAccountContext;
    try {
      pinned = this.requirePinned(workspaceId);
    } catch {
      this.revokeBlobObjectUrl(objectUrl);
      return;
    }
    const cacheKey = this.attachmentBlobCacheKey(pinned, workspaceId, fileId, versionN);
    const entry = this.attachmentBlobCache.get(cacheKey);
    if (!entry) {
      this.revokeBlobObjectUrl(objectUrl);
      return;
    }
    if (entry.objectUrl && entry.objectUrl !== objectUrl) {
      this.revokeBlobObjectUrl(entry.objectUrl);
    }
    entry.objectUrl = objectUrl;
  }

  private clearBackgroundRefreshTokens(): void {
    this.feedRefreshToken = null;
    this.conversationsRefreshToken = null;
    this.conversationsRefreshPending = false;
    this.newerSignalsInFlightKey = null;
    this.newerSignalsPending = false;
    this.reactionsRefreshInFlightKey = null;
    this.reactionsRefreshPending = false;
    this.wasRealtimeDisconnected = false;
    this.peopleRefreshToken = null;
    this.overviewRefreshToken = null;
    this.membersRefreshSeq += 1;
    this.rosterRefreshSeq += 1;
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
    this.clearWorkspaceLocalCaches();
  }

  private abortPending(): AbortSignal {
    if (this.activeAbort) {
      this.activeAbort.abort();
    }
    this.activeAbort = new AbortController();
    return this.activeAbort.signal;
  }

  private handleAccountManagerChange(): void {
    const accounts = this.accounts.getAccounts();
    const ownedLoginIds = new Set(accounts.map((account) => account.loginId));
    const activeAccount = this.accounts.getActiveAccount();
    const loginId = activeAccount?.loginId ?? null;
    const workspaceId = this.accounts.getActiveWorkspaceId();
    const previousLoginId = this.lastSeenLoginId;
    const loginChanged = loginId !== previousLoginId;
    const workspaceChanged = workspaceId !== this.lastSeenWorkspaceId;
    const anyAccountRemoved = [...this.knownLoginIds].some((id) => !ownedLoginIds.has(id));
    const switchedBetweenAccounts = previousLoginId !== null && loginId !== previousLoginId;
    const signedOutAll = this.knownLoginIds.size > 0 && ownedLoginIds.size === 0;
    this.knownLoginIds = ownedLoginIds;
    this.lastSeenLoginId = loginId;
    this.lastSeenWorkspaceId = workspaceId;

    if (anyAccountRemoved || signedOutAll || switchedBetweenAccounts) {
      this.workspaceSnapshots.clear();
      this.purgeAllPersistedSwr([previousLoginId]);
    }

    if (loginChanged || workspaceChanged) {
      this.pendingCreation = null;
      if (this.activeAbort) {
        this.activeAbort.abort();
        this.activeAbort = null;
      }
      if (loginChanged && this.accountOverviewAbort) {
        this.accountOverviewAbort.abort();
        this.accountOverviewAbort = null;
      }
      void this.connection.disconnect("context_changed");
      this.newerCursor = null;
      this.clearBackgroundRefreshTokens();
      this.patch({
        activeAccount,
        accounts,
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
      this.clearAllAccountCaches(pinned.loginId);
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
    this.clearAllAccountCaches(this.lastSeenLoginId);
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
    if (this.accountOverviewAbort) {
      this.accountOverviewAbort.abort();
    }
    const abort = new AbortController();
    this.accountOverviewAbort = abort;
    if (!this.state.listsLoaded) {
      this.patch({ loading: true, error: null });
    }
    try {
      const wsRes = await this.connection.read<Record<string, unknown>>(pinned, { resource: "workspaces" }, abort.signal);
      if (!pinned.isCurrent()) return;
      this.patch({
        workspaces: workspacesFrom(wsRes).filter((workspace) => !workspace.archivedAt),
        ...(this.state.listsLoaded || !this.activeAbort ? { loading: false } : {}),
        authRecoveryRequired: false,
      });
    } catch (error) {
      if (abort.signal.aborted) return;
      this.handleError(error, pinned);
    } finally {
      if (this.accountOverviewAbort === abort) this.accountOverviewAbort = null;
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

  get pendingWorkspaceName(): string | null {
    return this.pendingCreation?.name ?? null;
  }

  /** Keep both caller-supplied IDs until creation is confirmed or definitely refused. */
  async createWorkspace(input: string): Promise<string> {
    const name = input.trim();
    if (!name || name.length > 80) throw new Error("Enter a workspace name of up to 80 characters.");
    const pinned = this.requirePinned();
    const attempt = this.pendingCreation ??= {
      name, workspaceId: this.generateId(), commandId: this.generateId(), sending: false,
    };
    if (attempt.sending) throw new Error("Workspace creation is already in progress.");
    if (attempt.name !== name) throw new Error("Retry the original workspace name to check its creation.");
    attempt.sending = true;
    const { workspaceId, commandId } = attempt;
    let result: Record<string, unknown>;
    try {
      result = await this.connection.command(pinned, {
        scope: "account",
        workspaceId: "account",
        commandId,
        command: { kind: "create_workspace", workspace_id: workspaceId, name },
      });
      if (result.workspace_id !== workspaceId) throw new Error("Missing workspace confirmation.");
    } catch (error) {
      attempt.sending = false;
      if (!pinned.isCurrent() || this.pendingCreation !== attempt) throw new StaleContextError("Account changed.");
      this.handleBackgroundError(error, pinned);
      const refusal = creationRefusal(error);
      if (refusal) {
        this.pendingCreation = null;
        throw new Error(refusal);
      }
      throw new Error("The workspace may have been created. Retry to check the same request.");
    }
    if (!pinned.isCurrent() || this.pendingCreation !== attempt) throw new StaleContextError("Account changed.");
    this.pendingCreation = null;
    // Publish the receipt before opening. If loading the feed fails, retry only the reads.
    this.patch({
      loading: true,
      workspaces: [
        ...this.state.workspaces.filter((workspace) => workspace.workspaceId !== workspaceId),
        { workspaceId, name, role: "owner", orgId: asNullableString(result.org_id) },
      ],
    });
    await this.openWorkspace(workspaceId);
    return workspaceId;
  }

  /** Go to a workspace's channels: used after joining one from the Invitations page. */
  async openWorkspace(workspaceId: string): Promise<void> {
    this.setSection("channels");
    await this.selectWorkspace(workspaceId);
  }

  /**
   * Single-RTT cold startup and instant returning-user SWR bootstrap.
   *
   * - Returning users with a persisted workspace SWR snapshot paint immediately (<1ms) while
   *   authoritative lists and Realtime revalidate in parallel.
   * - Cold startups issue one `workspace_bootstrap` Edge read to hydrate workspaces, channels,
   *   members, roster, and initial feed messages in a single network RTT, then finish secondary
   *   surfaces (files, to-dos, overview, waiting queues, Realtime) in parallel.
   * - Automatically falls back to `loadAccountOverview()` + `selectWorkspace()` with zero
   *   user-visible errors if an older deployed Edge function returns HTTP 400.
   */
  async bootstrapInitialWorkspace(
    options: {
      readonly preferredWorkspaceId?: string | null;
      readonly preferredFeed?: ActiveFeedTarget | null;
      readonly preferredSection?: ShellWorkspaceSection | null;
    } = {},
  ): Promise<void> {
    const preferredWs = options.preferredWorkspaceId ?? this.state.activeWorkspaceId ?? null;
    const initialPinned = this.requirePinned();
    if (preferredWs && !this.state.listsLoaded && this.readWorkspaceSnapshot(initialPinned, preferredWs)) {
      await Promise.all([
        this.selectWorkspace(preferredWs, {
          ...(options.preferredFeed !== undefined ? { preferredFeed: options.preferredFeed } : {}),
          ...(options.preferredSection !== undefined ? { preferredSection: options.preferredSection } : {}),
        }),
        this.loadAccountOverview(),
      ]);
      return;
    }

    if (!this.workspaceBootstrapUnsupported) {
      const bootSignal = this.abortPending();
      const bootMembersSeq = ++this.membersRefreshSeq;
      const bootRosterSeq = ++this.rosterRefreshSeq;
      if (!this.state.listsLoaded) {
        this.patch({
          loading: true,
          error: null,
          ...(options.preferredSection ? { section: options.preferredSection } : {}),
        });
      }
      const preferredConvId =
        options.preferredFeed?.kind === "channel"
          ? options.preferredFeed.channelId
          : options.preferredFeed?.kind === "conversation"
            ? options.preferredFeed.conversationId
            : null;
      let bootRes: Record<string, unknown> | null = null;
      let fallbackToLegacy = false;
      try {
        bootRes = await this.connection.read<Record<string, unknown>>(
          initialPinned,
          {
            resource: "workspace_bootstrap",
            payload: {
              ...(preferredWs ? { workspace_id: preferredWs } : {}),
              ...(preferredConvId ? { conversation_id: preferredConvId } : {}),
              limit: 50,
            },
          },
          bootSignal,
        );
      } catch (error) {
        if (bootSignal.aborted || !initialPinned.isCurrent()) return;
        const status = (error as { readonly status?: unknown }).status;
        const code = (error as { readonly code?: unknown }).code;
        if (
          status === 400 &&
          (code === "invalid_request" || code === "http_400" || code === "unknown_resource")
        ) {
          this.workspaceBootstrapUnsupported = true;
          fallbackToLegacy = true;
        } else {
          this.handleError(error, initialPinned);
          return;
        }
      }
      if (!fallbackToLegacy && bootRes) {
        if (!initialPinned.isCurrent() || bootSignal.aborted) return;
        const workspaces = workspacesFrom(bootRes).filter((workspace) => !workspace.archivedAt);
        const rawTargetWs =
          typeof bootRes.workspace_id === "string" && bootRes.workspace_id.trim().length > 0
            ? bootRes.workspace_id.trim().toLowerCase()
            : null;
        const matchedWs = rawTargetWs
          ? workspaces.find((w) => w.workspaceId.toLowerCase() === rawTargetWs)
          : workspaces[0];
        if (!matchedWs) {
          this.patchIfChanged({ workspaces, loading: false, authRecoveryRequired: false });
          return;
        }
        const workspaceId = matchedWs.workspaceId;
        const switchedWorkspace =
          !this.state.activeWorkspaceId ||
          this.state.activeWorkspaceId.toLowerCase() !== workspaceId.toLowerCase();
        const membersSuperseded = !switchedWorkspace && bootMembersSeq !== this.membersRefreshSeq;
        const rosterSuperseded = !switchedWorkspace && bootRosterSeq !== this.rosterRefreshSeq;
        this.accounts.setActiveWorkspace(workspaceId);
        const pinned = this.requirePinned(workspaceId);
        const signal = this.abortPending();
        const overviewSeq = ++this.overviewRefreshSeq;
        const filesSeq = ++this.filesRefreshSeq;
        this.navigationSeq += 1;

        const members = asArray(bootRes.members).map(normalizeMember).filter((x): x is WorkspaceMemberRecord => x !== null);
        if (!membersSuperseded) {
          this.memberNames.clear();
          for (const member of members) this.memberNames.set(member.userId, member.displayName);
        }

        const everyAgent = asArray(bootRes.agents ?? bootRes.roster).map(normalizeAgentSeat).filter((x) => x !== null);
        if (!rosterSuperseded) {
          this.agentNames = new Map(everyAgent.map((agent) => [agent.seat.principalId, agent.seat.name]));
        }
        const roster = everyAgent.filter((agent) => !agent.removed).map((agent) => agent.seat);

        const { channels, conversations } = splitConversations(asArray(bootRes.conversations), pinned.userId);
        const activeFeed = resolveRestoredFeed(channels, conversations, options.preferredFeed ?? null);
        const initialConvId =
          typeof bootRes.initial_conversation_id === "string" ? bootRes.initial_conversation_id.toLowerCase() : null;
        const activeConvId =
          activeFeed?.kind === "channel"
            ? activeFeed.channelId.toLowerCase()
            : activeFeed?.kind === "conversation"
              ? activeFeed.conversationId.toLowerCase()
              : null;

        let signals: readonly SignalRecord[] = [];
        let signalsNextCursor: string | null = null;
        if (activeFeed && activeConvId && initialConvId === activeConvId) {
          const place: PostPlace =
            activeFeed.kind === "channel"
              ? { kind: "channel", conversationId: activeFeed.channelId }
              : { kind: "conversation", conversationId: activeFeed.conversationId };
          const page = asArray(bootRes.messages)
            .map((row) => signalFromRow(row, { workspaceId, place, nameOf: this.nameOf }))
            .filter((s): s is SignalRecord => s !== null)
            .map((sig) => this.overlayPendingReactions(workspaceId, sig));
          signals = withReplyCounts(page);
          signalsNextCursor = olderCursorOf(bootRes);
          const newer = newerCursorOf(bootRes);
          this.newerCursor = laterCursor(this.newerCursor, newer);
          this.putFeedCache(pinned, workspaceId, place.conversationId, {
            place,
            signals,
            signalsNextCursor,
            newerCursor: newer,
            fetchedAtMs: this.now(),
            needsRevalidate: false,
          });
        }

        // First interactive paint immediately after the single bootstrap RTT.
        this.patchIfChanged({
          workspaces,
          channels,
          conversations,
          ...(!membersSuperseded ? { members } : {}),
          ...(!rosterSuperseded ? { roster } : {}),
          activeFeed,
          signals,
          signalsNextCursor,
          ...(options.preferredSection ? { section: options.preferredSection } : {}),
          loading: false,
          listsLoaded: true,
          authRecoveryRequired: false,
        });

        const failed: WorkspaceListName[] = [];
        const orRecord = (list: WorkspaceListName) => (error: unknown): Partial<WorkspaceControllerState> => {
          const name = error instanceof Error ? error.name : "";
          if (name === "CloudAuthExpiredError" || name === "ShellAuthError" || error instanceof StaleContextError) {
            throw error;
          }
          failed.push(list);
          if (list === "todos") {
            return { todos: [], todosRefusal: error instanceof HouseholdRefusedError ? error.reason : null };
          }
          if (list === "overview") return { overview: null };
          if (list === "files") return { files: [], brainTopics: [] };
          return { [list]: [] };
        };

        try {
          // Establish Realtime first synchronously so its scope setup precedes secondary reads.
          const connectPromise = this.connection.connectWorkspace(
            pinned,
            workspaceId,
            (event: WorkspaceSignalEvent) => {
              this.handleRealtimeSignal(pinned, workspaceId, event);
            },
            {
              onSubscribed: () => {
                if (!pinned.isCurrent(workspaceId)) return;
                if (this.wasRealtimeDisconnected || this.newerCursor !== null) {
                  this.wasRealtimeDisconnected = false;
                  this.triggerRealtimeCatchup(pinned, workspaceId);
                }
              },
            },
          );
          const secondaryLists: readonly WorkspaceListName[] = ["files", "todos", "overview"];
          const needsFeedHistory = Boolean(activeFeed && activeConvId && initialConvId !== activeConvId);
          const feedHistoryPromise =
            needsFeedHistory && activeFeed
              ? (async () => {
                  const place: PostPlace =
                    activeFeed.kind === "channel"
                      ? { kind: "channel", conversationId: activeFeed.channelId }
                      : { kind: "conversation", conversationId: activeFeed.conversationId };
                  const historyRes = await this.connection.read<Record<string, unknown>>(
                    pinned,
                    { resource: "conversation_history", workspaceId, payload: historyRequest(place.conversationId, {}) },
                    signal,
                  );
                  if (!pinned.isCurrent(workspaceId)) return null;
                  const page = asArray(historyRes.messages)
                    .map((row) => signalFromRow(row, { workspaceId, place, nameOf: this.nameOf }))
                    .filter((s): s is SignalRecord => s !== null)
                    .map((sig) => this.overlayPendingReactions(workspaceId, sig));
                  const nextSignals = withReplyCounts(page);
                  const nextCursor = olderCursorOf(historyRes);
                  const newer = newerCursorOf(historyRes);
                  this.newerCursor = laterCursor(this.newerCursor, newer);
                  this.putFeedCache(pinned, workspaceId, place.conversationId, {
                    place,
                    signals: nextSignals,
                    signalsNextCursor: nextCursor,
                    newerCursor: newer,
                    fetchedAtMs: this.now(),
                    needsRevalidate: false,
                  });
                  return { signals: nextSignals, signalsNextCursor: nextCursor };
                })()
              : Promise.resolve(null);

          const [lists, waitingPatch, extraFeed] = await Promise.all([
            Promise.all(secondaryLists.map((list) => this.readList(list, pinned, workspaceId, signal).catch(orRecord(list)))),
            this.readWaitingQueues(pinned, workspaceId, signal),
            feedHistoryPromise,
            connectPromise,
          ]);
          if (!pinned.isCurrent(workspaceId)) return;

          const listPatch: Partial<WorkspaceControllerState> = Object.assign({}, ...lists);
          const overviewSuperseded = overviewSeq !== this.overviewRefreshSeq;
          const filesSuperseded = filesSeq !== this.filesRefreshSeq;
          if (overviewSuperseded) delete (listPatch as { overview?: WorkspaceOverview | null }).overview;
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
          const nowMs = this.now();
          if (!filesSuperseded && !failedReads.includes("files")) this.filesLoadedAtMs = nowMs;
          if (!overviewSuperseded && !failedReads.includes("overview")) this.overviewLoadedAtMs = nowMs;
          if (waitingPatch.waitingAsksFailed !== true && waitingPatch.waitingTodosFailed !== true) {
            this.waitingLoadedAtMs = nowMs;
          }

          this.patchIfChanged({
            ...listPatch,
            ...waitingPatch,
            ...(extraFeed ?? {}),
            failedReads,
            loading: false,
            listsLoaded: true,
          });
          this.saveCurrentWorkspaceSnapshot(pinned, workspaceId);
        } catch (error) {
          this.handleError(error, pinned, workspaceId);
        }
        return;
      }
    }

    await this.loadAccountOverview();
    const fallbackWs =
      (preferredWs && this.state.workspaces.find((w) => w.workspaceId.toLowerCase() === preferredWs.toLowerCase())?.workspaceId) ??
      this.state.workspaces[0]?.workspaceId ??
      null;
    if (fallbackWs) {
      await this.selectWorkspace(fallbackWs, {
        ...(options.preferredFeed !== undefined ? { preferredFeed: options.preferredFeed } : {}),
        ...(options.preferredSection !== undefined ? { preferredSection: options.preferredSection } : {}),
      });
    }
  }

  /**
   * Select and hydrate a workspace across all Phase A surfaces + connect Realtime signals.
   */
  async selectWorkspace(
    workspaceId: string,
    options: {
      /** Open the channel directory without fetching or selecting a default conversation. */
      readonly directoryFirst?: boolean;
      readonly preferredFeed?: ActiveFeedTarget | null;
      readonly preferredSection?: ShellWorkspaceSection | null;
    } = {},
  ): Promise<void> {
    // Save the departing workspace's live snapshot before switching away (same account only).
    const departingWorkspaceId = this.state.activeWorkspaceId;
    if (departingWorkspaceId && departingWorkspaceId.toLowerCase() !== workspaceId.toLowerCase()) {
      const departingPinned = this.accounts.pinContext();
      if (departingPinned && departingPinned.isCurrent(departingWorkspaceId)) {
        this.saveCurrentWorkspaceSnapshot(departingPinned, departingWorkspaceId);
      }
    }

    this.accounts.setActiveWorkspace(workspaceId);
    const pinned = this.requirePinned(workspaceId);
    const signal = this.abortPending();
    const membersSeq = ++this.membersRefreshSeq;
    const rosterSeq = ++this.rosterRefreshSeq;
    const overviewSeq = ++this.overviewRefreshSeq;
    const filesSeq = ++this.filesRefreshSeq;
    this.navigationSeq += 1;

    // Warm SWR restore: strictly scoped to exact (loginId, userId, workspaceId).
    // Explicit same-workspace re-selection (once already loaded) bypasses the cached snapshot so
    // authoritative reloads replace state cleanly, while cold startup restores persisted SWR immediately.
    const isSameWorkspaceReload =
      this.state.listsLoaded &&
      Boolean(departingWorkspaceId) &&
      departingWorkspaceId!.toLowerCase() === workspaceId.toLowerCase();
    const cached = isSameWorkspaceReload ? null : this.readWorkspaceSnapshot(pinned, workspaceId);
    const restoredFeed = cached && !options.directoryFirst
      ? resolveRestoredFeed(cached.channels, cached.conversations, options.preferredFeed ?? cached.activeFeed)
      : null;
    const restoredMatchesFeed = Boolean(
      cached &&
        restoredFeed &&
        cached.activeFeed &&
        cached.activeFeed.kind === restoredFeed.kind &&
        ((cached.activeFeed.kind === "channel" &&
          restoredFeed.kind === "channel" &&
          cached.activeFeed.channelId === restoredFeed.channelId) ||
          (cached.activeFeed.kind === "conversation" &&
            restoredFeed.kind === "conversation" &&
            cached.activeFeed.conversationId === restoredFeed.conversationId)),
    );
    if (cached) {
      this.agentNames = new Map(cached.agentNames);
      this.memberNames.clear();
      for (const member of cached.members) {
        this.memberNames.set(member.userId, member.displayName);
      }
      const restoredOverview = cached.overview;
      if (cached.files.length > 0 || cached.brainTopics.length > 0) this.filesLoadedAtMs = cached.savedAtMs;
      if (cached.brainMemoriesLoaded) this.brainMemoriesLoadedAtMs = cached.savedAtMs;
      if (restoredOverview) this.overviewLoadedAtMs = cached.savedAtMs;
      if (cached.waitingAsksLoaded && cached.waitingTodosLoaded) this.waitingLoadedAtMs = cached.savedAtMs;
      if (restoredMatchesFeed && restoredFeed && cached.activeSignals.length > 0) {
        const restoredPlace: PostPlace =
          restoredFeed.kind === "channel"
            ? { kind: "channel", conversationId: restoredFeed.channelId }
            : { kind: "conversation", conversationId: restoredFeed.conversationId };
        this.newerCursor = cached.activeNewerCursor;
        this.putFeedCache(pinned, workspaceId, restoredPlace.conversationId, {
          place: restoredPlace,
          signals: cached.activeSignals,
          signalsNextCursor: cached.activeSignalsNextCursor,
          newerCursor: cached.activeNewerCursor,
          fetchedAtMs: cached.savedAtMs,
          needsRevalidate: true,
        });
      }
      this.patch({
        loading: false,
        error: null,
        ...(options.preferredSection ? { section: options.preferredSection } : {}),
        channels: cached.channels,
        conversations: cached.conversations,
        members: cached.members,
        roster: cached.roster,
        files: cached.files,
        brainTopics: cached.brainTopics,
        brainMemories: cached.brainMemories,
        brainMemoriesLoaded: cached.brainMemoriesLoaded,
        todos: cached.todos,
        todosRefusal: cached.todosRefusal,
        overview: restoredOverview,
        waitingAsks: cached.waitingAsks,
        waitingAsksTotal: cached.waitingAsksTotal,
        waitingAsksTruncated: cached.waitingAsksTruncated,
        waitingAsksLoaded: cached.waitingAsksLoaded,
        waitingAskChoices: cached.waitingAskChoices,
        waitingTodos: cached.waitingTodos,
        waitingTodosTotal: cached.waitingTodosTotal,
        waitingTodosTruncated: cached.waitingTodosTruncated,
        waitingTodosLoaded: cached.waitingTodosLoaded,
        activeFeed: restoredFeed,
        signals: restoredMatchesFeed ? cached.activeSignals : [],
        signalsNextCursor: restoredMatchesFeed ? cached.activeSignalsNextCursor : null,
        listsLoaded: true,
      });
    } else {
      this.patch({
        loading: true,
        error: null,
        ...(options.preferredSection ? { section: options.preferredSection } : {}),
      });
    }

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
      // Launch Realtime connection in parallel with reads instead of waiting serially behind slow lists.
      const connectPromise = this.connection.connectWorkspace(
        pinned,
        workspaceId,
        (event: WorkspaceSignalEvent) => {
          this.handleRealtimeSignal(pinned, workspaceId, event);
        },
        {
          onSubscribed: () => {
            if (!pinned.isCurrent(workspaceId)) return;
            if (this.wasRealtimeDisconnected || this.newerCursor !== null) {
              this.wasRealtimeDisconnected = false;
              this.triggerRealtimeCatchup(pinned, workspaceId);
            }
          },
        },
      );

      const convPromise = this.connection.read<Record<string, unknown>>(
        pinned,
        { resource: "conversations", workspaceId, payload: conversationsRequest() },
        signal,
      );
      const listPromises = WORKSPACE_LISTS.map((list) =>
        this.readList(list, pinned, workspaceId, signal, {
          expectedSeq:
            list === "members"
              ? membersSeq
              : list === "roster"
                ? rosterSeq
                : undefined,
        }).catch(orRecord(list)).then((patch) => {
          // A DM can be opened as soon as the directory arrives. Resolve its owner
          // independently of slower file, overview and realtime requests.
          if (options.directoryFirst && !signal.aborted && pinned.isCurrent(workspaceId) &&
            ((list === "members" && membersSeq === this.membersRefreshSeq) ||
             (list === "roster" && rosterSeq === this.rosterRefreshSeq))) {
            this.patchIfChanged(patch);
          }
          return patch;
        }),
      );
      const waitingPromise = this.readWaitingQueues(pinned, workspaceId, signal);

      // Start active feed history as soon as conversations arrive, overlapping overview/files/todos/waiting/realtime.
      const membersIdx = WORKSPACE_LISTS.indexOf("members");
      const rosterIdx = WORKSPACE_LISTS.indexOf("roster");
      // A phone opens the directory. Its first tap owns navigation, even if members,
      // roster, files or the realtime subscription are still in flight.
      const firstFeedPromise = options.directoryFirst ? convPromise.then((convRes) => {
        if (signal.aborted || !pinned.isCurrent(workspaceId)) return null;
        const directory = splitConversations(asArray(convRes.conversations), pinned.userId);
        this.patchIfChanged({ ...directory, loading: false, listsLoaded: true });
        return { ...directory, activeFeed: null };
      }) : Promise.all([
        convPromise,
        membersIdx >= 0 ? listPromises[membersIdx]! : Promise.resolve({} as Partial<WorkspaceControllerState>),
        rosterIdx >= 0 ? listPromises[rosterIdx]! : Promise.resolve({} as Partial<WorkspaceControllerState>),
      ]).then(async ([convRes, membersPatch, rosterPatch]) => {
        if (!pinned.isCurrent(workspaceId)) return null;
        const { channels, conversations } = splitConversations(asArray(convRes.conversations), pinned.userId);
        const activeFeed = resolveRestoredFeed(channels, conversations, options.preferredFeed ?? null);
        if (!activeFeed) return { channels, conversations, activeFeed: null, historyRes: null as Record<string, unknown> | null, place: null as PostPlace | null };
        const place: PostPlace =
          activeFeed.kind === "channel"
            ? { kind: "channel", conversationId: activeFeed.channelId }
            : { kind: "conversation", conversationId: activeFeed.conversationId };
        const historyRes = await this.connection.read<Record<string, unknown>>(
          pinned,
          { resource: "conversation_history", workspaceId, payload: historyRequest(place.conversationId, {}) },
          signal,
        );
        if (!pinned.isCurrent(workspaceId)) return null;
        // Progressive first-paint emission: show channels + active messages immediately before slower lists finish.
        const nameMap = new Map<string, string>(this.memberNames);
        if (membersPatch.members) {
          for (const m of membersPatch.members) nameMap.set(m.userId, m.displayName);
        }
        const lookupName = (kind: "user" | "agent", id: string): string => {
          if (kind === "agent") return this.agentNames.get(id) ?? "Agent";
          return nameMap.get(id) ?? "Member";
        };
        const page = asArray(historyRes.messages)
          .map((row) => signalFromRow(row, { workspaceId, place, nameOf: lookupName }))
          .filter((s): s is SignalRecord => s !== null)
          .map((sig) => this.overlayPendingReactions(workspaceId, sig));
        const signals = withReplyCounts(page);
        const nextCursor = olderCursorOf(historyRes);
        const newer = newerCursorOf(historyRes);
        this.newerCursor = laterCursor(this.newerCursor, newer);
        this.putFeedCache(pinned, workspaceId, place.conversationId, {
          place,
          signals,
          signalsNextCursor: nextCursor,
          newerCursor: newer,
          fetchedAtMs: this.now(),
          needsRevalidate: false,
        });
        this.patchIfChanged({
          channels,
          conversations,
          ...(membersSeq === this.membersRefreshSeq ? membersPatch : {}),
          ...(rosterSeq === this.rosterRefreshSeq ? rosterPatch : {}),
          activeFeed,
          signals,
          signalsNextCursor: nextCursor,
          loading: false,
          listsLoaded: true,
        });
        return { channels, conversations, activeFeed, historyRes, place };
      });

      const [convRes, lists, waitingPatch, feedHydrated] = await Promise.all([
        convPromise,
        Promise.all(listPromises),
        waitingPromise,
        firstFeedPromise,
        connectPromise,
      ]);
      if (signal.aborted || !pinned.isCurrent(workspaceId)) return;

      const { channels, conversations } = feedHydrated
        ? { channels: feedHydrated.channels, conversations: feedHydrated.conversations }
        : splitConversations(asArray(convRes.conversations), pinned.userId);

      const activeFeed: ActiveFeedTarget | null = feedHydrated
        ? feedHydrated.activeFeed
        : resolveRestoredFeed(channels, conversations, options.preferredFeed ?? null);

      const listPatch: Partial<WorkspaceControllerState> = Object.assign({}, ...lists);
      const membersSuperseded = membersSeq !== this.membersRefreshSeq;
      const rosterSuperseded = rosterSeq !== this.rosterRefreshSeq;
      const overviewSuperseded = overviewSeq !== this.overviewRefreshSeq;
      const filesSuperseded = filesSeq !== this.filesRefreshSeq;
      if (membersSuperseded) {
        delete (listPatch as { members?: readonly WorkspaceMemberRecord[] }).members;
      }
      if (rosterSuperseded) {
        delete (listPatch as { roster?: readonly AgentSeatRecord[] }).roster;
      }
      if (overviewSuperseded) {
        delete (listPatch as { overview?: WorkspaceOverview | null }).overview;
      }
      if (filesSuperseded) {
        delete (listPatch as { files?: readonly WorkspaceFileRecord[] }).files;
        delete (listPatch as { brainTopics?: readonly BrainTopicSummary[] }).brainTopics;
      }
      let failedReads: WorkspaceListName[] = [...failed];
      if (membersSuperseded) {
        failedReads = [
          ...failedReads.filter((list) => list !== "members"),
          ...(this.state.failedReads.includes("members") ? (["members"] as const) : []),
        ];
      }
      if (rosterSuperseded) {
        failedReads = [
          ...failedReads.filter((list) => list !== "roster"),
          ...(this.state.failedReads.includes("roster") ? (["roster"] as const) : []),
        ];
      }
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

      const nowMs = this.now();
      if (!filesSuperseded && !failedReads.includes("files")) this.filesLoadedAtMs = nowMs;
      if (!overviewSuperseded && !failedReads.includes("overview")) this.overviewLoadedAtMs = nowMs;
      if (waitingPatch.waitingAsksFailed !== true && waitingPatch.waitingTodosFailed !== true) {
        this.waitingLoadedAtMs = nowMs;
      }

      this.patchIfChanged({
        ...(options.directoryFirst ? {} : { channels, conversations, activeFeed }),
        ...listPatch,
        ...waitingPatch,
        failedReads,
        loading: false,
        listsLoaded: true,
      });

      this.saveCurrentWorkspaceSnapshot(pinned, workspaceId);
    } catch (error) {
      if (signal.aborted) return;
      if (pinned.isCurrent(workspaceId) && !(error instanceof StaleContextError)) {
        this.workspaceSnapshots.delete(this.workspaceSnapshotKey(pinned.loginId, pinned.userId, workspaceId));
        if (this.storage) {
          try {
            const persistKey = this.persistedSwrKey(pinned.loginId, pinned.userId, workspaceId);
            this.storage.removeItem(persistKey);
            this.touchedSwrKeys.delete(persistKey);
          } catch {
            // Best-effort eviction.
          }
        }
        this.clearWorkspaceLocalCaches();
        this.patch({
          channels: [],
          conversations: [],
          activeFeed: null,
          signals: [],
          signalsNextCursor: null,
          roster: [],
          members: [],
          files: [],
          brainTopics: [],
          todos: [],
          overview: null,
          listsLoaded: false,
        });
      }
      this.handleError(error, pinned, workspaceId);
    }
  }

  /** One of the lists a workspace loads beside its channels, read and mapped. */
  private async readList(
    list: WorkspaceListName,
    pinned: PinnedAccountContext,
    workspaceId: string,
    signal?: AbortSignal,
    options?: { readonly bypassSingleFlight?: boolean; readonly expectedSeq?: number | undefined },
  ): Promise<Partial<WorkspaceControllerState>> {
    const readOpts = options?.bypassSingleFlight ? { bypassSingleFlight: true } : undefined;
    if (list === "members") {
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "members", workspaceId }, signal, readOpts);
      const members = asArray(res.members ?? res.items).map(normalizeMember).filter((x): x is WorkspaceMemberRecord => x !== null);
      if (
        pinned.isCurrent(workspaceId) &&
        (options?.expectedSeq === undefined || options.expectedSeq === this.membersRefreshSeq)
      ) {
        this.memberNames.clear();
        for (const member of members) this.memberNames.set(member.userId, member.displayName);
      }
      return { members };
    }
    if (list === "roster") {
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "roster", workspaceId }, signal, readOpts);
      const everyAgent = asArray(res.agents ?? res.roster ?? res.items).map(normalizeAgentSeat).filter((x) => x !== null);
      // A removed agent is off the roster, but its old messages still carry its name.
      if (
        pinned.isCurrent(workspaceId) &&
        (options?.expectedSeq === undefined || options.expectedSeq === this.rosterRefreshSeq)
      ) {
        this.agentNames = new Map(everyAgent.map((agent) => [agent.seat.principalId, agent.seat.name]));
      }
      return { roster: everyAgent.filter((agent) => !agent.removed).map((agent) => agent.seat) };
    }
    if (list === "todos") {
      const res = await this.connection.read<Record<string, unknown>>(
        pinned,
        { resource: "household", workspaceId, payload: { tool: "todo_list", arguments: { seat: HOUSEHOLD_HUMAN_SEAT, scope: "all", offset: 0, limit: 50 } } },
        signal,
        readOpts,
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
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "home_overview" }, signal, readOpts);
      const overview = workspaceOverviewFrom(res, workspaceId, requestedAtMs);
      if (!overview) throw new Error("The home overview did not describe this workspace.");
      return { overview };
    }
    const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "files", workspaceId }, signal, readOpts);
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
      await this.refreshLists(["members", "roster"], { bypassSingleFlight: options.ifIdle !== true });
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
  async refreshOverview(options: { readonly ifIdle?: boolean; readonly maxAgeMs?: number } = {}): Promise<void> {
    if (options.ifIdle && this.overviewRefreshToken !== null) return;
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || this.state.authRecoveryRequired) return;
    if (
      options.maxAgeMs &&
      options.maxAgeMs > 0 &&
      this.state.overview !== null &&
      this.state.overview.workspaceId.toLowerCase() === workspaceId.toLowerCase() &&
      !this.state.failedReads.includes("overview") &&
      this.overviewLoadedAtMs > 0 &&
      this.now() - this.overviewLoadedAtMs <= options.maxAgeMs
    ) {
      return;
    }
    const pinned = this.requirePinned(workspaceId);
    const token = Symbol("overviewRefresh");
    const seq = ++this.overviewRefreshSeq;
    this.overviewRefreshToken = token;
    try {
      const explicitRefresh = options.ifIdle !== true && !(options.maxAgeMs && options.maxAgeMs > 0);
      const patch = await this.readList(
        "overview",
        pinned,
        workspaceId,
        undefined,
        explicitRefresh ? { bypassSingleFlight: true } : undefined,
      );
      if (!pinned.isCurrent(workspaceId) || seq !== this.overviewRefreshSeq) return;
      this.overviewLoadedAtMs = this.now();
      this.patchIfChanged({
        ...patch,
        failedReads: this.state.failedReads.filter((list) => list !== "overview"),
      });
    } catch (error) {
      this.handleBackgroundError(error, pinned, workspaceId);
      if (!pinned.isCurrent(workspaceId) || error instanceof StaleContextError || seq !== this.overviewRefreshSeq) return;
      this.overviewLoadedAtMs = 0;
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

  private async refreshLists(
    lists: readonly WorkspaceListName[],
    options?: { readonly bypassSingleFlight?: boolean },
  ): Promise<boolean> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || this.state.authRecoveryRequired) return false;
    const pinned = this.requirePinned(workspaceId);
    const membersSeq = lists.includes("members") ? ++this.membersRefreshSeq : null;
    const rosterSeq = lists.includes("roster") ? ++this.rosterRefreshSeq : null;
    const overviewSeq = lists.includes("overview") ? ++this.overviewRefreshSeq : null;
    const filesSeq = lists.includes("files") ? ++this.filesRefreshSeq : null;
    const results = await Promise.all(
      lists.map(async (list) => {
        try {
          const expectedSeq =
            list === "members"
              ? (membersSeq ?? undefined)
              : list === "roster"
                ? (rosterSeq ?? undefined)
                : undefined;
          return {
            list,
            patch: await this.readList(list, pinned, workspaceId, undefined, {
              ...(options?.bypassSingleFlight ? { bypassSingleFlight: true } : {}),
              ...(expectedSeq !== undefined ? { expectedSeq } : {}),
            }),
          };
        } catch (error) {
          this.handleBackgroundError(error, pinned, workspaceId);
          return null;
        }
      }),
    );
    if (!pinned.isCurrent(workspaceId)) return false;
    const loaded = results.filter(
      (r): r is { list: WorkspaceListName; patch: Partial<WorkspaceControllerState> } =>
        r !== null &&
        (r.list !== "members" || membersSeq === this.membersRefreshSeq) &&
        (r.list !== "roster" || rosterSeq === this.rosterRefreshSeq) &&
        (r.list !== "overview" || overviewSeq === this.overviewRefreshSeq) &&
        (r.list !== "files" || filesSeq === this.filesRefreshSeq),
    );
    if (loaded.length === 0) return false;
    this.patchIfChanged({
      ...Object.assign({}, ...loaded.map((r) => r.patch)),
      failedReads: this.state.failedReads.filter((list) => !loaded.some((r) => r.list === list)),
    });
    return loaded.length === lists.length;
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
    const membersSeq = failed.includes("members") ? ++this.membersRefreshSeq : null;
    const rosterSeq = failed.includes("roster") ? ++this.rosterRefreshSeq : null;
    const overviewSeq = failed.includes("overview") ? ++this.overviewRefreshSeq : null;
    const filesSeq = failed.includes("files") ? ++this.filesRefreshSeq : null;
    const pinned = this.requirePinned(workspaceId);
    try {
      const results = await Promise.all(
        failed.map(async (list) => {
          try {
            const expectedSeq =
              list === "members"
                ? (membersSeq ?? undefined)
                : list === "roster"
                  ? (rosterSeq ?? undefined)
                  : undefined;
            return {
              list,
              patch: await this.readList(
                list,
                pinned,
                workspaceId,
                undefined,
                expectedSeq !== undefined ? { expectedSeq } : undefined,
              ),
            };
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
          (r.list !== "members" || membersSeq === this.membersRefreshSeq) &&
          (r.list !== "roster" || rosterSeq === this.rosterRefreshSeq) &&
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

  private markWorkspaceFeedsDirty(pinned: PinnedAccountContext, workspaceId: string): void {
    const prefix = this.scopeCachePrefix(pinned, workspaceId);
    for (const [key, entry] of this.feedCache.entries()) {
      if (key.startsWith(prefix)) {
        entry.needsRevalidate = true;
      }
    }
  }

  private triggerRealtimeCatchup(pinned: PinnedAccountContext, workspaceId: string): void {
    if (!pinned.isCurrent(workspaceId) || this.state.authRecoveryRequired) return;
    this.markWorkspaceFeedsDirty(pinned, workspaceId);
    void this.refreshConversations();
    const place = this.activePlace();
    if (!place) return;
    void this.readNewerSignals(pinned, workspaceId, place);
    void this.refreshActiveReactions(pinned, workspaceId, place);
  }

  /**
   * A realtime event says only that something was posted. The message itself is read from
   * history, so what appears is the real row and never a placeholder.
   */
  private handleRealtimeSignal(pinned: PinnedAccountContext, workspaceId: string, event: WorkspaceSignalEvent): void {
    if (!pinned.isCurrent(workspaceId) || event.workspaceId !== workspaceId) return;
    // Member-topic realtime frames announce new channels, invites, DMs, and unread changes in
    // addition to feed posts: refresh the sidebar conversation list right away so newly created
    // or invited channels appear live with zero manual browser reload.
    void this.refreshConversations();
    if (event.conversationId !== null) {
      const cached = this.feedCache.get(this.feedCacheKey(pinned, workspaceId, event.conversationId));
      if (cached) cached.needsRevalidate = true;
    } else {
      // Bare member-topic wake frames carry no conversation id: mark every cached feed in this
      // workspace for revalidation so switching channels never paints stale cached history.
      this.markWorkspaceFeedsDirty(pinned, workspaceId);
    }
    if (event.id && this.state.signals.some((s) => s.id === event.id)) return;
    const place = this.activePlace();
    if (!place) return;
    if (event.conversationId !== null && event.conversationId !== place.conversationId) return;
    void this.readNewerSignals(pinned, workspaceId, place);
    void this.refreshActiveReactions(pinned, workspaceId, place);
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
  private conversationsRefreshPending = false;
  private newerSignalsInFlightKey: string | null = null;
  private newerSignalsPending = false;
  private reactionsRefreshInFlightKey: string | null = null;
  private reactionsRefreshPending = false;
  private wasRealtimeDisconnected = false;
  private peopleRefreshToken: symbol | null = null;
  private overviewRefreshToken: symbol | null = null;
  private membersRefreshSeq = 0;
  private rosterRefreshSeq = 0;
  private overviewRefreshSeq = 0;
  private filesRefreshSeq = 0;
  private brainOpenSeq = 0;
  private memoriesRefreshSeq = 0;
  private channelAccessReads = new Map<string, {
    token: symbol;
    pinned: PinnedAccountContext;
    result: Promise<readonly ChannelMemberRecord[]>;
  }>();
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
    return this.memberNames.get(id) ?? this.state.members.find((member) => member.userId === id)?.displayName ?? "Member";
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
    const placeKey = `${workspaceId}:${place.conversationId}`;
    if (this.reactionsRefreshInFlightKey === placeKey) {
      this.reactionsRefreshPending = true;
      return;
    }
    this.reactionsRefreshInFlightKey = placeKey;
    try {
      while (pinned.isCurrent(workspaceId) && this.activePlace()?.conversationId === place.conversationId) {
        this.reactionsRefreshPending = false;
        const loaded = this.state.signals;
        if (loaded.length === 0) break;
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
        if (signalIds.length === 0) break;

        const seq = this.reactionMutationSeq;
        try {
          const res = await this.connection.read<Record<string, unknown>>(
            pinned,
            {
              resource: "signal_reactions",
              workspaceId,
              payload: { signalIds },
            },
            undefined,
            { bypassSingleFlight: true },
          );
          if (
            !pinned.isCurrent(workspaceId) ||
            this.activePlace()?.conversationId !== place.conversationId ||
            seq !== this.reactionMutationSeq
          ) {
            break;
          }
          if (Array.isArray(res.reactions)) {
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
          }
        } catch (error) {
          this.handleBackgroundError(error, pinned, workspaceId);
          break;
        }
        if (!this.reactionsRefreshPending) break;
      }
    } finally {
      if (this.reactionsRefreshInFlightKey === placeKey) {
        this.reactionsRefreshInFlightKey = null;
        this.reactionsRefreshPending = false;
      }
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
    if (!workspaceId || this.state.authRecoveryRequired) return;
    if (this.conversationsRefreshToken !== null) {
      this.conversationsRefreshPending = true;
      return;
    }
    const token = Symbol("conversationsRefresh");
    this.conversationsRefreshToken = token;
    const pinned = this.requirePinned(workspaceId);
    try {
      while (pinned.isCurrent(workspaceId) && !this.state.authRecoveryRequired) {
        this.conversationsRefreshPending = false;
        const res = await this.connection.read<Record<string, unknown>>(
          pinned,
          { resource: "conversations", workspaceId, payload: conversationsRequest() },
          undefined,
          { bypassSingleFlight: true },
        );
        if (!pinned.isCurrent(workspaceId)) return;
        const { channels, conversations } = splitConversations(asArray(res.conversations), pinned.userId);
        this.patchIfChanged({ channels: this.preserveChannelMetadata(channels), conversations });
        if (!this.conversationsRefreshPending) break;
      }
    } catch (error) {
      this.handleBackgroundError(error, pinned, workspaceId);
    } finally {
      if (this.conversationsRefreshToken === token) {
        this.conversationsRefreshToken = null;
        this.conversationsRefreshPending = false;
      }
    }
  }

  /**
   * Read the rows after the newest one the server has paged for this place. The position comes
   * from the server's pages and never from the list on screen: this person's own message can be
   * on screen ahead of one that landed a moment before it, and asking from there would step
   * over that one for good.
   */
  private async readNewerSignals(pinned: PinnedAccountContext, workspaceId: string, place: PostPlace): Promise<void> {
    const placeKey = `${workspaceId}:${place.conversationId}`;
    if (this.newerSignalsInFlightKey === placeKey) {
      this.newerSignalsPending = true;
      return;
    }
    this.newerSignalsInFlightKey = placeKey;
    try {
      while (pinned.isCurrent(workspaceId) && this.activePlace()?.conversationId === place.conversationId) {
        this.newerSignalsPending = false;
        const after = this.newerCursor;
        try {
          const res = await this.connection.read<Record<string, unknown>>(
            pinned,
            {
              resource: "conversation_history",
              workspaceId,
              payload: historyRequest(place.conversationId, after ? { after } : {}),
            },
            undefined,
            { bypassSingleFlight: true },
          );
          if (!pinned.isCurrent(workspaceId) || this.activePlace()?.conversationId !== place.conversationId) return;
          const incoming = asArray(res.messages)
            .map((row) => signalFromRow(row, { workspaceId, place, nameOf: this.nameOf }))
            .filter((s): s is SignalRecord => s !== null)
            .map((signal) => this.overlayPendingReactions(workspaceId, signal));
          // An empty page has no position, so the one held stands.
          this.newerCursor = laterCursor(this.newerCursor, newerCursorOf(res));
          if (incoming.length === 0) {
            const existing = this.getFeedCache(pinned, workspaceId, place.conversationId);
            if (existing) {
              this.putFeedCache(pinned, workspaceId, place.conversationId, {
                ...existing,
                newerCursor: this.newerCursor,
                fetchedAtMs: this.now(),
                needsRevalidate: false,
              });
            }
          } else {
            const nextSignals = withReplyCounts(inServerOrder(mergeSignals(incoming, this.state.signals)));
            const nextCursor = after ? this.state.signalsNextCursor : olderCursorOf(res);
            this.putFeedCache(pinned, workspaceId, place.conversationId, {
              place,
              signals: nextSignals,
              signalsNextCursor: nextCursor,
              newerCursor: this.newerCursor,
              fetchedAtMs: this.now(),
              needsRevalidate: false,
            });
            this.patch({
              // The server's copy comes first, so it replaces a row shown from an accepted reply: the
              // stored mentions are on the server's copy.
              signals: nextSignals,
              // Asked with no position, this was the newest page, so it also says whether older ones exist.
              ...(after ? {} : { signalsNextCursor: nextCursor }),
            });
          }
        } catch (error) {
          this.handleBackgroundError(error, pinned, workspaceId);
          return;
        }
        if (!this.newerSignalsPending) break;
      }
    } finally {
      if (this.newerSignalsInFlightKey === placeKey) {
        this.newerSignalsInFlightKey = null;
        this.newerSignalsPending = false;
      }
    }
  }

  // --- Channels, DMs & Threads ---

  /**
   * Prefetch one channel or DM into the account-and-workspace-scoped LRU feed cache (hover/focus
   * or idle). Never mutates visible state and silently drops results if context changes in flight.
   */
  async prefetchFeed(target: ActiveFeedTarget): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || this.state.authRecoveryRequired) return;
    const place: PostPlace =
      target.kind === "channel"
        ? { kind: "channel", conversationId: target.channelId }
        : { kind: "conversation", conversationId: target.conversationId };
    let pinned: PinnedAccountContext;
    try {
      pinned = this.requirePinned(workspaceId);
    } catch {
      return;
    }
    const existing = this.feedCache.get(this.feedCacheKey(pinned, workspaceId, place.conversationId));
    if (existing && !existing.needsRevalidate && this.now() - existing.fetchedAtMs < 30_000) {
      return;
    }
    try {
      const res = await this.connection.read<Record<string, unknown>>(pinned, {
        resource: "conversation_history",
        workspaceId,
        payload: historyRequest(place.conversationId, {}),
      });
      if (!pinned.isCurrent(workspaceId)) return;
      const page = asArray(res.messages)
        .map((row) => signalFromRow(row, { workspaceId, place, nameOf: this.nameOf }))
        .filter((s): s is SignalRecord => s !== null)
        .map((signal) => this.overlayPendingReactions(workspaceId, signal));
      this.putFeedCache(pinned, workspaceId, place.conversationId, {
        place,
        signals: withReplyCounts(page),
        signalsNextCursor: olderCursorOf(res),
        newerCursor: newerCursorOf(res),
        fetchedAtMs: this.now(),
        needsRevalidate: false,
      });
    } catch (error) {
      this.handleBackgroundError(error, pinned, workspaceId);
    }
  }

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
      const switchingPlace = this.activePlace()?.conversationId !== place.conversationId;
      this.reactionMutationSeq += 1;
      this.navigationSeq += 1;
      const cached = switchingPlace ? this.getFeedCache(pinned, workspaceId, place.conversationId) : undefined;
      if (cached) {
        this.newerCursor = cached.newerCursor;
        const overlaid = cached.signals.map((signal) => this.overlayPendingReactions(workspaceId, signal));
        this.patch({
          activeFeed: target,
          signals: overlaid,
          signalsNextCursor: cached.signalsNextCursor,
          activeThreadRootId: null,
          error: null,
        });
        // Revalidate incrementally in the background when realtime flagged new activity or cache aged.
        if (cached.needsRevalidate || this.now() - cached.fetchedAtMs >= FEED_REVALIDATE_MIN_AGE_MS) {
          void this.readNewerSignals(pinned, workspaceId, place);
        }
        return;
      }
      this.newerCursor = null;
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
      const nextCursor = olderCursorOf(res);
      if (!before) this.newerCursor = laterCursor(this.newerCursor, newerCursorOf(res));
      this.putFeedCache(pinned, workspaceId, place.conversationId, {
        place,
        signals,
        signalsNextCursor: nextCursor,
        newerCursor: this.newerCursor,
        fetchedAtMs: this.now(),
        needsRevalidate: false,
      });
      this.patch({ signals, signalsNextCursor: nextCursor });
      this.saveCurrentWorkspaceSnapshot(pinned, workspaceId);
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
    // Snapshot who the draft addresses before any uploads. Private replies and DMs
    // carry no mention list. Untagged channel posts leave lead selection to the server.
    const channel = place.kind === "channel" && !inReplyToId && bodyMayMention(mentionProse(body))
      ? this.state.channels.find((row) => row.channelId === place.conversationId)
      : null;
    if (channel === undefined) throw new ChatSendRefusedError(MENTION_UNAVAILABLE);
    const resolveTags = (channelMembers: readonly ChannelMemberRecord[]): MentionOutcome => {
      if (!channel) return { ok: true, mentions: [] };
      if (this.state.failedReads.includes("members") || this.state.failedReads.includes("roster")) {
        return { ok: false, reason: "People and agents did not load, so a mention cannot be sent yet." };
      }
      const currentChannel = this.state.channels.find((row) => row.channelId === channel.channelId);
      if (!currentChannel || currentChannel.isPrivate !== channel.isPrivate) {
        return { ok: false, reason: "Channel access changed. Review your mentions." };
      }
      return channelMentions({
        channel: currentChannel, channelMembers, members: this.state.members, agents: this.state.roster, viewerUserId: pinned.userId,
      }).resolve(body);
    };
    const key = channel?.channelId.toLowerCase() ?? "";
    const initial = channel && !channel.isGeneral && !this.state.channelMembersLoaded[key]
      ? null
      : resolveTags(this.state.channelMembersByChannel[key] ?? []);
    if (initial && !initial.ok) throw new ChatSendRefusedError(initial.reason);
    let mentions = initial?.mentions ?? [];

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

    // An untagged #general post has no target to recheck; the server routes it.
    if (channel && (!channel.isGeneral || mentions.length > 0)) {
      // Require new reads after staging, even if a background refresh was already in flight.
      if (!pinned.isCurrent(workspaceId)) return false;
      const [loaded, rows] = await Promise.all([
        this.refreshLists(["members", "roster"], { bypassSingleFlight: true }),
        channel.isGeneral ? [] : this.loadChannelAccess(channel.channelId, true),
      ]);
      if (!pinned.isCurrent(workspaceId) || this.activePlace()?.conversationId !== place.conversationId) return false;
      if (!loaded || (!channel.isGeneral && this.state.channelMembersByChannel[key] !== rows)) {
        throw new ChatSendRefusedError("Could not verify channel members. Try again.");
      }
      const current = resolveTags(rows);
      if (!current.ok) throw new ChatSendRefusedError(current.reason);
      if (initial) {
        // An agent that changed owners becomes plain text. Never redirect a
        // draft to a new identity or add a recipient during the refresh.
        const owned = ownedAgentIdsForViewer(this.state.roster, pinned.userId);
        const expected = mentions.filter((row) => row.kind !== "agent" || owned.has(row.id));
        if (current.mentions.length !== expected.length || current.mentions.some((row, i) =>
          row.kind !== expected[i]?.kind || row.id !== expected[i]?.id)) {
          throw new ChatSendRefusedError(MENTION_UNAVAILABLE);
        }
      }
      mentions = current.mentions;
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
              ...(place.kind === "channel" ? { mentions } : {}),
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
        if (channel && mentions.length && (terminalError as { status?: number } | null)?.status === 403) {
          const labels = mentions.map((row) => this.nameOf(row.kind, row.id));
          throw new ChatSendRefusedError(`Not sent to ${labels.join(", ")}. Check channel access.`);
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
      const nextSignals = withReplyCounts(inServerOrder(mergeSignals(this.state.signals, [hydrated])));
      this.patch({ signals: nextSignals });
      this.putFeedCache(pinned, workspaceId, place.conversationId, {
        place,
        signals: nextSignals,
        signalsNextCursor: this.state.signalsNextCursor,
        newerCursor: this.newerCursor,
        fetchedAtMs: this.now(),
        needsRevalidate: false,
      });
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
    const cacheKey = versionN !== null ? this.attachmentBlobCacheKey(pinned, workspaceId, input.fileId, versionN) : null;
    if (cacheKey) {
      const cached = this.attachmentBlobCache.get(cacheKey);
      if (cached) {
        this.attachmentBlobCache.delete(cacheKey);
        this.attachmentBlobCache.set(cacheKey, cached);
        return { blob: cached.blob, contentWarning: cached.contentWarning };
      }
    }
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
        if (versionN !== null) {
          this.putAttachmentBlobCache(pinned, workspaceId, input.fileId, versionN, blob, contentWarning);
        }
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
      if (versionN !== null) {
        this.putAttachmentBlobCache(pinned, workspaceId, input.fileId, versionN, blob, contentWarning);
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
   * Read the channel and direct-message lists after a channel command the server accepted.
   * A failed read leaves the lists as they were; the next refresh brings them up to date.
   */
  private async readConversationsAfterCommand(pinned: PinnedAccountContext, workspaceId: string): Promise<void> {
    try {
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "conversations", workspaceId, payload: conversationsRequest() });
      if (!pinned.isCurrent(workspaceId)) return;
      const { channels, conversations } = splitConversations(asArray(res.conversations), pinned.userId);
      this.patchIfChanged({ channels: this.preserveChannelMetadata(channels), conversations });
    } catch (error) {
      this.handleBackgroundError(error, pinned, workspaceId);
    }
  }

  /** After the open channel is archived or left, the person stands in #general. */
  private async leaveOpenChannel(channelId: string, pinned: PinnedAccountContext, workspaceId: string): Promise<void> {
    if (!pinned.isCurrent(workspaceId)) return;
    if (this.state.activeFeed?.kind !== "channel" || this.state.activeFeed.channelId !== channelId) return;
    const general = this.state.channels.find((channel) => channel.isGeneral) ?? this.state.channels[0] ?? null;
    if (general) await this.selectFeed({ kind: "channel", channelId: general.channelId });
  }

  /**
   * Star or unstar a channel for the signed-in person (`channel_preference_set`). The star is
   * shown at once and taken back if the server refuses.
   */
  async setChannelStarred(channelId: string, starred: boolean): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    const channel = this.state.channels.find((entry) => entry.channelId === channelId);
    if (!workspaceId || !channel) return;
    const pinned = this.requirePinned(workspaceId);
    const mark = (value: boolean) =>
      this.patchIfChanged({
        channels: this.state.channels.map((entry) => {
          if (entry.channelId !== channelId) return entry;
          const { starred: _starred, ...rest } = entry;
          return value ? { ...rest, starred: true } : rest;
        }),
      });
    mark(starred);
    try {
      await this.connection.command<Record<string, unknown>>(pinned, {
        commandId: this.generateId(),
        workspaceId,
        command: channelStarCommand(channel, starred),
      });
    } catch (error) {
      if (pinned.isCurrent(workspaceId)) mark(channel.starred === true);
      throw error;
    }
    await this.readConversationsAfterCommand(pinned, workspaceId);
  }

  /**
   * Mark channels or direct messages read through their newest message. A sidebar row for an
   * agent or a person can stand for more than one conversation, so this takes each of them.
   */
  async markConversationsRead(conversationIds: readonly string[]): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    const ids = [...new Set(conversationIds.map((id) => id.toLowerCase()))];
    if (!workspaceId || ids.length === 0) return;
    const pinned = this.requirePinned(workspaceId);
    const settled = await Promise.allSettled(
      ids.map((conversationId) =>
        this.connection.command<Record<string, unknown>>(pinned, {
          commandId: this.generateId(),
          workspaceId,
          command: markReadNowCommand(conversationId),
        }),
      ),
    );
    if (!pinned.isCurrent(workspaceId)) return;
    const read = new Set(ids.filter((_, index) => settled[index]?.status === "fulfilled"));
    if (read.size > 0) {
      this.patchIfChanged({
        channels: this.state.channels.map((entry) =>
          read.has(entry.conversationId.toLowerCase()) && entry.unreadCount > 0 ? { ...entry, unreadCount: 0 } : entry,
        ),
        conversations: this.state.conversations.map((entry) =>
          read.has(entry.conversationId.toLowerCase()) && entry.unreadCount > 0 ? { ...entry, unreadCount: 0 } : entry,
        ),
      });
    }
    const refused = settled.find((result): result is PromiseRejectedResult => result.status === "rejected");
    if (refused) throw refused.reason;
  }

  /** Rename a channel (`channel_rename`). The server judges who may and what name is free. */
  async renameChannel(channelId: string, name: string): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    const slug = channelSlugFrom(name);
    if (!workspaceId || !slug) return;
    const pinned = this.requirePinned(workspaceId);
    await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: { kind: "channel_rename", channel_id: channelId.toLowerCase(), slug },
    });
    if (!pinned.isCurrent(workspaceId)) return;
    this.patchIfChanged({
      channels: this.state.channels.map((entry) => (entry.channelId === channelId ? { ...entry, name: slug, slug } : entry)),
    });
    await this.readConversationsAfterCommand(pinned, workspaceId);
  }

  /** Archive a channel for everyone (`channel_archive`). The server judges who may. */
  async archiveChannel(channelId: string): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return;
    const pinned = this.requirePinned(workspaceId);
    await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: { kind: "channel_archive", channel_id: channelId.toLowerCase() },
    });
    if (!pinned.isCurrent(workspaceId)) return;
    this.feedCache.delete(this.feedCacheKey(pinned, workspaceId, channelId));
    this.patchIfChanged({ channels: this.state.channels.filter((entry) => entry.channelId !== channelId) });
    await this.leaveOpenChannel(channelId, pinned, workspaceId);
    await this.readConversationsAfterCommand(pinned, workspaceId);
  }

  /**
   * Leave a private channel (`channel_leave`). An open channel holds everyone in the workspace,
   * so the server refuses to let anyone leave one.
   */
  async leaveChannel(channelId: string): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return;
    const pinned = this.requirePinned(workspaceId);
    await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: { kind: "channel_leave", channel_id: channelId.toLowerCase() },
    });
    if (!pinned.isCurrent(workspaceId)) return;
    this.feedCache.delete(this.feedCacheKey(pinned, workspaceId, channelId));
    this.patchIfChanged({ channels: this.state.channels.filter((entry) => entry.channelId !== channelId) });
    await this.leaveOpenChannel(channelId, pinned, workspaceId);
    await this.readConversationsAfterCommand(pinned, workspaceId);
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

  private publishChannelMembers(
    id: string, members: readonly ChannelMemberRecord[], channels = this.state.channels,
  ) {
    const admittedAgentIds = members.filter((member) => member.kind === "agent").map((member) => member.id);
    this.patch({
      channels: channels.map((channel) => channel.channelId === id ? { ...channel, admittedAgentIds } : channel),
      channelMembersByChannel: { ...this.state.channelMembersByChannel, [id]: members },
      channelMembersLoaded: { ...this.state.channelMembersLoaded, [id]: true },
    });
  }

  /**
   * Loads live explicit channel memberships (`swarm_read.channel_members`) and channel creator
   * metadata (`swarm_read.channels`) for `channelId` so open and private channel access controls
   * reflect authoritative server state and exact `canManageChannel` gating.
   */
  async loadChannelAccess(channelId: string, fresh = false): Promise<readonly ChannelMemberRecord[]> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return [];
    const normalizedId = channelId.trim().toLowerCase();
    if (!normalizedId) return [];
    const pinned = this.requirePinned(workspaceId);
    // The active channel's tools and both composers share one result, including
    // empty rosters. A mutation waits for any earlier read, then verifies afresh.
    const pending = this.channelAccessReads.get(normalizedId);
    if (pending?.pinned.isCurrent(workspaceId)) {
      if (!fresh) return pending.result;
      await pending.result.catch(() => undefined);
      if (!pinned.isCurrent(workspaceId)) return [];
      const newer = this.channelAccessReads.get(normalizedId);
      if (newer && newer !== pending) return newer.result;
    }
    const token = Symbol("channelAccessRead");
    const result = this.readChannelAccess(pinned, workspaceId, normalizedId, token, fresh);
    this.channelAccessReads.set(normalizedId, { token, pinned, result });
    try {
      return await result;
    } finally {
      if (this.channelAccessReads.get(normalizedId)?.token === token) this.channelAccessReads.delete(normalizedId);
    }
  }

  private async readChannelAccess(
    pinned: PinnedAccountContext, workspaceId: string, normalizedId: string, token: symbol, fresh: boolean,
  ): Promise<readonly ChannelMemberRecord[]> {
    try {
      const [membersRes, channelsRes] = await Promise.all([
        this.connection.read<Record<string, unknown>>(pinned, {
          resource: "channel_members",
          workspaceId,
          payload: { channelId: normalizedId },
        }, undefined, { bypassSingleFlight: true }),
        this.connection
          .read<Record<string, unknown>>(pinned, { resource: "channels", workspaceId }, undefined,
            fresh ? { bypassSingleFlight: true } : undefined)
          .catch(() => null),
      ]);
      if (!pinned.isCurrent(workspaceId)) return [];
      if (this.channelAccessReads.get(normalizedId)?.token !== token) {
        if (fresh) throw new ChatSendRefusedError("Channel access changed. Try again.");
        return [];
      }
      const parsedMembers = asArray(membersRes.members ?? membersRes.items)
        .map(normalizeChannelMemberRow)
        .filter((row): row is ChannelMemberRecord => row !== null && row.channelId === normalizedId);

      if (fresh && !channelsRes) throw new ChatSendRefusedError("Could not verify channel access. Try again.");
      let nextChannels = this.state.channels;
      if (channelsRes) {
        const rows = new Map(asArray(channelsRes.channels ?? channelsRes.items).map((raw) => {
          const row = asRecord(raw);
          return [asNullableString(row.channel_id)?.toLowerCase(), row] as const;
        }));
        if (fresh && !rows.has(normalizedId)) throw new ChatSendRefusedError("This channel is no longer available.");
        nextChannels = nextChannels.map((channel) => {
          const row = rows.get(channel.channelId.toLowerCase());
          return row ? {
            ...channel,
            ...(channel.channelId.toLowerCase() === normalizedId ? parseChannelLead(row) : null),
            ...(row.visibility === "private" || row.visibility === "open" ? { isPrivate: row.visibility === "private" } : {}),
            createdByKind: row.created_by_kind === "user" || row.created_by_kind === "agent" ? row.created_by_kind : null,
            createdByPrincipal: asNullableString(row.created_by_principal),
            archivedAt: asNullableString(row.archived_at),
          } : channel;
        });
      }

      this.publishChannelMembers(normalizedId, parsedMembers, nextChannels);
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
    if (lead.mode === "agent" && !ownedAgentIdsForViewer(this.state.roster, pinned.userId).has(lead.principalId.toLowerCase())) {
      return { ok: false, message: "Choose a current channel agent." };
    }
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
      if (err.code === "lead_not_owner") return { ok: false, message: "Only the agent's owner can make it a lead. Nothing changed." };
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
    mention?: MentionAdmission,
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
      if (mention) {
        const [loaded, rows] = await Promise.all([
          this.refreshLists(["members", "roster"], { bypassSingleFlight: true }),
          this.loadChannelAccess(normalizedId, true),
        ]);
        const current = this.state.channels.find((row) => row.channelId.toLowerCase() === normalizedId);
        const feed = this.state.activeFeed;
        const target = members[0];
        if (!loaded || !pinned.isCurrent(workspaceId) || !mention.isCurrent() ||
          feed?.kind !== "channel" || feed.channelId.toLowerCase() !== normalizedId ||
          !current || current.isPrivate !== mention.isPrivate || target?.kind !== "agent" || members.length !== 1 ||
          this.state.channelMembersByChannel[normalizedId] !== rows ||
          (current.isPrivate && !rows.some((row) => row.kind === "user" && row.id === pinned.userId))) {
          return { ok: false, message: "Channel access changed. Pick the agent again." };
        }
        const scope = channelMentions({
          channel: current, channelMembers: rows, members: this.state.members, agents: this.state.roster, viewerUserId: pinned.userId,
        });
        const choice = scope.outside.find((row) => row.entity.id === target.id);
        if (!scope.canAdd || !scope.canRequest(target.id) || !choice || (choice.label ?? choice.name) !== mention.name) {
          return { ok: false, message: "Channel access changed. Pick the agent again." };
        }
      }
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
      this.channelAccessReads.delete(normalizedId);
      const returned = Array.isArray(res.members)
        ? res.members
            .map(normalizeChannelMemberRow)
            .filter((row): row is ChannelMemberRecord => row !== null && row.channelId === normalizedId)
        : null;
      if (returned) {
        this.publishChannelMembers(normalizedId, returned);
        return { ok: true, members: returned };
      }
      const refreshed = await this.loadChannelAccess(normalizedId, true);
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
      this.channelAccessReads.delete(normalizedId);
      const returned = Array.isArray(res.members)
        ? res.members
            .map(normalizeChannelMemberRow)
            .filter((row): row is ChannelMemberRecord => row !== null && row.channelId === normalizedId)
        : (this.state.channelMembersByChannel[normalizedId] ?? []).filter(
            (entry) => !(entry.kind === member.kind && entry.id.toLowerCase() === member.id.toLowerCase()),
          );
      // The member removal trigger resets a named lead to workspace inheritance.
      const channels = this.state.channels.map((row) =>
        row.channelId === normalizedId && row.leadMode === "agent" && member.kind === "agent" &&
        row.leadAgentPrincipalId === member.id && !returned.some((item) => item.kind === "agent" && item.id === member.id)
          ? { ...row, leadMode: "workspace" as const, leadAgentPrincipalId: null }
          : row);
      this.publishChannelMembers(normalizedId, returned, channels);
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
  private resolveBrainMatch(
    target:
      | string
      | {
          readonly topic?: string;
          readonly fileId?: string | null;
          readonly channelId?: string | null;
        },
  ): BrainTopicSummary | null {
    const request = typeof target === "string" ? { topic: target } : target;
    if (request.fileId) {
      const wantId = request.fileId.toLowerCase();
      return this.state.brainTopics.find((item) => item.fileId?.toLowerCase() === wantId) ?? null;
    }
    if (request.topic) {
      const channelId = request.channelId ?? null;
      const channel = channelId ? this.state.channels.find((c) => c.channelId.toLowerCase() === channelId.toLowerCase()) : null;
      const effectiveChannelId = channel?.isGeneral ? null : channelId;
      return resolveBrainLinkTarget(request.topic, this.state.brainTopics, effectiveChannelId);
    }
    return null;
  }

  /** Prefetch one Brain Wiki page into the account-and-workspace-scoped version-keyed cache without opening it. */
  async prefetchBrainTopic(
    target:
      | string
      | {
          readonly topic?: string;
          readonly fileId?: string | null;
          readonly channelId?: string | null;
        },
  ): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || this.state.authRecoveryRequired) return;
    const match = this.resolveBrainMatch(target);
    if (!match || !match.fileId || match.currentVersion === undefined) return;
    let pinned: PinnedAccountContext;
    try {
      pinned = this.requirePinned(workspaceId);
    } catch {
      return;
    }
    const cacheKey = this.brainPageCacheKey(pinned, workspaceId, match.fileId, match.currentVersion);
    if (this.brainPageCache.has(cacheKey)) return;
    try {
      const { blob } = await this.loadAttachmentBlob({
        fileId: match.fileId,
        versionN: match.currentVersion,
      });
      if (!pinned.isCurrent(workspaceId)) return;
      const body = await blob.text();
      if (!pinned.isCurrent(workspaceId)) return;
      const detail: BrainPageDetail = {
        fileId: match.fileId,
        topic: match.topic,
        title: brainPageTitleFromMarkdown(match.topic, body),
        body,
        currentVersion: match.currentVersion,
        updatedAt: match.updatedAt,
        ...(match.updatedByKind !== undefined ? { updatedByKind: match.updatedByKind } : {}),
        updatedBy: match.updatedBy,
        backlinks: [],
        scope: match.scope,
        channelId: match.channelId,
        channelSlug: match.channelSlug,
      };
      this.putBrainPageCache(pinned, workspaceId, match.fileId, match.currentVersion, detail);
    } catch (error) {
      this.handleBackgroundError(error, pinned, workspaceId);
    }
  }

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
    const match = this.resolveBrainMatch(target);
    if (!match || !match.fileId) return null;

    if (match.currentVersion !== undefined) {
      const cached = this.getBrainPageCache(pinned, workspaceId, match.fileId, match.currentVersion);
      if (cached) {
        this.brainOpenSeq += 1;
        this.patch({ activeBrainPage: cached });
        return cached;
      }
    }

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
    this.putBrainPageCache(pinned, workspaceId, match.fileId, match.currentVersion, detail);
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
    this.invalidateFileCaches(pinned, workspaceId, uploaded.fileId);
    this.putBrainPageCache(pinned, workspaceId, uploaded.fileId, uploaded.versionN, detail);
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
      readonly maxAgeMs?: number;
    } = {},
  ): Promise<readonly BrainMemoryRecord[]> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || this.state.authRecoveryRequired) return [];
    const pinned = this.requirePinned(workspaceId);
    const unfiltered =
      !options.query &&
      (!options.scope || options.scope === "merged") &&
      !options.channelId;
    if (
      unfiltered &&
      options.maxAgeMs &&
      options.maxAgeMs > 0 &&
      this.state.brainMemoriesLoaded &&
      this.brainMemoriesLoadedAtMs > 0 &&
      this.now() - this.brainMemoriesLoadedAtMs <= options.maxAgeMs
    ) {
      return this.state.brainMemories;
    }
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
        this.brainMemoriesLoadedAtMs = this.now();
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
   * Requires an affirmative `{ status: "accepted", ok: true }` receipt before patching local state.
   */
  async renameAgent(principalId: string, name: string): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || !name.trim()) return;
    const pinned = this.requirePinned(workspaceId);
    const res = await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: { kind: "rename_agent", principal_id: principalId, name: name.trim() },
    });
    assertAcceptedCommandReceipt(res, "agent rename");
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
          const res = await this.connection.command<Record<string, unknown>>(pinned, {
            commandId,
            workspaceId,
            command: removalCommand(scope, principalId),
          });
          assertAcceptedCommandReceipt(res, "agent removal");
        } catch (error) {
          // Refused, or the answer was lost or unreadable: the rows come back, and the error goes on
          // to the dialog as it was thrown so workspace removals settle through outcome(). Never into
          // another account or workspace.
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
  async refreshWaiting(options: { readonly ifIdle?: boolean; readonly maxAgeMs?: number } = {}): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || this.state.authRecoveryRequired) return;
    if (
      options.maxAgeMs &&
      options.maxAgeMs > 0 &&
      this.state.waitingAsksLoaded &&
      this.state.waitingTodosLoaded &&
      !this.state.waitingAsksFailed &&
      !this.state.waitingTodosFailed &&
      this.waitingLoadedAtMs > 0 &&
      this.now() - this.waitingLoadedAtMs <= options.maxAgeMs
    ) {
      return;
    }
    if (options.ifIdle && this.waitingRefreshToken !== null) return;
    const token = Symbol("waitingRefresh");
    this.waitingRefreshToken = token;
    const pinned = this.requirePinned(workspaceId);
    try {
      const patch = await this.readWaitingQueues(pinned, workspaceId);
      if (!pinned.isCurrent(workspaceId) || this.waitingRefreshToken !== token) return;
      if (patch.waitingAsksFailed !== true && patch.waitingTodosFailed !== true) {
        this.waitingLoadedAtMs = this.now();
      }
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

  private knownTodoVersion(todoId: string): number | null {
    const lower = todoId.toLowerCase();
    const full = this.state.todos.find((t) => t.todoId.toLowerCase() === lower);
    if (full) return full.version;
    const waiting = this.state.waitingTodos.find((t) => t.todo_id.toLowerCase() === lower);
    return typeof waiting?.version === "number" ? waiting.version : null;
  }

  /** Prefetch a to-do's full detail and comments into the account-and-workspace-scoped version-keyed cache. */
  async prefetchTodoDetail(todoId: string): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || this.state.authRecoveryRequired) return;
    let pinned: PinnedAccountContext;
    try {
      pinned = this.requirePinned(workspaceId);
    } catch {
      return;
    }
    const knownVersion = this.knownTodoVersion(todoId);
    if (knownVersion !== null && this.todoDetailCache.has(this.todoDetailCacheKey(pinned, workspaceId, todoId, knownVersion))) {
      return;
    }
    try {
      const res = await this.connection.read<Record<string, unknown>>(pinned, {
        resource: "household",
        workspaceId,
        payload: { tool: "todo_read", arguments: { seat: HOUSEHOLD_HUMAN_SEAT, todo_id: todoId } },
      });
      if (!pinned.isCurrent(workspaceId)) return;
      const detail = normalizeTodoItem(res.todo);
      if (!detail) return;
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
      this.putTodoDetailCache(pinned, workspaceId, detail, comments);
    } catch (error) {
      this.handleBackgroundError(error, pinned, workspaceId);
    }
  }

  async readTodoDetail(todoId: string, openDetail = true): Promise<TodoItem | null> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return null;
    const pinned = this.requirePinned(workspaceId);
    const knownVersion = this.knownTodoVersion(todoId);
    if (knownVersion !== null) {
      const cached = this.getTodoDetailCache(pinned, workspaceId, todoId, knownVersion);
      if (cached) {
        if (!openDetail) return cached.detail.todoId === todoId ? cached.detail : null;
        this.patch({
          activeTodoDetail: cached.detail,
          activeTodoComments: cached.comments,
          todos: this.state.todos.some((t) => t.todoId === cached.detail.todoId)
            ? this.state.todos.map((t) => (t.todoId === cached.detail.todoId ? cached.detail : t))
            : [cached.detail, ...this.state.todos],
        });
        return cached.detail;
      }
    }
    const res = await this.connection.read<Record<string, unknown>>(pinned, {
      resource: "household",
      workspaceId,
      payload: { tool: "todo_read", arguments: { seat: HOUSEHOLD_HUMAN_SEAT, todo_id: todoId } },
    });
    if (!pinned.isCurrent(workspaceId)) return null;
    const detail = normalizeTodoItem(res.todo);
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
      this.putTodoDetailCache(pinned, workspaceId, detail, comments);
    }
    if (!openDetail) return detail?.todoId === todoId ? detail : null;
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
        this.invalidateTodoDetailCache(current.todoId);
        this.patch({
          todos: this.state.todos.map((t) => (t.todoId === current.todoId ? current : t)),
          ...(this.state.activeTodoDetail?.todoId === current.todoId ? { activeTodoDetail: current } : {}),
          error: TODO_CONFLICT_MESSAGE,
        });
      } else {
        this.invalidateTodoDetailCache();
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
    this.invalidateTodoDetailCache(updated.todoId);
    this.waitingLoadedAtMs = 0;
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
      readonly maxAgeMs?: number;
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
    if (
      !hasFilter &&
      filter?.maxAgeMs &&
      filter.maxAgeMs > 0 &&
      this.state.listsLoaded &&
      !this.state.failedReads.includes("files") &&
      this.filesLoadedAtMs > 0 &&
      this.now() - this.filesLoadedAtMs <= filter.maxAgeMs
    ) {
      return this.state.files;
    }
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
        this.filesLoadedAtMs = this.now();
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
      this.invalidateFileCaches(pinned, workspaceId, normalizedId);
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

  /**
   * Gently pre-warms likely next navigation targets inside the active workspace with bounded
   * concurrency so first-time clicks on sidebar channels, DMs, Brain pages, and To-Do details
   * render instantaneously. Strictly fenced to the active pinned context and never mutates UI.
   */
  async warmWorkspaceNavigation(options: { readonly maxFeeds?: number; readonly includeSections?: boolean } = {}): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || !this.state.listsLoaded || this.state.authRecoveryRequired) return;
    let pinned: PinnedAccountContext;
    try {
      pinned = this.requirePinned(workspaceId);
    } catch {
      return;
    }
    const activeConvId = this.activePlace()?.conversationId?.toLowerCase() ?? null;
    const maxFeeds = options.maxFeeds ?? 5;
    const targets: ActiveFeedTarget[] = [];
    for (const ch of this.state.channels) {
      if (ch.archivedAt || ch.channelId.toLowerCase() === activeConvId) continue;
      targets.push({ kind: "channel", channelId: ch.channelId });
      if (targets.length >= maxFeeds) break;
    }
    for (const dm of this.state.conversations) {
      if (dm.conversationId.toLowerCase() === activeConvId) continue;
      targets.push({ kind: "conversation", conversationId: dm.conversationId });
      if (targets.length >= maxFeeds + 2) break;
    }
    const jobs: Array<() => Promise<unknown>> = targets.map((t) => () => this.prefetchFeed(t));
    if (options.includeSections !== false) {
      if (!this.state.brainMemoriesLoaded) {
        jobs.push(() => this.refreshBrainMemories({ maxAgeMs: 30_000 }));
      }
      const firstBrainFileId = this.state.brainTopics.find((t) => Boolean(t.fileId))?.fileId;
      if (firstBrainFileId) {
        jobs.push(() => this.prefetchBrainTopic({ fileId: firstBrainFileId }));
      }
      const firstTodo = this.state.waitingTodos[0]?.todo_id ?? this.state.todos[0]?.todoId;
      if (firstTodo) {
        jobs.push(() => this.prefetchTodoDetail(firstTodo));
      }
    }
    // Bounded concurrency of 3 so we never starve interactive requests.
    let cursor = 0;
    const worker = async () => {
      while (cursor < jobs.length) {
        if (!pinned.isCurrent(workspaceId) || this.state.authRecoveryRequired) return;
        const idx = cursor;
        cursor += 1;
        await jobs[idx]!().catch(() => {});
      }
    };
    await Promise.all([worker(), worker(), worker()]);
  }

  destroy(): void {
    if (this.activeAbort) {
      this.activeAbort.abort();
      this.activeAbort = null;
    }
    if (this.accountOverviewAbort) {
      this.accountOverviewAbort.abort();
      this.accountOverviewAbort = null;
    }
    this.unsubAccounts();
    this.unsubConnection();
    this.clearWorkspaceLocalCaches();
    this.workspaceSnapshots.clear();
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
