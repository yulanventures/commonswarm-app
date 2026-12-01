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
  FILE_CONTENT_WARNING,
  TODO_CONFLICT_MESSAGE,
  TODO_DECISION_NOTE_LIMIT,
  evaluateInlineOfferTerms,
  type ActiveFeedTarget,
  type AgentSeatRecord,
  type BrainPageDetail,
  type BrainTopicSummary,
  type ChannelRecord,
  type ConnectionStatus,
  type ConversationRecord,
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
  type WorkspaceFileRecord,
  type WorkspaceMemberRecord,
  type WorkspaceSignalEvent,
  type WorkspaceSummary,
} from "../../contracts/src/index.ts";
import type { ShellAccountManager } from "./account-manager.ts";
import { StaleContextError, type ShellConnectionManager } from "./connection-manager.ts";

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

  // Files
  readonly files: readonly WorkspaceFileRecord[];

  // Human Invitations
}

export interface WorkspaceControllerOptions {
  readonly accounts: ShellAccountManager;
  readonly connection: ShellConnectionManager;
  readonly generateId?: () => string;
}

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
  const offer =
    rawOffer && typeof rawOffer.offer_id === "string" && offerTo
      ? {
          offerId: rawOffer.offer_id,
          to: offerTo,
          deciderUserId: asString(rawOffer.decider_user_id),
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
  const gateClear = typeof r.gate_clear === "boolean" ? r.gate_clear : gateObj.clear !== false;

  return {
    todoId,
    version: asNumber(r.version, 1),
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

function normalizeBrainTopic(raw: unknown): BrainTopicSummary | null {
  const r = asRecord(raw);
  const topic = asString(r.topic ?? r.slug ?? r.key);
  if (!topic) return null;
  return {
    topic,
    title: asString(r.title, topic),
    updatedAt: asNullableString(r.updated_at),
    updatedBy: asNullableString(r.updated_by_name ?? r.updated_by),
    excerpt: asString(r.excerpt ?? r.summary, ""),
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
  return {
    fileId,
    name: asString(r.name ?? r.filename, "file"),
    contentType: asString(r.content_type, "application/octet-stream"),
    sizeBytes: asNumber(r.size_bytes, 0),
    sha256: asNullableString(r.sha256),
    uploadedBy: asNullableString(r.uploaded_by_name ?? r.uploaded_by),
    uploadedAt: asNullableString(r.committed_at ?? r.created_at ?? r.uploaded_at),
    downloadUrl: safeHttpsDownloadUrl(r.download_url ?? r.signed_url),
    contentWarning: FILE_CONTENT_WARNING,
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

function workspacesFrom(res: Record<string, unknown>): WorkspaceSummary[] {
  return asArray(res.workspaces ?? res.items)
    .map((w): WorkspaceSummary | null => {
      const r = asRecord(w);
      const workspaceId = asString(r.workspace_id ?? r.id);
      if (!workspaceId) return null;
      const role = r.role === "owner" || r.role === "admin" ? r.role : "member";
      return { workspaceId, name: asString(r.name, "Workspace"), role, orgId: asNullableString(r.org_id), archivedAt: asNullableString(r.archived_at) };
    })
    .filter((w): w is WorkspaceSummary => w !== null);
}

export class WorkspaceController {
  private readonly accounts: ShellAccountManager;
  private readonly connection: ShellConnectionManager;
  private readonly generateId: () => string;
  private readonly listeners = new Set<() => void>();
  private readonly unsubAccounts: () => void;
  private readonly unsubConnection: () => void;

  private lastSeenLoginId: string | null;
  private lastSeenWorkspaceId: string | null;
  private activeAbort: AbortController | null = null;
  private state: WorkspaceControllerState;

  constructor(options: WorkspaceControllerOptions) {
    this.accounts = options.accounts;
    this.connection = options.connection;
    this.generateId = options.generateId ?? (() => globalThis.crypto.randomUUID());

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
      roster: [],
      members: [],
      h0Credentials: [],
      overview: null,
      failedReads: [],
      todosRefusal: null,
      todos: [],
      activeTodoDetail: null,
      activeTodoComments: [],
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
        roster: [],
        members: [],
        h0Credentials: [],
        overview: null,
        failedReads: [],
        todosRefusal: null,
        todos: [],
        activeTodoDetail: null,
        activeTodoComments: [],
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
    this.patch({ section, error: null });
  }

  setActiveThreadRoot(signalId: string | null): void {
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
      this.patch({ workspaces: workspacesFrom(wsRes), loading: false, authRecoveryRequired: false });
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
      this.patch({ workspaces: workspacesFrom(res) });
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
  async selectWorkspace(workspaceId: string): Promise<void> {
    this.accounts.setActiveWorkspace(workspaceId);
    const pinned = this.requirePinned(workspaceId);
    const signal = this.abortPending();
    this.patch({ loading: true, error: null });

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
      return { [list]: [] };
    };
    try {
      const [convRes, lists] = await Promise.all([
        // Channels, #general, direct messages and groups all come from this one read. A failure
        // here is the workspace failing to load, so it is not turned into an empty list.
        this.connection.read<Record<string, unknown>>(pinned, { resource: "conversations", workspaceId, payload: conversationsRequest() }, signal),
        Promise.all(WORKSPACE_LISTS.map((list) => this.readList(list, pinned, workspaceId, signal).catch(orRecord(list)))),
      ]);
      if (!pinned.isCurrent(workspaceId)) return;

      const { channels, conversations } = splitConversations(asArray(convRes.conversations), pinned.userId);
      // The Brain reads this used (`memory_search`, `memory_get`) are open to agents only. For a
      // person the read edge answers 401, which the connection treats as an expired session, so
      // they are not sent. The Brain section says it is not available until it reads another way.
      const brainTopics: BrainTopicSummary[] = [];

      const defaultChannel = channels.find((c) => c.isGeneral) ?? channels[0] ?? null;
      const activeFeed: ActiveFeedTarget | null = defaultChannel
        ? { kind: "channel", channelId: defaultChannel.channelId }
        : conversations[0]
          ? { kind: "conversation", conversationId: conversations[0].conversationId }
          : null;

      this.patch({
        channels,
        conversations,
        brainTopics,
        ...Object.assign({}, ...lists),
        failedReads: failed,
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
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "home_overview" }, signal);
      const overview = workspaceOverviewFrom(res, workspaceId);
      if (!overview) throw new Error("The home overview did not describe this workspace.");
      return { overview };
    }
    const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "files", workspaceId }, signal);
    return { files: asArray(res.files ?? res.items).map(normalizeFile).filter((x): x is WorkspaceFileRecord => x !== null) };
  }

  /**
   * Read the people and the agents again. Someone who joins while the app is open can then be
   * named: a tag is read against the people and the agents, and a name that is not in them goes
   * out as plain words. A failure says nothing and leaves what was shown as it was.
   *
   * What the agents are doing is a separate, heavier read (`refreshOverview`).
   */
  async refreshPeople(): Promise<void> {
    await this.refreshLists(["members", "roster"]);
  }

  /**
   * Read again what the agents are doing. The server works this out for every workspace the
   * person is in, not only the open one, so it is asked only by the page that shows it
   * (`sectionKeepsOverviewLive`). A failure keeps the facts that were shown.
   */
  async refreshOverview(): Promise<void> {
    await this.refreshLists(["overview"]);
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
    this.patch({
      ...Object.assign({}, ...loaded.map((r) => r.patch)),
      failedReads: this.state.failedReads.filter((list) => !loaded.some((r) => r.list === list)),
    });
  }

  /**
   * Read again the lists that failed when the workspace loaded. The open place, its messages
   * and any open thread are left as they are: only the lists that failed are touched.
   */
  async retryFailedReads(options: { readonly except?: readonly WorkspaceListName[] } = {}): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    // `except`: lists the caller does not want asked for now (the timer leaves the heavy
    // overview alone unless its page is open).
    const failed = this.state.failedReads.filter((list) => !options.except?.includes(list));
    if (!workspaceId || failed.length === 0 || this.state.authRecoveryRequired) return;
    const pinned = this.requirePinned(workspaceId);
    const results = await Promise.all(
      failed.map(async (list) => {
        try {
          return { list, patch: await this.readList(list, pinned, workspaceId) };
        } catch (error) {
          // Refused again: the reason may have changed, and it is not an outage.
          if (error instanceof HouseholdRefusedError && list === "todos" && pinned.isCurrent(workspaceId) && this.state.todosRefusal !== error.reason) {
            this.patch({ todosRefusal: error.reason });
          }
          this.handleBackgroundError(error, pinned, workspaceId);
          return null;
        }
      }),
    );
    if (!pinned.isCurrent(workspaceId)) return;
    const loaded = results.filter((r): r is { list: WorkspaceListName; patch: Partial<WorkspaceControllerState> } => r !== null);
    if (loaded.length === 0) return;
    this.patch({
      ...Object.assign({}, ...loaded.map((r) => r.patch)),
      failedReads: this.state.failedReads.filter((list) => !loaded.some((r) => r.list === list)),
    });
  }

  /**
   * A realtime event says only that something was posted. The message itself is read from
   * history, so what appears is the real row and never a placeholder.
   */
  private handleRealtimeSignal(pinned: PinnedAccountContext, workspaceId: string, event: WorkspaceSignalEvent): void {
    if (!pinned.isCurrent(workspaceId) || event.workspaceId !== workspaceId) return;
    if (this.state.signals.some((s) => s.id === event.id)) return;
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

  /** One timed re-read of the open place at a time. */
  private feedRefreshInFlight = false;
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

  /** Read messages newer than the last one shown in the open place. Safe to call on a timer. */
  async refreshActiveFeed(): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    const place = this.activePlace();
    if (!workspaceId || !place || this.state.section !== "channels") return;
    if (this.state.authRecoveryRequired || this.feedRefreshInFlight) return;
    this.feedRefreshInFlight = true;
    try {
      await this.readNewerSignals(this.requirePinned(workspaceId), workspaceId, place);
    } finally {
      this.feedRefreshInFlight = false;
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
        this.patch({ channels: this.state.channels.map((c) => (c.conversationId === place.conversationId ? { ...c, unreadCount: 0 } : c)) });
      } else {
        this.patch({ conversations: this.state.conversations.map((c) => (c.conversationId === place.conversationId ? { ...c, unreadCount: 0 } : c)) });
      }
    } catch (error) {
      // Not sent, so the same position may be tried again when the person next looks.
      if (this.lastReadPosition === position) this.lastReadPosition = null;
      this.handleBackgroundError(error, pinned, workspaceId);
    }
  }

  /** Read the channel and direct-message lists again, for unread counts and new places. */
  async refreshConversations(): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || this.state.authRecoveryRequired) return;
    const pinned = this.requirePinned(workspaceId);
    try {
      const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "conversations", workspaceId, payload: conversationsRequest() });
      if (!pinned.isCurrent(workspaceId)) return;
      this.patch(splitConversations(asArray(res.conversations), pinned.userId));
    } catch (error) {
      this.handleBackgroundError(error, pinned, workspaceId);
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
        .filter((s): s is SignalRecord => s !== null);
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
    if (!before) this.newerCursor = null;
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
        .filter((s): s is SignalRecord => s !== null);
      // A page is oldest first, so an older page goes on top.
      const signals = withReplyCounts(before ? inServerOrder(mergeSignals(page, this.state.signals)) : page);
      if (!before) this.newerCursor = laterCursor(this.newerCursor, newerCursorOf(res));
      this.patch({ signals, signalsNextCursor: olderCursorOf(res) });
    } catch (error) {
      this.handleError(error, pinned, workspaceId);
    }
  }

  /**
   * Post to the active channel or direct message, or reply in a thread there.
   *
   * Resolves true once the server has accepted the message, whatever happens next: if the reply
   * cannot be read as a message, or the person has moved to another place, the message is still
   * posted and must not be offered for sending again. Resolves false only when nothing was sent.
   * Rejects when the server refuses or cannot be reached, so the caller keeps the text.
   */
  async postSignal(input: { body: string; parentSignalId?: string | null; kind?: "note" | "ask" }): Promise<boolean> {
    const workspaceId = this.state.activeWorkspaceId;
    const place = this.activePlace();
    const body = input.body.trim();
    if (!workspaceId || !place || !body) return false;
    const pinned = this.requirePinned(workspaceId);
    // Who the body names, read against the people and agents loaded. Only a channel carries a
    // list. When the body may name someone and that cannot be read, nothing is sent.
    let mentions: Awaited<ReturnType<typeof mentionsForBody>> = { ok: true, mentions: [] };
    if (place.kind === "channel") {
      const namesLoaded = !this.state.failedReads.includes("members") && !this.state.failedReads.includes("roster");
      mentions = mentionsForBody(body, namesLoaded ? workspaceMentionTargets(this.state.members, this.state.roster) : null);
      if (!mentions.ok) throw new ChatSendRefusedError(mentions.reason);
    }
    const res = await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: postSignalCommand({
        body,
        place,
        ...(input.kind ? { signalKind: input.kind } : {}),
        threadRootId: input.parentSignalId ?? null,
        ...(place.kind === "channel" ? { mentions: mentions.mentions } : {}),
      }),
    });
    if (!pinned.isCurrent(workspaceId) || this.activePlace()?.conversationId !== place.conversationId) return true;
    // The message is shown by reading what is newer, so it takes its place in the server's order
    // behind anything that landed just before it. If that read does not bring it (it failed, or
    // there is more than a page of newer rows), the accepted row is shown anyway.
    await this.readNewerSignals(pinned, workspaceId, place);
    if (!pinned.isCurrent(workspaceId) || this.activePlace()?.conversationId !== place.conversationId) return true;
    const created = signalFromRow(res.signal, { workspaceId, place, nameOf: this.nameOf });
    if (created && !this.state.signals.some((s) => s.id === created.id)) {
      this.patch({ signals: withReplyCounts(inServerOrder(mergeSignals(this.state.signals, [created]))) });
    }
    return true;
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
    this.patch({ channels, conversations });
    return channels.find((channel) => channel.slug === slug) ?? null;
  }

  // --- Company Brain / Wiki ---

  /** Not available to people yet (see the note where the workspace loads). Makes no request. */
  async openBrainTopic(_topic: string): Promise<BrainPageDetail | null> {
    return null;
  }

  /** Not available to people yet. Rejects without a request, so nothing looks saved. */
  async saveBrainTopic(_input: { topic: string; title: string; body: string }): Promise<BrainPageDetail | null> {
    throw new Error("Brain is not available in this app yet.");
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
        await this.connection.command(pinned, { commandId, workspaceId, command: removalCommand(scope, principalId) });
        if (!pinned.isCurrent(workspaceId)) return;
        // Its old messages keep its name; it is off the roster.
        this.patch({ roster: this.state.roster.filter((agent) => agent.principalId !== principalId) });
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

  async readTodoDetail(todoId: string): Promise<TodoItem | null> {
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
    this.patch({
      todos: exists
        ? this.state.todos.map((t) => (t.todoId === updated.todoId ? updated : t))
        : [updated, ...this.state.todos],
      ...(this.state.activeTodoDetail?.todoId === updated.todoId ? { activeTodoDetail: updated } : {}),
      error: null,
    });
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
    const res = await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: requestId,
      workspaceId,
      command: {
        kind: "household_tool",
        tool: "todo_create",
        arguments: { seat: HOUSEHOLD_HUMAN_SEAT,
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
      },
    });
    if (!pinned.isCurrent(workspaceId)) return { status: "refused", reason: "stale_context" };
    return this.applyTodoOutcome(res);
  }

  /**
   * Always sends base_version on todo_start (closing F-09 optimistic concurrency).
   */
  async startTodo(todo: TodoItem): Promise<TodoCommandResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { status: "refused", reason: "workspace_required" };
    const pinned = this.requirePinned(workspaceId);
    const requestId = this.generateId();
    const res = await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: requestId,
      workspaceId,
      command: {
        kind: "household_tool",
        tool: "todo_start",
        arguments: { seat: HOUSEHOLD_HUMAN_SEAT,
          request_id: requestId,
          todo_id: todo.todoId,
          base_version: todo.version,
        },
      },
    });
    if (!pinned.isCurrent(workspaceId)) return { status: "refused", reason: "stale_context" };
    return this.applyTodoOutcome(res);
  }

  async setTodoState(todo: TodoItem, state: TodoState): Promise<TodoCommandResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { status: "refused", reason: "workspace_required" };
    const pinned = this.requirePinned(workspaceId);
    const requestId = this.generateId();
    const res = await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: requestId,
      workspaceId,
      command: {
        kind: "household_tool",
        tool: "todo_set_state",
        arguments: { seat: HOUSEHOLD_HUMAN_SEAT,
          request_id: requestId,
          todo_id: todo.todoId,
          base_version: todo.version,
          state,
        },
      },
    });
    if (!pinned.isCurrent(workspaceId)) return { status: "refused", reason: "stale_context" };
    return this.applyTodoOutcome(res);
  }

  async decideApproval(todo: TodoItem, decision: "approve" | "decline", note?: string): Promise<TodoCommandResult> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return { status: "refused", reason: "workspace_required" };
    if (todo.kind !== "approval") return { status: "refused", reason: "invalid_transition" };
    if (note && Array.from(note).length > TODO_DECISION_NOTE_LIMIT) {
      return { status: "refused", reason: "notes_invalid" };
    }
    const pinned = this.requirePinned(workspaceId);
    const res = await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: {
        kind: "household_todo_decide",
        todo_id: todo.todoId,
        base_version: todo.version,
        decision,
        ...(note !== undefined ? { note } : {}),
      },
    });
    if (!pinned.isCurrent(workspaceId)) return { status: "refused", reason: "stale_context" };
    return this.applyTodoOutcome(res);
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
    const res = await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: {
        kind: "household_todo_answer",
        todo_id: todo.todoId,
        offer_id: todo.offer.offerId,
        base_version: todo.version,
        answer,
      },
    });
    if (!pinned.isCurrent(workspaceId)) return { status: "refused", reason: "stale_context" };
    return this.applyTodoOutcome(res);
  }

  // --- Files (Untrusted Bytes Always Flagged) ---

  async refreshFiles(): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return;
    const pinned = this.requirePinned(workspaceId);
    const res = await this.connection.read<Record<string, unknown>>(pinned, { resource: "files", workspaceId });
    if (!pinned.isCurrent(workspaceId)) return;
    const files = asArray(res.files ?? res.items).map(normalizeFile).filter((x): x is WorkspaceFileRecord => x !== null);
    this.patch({ files, failedReads: this.state.failedReads.filter((list) => list !== "files") });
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
