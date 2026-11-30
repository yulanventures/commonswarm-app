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
  type HumanInvitationRecord,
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

  // Todos & Waiting-on-You
  readonly todos: readonly TodoItem[];
  readonly activeTodoDetail: TodoItem | null;
  readonly activeTodoComments: readonly TodoCommentRecord[];

  // Files
  readonly files: readonly WorkspaceFileRecord[];

  // Human Invitations
  readonly invitations: readonly HumanInvitationRecord[];
}

export interface WorkspaceControllerOptions {
  readonly accounts: ShellAccountManager;
  readonly connection: ShellConnectionManager;
  readonly generateId?: () => string;
}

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

function normalizeChannel(raw: unknown): ChannelRecord | null {
  const r = asRecord(raw);
  const channelId = asString(r.channel_id ?? r.id);
  if (!channelId) return null;
  const name = asString(r.name, "general");
  return {
    channelId,
    name,
    slug: asString(r.slug, name.toLowerCase().replace(/[^a-z0-9-]+/g, "-")),
    isGeneral: r.is_general === true || name.toLowerCase() === "general",
    isPrivate: r.is_private === true || r.visibility === "private",
    unreadCount: asNumber(r.unread_count, 0),
    archivedAt: asNullableString(r.archived_at),
  };
}

function normalizeConversation(raw: unknown): ConversationRecord | null {
  const r = asRecord(raw);
  const conversationId = asString(r.conversation_id ?? r.id);
  if (!conversationId) return null;
  const kind = r.kind === "group_dm" ? "group_dm" : "dm";
  const participants = asArray(r.participants).map((p) => {
    const rec = asRecord(p);
    return asString(rec.display_name ?? rec.name, "Member");
  });
  return {
    conversationId,
    kind,
    title: asString(r.title, participants.join(", ") || "Direct Message"),
    participantNames: participants,
    unreadCount: asNumber(r.unread_count, 0),
    lastActivityAt: asNullableString(r.last_activity_at ?? r.updated_at),
  };
}

function normalizeSignal(raw: unknown, workspaceId: string): SignalRecord | null {
  const r = asRecord(raw);
  const id = asString(r.id ?? r.signal_id);
  if (!id) return null;
  const authorKind = r.from_kind === "agent" || r.from_principal ? "agent" : "user";
  const authorId = asString(r.from_principal ?? r.from_user ?? asRecord(r.author).id, "unknown");
  const displayName = asString(
    r.from_display_name ?? r.from_name ?? asRecord(r.author).displayName ?? asRecord(r.author).name,
    authorKind === "agent" ? "Agent" : "Member",
  );
  return {
    id,
    workspaceId: asString(r.workspace_id, workspaceId),
    channelId: asNullableString(r.channel_id),
    conversationId: asNullableString(r.conversation_id),
    parentSignalId: asNullableString(r.parent_signal_id),
    kind: asString(r.kind, "note"),
    body: asString(r.body),
    author: { kind: authorKind, id: authorId, displayName },
    createdAt: asString(r.created_at),
    replyCount: asNumber(r.reply_count, 0),
    attachmentFileIds: asArray(r.attachment_file_ids).filter((x): x is string => typeof x === "string"),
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

function normalizeAgentSeat(raw: unknown): AgentSeatRecord | null {
  const r = asRecord(raw);
  const principalId = asString(r.principal_id ?? r.id);
  if (!principalId) return null;
  const rawStatus = asString(r.status ?? asRecord(r.work_status).work, "idle");
  const status: AgentSeatRecord["status"] =
    rawStatus === "working" || rawStatus === "idle" || rawStatus === "disconnected" || rawStatus === "paused" || rawStatus === "revoked"
      ? rawStatus
      : "idle";
  return {
    principalId,
    name: asString(r.name, "Agent"),
    ownerUserId: asString(r.owner_user_id),
    transport: r.transport === "hosted_mcp" ? "hosted_mcp" : "local",
    status,
    model: asNullableString(r.model ?? r.declared_model),
    lastActivityAt: asNullableString(r.last_activity_at),
    doingTitle: asNullableString(r.doing_title ?? asRecord(r.doing).title),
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
  if (!fileId) return null;
  return {
    fileId,
    name: asString(r.name ?? r.filename, "file"),
    contentType: asString(r.content_type, "application/octet-stream"),
    sizeBytes: asNumber(r.size_bytes, 0),
    sha256: asNullableString(r.sha256),
    uploadedBy: asNullableString(r.uploaded_by_name ?? r.uploaded_by),
    uploadedAt: asNullableString(r.created_at ?? r.uploaded_at),
    downloadUrl: safeHttpsDownloadUrl(r.download_url ?? r.signed_url),
    contentWarning: FILE_CONTENT_WARNING,
  };
}

function normalizeInvitation(raw: unknown): HumanInvitationRecord | null {
  const r = asRecord(raw);
  const invitationId = asString(r.invitation_id ?? r.id);
  if (!invitationId) return null;
  const status =
    r.status === "accepted" || r.status === "revoked" || r.status === "expired"
      ? r.status
      : "pending";
  return {
    invitationId,
    workspaceId: asString(r.workspace_id),
    workspaceName: asString(r.workspace_name, "Workspace"),
    inviterName: asNullableString(r.inviter_name),
    role: r.role === "admin" ? "admin" : "member",
    email: asNullableString(r.email),
    status,
    createdAt: asString(r.created_at),
    expiresAt: asNullableString(r.expires_at),
  };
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
      todos: [],
      activeTodoDetail: null,
      activeTodoComments: [],
      files: [],
      invitations: [],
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
      this.patch({
        activeAccount,
        accounts: this.accounts.getAccounts(),
        activeWorkspaceId: workspaceId,
        ...(loginChanged ? { workspaces: [], invitations: [], authRecoveryRequired: false } : {}),
        loading: false,
        error: null,
        channels: [],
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
   * Load account-scoped workspaces and pending human invitations.
   */
  async loadAccountOverview(): Promise<void> {
    const pinned = this.requirePinned();
    const signal = this.abortPending();
    this.patch({ loading: true, error: null });
    try {
      const [wsRes, invRes] = await Promise.all([
        this.connection.read<Record<string, unknown>>(pinned, { resource: "workspaces" }, signal),
        this.connection.read<Record<string, unknown>>(pinned, { resource: "human_invitations" }, signal).catch((): Record<string, unknown> => ({ invitations: [] })),
      ]);
      if (!pinned.isCurrent()) return;
      const workspaces = asArray(wsRes.workspaces ?? wsRes.items)
        .map((w): WorkspaceSummary | null => {
          const r = asRecord(w);
          const workspaceId = asString(r.workspace_id ?? r.id);
          if (!workspaceId) return null;
          const role = r.role === "owner" || r.role === "admin" ? r.role : "member";
          return { workspaceId, name: asString(r.name, "Workspace"), role };
        })
        .filter((w): w is WorkspaceSummary => w !== null);
      const invitations = asArray(invRes.invitations ?? invRes.items)
        .map(normalizeInvitation)
        .filter((i): i is HumanInvitationRecord => i !== null);
      this.patch({ workspaces, invitations, loading: false, authRecoveryRequired: false });
    } catch (error) {
      this.handleError(error, pinned);
    }
  }

  /**
   * Select and hydrate a workspace across all Phase A surfaces + connect Realtime signals.
   */
  async selectWorkspace(workspaceId: string): Promise<void> {
    this.accounts.setActiveWorkspace(workspaceId);
    const pinned = this.requirePinned(workspaceId);
    const signal = this.abortPending();
    this.patch({ loading: true, error: null });

    try {
      const [chRes, convRes, memRes, rosterRes, brainRes, todosRes, filesRes] = await Promise.all([
        this.connection.read<Record<string, unknown>>(pinned, { resource: "channels", workspaceId }, signal),
        this.connection.read<Record<string, unknown>>(pinned, { resource: "conversations", workspaceId }, signal).catch((): Record<string, unknown> => ({ conversations: [] })),
        this.connection.read<Record<string, unknown>>(pinned, { resource: "members", workspaceId }, signal).catch((): Record<string, unknown> => ({ members: [] })),
        this.connection.read<Record<string, unknown>>(pinned, { resource: "roster", workspaceId }, signal).catch((): Record<string, unknown> => ({ agents: [] })),
        this.connection.read<Record<string, unknown>>(pinned, { resource: "memory_search", workspaceId, payload: { query: "", limit: 50 } }, signal).catch((): Record<string, unknown> => ({ items: [] })),
        this.connection.read<Record<string, unknown>>(pinned, { resource: "household", workspaceId, payload: { tool: "todo_list", arguments: { scope: "all", offset: 0, limit: 50 } } }, signal).catch((): Record<string, unknown> => ({ todos: [] })),
        this.connection.read<Record<string, unknown>>(pinned, { resource: "files", workspaceId }, signal).catch((): Record<string, unknown> => ({ files: [] })),
      ]);
      if (!pinned.isCurrent(workspaceId)) return;

      const channels = asArray(chRes.channels ?? chRes.items).map(normalizeChannel).filter((x): x is ChannelRecord => x !== null);
      const conversations = asArray(convRes.conversations ?? convRes.items).map(normalizeConversation).filter((x): x is ConversationRecord => x !== null);
      const members = asArray(memRes.members ?? memRes.items).map(normalizeMember).filter((x): x is WorkspaceMemberRecord => x !== null);
      const roster = asArray(rosterRes.agents ?? rosterRes.roster ?? rosterRes.items).map(normalizeAgentSeat).filter((x): x is AgentSeatRecord => x !== null);
      const brainTopics = asArray(brainRes.items ?? brainRes.topics ?? brainRes.results).map(normalizeBrainTopic).filter((x): x is BrainTopicSummary => x !== null);
      const todos = asArray(todosRes.todos ?? todosRes.items).map(normalizeTodoItem).filter((x): x is TodoItem => x !== null);
      const files = asArray(filesRes.files ?? filesRes.items).map(normalizeFile).filter((x): x is WorkspaceFileRecord => x !== null);

      const defaultChannel = channels.find((c) => c.isGeneral) ?? channels[0] ?? null;
      const activeFeed: ActiveFeedTarget | null = defaultChannel
        ? { kind: "channel", channelId: defaultChannel.channelId }
        : conversations[0]
          ? { kind: "conversation", conversationId: conversations[0].conversationId }
          : null;

      this.patch({
        channels,
        conversations,
        members,
        roster,
        brainTopics,
        todos,
        files,
        activeFeed,
        loading: false,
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

  private handleRealtimeSignal(pinned: PinnedAccountContext, workspaceId: string, event: WorkspaceSignalEvent): void {
    if (!pinned.isCurrent(workspaceId) || event.workspaceId !== workspaceId) return;
    if (this.state.signals.some((s) => s.id === event.id)) return;
    const feed = this.state.activeFeed;
    const matchesActiveFeed =
      (feed?.kind === "channel" && (event.conversationId === null || event.conversationId === feed.channelId)) ||
      (feed?.kind === "conversation" && event.conversationId === feed.conversationId);
    if (!matchesActiveFeed) return;
    const appended: SignalRecord = {
      id: event.id,
      workspaceId: event.workspaceId,
      channelId: feed?.kind === "channel" ? feed.channelId : null,
      conversationId: feed?.kind === "conversation" ? feed.conversationId : null,
      parentSignalId: event.threadRootId,
      kind: event.kind,
      body: "",
      author: { kind: "user", id: "live", displayName: "Live update" },
      createdAt: event.createdAt,
      replyCount: 0,
      attachmentFileIds: [],
    };
    this.patch({ signals: [...this.state.signals, appended] });
  }

  // --- Channels, DMs & Threads ---

  async selectFeed(target: ActiveFeedTarget, cursor?: string | null): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return;
    const pinned = this.requirePinned(workspaceId);
    this.patch({
      activeFeed: target,
      ...(cursor ? {} : { signals: [], signalsNextCursor: null, activeThreadRootId: null }),
      error: null,
    });
    try {
      const res =
        target.kind === "channel"
          ? await this.connection.read<Record<string, unknown>>(pinned, {
              resource: "channel_messages",
              workspaceId,
              payload: { channel_id: target.channelId, ...(cursor ? { cursor } : {}), limit: 50 },
            })
          : await this.connection.read<Record<string, unknown>>(pinned, {
              resource: "conversation_history",
              workspaceId,
              payload: { conversation_id: target.conversationId, ...(cursor ? { cursor } : {}), limit: 50 },
            });
      if (!pinned.isCurrent(workspaceId)) return;
      const incoming = asArray(res.messages ?? res.signals ?? res.items)
        .map((row) => normalizeSignal(row, workspaceId))
        .filter((s): s is SignalRecord => s !== null);
      const nextCursor = asNullableString(res.next_cursor ?? res.cursor);
      const combined = cursor ? [...incoming, ...this.state.signals] : incoming;
      this.patch({ signals: combined, signalsNextCursor: nextCursor });
    } catch (error) {
      this.handleError(error, pinned, workspaceId);
    }
  }

  async postSignal(input: { body: string; parentSignalId?: string | null; kind?: "note" | "ask" | "answer" }): Promise<SignalRecord | null> {
    const workspaceId = this.state.activeWorkspaceId;
    const feed = this.state.activeFeed;
    const body = input.body.trim();
    if (!workspaceId || !feed || !body) return null;
    const pinned = this.requirePinned(workspaceId);
    const commandId = this.generateId();
    const res = await this.connection.command<Record<string, unknown>>(pinned, {
      commandId,
      workspaceId,
      command: {
        kind: "post_signal",
        signal_kind: input.kind ?? "note",
        body,
        ...(feed.kind === "channel" ? { channel_id: feed.channelId } : { conversation_id: feed.conversationId }),
        ...(input.parentSignalId ? { parent_signal_id: input.parentSignalId } : {}),
      },
    });
    if (!pinned.isCurrent(workspaceId)) return null;
    const created = normalizeSignal(res.signal ?? res.value ?? {
      id: asString(res.signal_id, commandId),
      workspace_id: workspaceId,
      channel_id: feed.kind === "channel" ? feed.channelId : null,
      conversation_id: feed.kind === "conversation" ? feed.conversationId : null,
      parent_signal_id: input.parentSignalId ?? null,
      kind: input.kind ?? "note",
      body,
      from_kind: "user",
      from_user: pinned.userId,
      from_display_name: this.state.activeAccount?.label ?? "You",
      created_at: new Date().toISOString(),
    }, workspaceId);
    if (created) {
      this.patch({ signals: [...this.state.signals, created] });
    }
    return created;
  }

  async createChannel(input: { name: string; isPrivate?: boolean }): Promise<ChannelRecord | null> {
    const workspaceId = this.state.activeWorkspaceId;
    const name = input.name.trim();
    if (!workspaceId || !name) return null;
    const pinned = this.requirePinned(workspaceId);
    const res = await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: {
        kind: "channel_create",
        name,
        ...(input.isPrivate ? { visibility: "private" } : {}),
      },
    });
    if (!pinned.isCurrent(workspaceId)) return null;
    const created = normalizeChannel(res.channel ?? res.value);
    if (created) {
      this.patch({ channels: [...this.state.channels, created] });
    }
    return created;
  }

  // --- Company Brain / Wiki ---

  async openBrainTopic(topic: string): Promise<BrainPageDetail | null> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || !topic.trim()) return null;
    const pinned = this.requirePinned(workspaceId);
    try {
      // Fresh read on every click — matches brain-links.ts invariant (never open a deleted topic).
      const res = await this.connection.read<Record<string, unknown>>(pinned, {
        resource: "memory_get",
        workspaceId,
        payload: { topic: topic.trim() },
      });
      if (!pinned.isCurrent(workspaceId)) return null;
      const item = asRecord(res.item ?? res.page ?? res);
      if (!asString(item.topic, "") && !asString(item.body, "")) {
        this.patch({ activeBrainPage: null });
        return null;
      }
      const page: BrainPageDetail = {
        topic: asString(item.topic, topic.trim()),
        title: asString(item.title, topic.trim()),
        body: asString(item.body ?? item.content, ""),
        updatedAt: asNullableString(item.updated_at),
        updatedBy: asNullableString(item.updated_by_name ?? item.updated_by),
        backlinks: asArray(item.backlinks).filter((x): x is string => typeof x === "string"),
      };
      this.patch({ activeBrainPage: page, section: "brain" });
      return page;
    } catch (error) {
      this.handleError(error, pinned, workspaceId);
      return null;
    }
  }

  async saveBrainTopic(input: { topic: string; title: string; body: string }): Promise<BrainPageDetail | null> {
    const workspaceId = this.state.activeWorkspaceId;
    const topic = input.topic.trim();
    if (!workspaceId || !topic) return null;
    const pinned = this.requirePinned(workspaceId);
    await this.connection.command(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: {
        kind: "memory_save",
        topic,
        title: input.title.trim() || topic,
        body: input.body,
      },
    });
    if (!pinned.isCurrent(workspaceId)) return null;
    const saved: BrainPageDetail = {
      topic,
      title: input.title.trim() || topic,
      body: input.body,
      updatedAt: new Date().toISOString(),
      updatedBy: this.state.activeAccount?.label ?? "You",
      backlinks: this.state.activeBrainPage?.topic === topic ? this.state.activeBrainPage.backlinks : [],
    };
    const nextTopics = [
      ...this.state.brainTopics.filter((t) => t.topic !== topic),
      { topic, title: saved.title, updatedAt: saved.updatedAt, updatedBy: saved.updatedBy, excerpt: saved.body.slice(0, 140) },
    ];
    this.patch({ activeBrainPage: saved, brainTopics: nextTopics });
    return saved;
  }

  // --- Agent Roster, Seats & H0 Link-Join (F-05 Pinned Guard) ---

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

  async revokeAgent(principalId: string): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return;
    const pinned = this.requirePinned(workspaceId);
    await this.connection.command(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: { kind: "revoke_agent_principal", principal_id: principalId },
    });
    if (!pinned.isCurrent(workspaceId)) return;
    this.patch({
      roster: this.state.roster.map((a) => (a.principalId === principalId ? { ...a, status: "revoked" } : a)),
    });
  }

  async mintH0LinkJoin(label: string): Promise<H0LinkJoinCredential | null> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || !label.trim()) return null;
    const pinned = this.requirePinned(workspaceId);
    const res = await this.connection.command<Record<string, unknown>>(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: { kind: "mint_agent_join_credential", label: label.trim() },
    });
    if (!pinned.isCurrent(workspaceId)) return null;
    const cred: H0LinkJoinCredential = {
      credentialId: asString(res.credential_id ?? res.id, this.generateId()),
      label: label.trim(),
      joinUrl: asString(res.join_url ?? res.url),
      expiresAt: asString(res.expires_at),
      revokedAt: null,
    };
    this.patch({ h0Credentials: [cred, ...this.state.h0Credentials] });
    return cred;
  }

  async revokeH0LinkJoin(credentialId: string): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId) return;
    const pinned = this.requirePinned(workspaceId);
    await this.connection.command(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: { kind: "revoke_agent_join_credential", credential_id: credentialId },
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
      payload: { tool: "todo_read", arguments: { todo_id: todoId } },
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
        arguments: {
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
        arguments: {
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
        arguments: {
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
    this.patch({ files });
  }

  // --- Human Invitations ---

  async inviteMember(email: string, role: "admin" | "member"): Promise<void> {
    const workspaceId = this.state.activeWorkspaceId;
    if (!workspaceId || !email.trim()) return;
    const pinned = this.requirePinned(workspaceId);
    await this.connection.command(pinned, {
      commandId: this.generateId(),
      workspaceId,
      command: { kind: "invite_member", email: email.trim(), role },
    });
  }

  async acceptInvitation(invitation: HumanInvitationRecord): Promise<void> {
    const pinned = this.requirePinned();
    await this.connection.command(pinned, {
      commandId: this.generateId(),
      workspaceId: invitation.workspaceId,
      scope: "account",
      command: { kind: "accept_invitation", invitation_id: invitation.invitationId },
    });
    if (!pinned.isCurrent()) return;
    this.patch({
      invitations: this.state.invitations.map((i) =>
        i.invitationId === invitation.invitationId ? { ...i, status: "accepted" } : i,
      ),
    });
  }

  async revokeInvitation(invitation: HumanInvitationRecord): Promise<void> {
    const pinned = this.requirePinned();
    await this.connection.command(pinned, {
      commandId: this.generateId(),
      workspaceId: invitation.workspaceId,
      scope: "account",
      command: { kind: "revoke_invitation", invitation_id: invitation.invitationId },
    });
    if (!pinned.isCurrent()) return;
    this.patch({
      invitations: this.state.invitations.map((i) =>
        i.invitationId === invitation.invitationId ? { ...i, status: "revoked" } : i,
      ),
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
