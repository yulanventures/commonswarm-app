/**
 * Phase A cloud workspace domain schemas (Channels, DMs/Threads, Brain/Wiki,
 * Agent Roster & H0 Link-Join, Todos & Waiting-on-You, Files, Human Invitations).
 *
 * All UI shells read and mutate exclusively through @commonswarm/shell-runtime
 * backed by these contracts and EnvironmentTransportPort: zero raw PostgREST/fetch
 * in UI components.
 */

export type ShellWorkspaceSection =
  | "channels"
  | "brain"
  | "roster"
  | "todos"
  | "files"
  | "invitations"
  | "settings";

export type ArtifactScope = "workspace" | "channel";
export type ArtifactReadScope = "merged" | "workspace" | "channel";

export interface ArtifactScopeProvenance {
  readonly scope: ArtifactScope;
  readonly channelId: string | null;
  readonly channelSlug: string | null;
}

export interface ChannelRecord {
  /** Equal to `conversationId`: a channel is a conversation, and #general has no other id. */
  readonly channelId: string;
  /** The conversation to read history from and post into. */
  readonly conversationId: string;
  readonly name: string;
  readonly slug: string;
  readonly isGeneral: boolean;
  readonly isPrivate: boolean;
  readonly unreadCount: number;
  /** The signed-in person's own star on this channel (`channel_preference_set`). */
  readonly starred?: boolean;
  /** Server read cursor (`swarm.conversation_reads`), used for honest unread boundaries. */
  readonly readThroughAt?: string | null;
  readonly readThroughId?: string | null;
  readonly archivedAt: string | null;
  /** Agent admissions from the viewer's conversation summary. No thread or host data. */
  readonly admittedAgentIds?: readonly string[];
  readonly leadMode?: "workspace" | "agent" | "none";
  readonly leadAgentPrincipalId?: string | null;
  /** Populated from `swarm_read.channels` for human manager checks (`canManageChannel`). */
  readonly createdByKind?: "user" | "agent" | null;
  readonly createdByPrincipal?: string | null;
}

export interface ChannelMemberRecord {
  readonly channelId: string;
  readonly kind: "user" | "agent";
  readonly id: string;
  readonly isManager: boolean;
  readonly createdAt: string | null;
}

export interface ConversationRecord {
  readonly conversationId: string;
  readonly kind: "dm" | "group_dm";
  readonly title: string;
  readonly participantNames: readonly string[];
  /** For a 1:1 direct message with an agent, that agent's principal id (used for tile avatar & live status). */
  readonly peerAgentId?: string | null;
  /** For a 1:1 direct message with a human member, that member's user id (used for authoritative deduplication). */
  readonly peerUserId?: string | null;
  /** For a group DM collapsed to a single remaining active agent participant, that agent's authoritative principal id. */
  readonly soleActiveAgentId?: string | null;
  readonly unreadCount: number;
  /** Server read cursor (`swarm.conversation_reads`), used for honest unread boundaries. */
  readonly readThroughAt?: string | null;
  readonly readThroughId?: string | null;
  readonly lastActivityAt: string | null;
}

export interface SignalAuthor {
  readonly kind: "user" | "agent";
  readonly id: string;
  readonly displayName: string;
}

export interface SignalAttachmentRecord {
  readonly fileId: string;
  readonly versionN: number;
  readonly name: string;
  readonly contentType: string;
  readonly sizeBytes: number;
}

export interface SignalReactionActor {
  readonly kind: "user" | "agent";
  readonly id: string;
}

export interface SignalReactionGroup {
  readonly emoji: string;
  readonly count: number;
  readonly actors: readonly SignalReactionActor[];
}

export interface SignalRecord {
  readonly id: string;
  readonly workspaceId: string;
  readonly channelId: string | null;
  readonly conversationId: string | null;
  readonly parentSignalId: string | null;
  readonly kind: "note" | "ask" | "answer" | "working-on" | string;
  readonly body: string;
  readonly author: SignalAuthor;
  readonly createdAt: string;
  readonly replyCount: number;
  readonly attachmentFileIds: readonly string[];
  /** Parsed attachment metadata returned on conversation history and accepted posts. */
  readonly attachments?: readonly SignalAttachmentRecord[];
  /** True when a thread reply was also posted into its parent channel timeline. */
  readonly broadcastToChannel?: boolean;
  /** Who the message mentions, as the server stored it. Absent when the read did not ask. */
  readonly mentions?: readonly SignalMention[];
  /** Grouped emoji reactions returned by conversation_history (`include_reactions: true`) or `swarm_read.signal_reactions`. */
  readonly reactions?: readonly SignalReactionGroup[];
  /** Set when this signal is a private directed reply (`in_reply_to`) rather than a public thread reply. */
  readonly inReplyToId?: string | null;
  /** Scalar recipient (`to` or `to_agent`) when this signal is addressed directly rather than conversation-wide. */
  readonly directedTo?: { readonly kind: "user" | "agent"; readonly id: string } | null;
  /** Full recipient list for addressed/directed signals, as returned by `conversation_history`. */
  readonly recipients?: ReadonlyArray<{ readonly kind: "user" | "agent"; readonly id: string }>;
  /** Server per-message audience (`"conversation"` vs `"addressed"`), as returned by `conversation_history`. */
  readonly audience?: string | null;
}

export interface SignalMention {
  readonly kind: "user" | "agent";
  readonly id: string;
  /** `author` for a tag the sender wrote; the server adds others (`lead`, `thread`). */
  readonly source: string;
}

export interface SignalPage {
  readonly items: readonly SignalRecord[];
  readonly nextCursor: string | null;
}

export interface BrainTopicSummary extends ArtifactScopeProvenance {
  readonly fileId?: string;
  readonly topic: string;
  readonly title: string;
  readonly currentVersion?: number;
  readonly updatedAt: string | null;
  readonly updatedByKind?: "user" | "agent" | null;
  readonly updatedBy: string | null;
  readonly excerpt: string;
}

export interface BrainPageDetail extends ArtifactScopeProvenance {
  readonly fileId?: string;
  readonly topic: string;
  readonly title: string;
  readonly body: string;
  readonly currentVersion?: number;
  readonly updatedAt: string | null;
  readonly updatedByKind?: "user" | "agent" | null;
  readonly updatedBy: string | null;
  readonly backlinks: readonly string[];
}

export interface BrainMemoryRecord extends ArtifactScopeProvenance {
  readonly memoryId: string;
  readonly subject: string;
  readonly kind: string;
  readonly statement: string;
  readonly evidence: readonly string[];
  readonly revision: number;
  readonly authorKind: "user" | "agent" | null;
  readonly authorId: string | null;
  readonly createdAt: string | null;
  readonly updatedAt: string | null;
}

/**
 * An agent of a workspace, as the roster read returns it: who it is and whose. The roster has no
 * state, activity or "doing" columns; what an agent is doing comes from the home overview
 * (`packages/runtime/src/overview.ts`), never from here.
 */
export interface AgentSeatRecord {
  readonly principalId: string;
  readonly name: string;
  readonly ownerUserId: string;
  readonly turnOnly?: boolean;
  /** May be addressed as a thread in this workspace. Grants no private thread access. */
  readonly isThreadAgent?: boolean;
  readonly transport: "local" | "hosted_mcp";
  readonly model: string | null;
}

export interface WorkspaceMemberRecord {
  readonly userId: string;
  readonly displayName: string;
  readonly email: string | null;
  readonly role: "owner" | "admin" | "member";
  readonly revokedAt: string | null;
}

export interface H0LinkJoinCredential {
  readonly credentialId: string;
  readonly label: string;
  readonly joinUrl: string;
  readonly expiresAt: string;
  readonly revokedAt: string | null;
}

export type TodoPlacement = "workspace" | "general" | "channel" | "dm" | "group_dm";
export type TodoKind = "task" | "approval";
export type TodoState = "open" | "doing" | "done" | "dropped";
export type TodoParty = { readonly kind: "user" | "agent"; readonly id: string; readonly label?: string };

export type TodoGate =
  | { readonly kind: "none" }
  | { readonly kind: "hold"; readonly note: string | null; readonly truncated?: boolean }
  | { readonly kind: "after"; readonly todo_id: string }
  | { readonly kind: "at"; readonly at: string };

export interface TodoOffer {
  readonly offerId: string;
  readonly to: TodoParty;
  readonly deciderUserId: string;
  readonly byUserId?: string | null;
  readonly start: "queue" | "now";
  readonly gate: TodoGate;
  readonly offeredAt: string;
}

export interface TodoOfferPrerequisite {
  readonly todoId: string;
  readonly title: string;
  readonly state: TodoState;
}

export interface TodoDecisionSummary {
  readonly status: "approved" | "declined";
  readonly byUserId: string;
  readonly at: string;
  readonly note: string | null;
}

export interface TodoItem {
  readonly todoId: string;
  readonly version: number;
  readonly kind: TodoKind;
  readonly title: string;
  readonly notes: string;
  readonly hasNotes: boolean;
  readonly notesTruncated: boolean;
  readonly state: TodoState;
  readonly dueOn: string | null;
  readonly assignee: TodoParty | null;
  readonly gate: TodoGate;
  readonly gateClear: boolean;
  readonly offer: TodoOffer | null;
  readonly offerPrerequisite: TodoOfferPrerequisite | null;
  readonly decisionStatus: "approved" | "declined" | null;
  readonly decision: TodoDecisionSummary | null;
  readonly placement: TodoPlacement;
  readonly originChannelId: string | null;
  readonly originConversationId: string | null;
  readonly commentCount: number;
  readonly stateAt: string;
}

export interface TodoCommentRecord {
  readonly commentId: string;
  readonly authorName: string;
  readonly body: string;
  readonly createdAt: string;
}

export type TodoCommandResult =
  | { readonly status: "committed"; readonly todo: TodoItem }
  | { readonly status: "conflict"; readonly message: string; readonly current: TodoItem | null }
  | { readonly status: "refused"; readonly reason: string };

export interface WorkspaceFileRecord extends ArtifactScopeProvenance {
  readonly fileId: string;
  readonly name: string;
  readonly contentType: string;
  readonly sizeBytes: number;
  readonly sha256: string | null;
  readonly currentVersion?: number;
  readonly uploadedByKind?: "user" | "agent" | null;
  readonly uploadedBy: string | null;
  readonly uploadedAt: string | null;
  readonly downloadUrl: string | null;
  /** Always populated with FILE_CONTENT_WARNING so untrusted bytes are explicitly flagged. */
  readonly contentWarning: string;
}

export type ActiveFeedTarget =
  | { readonly kind: "channel"; readonly channelId: string }
  | { readonly kind: "conversation"; readonly conversationId: string };
