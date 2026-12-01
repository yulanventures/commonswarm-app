/**
 * Phase A cloud workspace domain schemas (Channels, DMs/Threads, Brain/Wiki,
 * Agent Roster & H0 Link-Join, Todos & Waiting-on-You, Files, Human Invitations).
 *
 * All UI shells read and mutate exclusively through @commonswarm/shell-runtime
 * backed by these contracts and EnvironmentTransportPort — zero raw PostgREST/fetch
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
  readonly archivedAt: string | null;
}

export interface ConversationRecord {
  readonly conversationId: string;
  readonly kind: "dm" | "group_dm";
  readonly title: string;
  readonly participantNames: readonly string[];
  readonly unreadCount: number;
  readonly lastActivityAt: string | null;
}

export interface SignalAuthor {
  readonly kind: "user" | "agent";
  readonly id: string;
  readonly displayName: string;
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
  /** Who the message mentions, as the server stored it. Absent when the read did not ask. */
  readonly mentions?: readonly SignalMention[];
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

export interface BrainTopicSummary {
  readonly topic: string;
  readonly title: string;
  readonly updatedAt: string | null;
  readonly updatedBy: string | null;
  readonly excerpt: string;
}

export interface BrainPageDetail {
  readonly topic: string;
  readonly title: string;
  readonly body: string;
  readonly updatedAt: string | null;
  readonly updatedBy: string | null;
  readonly backlinks: readonly string[];
}

export interface AgentSeatRecord {
  readonly principalId: string;
  readonly name: string;
  readonly ownerUserId: string;
  readonly transport: "local" | "hosted_mcp";
  readonly status: "working" | "idle" | "disconnected" | "paused" | "revoked";
  readonly model: string | null;
  readonly lastActivityAt: string | null;
  readonly doingTitle: string | null;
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

export interface WorkspaceFileRecord {
  readonly fileId: string;
  readonly name: string;
  readonly contentType: string;
  readonly sizeBytes: number;
  readonly sha256: string | null;
  readonly uploadedBy: string | null;
  readonly uploadedAt: string | null;
  readonly downloadUrl: string | null;
  /** Always populated with FILE_CONTENT_WARNING so untrusted bytes are explicitly flagged. */
  readonly contentWarning: string;
}

export interface HumanInvitationRecord {
  readonly invitationId: string;
  readonly workspaceId: string;
  readonly workspaceName: string;
  readonly inviterName: string | null;
  readonly role: "admin" | "member";
  readonly email: string | null;
  readonly status: "pending" | "accepted" | "revoked" | "expired";
  readonly createdAt: string;
  readonly expiresAt: string | null;
}

export type ActiveFeedTarget =
  | { readonly kind: "channel"; readonly channelId: string }
  | { readonly kind: "conversation"; readonly conversationId: string };
