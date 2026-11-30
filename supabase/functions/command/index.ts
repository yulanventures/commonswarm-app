import { revokeHostedWorkspaceApproval } from "./admin-routine.ts";
import { CommandTimer, slowCommandLine } from "./slow-command-log.ts";
import { humanInvitationTransaction } from './household-invitations.ts';
import { parseHouseholdAttachment, HouseholdAttachmentError } from "./household-attachments.ts";
import { createClient } from "npm:@supabase/supabase-js@2.110.8";
import postgres from "npm:postgres@3.4.9";
import type { HostedCommandInput, CommandResult } from "./contract.d.ts";
import { commandRequiredConfig } from "./required-config.ts";
import {
  adminTransaction, adminDigest, recordAdminFailure,
  type AdminAuthentication, type AdminInput,
} from "./admin-delegation.ts";
import { authorizeSeatAdminAction, recordSeatAdminAction, seatAdminAuditDetail, seatAdminTransaction, type SeatAdminAuthorized,
  type SeatAdminHuman } from "./seat-admin.ts";
import {
  REGISTRATION_SEAT_REVOKED,
  REGISTRATION_TOKEN_ALREADY_USED,
} from "./registration-conflicts.ts";
import { withDatabaseTls } from "../_shared/database-options.ts";
import { H0_REGISTRATION_NAME_MAX, H0_REQUEST_ID_RE } from "../../../src/h0/verbs.ts";
import {
  MEMORY_EXISTS_CONFLICT_MESSAGE,
  MEMORY_NO_ACTIVE_SUBJECT_MESSAGE,
} from "../../../src/protocol/brain-instructions.ts";
import {
  agentCredentialRevoked,
  enforceAgentSessionProof,
  hashSessionKey,
  loadAgentCredential,
  discoverLocalCredential,
  planLocalOperation, localAgentWorkspaceLive, planLocalConnection, lockLocalAuthPlan, type LocalAuthLockPlan, LocalCredentialDenied, recheckLocalCredential, LocalAuthDiscoveryChanged,
  retryLocalAuthTransaction,
  planHostedClaimPrefix,
  BEST_EFFORT_ALERT_LOCK_TIMEOUT,
  recordBestEffortSystemAlert,
  reportRevokedLocalCredential,
  type AgentAuthRow,
} from "../_shared/agent-auth.ts";
import { logAccessLost } from "../_shared/access-lost.ts";
import {
  AGENT_SESSION_BINDING_FIELDS, AGENT_SESSION_ID_RE,
  AGENT_SESSION_TTL_SECONDS,
  agentSessionErrorStatus,
  isAgentSessionProofExempt,
  parseAgentSessionAcquireHeaders,
  parseAgentSessionProofHeaders, sessionBindingsConflict,
  type AgentSessionAcquireParse,
  type AgentSessionErrorCode,
  type AgentSessionProofParse,
} from "../../../src/cloud/session-wire.ts";
import {
  ANSI_ESCAPE_GLOBAL_RE,
  sanitizeSignalText,
  SIGNAL_BODY_MAX,
  SIGNAL_UNSAFE_GLOBAL_RE,
} from "../_shared/signal-text.ts";
import {
  CHANNEL_CREATE_OPTIONAL_FIELDS,
  CHANNEL_CREATION_POLICIES,
  CHANNEL_CREATION_POLICY_RULE_TEXT,
  type ChannelCreationPolicy,
  CHANNEL_INVOLVEMENT_LEVELS,
  CHANNEL_INVOLVEMENT_RULE_TEXT,
  type ChannelInvolvement,
  CHANNEL_MEMBERS_REQUIRES_PRIVATE_TEXT,
  type ChannelMemberRef,
  CHANNEL_PREFERENCE_EMPTY_TEXT,
  CHANNEL_PREFERENCE_OPTIONAL_FIELDS,
  CHANNEL_PREFERENCE_TARGET_RULE_TEXT,
  CHANNEL_PURPOSE_MAX,
  CHANNEL_PURPOSE_MAX_TEXT,
  CHANNEL_PURPOSE_TYPE_TEXT,
  CHANNEL_STARRED_RULE_TEXT,
  CHANNEL_UPDATE_EMPTY_TEXT,
  CHANNEL_UPDATE_OPTIONAL_FIELDS,
  CHANNEL_VISIBILITIES,
  CHANNEL_VISIBILITY_RULE_TEXT,
  CHANNEL_CANNOT_REOPEN_PRIVATE_ERROR,
  CHANNEL_CANNOT_REOPEN_PRIVATE_TEXT,
  PRIVATE_CHANNEL_ATTACHMENTS_UNSUPPORTED_ERROR,
  PRIVATE_CHANNEL_ATTACHMENTS_UNSUPPORTED_TEXT,
  PRIVATE_REPLY_CHANNEL_MISMATCH_ERROR,
  PRIVATE_REPLY_CHANNEL_MISMATCH_TEXT,
  type ChannelVisibility,
  channelMemberEntryProblem,
  channelMembersListProblem,
  channelReorderListProblem,
  channelSlugProblem,
  channelStarReorderListProblem,
  chatSignalKeys,
  chatSignalShapeProblem,
  commandFieldsMessage,
  CHANNEL_ID_RULE_TEXT,
  MODEL_CONTROL_RULE_TEXT,
  MODEL_MAX,
  MODEL_RULE_TEXT,
  normalizeChannelSlug,
  parseChannelMemberEntry,
  parseChannelMembers,
  SIGNAL_KINDS,
  type SignalKind,
  parseSignalMentions,
  parseSignalRecipients,
  SIGNAL_MENTION_MAX,
  type SignalRecipient,
  unknownChannelMessage,
  uuidFieldRuleText,
} from "../_shared/channels.ts";
import { optionalWake } from "../_shared/wake.ts";
import { WAKE_LEASE_STALE_MS } from "../../../src/cloud/wake-lease-constants.ts";
import {
  ASK_PAIR_PER_10_MINUTES,
  ASK_SENDER_PER_MINUTE,
  CHAIN_MAX_CHILDREN,
  CHAIN_MAX_HOPS,
} from "../../../src/cloud/ask-chain-constants.ts";
import {
  isReplyStatus,
  REPLY_STATUSES,
  type ReplyStatus,
} from "../../../src/cloud/reply-status.ts";
import {
  commandAllowedOrigins,
  commandPreflight,
  withCommandCors,
} from "./cors.ts";
import { newestInteractiveAmrSeconds } from "./fresh-auth.ts";
import {
  adminFailureRetryable, adminOAuthFailureResult, classifyCommandFailure,
  dbCode,
  durableCommandFailure,
  finishCommandFailure,
  safeError, safeAdminError,
  type DurableCommandFailure,
} from "./failures.ts";
import {
  ACK_AGENT_DELIVERY_KIND,
  ackAgentDelivery,
  CLAIM_AGENT_INBOX_KIND,
  claimAgentInbox,
  claimAgentInboxPersistsLedger,
  DELIVERY_ACK_OUTCOMES,
  DELIVERY_ACK_RATE_LIMIT_PER_MINUTE,
  DELIVERY_CAPABILITIES,
  DELIVERY_CLAIM_DEFAULT_LIMIT,
  DELIVERY_CLAIM_MAX_LIMIT,
  DELIVERY_CLAIM_RATE_LIMIT_PER_MINUTE,
  DELIVERY_CLIENT_ERROR_CODES,
  DELIVERY_MAX_OUTSTANDING_LEASES,
  hydrateDeliveryRefs,
  parseClaimLedger,
  DELIVERY_OBSERVE_BATCH_MAX,
  observeUnclaimedDeliveryForActedSignal,
  type AckAgentDeliveryBatchCommand, type AckAgentDeliveryCommand, type AckResult,
  type ClaimAgentInboxCommand,
  type DeliveryAckOutcome,
} from "./durable-delivery.ts";
import {
  h0SeatClaimRefusal,
  principalIsH0Seat,
} from "./h0-seat.ts";
import {
  FILE_BUCKET,
  FILE_COMMAND_KINDS,
  FILE_CREATE_RATE_LIMIT_PER_HOUR, FILE_CREATE_RATE_LIMIT_PER_WORKSPACE_PER_HOUR,
  FILE_DOWNLOAD_URL_KIND,
  FILE_RESTORE_KIND,
  FILE_TOMBSTONE_KIND,
  FILE_VERSION_COMMIT_KIND,
  FILE_VERSION_CREATE_KIND,
  fileDownloadUrl,
  fileRestore,
  fileTombstone,
  fileVersionCommit,
  fileVersionCreate, householdManagedFileRefusal,
  validateFileCommand,
  type FileCommand,
  type FileStorage,
} from "./file-artifacts.ts";
import { executeHouseholdLegacy } from "./household-legacy-integration.ts";
import { HOUSEHOLD_FEATURE_GATES } from "../_shared/household-feature-gates.ts";
import { assertHouseholdContentServiceReady, HouseholdContentServiceUpdating, loadHouseholdContentAccess } from "./household-content-access.ts";
import { HOUSEHOLD_SURFACE_KINDS, executeHouseholdSurface } from "./household-integration.ts";
import { checkAgentHouseholdContentAccess, type HouseholdTodoNoticePort } from './household-todos.ts';
import { provisionHouseholdPermissions, pendingLinkInvitationIds, revokeRemovedMemberHousehold } from "./household-permissions.ts";
import { drainFilePurgeQueue } from "./file-artifacts.ts";
import {
  parseSignalAttachmentRefs,
  signalAttachmentListRefusal,
  SIGNAL_ATTACHMENT_MAX,
  type SignalAttachmentRef,
} from "./signal-attachments.ts";
import {
  markAgentSignalsSeen,
  markHumanSignalsSeen,
  SIGNALS_SEEN_KIND,
  SIGNALS_SEEN_MAX_IDS,
  type SignalsSeenCommand,
} from "./human-receipts.ts";
import {
  applyReaction,
  hostedSeenAckTargets,
  markHostedCheckSeen,
  parseReactionCommand,
  REACTION_COMMAND_KINDS,
  type ReactionCommand,
  type Reactor,
  signalReactable,
} from "./signal-reactions.ts";
import {
  type ChannelLeadMode,
  parseSetChannelLeadCommand,
  type SetChannelLeadCommand,
} from "./channel-lead.ts";
import {
  parseResolveSystemAlertCommand,
  type ResolveSystemAlertCommand,
} from "./system-alerts.ts";
import {
  advanceChannelReads,
  channelFeedMessage,
  type ChannelReadPosition,
  type MarkChannelReadCommand,
  parseMarkChannelReadCommand,
  personCanAccessChannel,
} from "./channel-reads.ts";
import {
  applyConversationCommand,
  CONVERSATION_COMMAND_KINDS,
  type ConversationCommand,
  type ConversationMember,
  departedGroupMember,
  isConversationCommandKind,
  isConversationLeaveKind,
  parseConversationCommand,
  prefileConversationPost,
  reauthorizedConversationReplay,
  routeConversationPost,
  storedConversationId,
} from "./conversations.ts";
import {
  applyReviewCheckCommand,
  isReviewCheckCommandKind,
  parseReviewCheckCommand,
  reauthorizeReviewCheckReplay,
  REVIEW_CHECK_COMMAND_KINDS,
  type ReviewCheckCommand,
  reviewCheckReplayFields,
  storedReviewCheckChannelId,
  storedReviewCheckId,
} from "./review-checks.ts";
import {
  applyWaitingDismissalCommand,
  isWaitingDismissalCommandKind,
  parseWaitingDismissalCommand,
  reauthorizeWaitingDismissalReplay,
  WAITING_DISMISSAL_COMMAND_KINDS,
  type WaitingDismissalCommand,
  waitingDismissalReplayFields,
} from "./waiting-dismissals.ts";
import {
  applyWithdrawAsk,
  ASK_WITHDRAWAL_COMMAND_KINDS,
  ASK_WITHDRAWAL_NOT_FOUND_BODY,
  askWithdrawalReplayFields,
  isAskWithdrawalCommandKind,
  loadAskReplacementPlacement,
  parseAskWithdrawalCommand,
  reauthorizeAskWithdrawalRelease,
  resolveAskWithdrawalEffectiveChannelIds,
  storedAskWithdrawalReplayTarget,
  type WithdrawAskCommand,
} from "./ask-withdrawals.ts";
import {
  applyClearRetiredSeatAsks,
  type ClearRetiredSeatAsksCommand,
  isRetiredSeatAskCommandKind,
  parseRetiredSeatAskCommand,
  reauthorizeRetiredSeatAskClearReplay,
  RETIRED_SEAT_ASK_COMMAND_KINDS,
  retiredSeatAskAuditDetail,
  retiredSeatAskReplayFields,
} from "./retired-seat-asks.ts";
import { choiceOptionText } from "./choice-text.ts";
import {
  isBrainFileName,
  resolveNonHostedTransport,
  scheduleBrainTouch,
  type BrainTouchOutcome,
  type BrainTouchTool,
  type BrainTouchTransport,
} from "../_shared/brain-telemetry.ts";
// Supabase's edge graph cannot resolve the NodeNext `.js` specifiers in the
// frozen TypeScript core. This checked-in bundle is regenerated directly from
// src/protocol/index.ts by build:command-core; it is not a second implementation.
import {
  HOUSEHOLD_LOCAL_SEAT, HOUSEHOLD_JOIN_RATE_PER_HOUR, HUMAN_ONLY_COMMANDS, WORKSPACE_NAME_MAX,
  SEAT_ADMIN_AGENT_KINDS, SEAT_ADMIN_EXECUTED_KINDS, SEAT_ADMIN_REFUSAL_COPY, seatAdminCapability, seatAdminPrincipalTargetRefusal, validWorkspaceName,
  SEAT_ADMIN_SEATS_PER_GRANT, seatAdminRequiredCapabilities, seatAdminSeatCeilingRefusal,
  HouseholdToolInputError,
  householdAccessRefusal,
  applyCommand,
  canonicalPrincipal,
  decideWorkspace,
  DISPOSITIONS,
  FEEDBACK_CATEGORIES,
  FILE_VERSION_PRECONDITION_FAILED,
  H0_SEAT_TOKEN_TTL_MS,
  normalizedFeedbackBody,
  normalizedFeedbackContext,
  reduceTask,
  reduceWorkspace,
  RENEWAL_HORIZON_DEFAULT_MS,
  RENEWAL_HORIZON_MAX_MS,
  RENEWAL_MAX_SUCCESSORS_DEFAULT,
  requestHash,
  SCHEMA_VERSION,
  decideHostedAuthority, decideHostedCheck,
  HOSTED_CHECK_BATCH_LIMIT, hostedCheckMillisecondTimestamp, hostedSeatNameValid,
  HOSTED_MCP_SEAT_LIMIT,
  HOSTED_SEAT_LIMIT_MESSAGE,
  HOSTED_SEAT_NAME_TAKEN,
  hostedNameCandidates,
  PRINCIPAL_NAME_TAKEN,
  AGENT_NAME_RULE,
  publicHostedCommandForbidden, legacyHouseholdAcceptRefusal, legacyRemovalRejoinRefusal,
  reduceHostedAuthority,
  SEAT_ADMIN_COMMAND_KINDS,
  CHOICE_DESCRIPTION_MAX, CHOICE_ID_RE, CHOICE_LABEL_MAX, CHOICE_MAX, CHOICE_MIN, CHOICE_OPTIONS_MAX_BYTES,
  CHOICE_OTHER_OPTION_ID, CHOICE_OTHER_TEXT_MAX, choiceAnswerBody, choiceTextUnsafe, recommendedFirst,
} from "../_shared/protocol.js";
import {
  revalidateHouseholdSeat,
  hostedCapabilityTool,
  revalidateHostedGrantCommand,
  resolveHostedConnectionContext,
  revalidateHostedSeatCommand,
  type HostedCapability,
  type HostedGrantCapability,
  type HostedSeatCapability,
  type ResolvedHostedSeat,
} from "../_shared/hosted-seat-auth.ts";
interface Actor {
  user: string | null;
  agent_principal: string | null;
  run: string | null;
}

type Command =
  | { kind: "create"; task_id: string; slug: string }
  | { kind: "acquire"; task_id: string; ttl_ms: number }
  | { kind: "renew"; task_id: string; epoch: number; ttl_ms: number }
  | {
    kind: "handoff";
    task_id: string;
    epoch: number;
    to_owner: string;
    ttl_ms: number;
  }
  | {
    kind: "takeover";
    task_id: string;
    grant_id: string | null;
    ttl_ms: number;
  }
  | {
    kind: "submit";
    task_id: string;
    epoch: number;
    branch: string;
    head_sha: string;
    evidence_set: string[];
  }
  | {
    kind: "close";
    task_id: string;
    epoch: number;
    disposition: "merged" | "pr" | "archive" | "discard";
    grant_id: string | null;
  }
  | { kind: "reopen"; task_id: string; epoch: number };

type ConnectCommand =
  | { kind: "invite_member"; email: string; ttl_ms?: number }
  | { kind: "revoke_invitation"; invitation_id: string }
  | { kind: "accept_invitation"; token: string }
  | { kind: "remove_member"; user_id: string }
  | { kind: "change_role"; user_id: string; role: WorkspaceRole }
  | { kind: "archive_workspace" }
  | { kind: "rename_workspace"; name: string }
  | {
    kind: "create_agent_principal";
    name: string;
    model?: string;
    allow_duplicate_name?: boolean;
  }
  | { kind: "revoke_agent_principal"; principal_id: string }
  | {
    kind: "mint_agent_token";
    principal_id: string;
    run_id: string;
    task_id: string;
    epoch: number;
    ttl_ms?: number;
    device_id: string;
    scopes?: string[];
    renewal_kind?: "timeboxed" | "standing";
    renewal_horizon_ms?: number | null;
  }
  | {
    kind: "mint_agent_join_credential";
    seat_cap: number;
    ttl_hours: number;
    principal_id?: string;
  }
  | {
    kind: "revoke_agent_join_credential";
    join_credential_id: string;
  }
  | { kind: "revoke_agent_token"; token_id: string }
  // Self-description: no target field on purpose — the presenting agent
  // credential IS the subject, the same fence shape as renew_agent_token.
  | { kind: "declare_agent_model"; model: string | null }
  | {
    kind: "submit_feedback";
    feedback_id: string;
    category: "bug" | "idea" | "friction";
    body: string;
    context: Record<string, string> | null;
  }
  // Human relabeling: the mirror of declare, gated like revoke_agent_principal.
  | { kind: "set_agent_model"; principal_id: string; model: string | null }
  // A person renames an agent, gated like revoke_agent_principal. The id is unchanged.
  | { kind: "rename_agent"; principal_id: string; name: string }
  // §2.3 successor endpoint. It has no fields on purpose: the presented
  // predecessor credential IS the request, and accepting any target field here
  // is exactly the escalation the fence exists to stop.
  | { kind: "renew_agent_token" };

interface RegisterAgentSeatCommand {
  kind: "register_agent_seat";
  attempt_id: string;
  name: string;
}

interface SignalCommand {
  kind: "post_signal";
  signal_kind: SignalKind;
  body: string;
  to_user_id: string | null;
  to_agent_principal_id?: string | null;
  in_reply_to?: string | null;
  parent_signal_id?: string;
  supersedes?: string;
  reply_status?: ReplyStatus;
  about: string | null;
  attachments?: SignalAttachmentRef[];
  until_ms?: number;
  /* Chat fields. Each is INDEPENDENTLY optional — see chatSignalKeys. A body
   * that carries none of them is what every installed client sends. */
  channel?: string;
  expected_channel_id?: string;
  thread_root_id?: string | null;
  broadcast_to_channel?: boolean;
  /* The multi-recipient address. When present it is non-empty and every entry
   * is well formed: the validator refuses anything else, and entry 0 becomes
   * the row's scalar to_user_id / to_agent_principal_id. */
  to?: SignalRecipient[];
  /* Who a public message names. Present only when non-empty; never beside a
   * recipient or in_reply_to (chatSignalShapeProblem). */
  mentions?: SignalRecipient[];
  /* Conversations (step 2a): the conversation the message is posted to. The handler turns it into
   * today's fields (a channel, or a 1:1's or group's address set by the route rule) before anything
   * else reads the command, and drops it. */
  conversation_id?: string;
}

/** Roster R1b: the ask's own sender re-raises an open ask. Everything else is server-derived. */
interface ReraiseAskCommand {
  kind: "reraise_ask";
  signal_id: string;
}

/** Brain M1: workspace memory. The author, sponsor and workspace come from the credential;
 * nothing in the command names them. */
const MEMORY_KINDS = ["decision", "convention", "ownership", "fact"] as const;
type MemoryKind = typeof MEMORY_KINDS[number];
interface MemorySaveCommand {
  kind: "memory_save";
  memory_kind: MemoryKind;
  subject: string;
  statement: string;
  evidence: string[];
  expected_revision: number | null;
}
interface MemoryForgetCommand {
  kind: "memory_forget";
  memory_id: string;
}
/** A replayed result for a memory that's since been forgotten or purged: an id and nothing else. */
interface MemoryGone {
  memory_id: string;
  status: "deleted";
}
interface MemoryRecord {
  memory_id: string;
  subject: string;
  kind: MemoryKind;
  statement: string;
  evidence: string[];
  revision: number;
  status: "active" | "deleted";
}

/**
 * Interactive replies: an ask with fixed choices, to one person or to everyone who reads it, and a
 * person's answer. v2 adds a description and one recommended option, multi-select, and "Other"
 * text; the v1 shapes (one addressed person, {id, label} options, one option_id) still parse.
 */
interface ChoiceOption {
  id: string;
  label: string;
  description?: string;
  recommended?: true;
}
interface AskChoiceCommand {
  kind: "ask_choice";
  body: string;
  /** null: nobody is addressed, so any person who can read the ask may answer it. */
  to_user_id: string | null;
  about: string | null;
  options: ChoiceOption[];
  multi: boolean;
  channel?: string;
  supersedes?: string;
}
interface AnswerChoiceCommand {
  kind: "answer_choice";
  signal_id: string;
  /** Distinct, in the order sent; empty when the answer is only other_text. */
  option_ids: string[];
  other_text: string | null;
}
type ChoiceAnswerRecord = {
  signal_id: string;
  option_id: string;
  option_ids: string[];
  other_text: string | null;
  reply_signal_id: string;
};

/** Channel authority. Self-contained like post_signal: emits no protocol event. */
type ChannelCommand =
  | {
    kind: "channel_create";
    slug: string;
    purpose: string | null;
    visibility: ChannelVisibility;
    members?: ChannelMemberRef[];
  }
  | { kind: "channel_rename"; channel_id: string; slug: string }
  | {
    kind: "channel_update";
    channel_id: string;
    slug?: string;
    purpose?: string | null;
    visibility?: ChannelVisibility;
    members?: ChannelMemberRef[];
  }
  | { kind: "channel_archive"; channel_id: string }
  | { kind: "channel_unarchive"; channel_id: string }
  | {
    kind: "channel_member_add";
    channel_id: string;
    members: ChannelMemberRef[];
  }
  | {
    kind: "channel_member_remove";
    channel_id: string;
    member: ChannelMemberRef;
  }
  | { kind: "channel_leave"; channel_id: string }
  | {
    kind: "channel_preference_set";
    channel_id: string | null;
    starred?: boolean;
    involvement?: ChannelInvolvement;
  }
  | { kind: "channel_star_reorder"; channel_ids: Array<string | null> }
  | { kind: "channel_reorder"; channel_ids: string[] }
  | {
    kind: "workspace_channel_policy_set";
    channel_creation_policy: ChannelCreationPolicy;
  }
  | SetChannelLeadCommand;

interface ChannelRecord {
  channel_id: string;
  workspace_id: string;
  slug: string;
  purpose: string | null;
  created_by_principal: string;
  created_by_kind: CredentialKind;
  created_at: string;
  archived_at: string | null;
  visibility: ChannelVisibility;
  /** set_channel_lead only: the stored setting, as swarm_read.channels shows it. */
  lead_mode?: ChannelLeadMode;
  lead_agent_principal_id?: string | null;
}

interface ChannelMemberRecord {
  channel_id: string;
  workspace_id: string;
  kind: "user" | "agent";
  id: string;
  added_by_principal: string;
  added_by_kind: CredentialKind;
  created_at: string;
  is_manager: boolean;
}

interface ChannelPreferenceRecord {
  workspace_id: string;
  channel_id: string | null;
  target_key: string;
  starred: boolean;
  star_rank: number | null;
  involvement: ChannelInvolvement;
  updated_at: string;
}

interface SignalAttachment extends SignalAttachmentRef {
  name: string;
  content_type: string;
  size_bytes: number;
}

interface SignalRecord {
  id: string;
  workspace_id: string;
  from: string;
  from_kind: CredentialKind;
  to: string | null;
  to_agent: string | null;
  in_reply_to: string | null;
  chain_hop: number | null;
  reply_status: ReplyStatus | null;
  about: string | null;
  kind: SignalKind;
  body: string;
  attachments: SignalAttachment[];
  until: string;
  created_at: string;
  /* Added by the chat migrations. Old clients ignore unknown top-level fields
   * by contract (src/cloud/signals.ts:315-326), so returning them is safe. */
  channel_id: string | null;
  thread_root_id: string | null;
  broadcast_to_channel: boolean;
  /* The whole recipient set, in the order the sender named it. Derived the
   * same way swarm_read.signals derives it: the rows when there are rows, and
   * the scalar recipient when there are none, so a signal posted with the old
   * scalar shape and one posted with a one-entry `to` read identically. */
  recipients: SignalRecipient[];
}

type DeliveryCommand = ClaimAgentInboxCommand | AckAgentDeliveryCommand | AckAgentDeliveryBatchCommand;

interface TouchPresenceCommand {
  kind: "touch_presence";
}

type ValidatedCommand =
  | Command
  | ConnectCommand
  | RegisterAgentSeatCommand
  | SignalCommand
  | ReraiseAskCommand
  | ResolveSystemAlertCommand
  | MemorySaveCommand
  | MemoryForgetCommand
  | AskChoiceCommand
  | AnswerChoiceCommand
  | ChannelCommand
  | SignalsSeenCommand
  | ReactionCommand
  | MarkChannelReadCommand
  | ConversationCommand
  | ReviewCheckCommand
  | WaitingDismissalCommand
  | WithdrawAskCommand
  | ClearRetiredSeatAsksCommand
  | DeliveryCommand
  | TouchPresenceCommand
  | FileCommand;

type WorkspaceRole = "owner" | "admin" | "member";

interface WorkspaceState {
  workspace: {
    workspace_id: string;
    name: string;
    created_by: string;
    created_at: number;
    archived_at: number | null;
  };
  members: Record<string, {
    user_id: string;
    role: WorkspaceRole;
    invited_by: string | null;
    joined_at: number;
    revoked_at: number | null;
  }>;
  invitations: Record<string, {
    invitation_id: string;
    email: string | null;
    role: WorkspaceRole;
    token_hash: string;
    expires_at: number;
    created_by: string;
    created_at: number;
    consumed_at: number | null;
    consumed_by: string | null;
    revoked_at: number | null;
  }>;
  principals: Record<string, {
    principal_id: string;
    owner_user_id: string;
    name: string;
    model: string | null;
    transport: "local" | "hosted_mcp";
    turn_only: boolean;
    created_at: number;
    revoked_at: number | null;
  }>;
  tokens: Record<string, {
    token_id: string;
    principal_id: string;
    run_id: string;
    task_id: string | null;
    epoch: number | null;
    scopes: string[];
    issued_at: number;
    expires_at: number;
    revoked_at: number | null;
  }>;
  owners_count: number;
}

type WorkspaceCommand =
  | { kind: "archive_workspace" }
  | { kind: "rename_workspace"; name: string }
  | {
    kind: "invite_member";
    invitation_id: string;
    email: string | null;
    role: WorkspaceRole;
    token_hash: string;
    expires_at: number;
  }
  | { kind: "revoke_invitation"; invitation_id: string }
  | { kind: "accept_invitation"; token_hash: string }
  | { kind: "remove_member"; user_id: string }
  | { kind: "change_role"; user_id: string; role: WorkspaceRole }
  | {
    kind: "create_agent_principal";
    principal_id: string;
    name: string;
    model: string | null;
    allow_duplicate_name?: boolean;
  }
  | { kind: "revoke_agent_principal"; principal_id: string }
  | {
    kind: "mint_agent_token";
    token_id: string;
    principal_id: string;
    run_id: string;
    task_id: string;
    epoch: number;
    scopes: string[];
    ttl_ms?: number;
    renewal_kind: "timeboxed" | "standing";
    renewal_horizon_ms: number | null;
  }
  | {
    kind: "mint_agent_join_credential";
    seat_cap: number;
    ttl_hours: number;
    principal_id?: string;
  }
  | {
    kind: "revoke_agent_join_credential";
    join_credential_id: string;
  }
  | {
    kind: "register_agent_seat";
    attempt_id: string;
    principal_id: string;
    run_id: string;
    token_id: string;
    name: string;
    scopes: string[];
    ttl_ms: number;
  }
  | { kind: "revoke_agent_token"; token_id: string }
  | { kind: "declare_agent_model"; model: string | null }
  | {
    kind: "submit_feedback";
    feedback_id: string;
    category: "bug" | "idea" | "friction";
    body: string;
    context: Record<string, string> | null;
  }
  | { kind: "set_agent_model"; principal_id: string; model: string | null }
  | { kind: "rename_agent"; principal_id: string; name: string }
  | {
    kind: "renew_agent_token";
    successor_token_id: string;
    scopes: string[];
  };

interface RenewalGrantFacts {
  renewal_grant_id: string;
  kind: "timeboxed" | "standing";
  max_successors: number | null;
  successors_used: number;
  /** Issued but never delivered; subtracted from `successors_used` for the ceiling. */
  successors_stranded: number;
  horizon_expires_at: number | null;
  connection_expires_at: number | null;
  connection_expired_at: number | null;
  revoked_at: number | null;
  /** Active suspension denies authority until explicit authorized resume. */
  suspension_active: boolean;
}

interface RenewalFacts {
  grant: RenewalGrantFacts | null;
  grant_mismatch: boolean;
  /** An UNREVOKED successor exists; a revoked one frees the slot on purpose. */
  superseded: boolean;
  /** That successor has never authenticated, so nobody holds it. */
  successor_pending: boolean;
  successor_token_id: string | null;
  /** The presenting predecessor's own first-use state, read before this request. */
  predecessor_pending: boolean;
  lineage_revoked: boolean;
  grant_preflight_code:
    | "renewal_grant_not_found"
    | "renewal_grant_revoked"
    | "renewal_grant_suspended"
    | "renewal_idle_suspended"
    | "renewal_horizon_reached"
    | "renewal_device_unavailable"
    | "renewal_device_mismatch"
    | null;
}

interface WorkspaceDecideCtx {
  now: number;
  actor: Actor;
  credential_kind: "human" | "agent" | "join" | "hosted_grant" | "hosted_seat";
  presenting_token_id: string | null;
  command_id: string;
  workspace_id: string;
  stream_id: string;
  operatorAllowed(actor: Actor): boolean;
  role(user_id: string): WorkspaceRole | null;
  inviteeAlreadyMember(email: string | null): boolean;
  identityVerified(user_id: string): boolean;
  humanRights(actor: Actor): readonly string[];
  landingAuthorityChangeResolved(
    target_user_id: string,
    successor_user_id: string | null,
  ): boolean;
  renewalFacts?(predecessor_token_id: string): RenewalFacts;
  /** Seat admin (2b): the selected grant, set only after it was re-decided under lock (mirrors the protocol type). */
  seat_admin?: { grant_id: string; grantor_user_id: string } | null;
  nextSeq(): number;
  nextEventId(): string;
}

interface StoredResponse {
  /* Conversations (step 2a): what a conversation command answered (conversationReplayFields). */
  conversation?: Record<string, unknown>;
  created?: boolean;
  conversation_id?: string;
  kind?: string;
  changed?: boolean;
  members_added?: unknown[];
  read_through_at?: string | null;
  notify_level?: string;
  starred?: boolean;
  star_rank?: number | null;
  org_id?: string;
  from_org_id?: string;
  alert?: Record<string, unknown>;
  ok: boolean;
  reason?: string;
  detail?: string;
  class?: "authz" | "domain";
  event_ids: string[];
  /* File-artifact replay fields (★R16): a lost create response must replay the
   * SAME pending slot and upload capability, so the allowlist carries them. */
  file_id?: string;
  version_id?: string;
  version_n?: number;
  name?: string;
  upload_path?: string;
  upload_token?: string;
  upload_expires_in_seconds?: number;
  commit_deadline_note?: string;
  size_bytes?: number;
  sha256?: string | null;
  sha256_note?: string;
  reference?: string;
  content_type?: string;
  download_path?: string;
  download_url_expires_in_seconds?: number;
  restorable_until?: string;
  note?: string;
  restored?: boolean;
  invitation_id?: string;
  principal_id?: string;
  token_id?: string;
  run_id?: string;
  join_credential_id?: string;
  attempt_id?: string;
  locator?: string;
  seat_cap?: number;
  seats_used?: number;
  workspace_id?: string;
  /**
   * Capability-URL replay fields. The raw swm_cap_ token is deliberately absent:
   * the ledger is readable by swarm_command, so storing it there would persist a
   * live credential in plaintext. A replay identifies the link and its expiry;
   * only the fresh response ever carries the secret.
   */
  capability_id?: string;
  expires_at?: string;
  grant_kind?: "timeboxed" | "standing";
  horizon_expires_at?: string | null;
  successors_remaining?: number | null;
  revoked_at?: string;
  /** Grant-resume replay fields. Neither is a credential. */
  renewal_grant_id?: string;
  resumed_at?: string;
  signal?: SignalRecord;
  reraise?: ReraiseRecord;
  channel?: ChannelRecord;
  members?: ChannelMemberRecord[];
  channel_id?: string | null;
  left?: boolean;
  preference?: ChannelPreferenceRecord;
  preferences?: ChannelPreferenceRecord[];
  ordered_channel_ids?: string[];
  channel_creation_policy?: ChannelCreationPolicy;
  memory?: MemoryRecord | MemoryGone;
  memory_outcome?: "created" | "updated" | "duplicate" | "forgotten";
  previous_statement?: string;
  choice_options?: ChoiceOption[];
  choice_answer?: ChoiceAnswerRecord | { signal_id: string; option_id: string; reply_signal_id: string };
  grant_id?: string;
  seat_id?: string;
  handle?: string;
  connection_expired_at?: string | null;
  connection_expires_at?: string | null;
  previous_connection_expires_at?: string | null;
  signal_id?: string;
  emoji?: string;
  added?: boolean;
  removed?: boolean;
  /** mark_channel_read: each target's read position after the command. */
  channels?: ChannelReadPosition[];
  /** Batched unclaimed observation: its outcome, the ids named, those now observed, and each refusal. */
  outcome?: string;
  signal_ids?: string[];
  observed_signal_ids?: string[];
  refused?: Array<{ signal_id: string; error: string }>;
  /** Waiting on you dismissals: item kind, id, state, instance, and timestamp. */
  item_kind?: string;
  item_id?: string;
  dismissed?: boolean;
  dismissal?: string;
  dismissed_at?: string;
  restored_at?: string;
  /** Sender ask withdrawals & replace (supersedes). */
  withdrawn?: boolean;
  withdrawn_at?: string;
  superseded_signal_id?: string;
}

interface EventEnvelope {
  workspace_id: string;
  stream_id: string;
  seq: number;
  event_id: string;
  command_id: string;
  type: string;
  schema_version: number;
  actor_user: string | null;
  actor_agent_principal: string | null;
  actor_run: string | null;
  occurred_at_server: number;
  payload: unknown;
}

interface TaskState {
  task_id: string;
  slug: string;
  lifecycle: "open" | "active" | "awaiting_review" | "reopened" | "done";
  version: number;
  epoch: number;
  owner: string | null;
  lease_expiry: number | null;
  submission: {
    epoch: number;
    branch: string;
    head_sha: string;
    evidence_set: string[];
  } | null;
  closed_disposition: string | null;
}

interface DecideCtx {
  now: number;
  actor: Actor;
  command_id: string;
  isMember(principal: string): boolean;
  role(principal: string): "owner" | "admin" | "member" | null;
  isEligibleRecipient(principal: string): boolean;
  claimRequiresGrant(task_id: string): boolean;
  evidenceComplete(task_id: string, evidence_set: readonly string[]): boolean;
  validTakeoverGrant(
    task_id: string,
    grant_id: string | null,
    epoch: number,
    recipient: string,
  ): boolean;
  validCloseGrant(
    task_id: string,
    grant_id: string | null,
    submission: { version: number; epoch: number; head_sha: string },
  ): boolean;
  slugTaken(slug: string): boolean;
  nextSeq(): number;
  nextEventId(): string;
  workspace_id: string;
  stream_id: string;
}

type Decision =
  | { ok: true; events: EventEnvelope[] }
  | {
    ok: false;
    class: "authz" | "domain";
    reason: string;
    detail: string;
    events: EventEnvelope[];
  };

interface FreshOutcome {
  status: "fresh";
  decision: Decision;
  response: StoredResponse;
  events: EventEnvelope[];
}

const MAX_BODY_BYTES = 128 * 1024;
const MAX_EVENT_PAYLOAD_BYTES = 64 * 1024;
const MAX_TTL_MS = 4 * 60 * 60 * 1000;
const INVITATION_TTL_MS = 24 * 60 * 60 * 1000;
const INVITATION_MAX_TTL_MS = 7 * 24 * 60 * 60 * 1000;
/* MUST match AGENT_TOKEN_MAX_TTL_MS in src/protocol/workspace-commands.ts — this request-shape
 * bound is hand-written, NOT generated into _shared/protocol.js, and it drifted once: the
 * protocol moved to 24h (operator ruling 2026-08-18) while this line still said 8h, so the
 * server refused mints the reducer would have accepted. */
const AGENT_TOKEN_MAX_TTL_MS = 30 * 24 * 60 * 60 * 1000;
/* Changed-value declarations only; unchanged redeclares are free no-ops. */
const MODEL_DECLARE_RATE_LIMIT_PER_HOUR = 10;
const FEEDBACK_RATE_LIMIT_PER_HOUR = 10;
const SIGNAL_MAX_UNTIL_MS = 30 * 24 * 60 * 60 * 1000;
/**
 * C6 ("Nothing lapses"): notes and asks are permanent by default so older
 * threads never lock and unanswered asks never silently drop out of Waiting on
 * you. Stored as a finite far-future ISO timestamp so every existing SQL reader,
 * CLI, listener and iOS client keeps working with NOT NULL timestamptz.
 * Only `working-on` keeps an automatic expiry (24h).
 */
const SIGNAL_PERMANENT_UNTIL_ISO = "9999-12-31T23:59:59.000Z";
const SIGNAL_DEFAULT_UNTIL_MS: Record<SignalKind, number | null> = {
  "working-on": 24 * 60 * 60 * 1000,
  ask: null,
  note: null,
};
const SIGNAL_CREDENTIAL_LIMIT = 120;
const SIGNAL_WORKSPACE_LIMIT = 1000;
const COMMAND_ID_RE = H0_REQUEST_ID_RE;
const AGENT_TOKEN_RE = /^swm_agt_[A-Za-z0-9_-]{43}$/;
const AGENT_JOIN_CREDENTIAL_RE = /^swm_join_[A-Za-z0-9_-]{43}$/;
const AGENT_JOIN_LOCATOR_RE = /^[A-Za-z0-9_-]{22}$/;
const INVITATION_TOKEN_RE = /^swm_inv_[A-Za-z0-9_-]{43}$/;
/**
 * The shape the anonymous capability endpoint will require of a presented
 * credential. Asserted against every token this file mints, so a change to
 * opaqueToken cannot silently issue links the read path would reject.
 */
const CAPABILITY_TOKEN_RE = /^swm_cap_[A-Za-z0-9_-]{43}$/;
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;
const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$/;
const CONTROL_RE =
  /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/;
const REGISTER_DEVICE_KIND = "register_device";
const CREATE_WORKSPACE_KIND = "create_workspace";
const RENEW_AGENT_TOKEN_KIND = "renew_agent_token";
const MINT_CAPABILITY_KIND = "mint_capability_url";
const REVOKE_CAPABILITY_KIND = "revoke_capability_url";
const MINT_AGENT_JOIN_CREDENTIAL_KIND = "mint_agent_join_credential";
const REVOKE_AGENT_JOIN_CREDENTIAL_KIND = "revoke_agent_join_credential";
const REGISTER_AGENT_SEAT_KIND = "register_agent_seat";
const HOSTED_TRANSACTION_ISOLATION = "isolation level read committed";
/**
 * The exit from an idle suspension. Not a WORKSPACE_COMMAND_KIND and not in the
 * reducer: it changes no authority, grants nothing, and emits no event — it
 * clears a lapse flag on a grant the caller could already revoke. Handled here,
 * audited here, and gated by swarm.resume_renewal_grant.
 */
const RESUME_RENEWAL_GRANT_KIND = "resume_renewal_grant";

/**
 * Tombstone kind for the ONE revocation this service performs on its own
 * initiative: discarding a successor that was issued but never reached anybody
 * (§2.3 first-use supersession). It records WHY that token died, which is the
 * difference between "the service tidied up after a dropped connection" and
 * "an operator revoked this worker" — and those two must not be read the same
 * way, because the second stops the whole lineage renewing and the first must
 * not. Deliberately NOT one of the kinds agent-auth or the successor fence
 * probe ('token', 'lineage', 'family', 'principal', 'run', 'device',
 * 'membership', 'renewal_grant'): this marks a cause, it is not a revocation of
 * anything still reachable.
 */
const STRANDED_SUCCESSOR_TOMBSTONE = "stranded_successor";
const STRANDED_REGISTRATION_TOKEN_TOMBSTONE = "stranded_registration_token";

/**
 * §7's zero-install on-ramp is a P5 public surface while the mechanism itself
 * is P2, so it ships dark. Evaluated before every other check in both capability
 * handlers: while the feature is off the response cannot be used to probe
 * whether an identity is verified or a workspace exists.
 */
const capabilityUrlsEnabled = Deno.env.get("SWARM_CAPABILITY_URLS") === "1";

/**
 * §7: a capability URL is a bearer credential, so its TTL ceiling is 7 days.
 * The database repeats the ceiling as a CHECK — this constant refuses early and
 * with a distinct audit reason; the constraint is what makes an 8-day link
 * impossible even if this branch is wrong.
 */
const CAPABILITY_TTL_MS = 24 * 60 * 60 * 1000;
const CAPABILITY_MAX_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const CAPABILITY_MIN_TTL_MS = 60 * 1000;

// The database repeats every bound. Ten seats covers H0's three-host done-test
// with headroom without turning one pasted secret into an open-ended inviter.
const AGENT_JOIN_SEAT_CAP_MIN = 1;
const AGENT_JOIN_SEAT_CAP_MAX = 10;
// The credential is pasted into model context. A one-to-24-hour window is long
// enough for same-day handoff and keeps the exposure measured in hours.
const AGENT_JOIN_TTL_MIN_HOURS = 1;
const AGENT_JOIN_TTL_MAX_HOURS = 24;

/*
 * LIVE join credentials a person, and a workspace, may hold at once. "Live" is unrevoked and
 * unexpired, so a slot frees itself within AGENT_JOIN_TTL_MAX_HOURS without anyone acting.
 * A review arm found minting had NO bound: one member could mint until the 50-principal ceiling was
 * gone, because each credential's hidden registrar holds a principal slot while it lives.
 *  - per person 5: the done-test needs one credential; a person inviting several hosts at once needs
 *    a handful. Five caps what one member can pin, so a teammate cannot be starved by one person.
 *  - per workspace 20: with every slot taken, registrars hold 20 of the 50 principal slots and at
 *    least 30 remain for real agents.
 * No traffic exists to measure yet; revisit these with the first week of production mints.
 */
const AGENT_JOIN_LIVE_PER_USER_LIMIT = 5;
const AGENT_JOIN_LIVE_PER_WORKSPACE_LIMIT = 20;

/**
 * §5's no-teammate-DoS rule: (a) is per-issuing-identity and re-mintable after
 * the window, (b) is a resource-creation ceiling on the tenant doing the
 * issuing, and (c) bounds how many live disclosure credentials a tenant can
 * have outstanding at once. None of the three can be spent by a victim.
 */
const CAPABILITY_MINT_CREDENTIAL_LIMIT = 20;
const CAPABILITY_MINT_WORKSPACE_LIMIT = 60;
const CAPABILITY_LIVE_LIMIT = 200;

/**
 * Self-serve workspace creation is the public front door (§9 P5). It ships
 * dark: until the free-tier abuse controls land, an operator must opt in.
 * Absent or any value other than "1", a stranger gets the same 403 as before.
 */
const selfServeEnabled = Deno.env.get("SWARM_SELF_SERVE") === "1";
/** Brain M1: memory commands are refused unless this is on (off by default). */
const brainMemoryEnabled = Deno.env.get("SWARM_BRAIN_MEMORY") === "1";
/** Brain M3b: hosted MCP seats get memory only with their own flag, on top of SWARM_BRAIN_MEMORY. */
const brainMemoryHostedEnabled = brainMemoryEnabled && Deno.env.get("SWARM_BRAIN_MEMORY_HOSTED") === "1";
/** Interactive replies: choice asks and answers are refused unless this is on (off by default). */
const interactiveRepliesEnabled = Deno.env.get("SWARM_INTERACTIVE_REPLIES") === "1";
/** Seat admin: owners give their own agents admin powers on the seat they hold. Off when unset. */
const seatAdminEnabled = Deno.env.get("SWARM_SEAT_ADMIN") === "1";
/* Public mentions. Off: a body that sends `mentions` is refused and the workspace lead is still
 * reached by re-addressing the post to it. On: `mentions` is accepted and the lead is mentioned. */
const chatMentionsEnabled = Deno.env.get("SWARM_CHAT_MENTIONS") === "1";
/** Agents may exchange this many messages in a row in one thread through mentions; then a person has to post. */
const MENTION_AGENT_HOP_MAX = 6;
type MentionSource = "author" | "lead" | "thread";
type SignalMentionRow = SignalRecipient & { source: MentionSource };
const SEAT_ADMIN_AGENT_KIND_SET = new Set<string>(SEAT_ADMIN_AGENT_KINDS);
const SEAT_ADMIN_EXECUTED_KIND_SET = new Set<string>(SEAT_ADMIN_EXECUTED_KINDS);

/**
 * §9 P5 caps free-tier workspaces per *verified* identity so one attacker
 * cannot mint tenants at zero marginal cost. Counts only live workspaces, so
 * archiving frees a slot.
 *
 * RAISED 3 -> 10 on 2026-08-09, operator decision. The cap was reached by two
 * ordinary collaborators doing ordinary work, and because archiving is
 * unreachable (D-075) there was no way back down: the escape hatch this comment
 * names does not exist in any surface. A cap whose only remedy is unimplemented
 * is a hard ceiling, and it blocked a release-verification test.
 *
 * 10 still bounds tenant minting, which is what §9 P5 asks for. The right fix
 * remains archiving; this removes the ceiling until that exists.
 */
const FREE_TIER_WORKSPACE_LIMIT = 10;

/**
 * §9 P5 again: the same identity archiving and recreating in a loop would slip
 * the live cap above, so creations themselves are capped over a rolling day.
 * Deliberately larger than FREE_TIER_WORKSPACE_LIMIT — a user who archives a
 * mistake and starts over must not be locked out for a day.
 *
 * RAISED 6 -> 20 in the same change, to keep that relationship true. Left at 6
 * it would have become SMALLER than the live cap, silently inverting the
 * invariant this comment states and capping a legitimate user at 6 creations
 * while telling them they may hold 10.
 */
const SELF_SERVE_CREATE_DAILY_LIMIT = ADMIN_WORKSPACE_CREATE_PER_DAY;

/**
 * §8: free self-serve plus transactional email is a branded-phishing vector,
 * so outbound invites are capped per verified identity per rolling day. Every
 * issued invitation counts toward the day, used or not.
 */
const INVITE_IDENTITY_DAILY_LIMIT = ADMIN_INVITATION_ISSUE_PER_DAY;

/**
 * Outstanding invitations per verified identity, across workspaces. Accepted,
 * revoked and expired invitations free a slot, so used invitations never block
 * new ones; the daily limit above bounds churn.
 */
const INVITE_IDENTITY_LIVE_LIMIT = ADMIN_INVITATIONS_LIVE_PER_PERSON;

/**
 * §10's per-tenant caps. Seats count live members plus invitations still
 * outstanding, so an attacker cannot park unbounded pending invites in one
 * workspace; principals bound the agent identities a free tenant can hold.
 * These are free-tier resource ceilings, not authority boundaries.
 */
const FREE_TIER_MEMBER_LIMIT = 25;
const FREE_TIER_PRINCIPAL_LIMIT = 50;

/* ★ THE GLOBAL SPEND CIRCUIT BREAKER — §8's abuse taxonomy, launch-blocking in
 * §9 P5 ("a global spend circuit breaker caps aggregate Supabase/function/email
 * budget and trips to a degraded, signup-paused mode before a bill runs away";
 * §10: bounded, "not merely alerted").
 *
 * THERE IS NO DOLLAR FIGURE HERE AND NONE MAY BE ADDED. Nothing in this system
 * talks to a billing API or receives cost telemetry — §8 defers billing
 * infrastructure entirely — so a threshold written in dollars would be a number
 * nobody measured wearing the costume of a budget. What the database does hold
 * is the COUNT of the operations that spend money, so those are what the
 * ceilings are set on. Crossing one means "cost is being generated at a rate
 * nobody planned for", which is the question this control exists to answer. It
 * does not mean, and must never be reported as, "the bill reached $N".
 *
 * The five proxies, and what each one is a proxy FOR:
 *   workspace_create   a whole tenant substrate — rows, streams, retention
 *   invite_send        the invitation §8 costs as transactional email. NOTE:
 *                      nothing in this repo sends mail today — invite_member
 *                      returns a token to the caller — so this counts
 *                      invitations ISSUED, not messages delivered. Wired now
 *                      because the day mail is added is the day it costs money.
 *   signal_post        row writes (an earlier version of this line said "plus Realtime
 *                      fan-out" — there is no Realtime fan-out; it was aspirational and read
 *                      as current behaviour)
 *   agent_token_mint   credentials, each of which becomes invocation volume
 *
 * capability_read WAS a fifth proxy and was REMOVED as a denial-of-service hole:
 * its buckets are incremented before the bearer is resolved, so an unauthenticated
 * caller could latch a platform-wide signup pause. EVERY PROXY HERE MUST BE AN
 * AUTHENTICATED, ACCEPTED ACTION, or the ceiling becomes a lever for someone
 * holding no credential at all. Do not add one that is not.
 *
 * WHAT TRIPPING DOES, AND DELIBERATELY DOES NOT DO. It pauses SIGNUP: a crossed
 * ceiling refuses create_workspace and nothing else. Existing workspaces keep
 * working — signals, invites, tokens, reads all continue. A breaker that takes
 * the product down for every tenant because one attacker found the cheap verb
 * is a worse outcome than the bill it was avoiding, and it would hand any
 * stranger an outage button.
 *
 * The ceilings are set from the per-tenant limits above and the current tenant
 * count (invited dogfood, single digits), NOT from a measured bill — they are
 * an order-of-magnitude guess, generous enough that honest traffic never sees
 * them and small enough to catch a runaway inside one hour. When real metering
 * exists, these become numbers derived from it and this paragraph goes away.
 */
type SpendProxy =
  | "workspace_create"
  | "invite_send"
  | "signal_post"
  | "agent_token_mint";

const SPEND_CEILINGS: Record<SpendProxy, number> = {
  workspace_create: 100,
  invite_send: 400,
  signal_post: 20000,
  agent_token_mint: 1000,
};

/* The counter is SHARDED, and that is not an optimisation — it is the fix for a
 * bug this codebase already shipped once. A single global bucket_key means every
 * request on the metered path serialises behind one row-exclusive lock held for
 * the whole transaction, so the counter that exists to observe a surge becomes a
 * throughput ceiling that is worst exactly during one. It was found and removed
 * on the capability read path (see the sharding note in
 * supabase/functions/capability/index.ts); reintroducing it here would be the
 * same defect in a new file.
 *
 * Math.random is the right shard chooser: nothing is secret, the only
 * requirement is even spread, and a hash of the caller would pin one caller to
 * one row and rebuild the hot spot per attacker. The signal is not weakened —
 * the window's TRUE total is the sum of the shards, read without locking and
 * only once a shard is past its own share, so the ordinary path never pays for
 * it and the trip still fires on the real global count.
 */
const SPEND_SHARDS = 8;
const SPEND_BUCKET_KEYS: Record<SpendProxy, string[]> = Object.fromEntries(
  (Object.keys(SPEND_CEILINGS) as SpendProxy[]).map((proxy) => [
    proxy,
    Array.from(
      { length: SPEND_SHARDS },
      (_unused, index) => `spend:${proxy}:${index}`,
    ),
  ]),
) as Record<SpendProxy, string[]>;

/**
 * The commands charged from the shared routed path. post_signal and
 * create_workspace are charged at their own handlers because neither reaches
 * this table.
 */
const SPEND_PROXY_BY_COMMAND: Record<string, SpendProxy> = {
  invite_member: "invite_send",
  mint_agent_token: "agent_token_mint",
};
/* renew_agent_token is deliberately NOT metered here. The breaker exists to
 * pause growth — signups, invites, new tenants — before a bill runs away. A
 * renewal is not growth: it is an already-authorised run staying alive, and
 * charging it would let a tripped breaker silently strand every running fleet's
 * credentials, which is the 8h wall this endpoint was built to remove. The
 * §2.3 bound on renewal volume is the grant's max_successors, not spend. */

/* ★ THE CAPABILITY-READ KEY MIRROR WAS DELETED WITH THE PROXY IT FED.
 *
 * It read the capability function's sharded global counter across this file
 * boundary. The reasoning written here was that duplicating the key layout was
 * "safe in the direction that matters" because drift could only UNDERCOUNT, and
 * "undercounting can only fail to trip — it can never manufacture a pause."
 *
 * That was true and it was the wrong risk to be watching. The danger was never
 * miscounting; it was WHAT WAS BEING COUNTED. Those buckets increment before the
 * capability function resolves the bearer, so refused anonymous requests — absent,
 * malformed, unknown, revoked, expired — all landed in them. An attacker with no
 * credential could therefore drive a platform-wide signup pause, which no amount
 * of counting accuracy would have prevented. The careful note reasoned hard about
 * the safe axis while the unsafe one went unmentioned.
 */

/**
 * A speed bump, and honestly nothing more: it turns away the laziest throwaway
 * inbox and anyone determined registers a domain in a minute. It is not a
 * security control and nothing downstream may treat it as one — identity
 * verification is what the abuse posture actually rests on. Kept short and
 * obvious on purpose; a long list belongs in data, not in this file.
 */
const DISPOSABLE_EMAIL_DOMAINS = [
  "10minutemail.com",
  "dispostable.com",
  "fakeinbox.com",
  "getnada.com",
  "guerrillamail.com",
  "mailinator.com",
  "maildrop.cc",
  "sharklasers.com",
  "temp-mail.org",
  "tempmail.com",
  "throwaway.email",
  "trashmail.com",
  "yopmail.com",
] as const;
/* Channel authority. Deliberately NOT in WORKSPACE_COMMAND_KINDS: like
 * post_signal these are self-contained, emit no protocol event, and travel the
 * ordinary resolveRoute path rather than forcing stream.kind === "workspace".
 * Deliberately NOT in the agent denylist either — a channel grants nothing, so
 * gating it behind a human would force a person into the loop to make a label. */
const CHANNEL_COMMAND_KINDS = [
  "channel_create",
  "channel_rename",
  "channel_update",
  "channel_archive",
  "channel_unarchive",
  "channel_member_add",
  "channel_member_remove",
  "channel_leave",
  "channel_preference_set",
  "channel_star_reorder",
  "channel_reorder",
  "workspace_channel_policy_set",
  // A person's command only (HUMAN_ONLY_COMMANDS); it rides this path for the lock, the 404 and the manager rule.
  "set_channel_lead",
] as const;
const TOUCH_PRESENCE_KIND = "touch_presence";

const HOSTED_MANAGEMENT_KINDS = new Set([
  "begin_hosted_mcp_grant",
  "consent_hosted_mcp_workspace",
  "activate_hosted_mcp_grant",
  "revoke_hosted_mcp_grant",
  "revoke_hosted_mcp_seat",
  "release_hosted_mcp_seat",
  "set_connection_expiry",
]);

/** Hosted seats are turn-only and never enter local session/listener machinery. */
const LOCAL_TRANSPORT_ONLY_KINDS = new Set([
  "enable_agent_management",
  "disable_agent_management",
  "recover_agent_session",
  "acquire_agent_session",
  "renew_agent_session",
  "release_agent_session",
  CLAIM_AGENT_INBOX_KIND,
  ACK_AGENT_DELIVERY_KIND,
  "claim_wake_lease",
  "renew_wake_lease",
  "release_wake_lease",
]);

const COMMAND_KINDS = [
  "create",
  "acquire",
  "renew",
  "handoff",
  "takeover",
  "submit",
  "close",
  "reopen",
  "invite_member",
  "revoke_invitation",
  "accept_invitation",
  "remove_member",
  "archive_workspace",
  "rename_workspace",
  "create_agent_principal",
  "change_role",
  "mint_agent_token",
  MINT_AGENT_JOIN_CREDENTIAL_KIND,
  REVOKE_AGENT_JOIN_CREDENTIAL_KIND,
  REGISTER_AGENT_SEAT_KIND,
  "revoke_agent_principal",
  "set_agent_model",
  "rename_agent",
  "revoke_agent_token",
  "renew_agent_token",
  "declare_agent_model",
  "submit_feedback",
  "post_signal",
  "reraise_ask",
  "resolve_system_alert",
  "memory_save",
  "memory_forget",
  "ask_choice",
  "answer_choice",
  ...CHANNEL_COMMAND_KINDS,
  SIGNALS_SEEN_KIND,
  ...REACTION_COMMAND_KINDS,
  "mark_channel_read",
  ...CONVERSATION_COMMAND_KINDS,
  ...REVIEW_CHECK_COMMAND_KINDS,
  ...WAITING_DISMISSAL_COMMAND_KINDS,
  ...ASK_WITHDRAWAL_COMMAND_KINDS,
  ...RETIRED_SEAT_ASK_COMMAND_KINDS,
  CLAIM_AGENT_INBOX_KIND,
  ACK_AGENT_DELIVERY_KIND,
  "claim_wake_lease",
  "renew_wake_lease",
  "release_wake_lease",
  TOUCH_PRESENCE_KIND,
  ...FILE_COMMAND_KINDS,
  ...HOUSEHOLD_SURFACE_KINDS,
  "household_legacy",
] as const;
const TASK_COMMAND_KINDS = [
  "create",
  "acquire",
  "renew",
  "handoff",
  "takeover",
  "submit",
  "close",
  "reopen",
] as const;
/**
 * Human-credential connect commands. An agent presenting any of these is
 * refused before the reducer runs; renewal is NOT one of them (see
 * WORKSPACE_COMMAND_KINDS).
 */
const CONNECT_COMMAND_KINDS = [
  "invite_member",
  "revoke_invitation",
  "accept_invitation",
  "remove_member",
  "archive_workspace",
  "rename_workspace",
  "create_agent_principal",
  "change_role",
  "mint_agent_token",
  MINT_AGENT_JOIN_CREDENTIAL_KIND,
  REVOKE_AGENT_JOIN_CREDENTIAL_KIND,
  "revoke_agent_principal",
  "set_agent_model",
  "rename_agent",
] as const;
/**
 * Everything that travels the workspace-stream path. `renew_agent_token` routes
 * here — it is a workspace-authority command decided by `decideWorkspace` — but
 * it is deliberately outside CONNECT_COMMAND_KINDS, because §2.3 renewal is
 * presented BY the agent credential being renewed. It is authorised by the
 * run's bounded renewal grant, never by a scope: `renew_agent_token` tokenises
 * to token+renew and so is permanently denylisted as a scope by design.
 */
const WORKSPACE_COMMAND_KINDS = [
  ...CONNECT_COMMAND_KINDS,
  "revoke_agent_token",
  "declare_agent_model",
  "submit_feedback",
  RENEW_AGENT_TOKEN_KIND,
  SIGNALS_SEEN_KIND,
  CLAIM_AGENT_INBOX_KIND,
  ACK_AGENT_DELIVERY_KIND,
  "claim_wake_lease",
  "renew_wake_lease",
  "release_wake_lease",
  TOUCH_PRESENCE_KIND,
  ...FILE_COMMAND_KINDS,
  ...HOUSEHOLD_SURFACE_KINDS,
  "household_legacy",
] as const;
/** Every command kind this edge handles, for the slow-command log: anything else is logged as "other". */
const SLOW_LOG_COMMAND_KINDS: ReadonlySet<string> = new Set<string>([
  ...COMMAND_KINDS, ...TASK_COMMAND_KINDS, ...CONNECT_COMMAND_KINDS, ...WORKSPACE_COMMAND_KINDS, ...HOSTED_MANAGEMENT_KINDS,
]);
import { P0_AGENT_SCOPES } from "./worker-scopes.ts";
import { ADMIN_RESOURCE, ADMIN_WORKSPACE_CREATE_PER_DAY, ADMIN_INVITATION_ISSUE_PER_DAY, ADMIN_INVITATIONS_LIVE_PER_PERSON } from "../_shared/protocol.js";
/* Worker scopes are shared by ordinary minting and delegated provisioning.
 * Their extraction preserves the existing ordinary worker permission set.
 * The two rolling-day ceilings come from the consent/enforcement registry.
 * Delegated invitations are included in the human invitation count below.
 * The blank space in this replaced declaration is intentional: source-line
 * citations in the contract and standing-worker evidence remain stable.
 */



const requiredConfig = commandRequiredConfig((name) => Deno.env.get(name));
const commandEnvironment = Deno.env.get("SWARM_ENV");
const allowedCommandOrigins = commandAllowedOrigins(
  Deno.env.get("SWARM_COMMAND_ALLOWED_ORIGINS"),
);
if (requiredConfig === null) {
  throw new Error(
    "command function requires SWARM_DATABASE_URL/SUPABASE_DB_URL, SUPABASE_URL, and SUPABASE_ANON_KEY",
  );
}
const { databaseUrl, supabaseUrl, supabaseAnonKey } = requiredConfig;

const hookSleep = parseStepSleep(
  Deno.env.get("SWARM_CMD_TEST_SLEEP_AFTER_STEP"),
);
const hookRollback = parseStep(Deno.env.get("SWARM_CMD_TEST_ROLLBACK_BEFORE_STEP"));
if (
  (hookSleep !== null || hookRollback !== null) &&
  Deno.env.get("SWARM_ENV") !== "test"
) {
  throw new Error("command test hooks refuse to run unless SWARM_ENV=test");
}

export const db = postgres(databaseUrl, withDatabaseTls({
  /* Session-mode pooling measured EXHAUSTED (EMAXCONNSESSION, pool_size 38,
   * 2026-08-31): warm isolates pinning max*idle slots ate the pool and every
   * "episodic 500" this month was this. Keep the per-isolate footprint minimal;
   * the durable fix is SWARM_DATABASE_URL on the transaction pooler (6543). */
  max: 2,
  prepare: false,
  idle_timeout: 3,
  connect_timeout: 10,
}, Deno.env.get("SWARM_DATABASE_TLS_CA_B64")));
/**
 * Storage adapter for file artifacts (§7). Raw REST with the service role key:
 * the bucket is service-role-only (★R12), so every signed URL is minted here
 * and nowhere else. The runtime injects SUPABASE_SERVICE_ROLE_KEY.
 */
function fileStorage(): FileStorage {
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!serviceKey) {
    throw new Error("file artifacts require SUPABASE_SERVICE_ROLE_KEY");
  }
  const headers = {
    authorization: `Bearer ${serviceKey}`,
    apikey: serviceKey,
    "content-type": "application/json",
  };
  const base = `${supabaseUrl}/storage/v1`;
  return {
    async signUpload(path) {
      // No upsert field: storage defaults to upsert OFF, which is load-bearing
      // (★R3) — a second PUT to a committed version's path must be refused.
      const response = await fetch(
        `${base}/object/upload/sign/${FILE_BUCKET}/${path}`,
        {
          method: "POST",
          // x-upsert explicitly false (★R3): the default is upsert-off, and
          // this pins it against a storage default ever moving. Whether hosted
          // storage honors both the header and the signature binding is S6's
          // to re-verify.
          headers: { ...headers, "x-upsert": "false" },
          body: "{}",
        },
      );
      if (!response.ok) {
        throw new Error(`storage upload sign failed: ${response.status}`);
      }
      const data = await response.json() as { url?: string };
      if (typeof data.url !== "string") {
        throw new Error("storage upload sign returned no url");
      }
      const relative = `/storage/v1${data.url}`;
      const token =
        new URL(relative, "http://relative.invalid").searchParams.get(
          "token",
        ) ?? "";
      return { path: relative, token };
    },
    async objectSize(path) {
      /* NOT a HEAD reading content-length. Measured on hosted storage 2026-08-18: Deno's
       * fetch always negotiates compression, hosted answers compressible objects with
       * content-encoding (br) and NO content-length, and the runtime strips the header
       * after transparent decompression — so every markdown over the CDN's compression
       * threshold read as "no object uploaded" while a 12-byte file passed. The local
       * container never compresses, which is why S4's e2e could not catch it (its
       * evidence named hosted HEAD semantics as not established; this is that gap).
       * The info endpoint's JSON `size` comes from object metadata, not transport. */
      const response = await fetch(
        `${base}/object/info/authenticated/${FILE_BUCKET}/${path}`,
        { headers },
      );
      if (!response.ok) return null;
      const info = await response.json().catch(() => null);
      const size = info && typeof info.size === "number" ? info.size : Number.NaN;
      return Number.isFinite(size) && size >= 0 ? size : null;
    },
    async removeObjects(paths) {
      // DELETE /object/{bucket} with prefixes removes what exists and reports
      // the rest in the body; only a transport/authorization failure is an
      // error. The drain treats "object absent" as already-deleted (see the
      // FileStorage contract) because pending-GC queues never-uploaded paths.
      const response = await fetch(`${base}/object/${FILE_BUCKET}`, {
        method: "DELETE",
        headers,
        body: JSON.stringify({ prefixes: paths }),
        // S4 review item 1: a hung storage call must not hold the drain (and,
        // without waitUntil, the response) hostage. 3s is generous for a
        // same-network batch delete; a timeout is a recorded failed attempt.
        signal: AbortSignal.timeout(3_000),
      });
      if (!response.ok && response.status !== 404) {
        throw new Error(`storage object delete failed: ${response.status}`);
      }
    },
    async signDownload(path, filename, expiresInSeconds) {
      const response = await fetch(
        `${base}/object/sign/${FILE_BUCKET}/${path}`,
        {
          method: "POST",
          headers,
          body: JSON.stringify({ expiresIn: expiresInSeconds }),
        },
      );
      if (!response.ok) {
        throw new Error(`storage download sign failed: ${response.status}`);
      }
      const data = await response.json() as { signedURL?: string };
      if (typeof data.signedURL !== "string") {
        throw new Error("storage download sign returned no url");
      }
      // §5: always an attachment, never inline from our domain.
      return `/storage/v1${data.signedURL}&download=${
        encodeURIComponent(filename)
      }`;
    },
  };
}

const authClient = createClient(supabaseUrl, supabaseAnonKey, {
  auth: { persistSession: false, autoRefreshToken: false },
});

type Sql = postgres.TransactionSql<Record<string, unknown>>;
type CredentialKind = "user" | "agent" | "hosted_seat";
type SignalCredentialKind = "user" | "agent";
type Role = "owner" | "admin" | "member";

type RequestBody = HostedCommandInput;

interface AuthContext {
  credentialKind: CredentialKind;
  /** Idempotency has a distinct hosted namespace even though signal rows keep
   * their existing `from_kind = agent` attribution. */
  ledgerCredentialKind: "user" | "agent" | "hosted_seat";
  ledgerPrincipalId: string;
  credentialId: string | null;
  deviceId: string | null;
  actor: Actor;
  agent: AgentAuthRow | null;
  /**
   * True when this request is the presented agent credential's FIRST successful
   * authentication — read from the row as it stood before this request stamped
   * it. Always false for a human credential. §2.3 first-use supersession.
   */
  agentFirstUse: boolean;
  identityVerified: boolean;
  /** Verified recipient address for human invite review; also used by the §8 disposable-domain speed bump. */
  email: string | null;
  /** Newest interactive AMR timestamp from verified claims for this JWT. */
  interactiveAuthAtSeconds: number | null;
}

interface JoinAuthContext {
  credentialKind: "join";
  credentialId: string;
  deviceId: string;
  actor: Actor;
}

interface HostedGrantAuditContext {
  credentialKind: "hosted_grant";
  credentialId: string;
  deviceId: null;
  actor: Actor;
}

type AuditAuthContext = AuthContext | JoinAuthContext | HostedGrantAuditContext;

interface Route {
  workspaceId: string;
  streamId: string;
  membershipRole: Role | null;
  membershipRevokedAt: Date | null;
}

interface VerifiedHuman {
  userId: string;
  email: string | null;
  displayName: string;
  identityVerified: boolean;
  interactiveAuthAtSeconds: number | null;
  /** The GoTrue session the verified token names (its session_id claim), when it is a UUID. */
  sessionId: string | null;
}

/** The person's session ended (a credential change revoked it) after the request's entry check. */
class HumanSessionEnded extends Error {
  constructor() { super("human session ended"); this.name = "HumanSessionEnded"; }
}

interface PreparedWorkspace {
  wire: ConnectCommand;
  command: WorkspaceCommand;
  state: WorkspaceState;
  ctx: WorkspaceDecideCtx;
  invitationToken: string | null;
  invitationHash: Uint8Array | null;
  agentToken: string | null;
  agentTokenHash: Uint8Array | null;
  lineageId: string | null;
  /** Renewal only: the presenting predecessor and the facts read for it. */
  predecessorTokenId: string | null;
  renewalFacts: RenewalFacts | null;
}

type HttpResult = CommandResult;

interface Audit {
  auth: AuditAuthContext;
  commandKind: string;
  workspaceId?: string | null;
  streamId?: string | null;
  outcome: string;
  reason?: string | null;
  detail?: string | null;
  hash?: string | null;
  channelIds?: readonly string[];
}

class TestRollback extends Error {
  constructor(readonly step: number) {
    super(`test rollback before step ${step}`);
  }
}

/** Internal signal: the renewal fence lost a race and rolled back its savepoint. */
class RenewalFenceLost extends Error {
  constructor() {
    super("renewal fence lost a concurrent race");
  }
}

class LedgerRace extends Error {
  constructor(
    readonly auth: AuthContext,
    readonly commandId: string,
    readonly commandKind: string,
    readonly workspaceId: string,
    readonly streamId: string,
    readonly hash: string,
  ) {
    super("idempotency insert lost a concurrent race");
  }
}

function parseStep(raw: string | undefined): number | null {
  if (raw === undefined) return null;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 1 || value > 15) {
    throw new Error("SWARM_CMD_TEST_ROLLBACK_BEFORE_STEP must be an integer 1..15");
  }
  return value;
}

function parseStepSleep(
  raw: string | undefined,
): { step: number; milliseconds: number } | null {
  if (raw === undefined) return null;
  const match = /^(\d+):(\d+)$/.exec(raw);
  if (!match) {
    throw new Error(
      "SWARM_CMD_TEST_SLEEP_AFTER_STEP must have the form step:milliseconds",
    );
  }
  const step = Number(match[1]);
  const milliseconds = Number(match[2]);
  if (
    !Number.isInteger(step) || step < 1 || step > 15 ||
    !Number.isInteger(milliseconds) || milliseconds < 0 ||
    milliseconds > 60_000
  ) {
    throw new Error("invalid SWARM_CMD_TEST_SLEEP_AFTER_STEP");
  }
  return { step, milliseconds };
}

async function beforeStep(step: number): Promise<void> {
  if (hookRollback === step) throw new TestRollback(step);
}

async function afterStep(step: number): Promise<void> {
  if (hookSleep?.step === step) {
    await new Promise((resolve) => setTimeout(resolve, hookSleep.milliseconds));
  }
}

function json(
  status: number,
  body: Record<string, unknown>,
  headers?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...(headers ?? {}),
    },
  });
}

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

/**
 * One scrubbing set for this file, not two. This used to run a narrower
 * CONTROL_GLOBAL_RE (C0/C1 plus \u202a-\u202e and \u2066-\u2069) that sat six lines
 * away from SIGNAL_UNSAFE_GLOBAL_RE and let through zero-width joiners, the
 * BOM, the word joiner and the entire tags block — so a label or an audit
 * reason was held to a weaker standard than the signal text beside it.
 */
function stripControls(value: string | null | undefined): string | null {
  if (value === null || value === undefined) return null;
  return value.replace(SIGNAL_UNSAFE_GLOBAL_RE, "").slice(0, 2048);
}

function displayLabel(value: string | null | undefined, fallback: string): string {
  const cleaned = stripControls(
    value?.replace(ANSI_ESCAPE_GLOBAL_RE, ""),
  )?.trim().slice(0, 120);
  return cleaned || fallback;
}

function commandKind(body: RequestBody | null): string {
  const command = record(body?.command);
  return typeof command?.kind === "string"
    ? stripControls(command.kind)?.slice(0, 64) || "unknown"
    : "unknown";
}

function forgedActorDetail(body: RequestBody): string | null {
  const forged = [
    "actor_user",
    "actor_agent_principal",
    "actor_run",
    "device",
    "device_id",
  ].filter((key) => Object.hasOwn(body, key));
  return forged.length === 0
    ? null
    : `ignored client-supplied identity fields: ${forged.join(",")}`;
}

async function readBody(
  request: Request,
): Promise<
  | { ok: true; body: RequestBody; byteLength: number }
  | { ok: false; response: Response }
> {
  if (request.headers.get("content-type")?.startsWith("multipart/form-data;")) {
    try { const attached = await parseHouseholdAttachment(request); return { ok: true, body: { ...attached.body, household_attachment: attached.attachment }, byteLength: attached.attachment.length }; }
    catch (error) { if (error instanceof HouseholdAttachmentError) return { ok: false, response: json(error.status, { error: "household_attachment_refused" }) }; throw error; }
  }
  const declared = Number(request.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
    return { ok: false, response: json(413, { error: "payload_too_large" }) };
  }

  const reader = request.body?.getReader();
  if (!reader) {
    return { ok: false, response: json(400, { error: "invalid_request" }) };
  }
  const chunks: Uint8Array[] = [];
  let byteLength = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    byteLength += value.byteLength;
    if (byteLength > MAX_BODY_BYTES) {
      await reader.cancel();
      return { ok: false, response: json(413, { error: "payload_too_large" }) };
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(byteLength);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    const parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    const body = record(parsed);
    return body
      ? { ok: true, body, byteLength }
      : { ok: false, response: json(400, { error: "invalid_request" }) };
  } catch {
    return { ok: false, response: json(400, { error: "invalid_request" }) };
  }
}

// RFC 7235 §2.1: the auth-scheme is case-INSENSITIVE and is followed by 1*SP,
// so `bearer swm_agt_...` is a well-formed credential. Matching /^Bearer / with
// no `i` rejected it as if no credential had been presented at all — a
// conforming client would have been told its token was missing.
const BEARER_RE = /^Bearer +([^\s]+)$/i;

function bearer(request: Request): string | null {
  const header = request.headers.get("authorization");
  const match = header ? BEARER_RE.exec(header) : null;
  return match?.[1] ?? null;
}

async function sha256(value: string): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)),
  );
}

function bytesToHex(value: Uint8Array): string {
  return [...value].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(value: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/i.test(value)) throw new Error("invalid SHA-256 hex");
  return new Uint8Array(
    value.match(/.{2}/g)!.map((byte) => Number.parseInt(byte, 16)),
  );
}

function randomBase64Url(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  const binary = String.fromCharCode(...bytes);
  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/u, "");
}

function opaqueToken(
  prefix: "swm_inv_" | "swm_agt_" | "swm_cap_" | "swm_join_",
): string {
  return `${prefix}${randomBase64Url(32)}`;
}

async function setTransaction(tx: Sql): Promise<void> {
  await tx`
    SELECT
      set_config('role', 'swarm_command', true),
      set_config('search_path', 'swarm, pg_catalog', true),
      set_config('lock_timeout', '5s', true)
  `;
}

async function withBestEffortAlertTransaction<T>(
  run: (tx: Sql) => Promise<T>,
): Promise<T> {
  return await db.begin("isolation level read committed", async (tx) => {
    await setTransaction(tx);
    await tx`SELECT set_config('lock_timeout', ${BEST_EFFORT_ALERT_LOCK_TIMEOUT}, true)`;
    return await run(tx);
  }) as unknown as T;
}

const pendingRenewalSupersededHooks = new WeakMap<
  Sql,
  (workspaceId: string, principalId: string) => void
>();

/**
 * Current wake topic for a principal, for mint/renew/claim responses (W3).
 * The topic is a credential: this helper must not log the row.
 */
async function optionalWakeForPrincipal(
  tx: Sql,
  principalId: string,
): Promise<ReturnType<typeof optionalWake>> {
  const rows = await tx<{ wake_id: string }[]>`
    SELECT wake_id
    FROM swarm.agent_principals
    WHERE principal_id = ${principalId}::uuid
  `;
  return optionalWake(rows[0]?.wake_id);
}

/**
 * Rotate the wake id. Called only at revocation-by-intent sites (W6).
 * The four agent-credential `revoked_at` writers in this file:
 *   discardStrandedSuccessor  — agent_tokens; NOT rotate
 *   AgentPrincipalRevoked     — agent_principals; rotate once
 *   AgentPrincipalRevoked     — agent_tokens cascade; no second call
 *   AgentTokenRevoked         — agent_tokens; rotate
 */
async function rotateWakeId(tx: Sql, principalId: string): Promise<void> {
  await tx`SELECT swarm.rotate_wake_id(${principalId}::uuid)`;
}

async function insertAudit(tx: Sql, audit: Audit): Promise<void> {
  const auth = audit.auth;
  // Every refusal of a renewal, first decision or fence-lost re-decision, is
  // audited here: the agent's credential has a used successor it cannot reach.
  if (audit.commandKind === RENEW_AGENT_TOKEN_KIND && audit.reason === "predecessor_superseded") {
    logAccessLost({ class: "local_renewal_superseded",
      principal_ref: auth?.actor.agent_principal ?? null, owner_ref: null, grant_ref: null });
    if (audit.workspaceId && auth?.actor.agent_principal) {
      // Defer alert recording until after this command transaction commits so system-alert locks
      // never compose with or hold outer renewal locks.
      pendingRenewalSupersededHooks.get(tx)?.(audit.workspaceId, auth.actor.agent_principal);
    }
  }
  const auditCredentialKind = auth === null
    ? null
    : "ledgerCredentialKind" in auth
    ? auth.ledgerCredentialKind
    : auth.credentialKind;
  const validChannelIds = audit.channelIds
    ? [...new Set(audit.channelIds.filter((id): id is string => typeof id === "string" && UUID_RE.test(id)))]
    : [];
  const channelIds = validChannelIds.length > 0 ? validChannelIds : null;
  if (channelIds === null) {
    await tx`
      INSERT INTO swarm.audit_log (
        actor_user, actor_agent_principal, actor_run,
        credential_kind, credential_id, device_id,
        command_kind, workspace_id, stream_id,
        outcome, reason, detail, request_hash, ip
      ) VALUES (
        ${auth?.actor.user ?? null}::uuid,
        ${auth?.actor.agent_principal ?? null}::uuid,
        ${auth?.actor.run ?? null}::uuid,
        ${auditCredentialKind},
        ${auth?.credentialId ?? null}::uuid,
        ${auth?.deviceId ?? null}::uuid,
        ${stripControls(audit.commandKind) ?? "unknown"},
        ${audit.workspaceId ?? null}::uuid,
        ${audit.streamId ?? null}::uuid,
        ${audit.outcome},
        ${stripControls(audit.reason)},
        ${stripControls(audit.detail)},
        ${audit.hash ?? null},
        NULL
      )
    `;
    return;
  }
  await tx`
    INSERT INTO swarm.audit_log (
      actor_user, actor_agent_principal, actor_run,
      credential_kind, credential_id, device_id,
      command_kind, workspace_id, stream_id,
      outcome, reason, detail, request_hash, ip, channel_ids
    ) VALUES (
      ${auth?.actor.user ?? null}::uuid,
      ${auth?.actor.agent_principal ?? null}::uuid,
      ${auth?.actor.run ?? null}::uuid,
      ${auditCredentialKind},
      ${auth?.credentialId ?? null}::uuid,
      ${auth?.deviceId ?? null}::uuid,
      ${stripControls(audit.commandKind) ?? "unknown"},
      ${audit.workspaceId ?? null}::uuid,
      ${audit.streamId ?? null}::uuid,
      ${audit.outcome},
      ${stripControls(audit.reason)},
      ${stripControls(audit.detail)},
      ${audit.hash ?? null},
      NULL,
      ${channelIds}::uuid[]
    )
  `;
}

function logCommandFailure(
  event: "command_pre_auth_failure" | "command_request_failure",
  commandKind: string,
  outcome: string,
  reason: string,
  detail?: string,
  dbCode?: string | null,
  count?: number,
): void {
  console.error(JSON.stringify({
    event,
    command_kind: stripControls(commandKind)?.slice(0, 64) || "unknown",
    outcome,
    reason,
    ...(detail === undefined ? {} : { detail: stripControls(detail) }),
    ...(typeof dbCode === "string" && dbCode.length === 5 && /^[A-Z0-9]{5}$/.test(dbCode) ? { db_code: dbCode } : {}),
    ...(count === undefined ? {} : { count }),
  }));
}

const LOCAL_DISCOVERY_BINDING_LOG_INTERVAL_MS = 60_000;
let localDiscoveryBindingRefusals = 0;
let nextLocalDiscoveryBindingLogAt = -Infinity;

function logLocalDiscoveryBindingRefusal(): void {
  // Cumulative per-isolate counter: suppressed refusals remain in the next
  // sample. Fixed labels, constant memory, no timer or diagnostic DB write.
  localDiscoveryBindingRefusals++;
  const now = performance.now();
  if (now < nextLocalDiscoveryBindingLogAt) return;
  nextLocalDiscoveryBindingLogAt = now + LOCAL_DISCOVERY_BINDING_LOG_INTERVAL_MS;
  logCommandFailure(
    "command_request_failure", "local_discovery", "authz",
    "local_discovery_binding", undefined, "22023", localDiscoveryBindingRefusals,
  );
}

function exactKeys(
  value: Record<string, unknown>,
  keys: readonly string[],
): boolean {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return actual.length === expected.length &&
    actual.every((key, index) => key === expected[index]);
}

function integer(value: unknown, minimum = 0): value is number {
  return Number.isSafeInteger(value) && (value as number) >= minimum;
}

function boundedText(
  value: unknown,
  maximum: number,
  minimum = 1,
): value is string {
  return typeof value === "string" &&
    value.length >= minimum &&
    value.length <= maximum &&
    !CONTROL_RE.test(value);
}

function normalizedEmail(value: unknown): string | null {
  if (
    typeof value !== "string" ||
    value.length < 3 ||
    value.length > 320 ||
    CONTROL_RE.test(value)
  ) return null;
  const email = value.trim().toLowerCase();
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/u.test(email) ? email : null;
}

/**
 * True only when the address sits on a domain we recognise as throwaway. An
 * address we cannot parse is NOT treated as disposable: the speed bump exists
 * to turn away the obvious case, and guessing would refuse honest signups on
 * no evidence. Subdomains of a listed domain count (mail.mailinator.com).
 */
function disposableEmailDomain(value: string | null): boolean {
  if (value === null) return false;
  const at = value.lastIndexOf("@");
  if (at < 0) return false;
  const domain = value.slice(at + 1).trim().toLowerCase();
  if (domain.length === 0) return false;
  for (const listed of DISPOSABLE_EMAIL_DOMAINS) {
    if (domain === listed || domain.endsWith(`.${listed}`)) return true;
  }
  return false;
}

function nullableUuid(value: unknown): value is string | null {
  return value === null || (typeof value === "string" && UUID_RE.test(value));
}

function validateCommand(
  value: unknown,
): { ok: true; command: ValidatedCommand } | { ok: false; status: number; reason: string; error?: string } {
  const cmd = record(value);
  if (!cmd || typeof cmd.kind !== "string") {
    return { ok: false, status: 400, reason: "invalid command shape" };
  }
  if (!(COMMAND_KINDS as readonly string[]).includes(cmd.kind)) {
    return { ok: false, status: 400, reason: "unknown command kind" };
  }

  if (cmd.kind === TOUCH_PRESENCE_KIND) {
    return exactKeys(cmd, ["kind"])
      ? { ok: true, command: { kind: TOUCH_PRESENCE_KIND } }
      : {
        ok: false,
        status: 400,
        reason: "touch_presence accepts no command fields",
      };
  }

  if ((FILE_COMMAND_KINDS as readonly string[]).includes(cmd.kind)) {
    return validateFileCommand(cmd);
  }

  if (cmd.kind === CLAIM_AGENT_INBOX_KIND) {
    const optionalKeys = Object.hasOwn(cmd, "limit") ? ["limit"] : [];
    const routeKeys = Object.hasOwn(cmd, "route") ? ["route"] : [];
    const limit = Object.hasOwn(cmd, "limit")
      ? cmd.limit
      : DELIVERY_CLAIM_DEFAULT_LIMIT;
    const valid = exactKeys(cmd, [
      "kind",
      "listener_instance_id",
      ...optionalKeys,
      ...routeKeys,
    ]) &&
      typeof cmd.listener_instance_id === "string" &&
      UUID_RE.test(cmd.listener_instance_id) &&
      integer(limit, 1) &&
      (limit as number) <= DELIVERY_CLAIM_MAX_LIMIT;
    return valid
      ? {
        ok: true,
        command: {
          kind: "claim_agent_inbox",
          listener_instance_id: (cmd.listener_instance_id as string)
            .toLowerCase(),
          limit: limit as number,
          ...(Object.hasOwn(cmd, "route")
            ? { route: cmd.route as "channel" | "listener" }
            : {}),
        },
      }
      : {
        ok: false,
        status: 400,
        reason: "claim_agent_inbox fields are malformed",
      };
  }

  if (cmd.kind === ACK_AGENT_DELIVERY_KIND && Object.hasOwn(cmd, "signal_ids")) {
    /* The batched unclaimed observation: check's shape with 1..50 ids in place of signal_id.
     * Every other field is fixed and required, and the two id fields never appear together, so
     * the single-id shape older clients send parses exactly as it did. */
    const ids = cmd.signal_ids;
    const valid = exactKeys(cmd, [
      "kind", "signal_ids", "lease_id", "listener_instance_id",
      "outcome", "last_error_code", "surfaced", "unclaimed",
    ]) &&
      Array.isArray(ids) && ids.length >= 1 && ids.length <= DELIVERY_OBSERVE_BATCH_MAX &&
      ids.every((id) => typeof id === "string" && UUID_RE.test(id)) &&
      cmd.lease_id === null && cmd.listener_instance_id === null &&
      cmd.outcome === "observed" && cmd.last_error_code === null &&
      cmd.surfaced === true && cmd.unclaimed === true;
    return valid
      ? {
        ok: true,
        command: {
          kind: "ack_agent_delivery",
          signal_ids: [...new Set((ids as string[]).map((id) => id.toLowerCase()))],
          lease_id: null,
          listener_instance_id: null,
          outcome: "observed",
          last_error_code: null,
          surfaced: true,
          unclaimed: true,
        },
      }
      : {
        ok: false,
        status: 400,
        reason: "ack_agent_delivery fields are malformed",
      };
  }

  if (cmd.kind === ACK_AGENT_DELIVERY_KIND) {
    const outcome = cmd.outcome;
    const lastError = Object.hasOwn(cmd, "last_error_code")
      ? cmd.last_error_code
      : null;
    const validOutcome = typeof outcome === "string" &&
      (DELIVERY_ACK_OUTCOMES as readonly string[]).includes(outcome);
    const failedTerminal = outcome === "failed_terminal";
    const validError = failedTerminal
      ? typeof lastError === "string" &&
        DELIVERY_CLIENT_ERROR_CODES.has(lastError)
      : lastError === null;
    const hasSurfaced = Object.hasOwn(cmd, "surfaced");
    const hasUnclaimed = Object.hasOwn(cmd, "unclaimed");
    const validSurfaced = !hasSurfaced ||
      cmd.surfaced === true || cmd.surfaced === false;
    /* surfaced is optional on the wire; managed enforcement is in ACK. */
    const valid = exactKeys(cmd, [
      "kind", "signal_id", "lease_id", "listener_instance_id",
      "outcome", "last_error_code", ...(hasSurfaced ? ["surfaced"] : []),
      ...(hasUnclaimed ? ["unclaimed"] : []),
    ]) &&
      typeof cmd.signal_id === "string" &&
      UUID_RE.test(cmd.signal_id) &&
      ((typeof cmd.lease_id === "string" && UUID_RE.test(cmd.lease_id) &&
        typeof cmd.listener_instance_id === "string" &&
        UUID_RE.test(cmd.listener_instance_id)) ||
        (cmd.lease_id === null && cmd.listener_instance_id === null &&
          outcome === "observed")) &&
      validOutcome && validError && validSurfaced &&
      (!hasUnclaimed || (cmd.unclaimed === true && outcome === "observed" &&
        cmd.lease_id === null && cmd.listener_instance_id === null && cmd.surfaced === true));
    return valid
      ? {
        ok: true,
        command: {
          kind: "ack_agent_delivery",
          signal_id: (cmd.signal_id as string).toLowerCase(),
          lease_id: typeof cmd.lease_id === "string"
            ? cmd.lease_id.toLowerCase()
            : null,
          listener_instance_id: typeof cmd.listener_instance_id === "string"
            ? cmd.listener_instance_id.toLowerCase()
            : null,
          outcome: outcome as DeliveryAckOutcome,
          last_error_code: lastError as string | null,
          ...(hasSurfaced ? { surfaced: cmd.surfaced as boolean } : {}),
          ...(hasUnclaimed ? { unclaimed: true as const } : {}),
        },
      }
      : {
        ok: false,
        status: 400,
        reason: "ack_agent_delivery fields are malformed",
      };
  }

  if ((REACTION_COMMAND_KINDS as readonly string[]).includes(cmd.kind)) {
    return parseReactionCommand(cmd);
  }

  if (cmd.kind === "mark_channel_read") {
    return parseMarkChannelReadCommand(cmd);
  }

  if (isConversationCommandKind(cmd.kind)) {
    return parseConversationCommand(cmd);
  }

  if (isReviewCheckCommandKind(cmd.kind)) {
    return parseReviewCheckCommand(cmd);
  }

  if (isWaitingDismissalCommandKind(cmd.kind)) {
    return parseWaitingDismissalCommand(cmd);
  }

  if (isAskWithdrawalCommandKind(cmd.kind)) {
    return parseAskWithdrawalCommand(cmd);
  }

  if (isRetiredSeatAskCommandKind(cmd.kind)) {
    return parseRetiredSeatAskCommand(cmd);
  }

  if (cmd.kind === SIGNALS_SEEN_KIND) {
    const valid = exactKeys(cmd, ["kind", "signal_ids"]) &&
      Array.isArray(cmd.signal_ids) &&
      cmd.signal_ids.length >= 1 &&
      cmd.signal_ids.length <= SIGNALS_SEEN_MAX_IDS &&
      cmd.signal_ids.every((signalId) =>
        typeof signalId === "string" && UUID_RE.test(signalId)
      );
    return valid
      ? {
        ok: true,
        command: {
          kind: SIGNALS_SEEN_KIND,
          signal_ids: [...new Set(cmd.signal_ids as string[])]
            .map((signalId) => signalId.toLowerCase()),
        },
      }
      : {
        ok: false,
        status: 400,
        reason: `signals_seen accepts 1..${SIGNALS_SEEN_MAX_IDS} signal ids`,
      };
  }

  /* Channel authority. Every refusal sentence below is BUILT from the same
   * constants the validator reads (supabase/functions/_shared/channels.ts), so
   * a changed bound or a new reserved name cannot leave a stale sentence
   * telling a caller a rule that is not enforced. */
  if (cmd.kind === "channel_create") {
    const required = ["slug"];
    const optional = [...CHANNEL_CREATE_OPTIONAL_FIELDS];
    const presentOptional = optional.filter((key) => Object.hasOwn(cmd, key));
    const keysOk = exactKeys(cmd, ["kind", ...required, ...presentOptional]);
    const slugProblem = channelSlugProblem(cmd.slug);
    if (!keysOk || slugProblem !== null) {
      return {
        ok: false,
        status: 400,
        reason: keysOk
          ? slugProblem!
          : commandFieldsMessage("channel_create", required, optional),
      };
    }
    const rawPurpose = Object.hasOwn(cmd, "purpose") ? cmd.purpose : null;
    if (rawPurpose !== null && rawPurpose !== undefined && typeof rawPurpose !== "string") {
      return { ok: false, status: 400, reason: CHANNEL_PURPOSE_TYPE_TEXT };
    }
    /* MEASURE THE STRING THAT IS STORED. The bound used to run on the sanitized
     * value and the insert stored the sanitized-and-TRIMMED value, so
     * "x".repeat(500) + " " was refused for length while the row it would have
     * written is 500 characters and satisfies the CHECK. The caller was told a
     * rule the persisted value does not break. declare_agent_model already
     * trims before its bound for this exact reason. */
    const purpose = typeof rawPurpose === "string"
      ? sanitizeSignalText(rawPurpose).trim() || null
      : null;
    if (purpose !== null && purpose.length > CHANNEL_PURPOSE_MAX) {
      return {
        ok: false,
        status: 400,
        reason: CHANNEL_PURPOSE_MAX_TEXT,
      };
    }
    let visibility: ChannelVisibility = "open";
    if (Object.hasOwn(cmd, "visibility") && cmd.visibility !== undefined) {
      if (
        typeof cmd.visibility !== "string" ||
        !(CHANNEL_VISIBILITIES as readonly string[]).includes(cmd.visibility)
      ) {
        return { ok: false, status: 400, reason: CHANNEL_VISIBILITY_RULE_TEXT };
      }
      visibility = cmd.visibility as ChannelVisibility;
    }
    let members: ChannelMemberRef[] | undefined = undefined;
    if (Object.hasOwn(cmd, "members") && cmd.members !== undefined) {
      if (visibility !== "private") {
        return {
          ok: false,
          status: 400,
          reason: CHANNEL_MEMBERS_REQUIRES_PRIVATE_TEXT,
        };
      }
      const membersProblem = channelMembersListProblem(cmd.members, {
        allowEmpty: true,
      });
      if (membersProblem !== null) {
        return { ok: false, status: 400, reason: membersProblem };
      }
      members = parseChannelMembers(cmd.members)!;
    }
    return {
      ok: true,
      command: {
        kind: "channel_create",
        slug: normalizeChannelSlug(cmd.slug as string),
        purpose,
        visibility,
        ...(members !== undefined ? { members } : {}),
      },
    };
  }

  if (cmd.kind === "channel_update") {
    const required = ["channel_id"];
    const optional = [...CHANNEL_UPDATE_OPTIONAL_FIELDS];
    const presentOptional = optional.filter((key) => Object.hasOwn(cmd, key));
    const keysOk = exactKeys(cmd, ["kind", ...required, ...presentOptional]);
    const idOk = typeof cmd.channel_id === "string" &&
      UUID_RE.test(cmd.channel_id);
    if (!keysOk || !idOk) {
      return {
        ok: false,
        status: 400,
        reason: !keysOk
          ? commandFieldsMessage("channel_update", required, optional)
          : CHANNEL_ID_RULE_TEXT,
      };
    }
    const hasSlug = Object.hasOwn(cmd, "slug") && cmd.slug !== undefined;
    const hasPurpose = Object.hasOwn(cmd, "purpose") &&
      cmd.purpose !== undefined;
    const hasVisibility = Object.hasOwn(cmd, "visibility") &&
      cmd.visibility !== undefined;
    const hasMembers = Object.hasOwn(cmd, "members") &&
      cmd.members !== undefined;
    if (!hasSlug && !hasPurpose && !hasVisibility) {
      return { ok: false, status: 400, reason: CHANNEL_UPDATE_EMPTY_TEXT };
    }
    if (hasSlug) {
      const slugProblem = channelSlugProblem(cmd.slug);
      if (slugProblem !== null) {
        return { ok: false, status: 400, reason: slugProblem };
      }
    }
    let purpose: string | null | undefined = undefined;
    if (hasPurpose) {
      if (cmd.purpose !== null && typeof cmd.purpose !== "string") {
        return { ok: false, status: 400, reason: CHANNEL_PURPOSE_TYPE_TEXT };
      }
      purpose = typeof cmd.purpose === "string"
        ? sanitizeSignalText(cmd.purpose).trim() || null
        : null;
      if (purpose !== null && purpose.length > CHANNEL_PURPOSE_MAX) {
        return {
          ok: false,
          status: 400,
          reason: CHANNEL_PURPOSE_MAX_TEXT,
        };
      }
    }
    let visibility: ChannelVisibility | undefined = undefined;
    if (hasVisibility) {
      if (
        typeof cmd.visibility !== "string" ||
        !(CHANNEL_VISIBILITIES as readonly string[]).includes(cmd.visibility)
      ) {
        return { ok: false, status: 400, reason: CHANNEL_VISIBILITY_RULE_TEXT };
      }
      visibility = cmd.visibility as ChannelVisibility;
    }
    let members: ChannelMemberRef[] | undefined = undefined;
    if (hasMembers) {
      if (visibility !== "private") {
        return {
          ok: false,
          status: 400,
          reason: CHANNEL_MEMBERS_REQUIRES_PRIVATE_TEXT,
        };
      }
      const membersProblem = channelMembersListProblem(cmd.members, {
        allowEmpty: true,
      });
      if (membersProblem !== null) {
        return { ok: false, status: 400, reason: membersProblem };
      }
      members = parseChannelMembers(cmd.members)!;
    }
    return {
      ok: true,
      command: {
        kind: "channel_update",
        channel_id: (cmd.channel_id as string).toLowerCase(),
        ...(hasSlug ? { slug: normalizeChannelSlug(cmd.slug as string) } : {}),
        ...(hasPurpose ? { purpose } : {}),
        ...(visibility !== undefined ? { visibility } : {}),
        ...(members !== undefined ? { members } : {}),
      },
    };
  }

  if (cmd.kind === "set_channel_lead") {
    return parseSetChannelLeadCommand(cmd);
  }

  if (cmd.kind === "channel_member_add") {
    const required = ["channel_id", "members"];
    const keysOk = exactKeys(cmd, ["kind", ...required]);
    const idOk = typeof cmd.channel_id === "string" &&
      UUID_RE.test(cmd.channel_id);
    if (!keysOk || !idOk) {
      return {
        ok: false,
        status: 400,
        reason: !keysOk
          ? commandFieldsMessage("channel_member_add", required)
          : CHANNEL_ID_RULE_TEXT,
      };
    }
    const membersProblem = channelMembersListProblem(cmd.members, {
      allowEmpty: false,
    });
    if (membersProblem !== null) {
      return { ok: false, status: 400, reason: membersProblem };
    }
    return {
      ok: true,
      command: {
        kind: "channel_member_add",
        channel_id: (cmd.channel_id as string).toLowerCase(),
        members: parseChannelMembers(cmd.members)!,
      },
    };
  }

  if (cmd.kind === "channel_member_remove") {
    const required = ["channel_id", "member"];
    const keysOk = exactKeys(cmd, ["kind", ...required]);
    const idOk = typeof cmd.channel_id === "string" &&
      UUID_RE.test(cmd.channel_id);
    if (!keysOk || !idOk) {
      return {
        ok: false,
        status: 400,
        reason: !keysOk
          ? commandFieldsMessage("channel_member_remove", required)
          : CHANNEL_ID_RULE_TEXT,
      };
    }
    const entryProblem = channelMemberEntryProblem(cmd.member);
    if (entryProblem !== null) {
      return { ok: false, status: 400, reason: entryProblem };
    }
    return {
      ok: true,
      command: {
        kind: "channel_member_remove",
        channel_id: (cmd.channel_id as string).toLowerCase(),
        member: parseChannelMemberEntry(cmd.member)!,
      },
    };
  }

  if (cmd.kind === "channel_leave") {
    const required = ["channel_id"];
    const keysOk = exactKeys(cmd, ["kind", ...required]);
    const idOk = typeof cmd.channel_id === "string" &&
      UUID_RE.test(cmd.channel_id);
    if (!keysOk || !idOk) {
      return {
        ok: false,
        status: 400,
        reason: !keysOk
          ? commandFieldsMessage("channel_leave", required)
          : CHANNEL_ID_RULE_TEXT,
      };
    }
    return {
      ok: true,
      command: {
        kind: "channel_leave",
        channel_id: (cmd.channel_id as string).toLowerCase(),
      },
    };
  }

  if (cmd.kind === "channel_rename") {
    const required = ["channel_id", "slug"];
    /* Field list first, slug rule second: a body with an extra key AND a bad
     * slug broke the shape before it broke the naming rule, and naming the
     * slug rule would send the caller to fix the wrong thing. */
    /* Three rules, three sentences, in the order they break. Bundling the uuid
     * test into the key test told a caller who sent exactly the right keys with
     * a malformed id that their FIELDS were wrong. Both arms found it. */
    const keysOk = exactKeys(cmd, ["kind", ...required]);
    const idOk = typeof cmd.channel_id === "string" &&
      UUID_RE.test(cmd.channel_id);
    const slugProblem = channelSlugProblem(cmd.slug);
    if (!keysOk || !idOk || slugProblem !== null) {
      return {
        ok: false,
        status: 400,
        reason: !keysOk
          ? commandFieldsMessage("channel_rename", required)
          : !idOk
          ? CHANNEL_ID_RULE_TEXT
          : slugProblem!,
      };
    }
    return {
      ok: true,
      command: {
        kind: "channel_rename",
        channel_id: (cmd.channel_id as string).toLowerCase(),
        slug: normalizeChannelSlug(cmd.slug as string),
      },
    };
  }

  if (cmd.kind === "channel_archive" || cmd.kind === "channel_unarchive") {
    const kind = cmd.kind;
    const required = ["channel_id"];
    const keysOk = exactKeys(cmd, ["kind", ...required]);
    const idOk = typeof cmd.channel_id === "string" &&
      UUID_RE.test(cmd.channel_id);
    if (!keysOk || !idOk) {
      return {
        ok: false,
        status: 400,
        reason: keysOk
          ? CHANNEL_ID_RULE_TEXT
          : commandFieldsMessage(kind, required),
      };
    }
    return {
      ok: true,
      command: {
        kind,
        channel_id: (cmd.channel_id as string).toLowerCase(),
      },
    };
  }

  if (cmd.kind === "channel_preference_set") {
    const required = ["channel_id"];
    const optional = [...CHANNEL_PREFERENCE_OPTIONAL_FIELDS];
    const presentOptional = optional.filter((key) => Object.hasOwn(cmd, key));
    const keysOk = exactKeys(cmd, ["kind", ...required, ...presentOptional]);
    const idOk = cmd.channel_id === null ||
      (typeof cmd.channel_id === "string" && UUID_RE.test(cmd.channel_id));
    if (!keysOk || !idOk) {
      return {
        ok: false,
        status: 400,
        reason: !keysOk
          ? commandFieldsMessage("channel_preference_set", required, optional)
          : CHANNEL_PREFERENCE_TARGET_RULE_TEXT,
      };
    }
    const hasStarred = Object.hasOwn(cmd, "starred") && cmd.starred !== undefined;
    const hasInvolvement = Object.hasOwn(cmd, "involvement") &&
      cmd.involvement !== undefined;
    if (!hasStarred && !hasInvolvement) {
      return { ok: false, status: 400, reason: CHANNEL_PREFERENCE_EMPTY_TEXT };
    }
    if (hasStarred && typeof cmd.starred !== "boolean") {
      return { ok: false, status: 400, reason: CHANNEL_STARRED_RULE_TEXT };
    }
    if (
      hasInvolvement &&
      !(
        typeof cmd.involvement === "string" &&
        (CHANNEL_INVOLVEMENT_LEVELS as readonly string[]).includes(
          cmd.involvement,
        )
      )
    ) {
      return { ok: false, status: 400, reason: CHANNEL_INVOLVEMENT_RULE_TEXT };
    }
    return {
      ok: true,
      command: {
        kind: "channel_preference_set",
        channel_id: cmd.channel_id === null
          ? null
          : (cmd.channel_id as string).toLowerCase(),
        ...(hasStarred ? { starred: cmd.starred as boolean } : {}),
        ...(hasInvolvement
          ? { involvement: cmd.involvement as ChannelInvolvement }
          : {}),
      },
    };
  }

  if (cmd.kind === "channel_star_reorder") {
    const required = ["channel_ids"];
    const keysOk = exactKeys(cmd, ["kind", ...required]);
    if (!keysOk) {
      return {
        ok: false,
        status: 400,
        reason: commandFieldsMessage("channel_star_reorder", required),
      };
    }
    const listProblem = channelStarReorderListProblem(cmd.channel_ids);
    if (listProblem !== null) {
      return { ok: false, status: 400, reason: listProblem };
    }
    return {
      ok: true,
      command: {
        kind: "channel_star_reorder",
        channel_ids: (cmd.channel_ids as Array<string | null>).map((entry) =>
          entry === null ? null : entry.toLowerCase()
        ),
      },
    };
  }

  if (cmd.kind === "channel_reorder") {
    const required = ["channel_ids"];
    const keysOk = exactKeys(cmd, ["kind", ...required]);
    if (!keysOk) {
      return {
        ok: false,
        status: 400,
        reason: commandFieldsMessage("channel_reorder", required),
      };
    }
    const listProblem = channelReorderListProblem(cmd.channel_ids);
    if (listProblem !== null) {
      return { ok: false, status: 400, reason: listProblem };
    }
    return {
      ok: true,
      command: {
        kind: "channel_reorder",
        channel_ids: (cmd.channel_ids as string[]).map((entry) =>
          entry.toLowerCase()
        ),
      },
    };
  }

  if (cmd.kind === "workspace_channel_policy_set") {
    const required = ["channel_creation_policy"];
    const keysOk = exactKeys(cmd, ["kind", ...required]);
    if (!keysOk) {
      return {
        ok: false,
        status: 400,
        reason: commandFieldsMessage("workspace_channel_policy_set", required),
      };
    }
    if (
      typeof cmd.channel_creation_policy !== "string" ||
      !(CHANNEL_CREATION_POLICIES as readonly string[]).includes(
        cmd.channel_creation_policy,
      )
    ) {
      return {
        ok: false,
        status: 400,
        reason: CHANNEL_CREATION_POLICY_RULE_TEXT,
      };
    }
    return {
      ok: true,
      command: {
        kind: "workspace_channel_policy_set",
        channel_creation_policy: cmd.channel_creation_policy as ChannelCreationPolicy,
      },
    };
  }

  if (cmd.kind === "resolve_system_alert") {
    return parseResolveSystemAlertCommand(cmd);
  }

  if (cmd.kind === "reraise_ask") {
    const keysOk = exactKeys(cmd, ["kind", "signal_id"]);
    const idOk = typeof cmd.signal_id === "string" && UUID_RE.test(cmd.signal_id);
    if (!keysOk || !idOk) {
      return {
        ok: false,
        status: 400,
        reason: keysOk
          ? "signal_id must be the UUID of an ask you sent"
          : commandFieldsMessage("reraise_ask", ["signal_id"]),
      };
    }
    return {
      ok: true,
      command: { kind: "reraise_ask", signal_id: (cmd.signal_id as string).toLowerCase() },
    };
  }

  if (cmd.kind === "memory_save") {
    const keys = ["kind", "memory_kind", "subject", "statement", "evidence", "expected_revision"];
    if (Object.keys(cmd).some((key) => !keys.includes(key))) {
      return { ok: false, status: 400, reason: commandFieldsMessage("memory_save", keys.slice(1)) };
    }
    const subject = typeof cmd.subject === "string"
      ? cmd.subject.normalize("NFC").trim().toLowerCase().replace(/\s+/g, " ")
      : "";
    const statement = typeof cmd.statement === "string" ? cmd.statement.normalize("NFC").trim() : "";
    const evidence = cmd.evidence === undefined ? [] : cmd.evidence;
    const expected = cmd.expected_revision === undefined ? null : cmd.expected_revision;
    if (!MEMORY_KINDS.includes(cmd.memory_kind as MemoryKind)) {
      return { ok: false, status: 400, reason: `memory_kind must be ${MEMORY_KINDS.join(", ")}` };
    }
    if (!/^[a-z0-9][a-z0-9 ._/-]{0,119}$/.test(subject)) {
      return { ok: false, status: 400,
        reason: "subject must be 1 to 120 characters: letters, digits, spaces, dot, underscore, slash or hyphen" };
    }
    if (statement.length < 1 || statement.length > 1000) {
      return { ok: false, status: 400, reason: "statement must be 1 to 1000 characters" };
    }
    if (!Array.isArray(evidence) || evidence.length > 5 || !evidence.every(memoryEvidenceUrl)) {
      return { ok: false, status: 400, reason: "evidence must be up to five https URLs, each up to 500 characters" };
    }
    if (expected !== null && (!Number.isSafeInteger(expected) || (expected as number) < 1)) {
      return { ok: false, status: 400, reason: "expected_revision must be a positive integer" };
    }
    return {
      ok: true,
      command: {
        kind: "memory_save", memory_kind: cmd.memory_kind as MemoryKind, subject, statement,
        evidence: evidence as string[], expected_revision: expected as number | null,
      },
    };
  }

  if (cmd.kind === "memory_forget") {
    if (!exactKeys(cmd, ["kind", "memory_id"]) || typeof cmd.memory_id !== "string" || !UUID_RE.test(cmd.memory_id)) {
      return { ok: false, status: 400, reason: "memory_forget takes memory_id, the UUID of a memory you saved" };
    }
    return { ok: true, command: { kind: "memory_forget", memory_id: cmd.memory_id.toLowerCase() } };
  }

  if (cmd.kind === "ask_choice") {
    // v1 sends exactly kind, body, to_user_id, about and options; v2 adds multi, channel, and supersedes.
    const keys = ["kind", "body", "to_user_id", "about", "options", "multi", "channel", "supersedes"];
    if (Object.keys(cmd).some((key) => !keys.includes(key))) {
      return { ok: false, status: 400, reason: commandFieldsMessage("ask_choice", keys.slice(1)) };
    }
    const body = typeof cmd.body === "string" ? sanitizeSignalText(cmd.body).trim() : "";
    const about = typeof cmd.about === "string" ? sanitizeSignalText(cmd.about) || null : null;
    const options = Array.isArray(cmd.options) ? cmd.options : null;
    // The signal sanitizer's rules, keeping a joiner inside an emoji sequence (choice-text.ts).
    const oneLine = choiceOptionText;
    const parsed: ChoiceOption[] = [];
    let recommended = 0;
    for (const option of options ?? []) {
      const row = record(option);
      const label = typeof row?.label === "string" ? oneLine(row.label) : "";
      const description = typeof row?.description === "string" ? oneLine(row.description) : null;
      if (!row || Object.keys(row).some((key) => !["id", "label", "description", "recommended"].includes(key)) ||
          typeof row.id !== "string" || !CHOICE_ID_RE.test(row.id) || label.length < 1 || label.length > CHOICE_LABEL_MAX ||
          (Object.hasOwn(row, "description") &&
            (description === null || description.length < 1 || description.length > CHOICE_DESCRIPTION_MAX)) ||
          (Object.hasOwn(row, "recommended") && typeof row.recommended !== "boolean")) {
        parsed.length = 0;
        break;
      }
      if (row.recommended === true) recommended += 1;
      parsed.push({ id: row.id, label, ...(description === null ? {} : { description }),
        ...(row.recommended === true ? { recommended: true as const } : {}) });
    }
    if (body.length < 1 || body.length > SIGNAL_BODY_MAX) {
      return { ok: false, status: 400, reason: `body must be 1 to ${SIGNAL_BODY_MAX} characters` };
    }
    if (cmd.to_user_id !== undefined && cmd.to_user_id !== null &&
        (typeof cmd.to_user_id !== "string" || !UUID_RE.test(cmd.to_user_id))) {
      return { ok: false, status: 400,
        reason: "to_user_id must be the UUID of the person who chooses, or null so anyone who can read the ask may" };
    }
    if (options === null || parsed.length < CHOICE_MIN || parsed.length > CHOICE_MAX || parsed.length !== options.length ||
        new Set(parsed.map((option) => option.id)).size !== parsed.length) {
      return { ok: false, status: 400,
        reason: `options must be ${CHOICE_MIN} to ${CHOICE_MAX} entries {id, label, description?, recommended?}: unique ids (a-z, 0-9, _ or -, up to 32), plain-text labels up to ${CHOICE_LABEL_MAX} characters, descriptions up to ${CHOICE_DESCRIPTION_MAX}` };
    }
    if (recommended > 1) {
      return { ok: false, status: 400, reason: "options may mark at most one choice recommended" };
    }
    // The recommended option is stored first, so every reader shows it first.
    const ordered = recommendedFirst(parsed);
    if (new TextEncoder().encode(JSON.stringify(ordered)).length > CHOICE_OPTIONS_MAX_BYTES) {
      return { ok: false, status: 400, reason: "options are too long together; shorten the labels or descriptions" };
    }
    if (cmd.multi !== undefined && typeof cmd.multi !== "boolean") {
      return { ok: false, status: 400, reason: "multi is true or false" };
    }
    let channel: string | undefined;
    if (cmd.channel !== undefined && cmd.channel !== null) {
      // "general" is the unfiled main channel: no channel at all, as the hosted tools send it.
      if (typeof cmd.channel !== "string" || normalizeChannelSlug(cmd.channel) !== "general") {
        const slugProblem = channelSlugProblem(cmd.channel);
        if (slugProblem !== null) return { ok: false, status: 400, reason: slugProblem };
        channel = normalizeChannelSlug(cmd.channel as string);
      }
    }
    if (Object.hasOwn(cmd, "supersedes")) {
      if (typeof cmd.supersedes !== "string" || !UUID_RE.test(cmd.supersedes)) {
        return { ok: false, status: 400, reason: "supersedes must be the UUID of an open ask you sent" };
      }
    }
    return { ok: true, command: { kind: "ask_choice", body,
      to_user_id: typeof cmd.to_user_id === "string" ? cmd.to_user_id.toLowerCase() : null, about,
      options: ordered, multi: cmd.multi === true, ...(channel === undefined ? {} : { channel }),
      ...(typeof cmd.supersedes === "string" ? { supersedes: cmd.supersedes.toLowerCase() } : {}) } };
  }

  if (cmd.kind === "answer_choice") {
    // v1 sends exactly signal_id and option_id; v2 sends option_ids and/or other_text instead.
    const keys = ["kind", "signal_id", "option_id", "option_ids", "other_text"];
    const usage = `answer_choice takes signal_id (a choice ask) and option_id, or option_ids (up to ${CHOICE_MAX} distinct ids) and/or other_text`;
    if (Object.keys(cmd).some((key) => !keys.includes(key)) || typeof cmd.signal_id !== "string" ||
        !UUID_RE.test(cmd.signal_id) || (Object.hasOwn(cmd, "option_id") && Object.hasOwn(cmd, "option_ids"))) {
      return { ok: false, status: 400, reason: usage };
    }
    let optionIds: string[] = [];
    if (Object.hasOwn(cmd, "option_id")) {
      if (typeof cmd.option_id !== "string" || !CHOICE_ID_RE.test(cmd.option_id)) return { ok: false, status: 400, reason: usage };
      optionIds = [cmd.option_id];
    } else if (Object.hasOwn(cmd, "option_ids")) {
      if (!Array.isArray(cmd.option_ids) || cmd.option_ids.length > CHOICE_MAX ||
          cmd.option_ids.some((id) => typeof id !== "string" || !CHOICE_ID_RE.test(id)) ||
          new Set(cmd.option_ids).size !== cmd.option_ids.length) {
        return { ok: false, status: 400, reason: usage };
      }
      optionIds = cmd.option_ids as string[];
    }
    let otherText: string | null = null;
    if (Object.hasOwn(cmd, "other_text") && cmd.other_text !== null) {
      const text = typeof cmd.other_text === "string" ? cmd.other_text.trim() : "";
      const length = Array.from(text).length;
      if (length < 1 || length > CHOICE_OTHER_TEXT_MAX || choiceTextUnsafe(text)) {
        return { ok: false, status: 400,
          reason: `other_text must be 1 to ${CHOICE_OTHER_TEXT_MAX} characters on one line, with no control characters` };
      }
      otherText = text;
    }
    if (optionIds.length === 0 && otherText === null) {
      return { ok: false, status: 400, reason: "answer_choice needs at least one option id or other_text" };
    }
    return { ok: true, command: { kind: "answer_choice", signal_id: cmd.signal_id.toLowerCase(),
      option_ids: optionIds, other_text: otherText } };
  }

  if (cmd.kind === "post_signal") {
    if (Object.hasOwn(cmd, "from")) {
      return {
        ok: false,
        status: 400,
        reason: "client-supplied from is forbidden",
      };
    }
    if (Object.hasOwn(cmd, "mentions") && !chatMentionsEnabled) {
      return { ok: false, status: 400, reason: "mentions are not enabled on this deployment" };
    }
    /* Conversations (step 2a): conversation_id is where the message goes, so it stands in for every
     * other address. Only `to` may come with it: in a group, the agents an agent's post wakes. */
    const hasConversation = Object.hasOwn(cmd, "conversation_id");
    if (hasConversation) {
      if (!(typeof cmd.conversation_id === "string" && UUID_RE.test(cmd.conversation_id))) {
        return { ok: false, status: 400, reason: "conversation_id is the id of the conversation to post in, as a UUID." };
      }
      if (
        ["channel", "expected_channel_id", "broadcast_to_channel", "parent_signal_id", "reply_status"]
          .some((key) => Object.hasOwn(cmd, key)) ||
        cmd.to_user_id !== null || (cmd.to_agent_principal_id ?? null) !== null || (cmd.in_reply_to ?? null) !== null
      ) {
        return {
          ok: false,
          status: 400,
          error: "conversation_address",
          reason: "conversation_id says where the message goes, so it takes no channel, " +
            "broadcast_to_channel, to_user_id, to_agent_principal_id or in_reply_to. In a group, an agent names " +
            "the agents to wake in to.",
        };
      }
    }
    const modernShape =
      Object.hasOwn(cmd, "to_agent_principal_id") ||
      Object.hasOwn(cmd, "in_reply_to");
    const optionalKeys = Object.hasOwn(cmd, "until_ms") ? ["until_ms"] : [];
    const attachmentKeys = Object.hasOwn(cmd, "attachments")
      ? ["attachments"]
      : [];
    const modernKeys = modernShape
      ? ["to_agent_principal_id", "in_reply_to"]
      : [];
    /* Each chat key is its OWN Object.hasOwn group, the until_ms/attachments
     * pattern. NEVER fold one into modernKeys: that pair is all-or-nothing and
     * every installed client always sends it, so widening it would 400 every
     * post after a perfectly ordered migration. */
    const chatKeys = chatSignalKeys(cmd);
    const channel = Object.hasOwn(cmd, "channel") ? cmd.channel : undefined;
    const expectedChannelId = cmd.expected_channel_id;
    if (Object.hasOwn(cmd, "expected_channel_id") && (typeof channel !== "string" ||
      typeof expectedChannelId !== "string" || !UUID_RE.test(expectedChannelId))) {
      return { ok: false, status: 400, reason: "expected_channel_id requires a channel and a UUID" };
    }
    const threadRootId = Object.hasOwn(cmd, "thread_root_id")
      ? cmd.thread_root_id
      : undefined;
    const broadcastToChannel = Object.hasOwn(cmd, "broadcast_to_channel")
      ? cmd.broadcast_to_channel
      : undefined;
    /* `to` is its OWN Object.hasOwn group, through CHAT_SIGNAL_OPTIONAL_KEYS,
     * for the reason spelled out above: modernKeys is all-or-nothing and every
     * installed client always sends it. */
    const toList = Object.hasOwn(cmd, "to") ? cmd.to : undefined;
    const recipients = parseSignalRecipients(toList);
    const mentionList = Object.hasOwn(cmd, "mentions") ? cmd.mentions : undefined;
    const mentions = parseSignalMentions(mentionList);
    /* An EMPTY list addresses nobody, so it must not make the rules below read
     * as "addressed". It is refused by chatSignalShapeProblem with a sentence
     * that says so; letting it fail baseValid instead would answer it with the
     * generic reason and hide which rule broke. */
    const addressedByList = recipients !== null && recipients.length > 0;
    const threadRoot = threadRootId === undefined
      ? null
      : threadRootId as string | null;
    const signalKinds: readonly SignalKind[] = SIGNAL_KINDS;
    const sanitizedBody = typeof cmd.body === "string"
      ? sanitizeSignalText(cmd.body)
      : "";
    const sanitizedAbout = typeof cmd.about === "string"
      ? sanitizeSignalText(cmd.about) || null
      : null;
    const toAgentPrincipalId = modernShape
      ? typeof cmd.to_agent_principal_id === "string"
        ? cmd.to_agent_principal_id.toLowerCase()
        : cmd.to_agent_principal_id
      : null;
    const inReplyTo = modernShape ? cmd.in_reply_to : null;
    const hasParentSignalId = Object.hasOwn(cmd, "parent_signal_id");
    const parentSignalId = hasParentSignalId ? cmd.parent_signal_id : undefined;
    /* parent_signal_id is optional only for asks. Other signal kinds keep the
     * existing unknown-key refusal, and the internal chain columns never enter
     * this allow-list at all. */
    const parentKeys = hasParentSignalId && cmd.signal_kind === "ask"
      ? ["parent_signal_id"]
      : [];
    const hasSupersedes = Object.hasOwn(cmd, "supersedes");
    const supersedes = hasSupersedes ? cmd.supersedes : undefined;
    /* supersedes is optional only for asks: it replaces one earlier open ask of the same sender
     * in the same transaction. Other signal kinds refuse it via the key allow-list. */
    const supersedesKeys = hasSupersedes && cmd.signal_kind === "ask"
      ? ["supersedes"]
      : [];
    const hasReplyStatus = Object.hasOwn(cmd, "reply_status");
    const replyStatus = hasReplyStatus ? cmd.reply_status : undefined;
    if (hasReplyStatus && threadRoot !== null) {
      return {
        ok: false,
        status: 400,
        error: "reply_status_thread",
        reason: "reply_status applies only to a private reply, not a thread reply",
      };
    }
    if (hasReplyStatus && inReplyTo === null) {
      return {
        ok: false,
        status: 400,
        error: "reply_status_not_reply",
        reason: "reply_status requires in_reply_to",
      };
    }
    if (hasReplyStatus && !isReplyStatus(replyStatus)) {
      return {
        ok: false,
        status: 400,
        reason: `reply_status must be ${REPLY_STATUSES.join("|")}`,
      };
    }
    /* Every rule the chat fields add lives in one pure function so the edge
     * cannot enforce half of them and so they are testable without Deno. Its
     * SENTENCE is what the caller gets back: routing it into the generic
     * "signal fields are malformed" reason would throw away the one part of
     * the refusal that says which rule was broken and why. */
    const chatShapeProblem = chatSignalShapeProblem({
      signal_kind: cmd.signal_kind,
      to_user_id: cmd.to_user_id,
      to_agent_principal_id: toAgentPrincipalId,
      in_reply_to: inReplyTo,
      ...(channel === undefined ? {} : { channel }),
      ...(threadRootId === undefined ? {} : { thread_root_id: threadRootId }),
      ...(broadcastToChannel === undefined
        ? {}
        : { broadcast_to_channel: broadcastToChannel }),
      ...(toList === undefined ? {} : { to: toList }),
      ...(mentionList === undefined ? {} : { mentions: mentionList }),
      ...(hasConversation ? { has_conversation: true } : {}),
    });
    const keysOk = exactKeys(cmd, [
      "kind",
      "signal_kind",
      "body",
      "to_user_id",
      "about",
      ...modernKeys,
      ...attachmentKeys,
      ...optionalKeys,
      ...chatKeys,
      ...(expectedChannelId === undefined ? [] : ["expected_channel_id"]),
      ...(hasConversation ? ["conversation_id"] : []),
      ...parentKeys,
      ...supersedesKeys,
      ...(hasReplyStatus ? ["reply_status"] : []),
    ]);
    const baseValid = keysOk &&
      typeof cmd.signal_kind === "string" &&
      signalKinds.includes(cmd.signal_kind as SignalKind) &&
      typeof cmd.body === "string" &&
      cmd.body.length >= 1 &&
      cmd.body.length <= SIGNAL_BODY_MAX &&
      sanitizedBody.length >= 1 &&
      nullableUuid(cmd.to_user_id) &&
      (!modernShape ||
        (
          Object.hasOwn(cmd, "to_agent_principal_id") &&
          Object.hasOwn(cmd, "in_reply_to") &&
          nullableUuid(toAgentPrincipalId) &&
          nullableUuid(inReplyTo)
        )) &&
      Number(cmd.to_user_id !== null) +
          Number(toAgentPrincipalId !== null) <=
        1 &&
      /* `to` is a THIRD way to address a signal, so every rule that reads the
       * scalar recipients reads it too. A working-on signal says what you are
       * doing and is addressed to nobody; a private reply is addressed by
       * in_reply_to and by nothing else. Both spellings are refused here, with
       * the same sentence, rather than one of them getting a better message
       * than the other. */
      (
        cmd.signal_kind !== "working-on" ||
        (
          cmd.to_user_id === null &&
          toAgentPrincipalId === null &&
          inReplyTo === null &&
          !addressedByList
        )
      ) &&
      (
        inReplyTo === null ||
        (
          cmd.signal_kind === "note" &&
          cmd.to_user_id === null &&
          toAgentPrincipalId === null &&
          !addressedByList
        )
      ) &&
      (
        cmd.about === null ||
        (
          typeof cmd.about === "string" &&
          cmd.about.length <= 500
        )
      ) &&
      (
        cmd.until_ms === undefined ||
        (
          integer(cmd.until_ms, 1) &&
          cmd.until_ms <= SIGNAL_MAX_UNTIL_MS
        )
      ) &&
      (!Object.hasOwn(cmd, "attachments") ||
        parseSignalAttachmentRefs(cmd.attachments) !== null) &&
      (!hasParentSignalId ||
        (cmd.signal_kind === "ask" &&
          threadRoot === null &&
          typeof parentSignalId === "string" && UUID_RE.test(parentSignalId))) &&
      // An ask chain is a private exchange between agents, so it carries no mention.
      (!hasParentSignalId || mentions.length === 0) &&
      (!hasSupersedes ||
        (cmd.signal_kind === "ask" &&
          typeof supersedes === "string" && UUID_RE.test(supersedes))) &&
      /* thread_root_id's uuid shape is checked INSIDE chatSignalShapeProblem,
       * not here. Keeping a copy on the edge meant a bad uuid was refused with
       * the generic reason before the chat sentence could run, which is exactly
       * the split that function exists to prevent. */
      true;
    /* The chat sentence is only the right answer when NOTHING ELSE is wrong.
     * Gating on the key set alone was not enough: a body with signal_kind
     * "nope" AND a thread_root_id was told the thread-kind rule, when the first
     * broken rule is that "nope" is not a signal kind at all. A refusal that
     * names the wrong rule sends the caller to fix the wrong thing. */
    const valid = baseValid && chatShapeProblem === null;
    const attachments = Object.hasOwn(cmd, "attachments")
      ? parseSignalAttachmentRefs(cmd.attachments)
      : undefined;
    return valid
      ? {
        ok: true,
        command: {
          kind: "post_signal",
          signal_kind: cmd.signal_kind as SignalKind,
          body: sanitizedBody,
          to_user_id: cmd.to_user_id as string | null,
          ...(modernShape
            ? {
              to_agent_principal_id: toAgentPrincipalId as string | null,
              in_reply_to: inReplyTo as string | null,
            }
            : {}),
          ...(hasReplyStatus ? { reply_status: replyStatus as ReplyStatus } : {}),
          ...(hasParentSignalId
            ? { parent_signal_id: (parentSignalId as string).toLowerCase() }
            : {}),
          ...(hasSupersedes
            ? { supersedes: (supersedes as string).toLowerCase() }
            : {}),
          about: sanitizedAbout,
          ...(attachments === undefined ? {} : { attachments: attachments! }),
          ...(cmd.until_ms === undefined
            ? {}
            : { until_ms: cmd.until_ms as number }),
          ...(channel === undefined || channel === null
            ? {}
            : { channel: normalizeChannelSlug(channel as string) }),
          ...(typeof expectedChannelId === "string" ? { expected_channel_id: expectedChannelId.toLowerCase() } : {}),
          ...(threadRootId === undefined
            ? {}
            : {
              thread_root_id: threadRoot === null
                ? null
                : threadRoot.toLowerCase(),
            }),
          ...(broadcastToChannel === undefined
            ? {}
            : { broadcast_to_channel: broadcastToChannel as boolean }),
          ...(addressedByList ? { to: recipients! } : {}),
          ...(mentions.length > 0 ? { mentions } : {}),
          ...(hasConversation ? { conversation_id: (cmd.conversation_id as string).toLowerCase() } : {}),
        },
      }
      : {
        ok: false,
        status: 400,
        reason: baseValid && chatShapeProblem !== null
          ? chatShapeProblem
          : "signal fields are malformed or over their limits",
      };
  }

  // §2.3: the successor endpoint accepts NO caller-selected fields. A body that
  // names a principal, run, task, epoch, scope, or TTL is a request to choose a
  // renewal target and is refused at the wire, before authorization runs — the
  // presented predecessor credential is the entire input.
  if (cmd.kind === RENEW_AGENT_TOKEN_KIND) {
    return exactKeys(cmd, ["kind"])
      ? { ok: true, command: { kind: "renew_agent_token" } }
      : {
        ok: false,
        status: 400,
        reason: "renew_agent_token accepts no caller-selected fields",
      };
  }

  // Self-description accepts exactly one caller field: the model text. The
  // subject is always the presenting agent principal — a body naming a
  // principal is a request to describe someone else and is refused at the
  // wire, the same fence shape as renewal above. Bounds MUST match the
  // reducer's model_invalid rule and agent_principals_model_bounded in
  // 20260730000001_workspace_access_lifecycle.sql — a hand-written duplicate
  // here has drifted before (the 8h→24h TTL constant above).
  if (cmd.kind === "declare_agent_model") {
    /* KEYS, then TYPE, in two steps. Bundled, `{model: 123}` -- exactly the
     * right keys, wrong type -- was answered with the field-list sentence,
     * which ends "and nothing else" and so tells the caller they sent an extra
     * key they did not send. channel_rename already split these two; a review
     * arm found that these did not. */
    if (!exactKeys(cmd, ["kind", "model"])) {
      return {
        ok: false,
        status: 400,
        reason: commandFieldsMessage("declare_agent_model", ["model"], [], {
          model: MODEL_RULE_TEXT,
        }),
      };
    }
    if (cmd.model !== null && typeof cmd.model !== "string") {
      return { ok: false, status: 400, reason: MODEL_RULE_TEXT };
    }
    /* Normalize EXACTLY as the reducer will (trim, empty -> null) BEFORE
     * validating, so the wire and the reducer agree on every input: a raw ""
     * is a clear, not a refusal, and a padded value is measured trimmed —
     * validating the raw value rejected what the reducer would accept and
     * vice versa (landing-round finding 1). */
    const declaredModel = cmd.model === null ? null : cmd.model.trim();
    const normalized = declaredModel === "" ? null : declaredModel;
    /* boundedText also refuses control characters, so answering it with the
     * LENGTH sentence names the wrong rule for a short model carrying one. */
    if (normalized !== null && CONTROL_RE.test(normalized)) {
      return { ok: false, status: 400, reason: MODEL_CONTROL_RULE_TEXT };
    }
    if (normalized !== null && !boundedText(normalized, MODEL_MAX)) {
      /* The LENGTH rule, not the field list. An arm sent a 121-character model
       * with exactly the right keys and was told which fields the command
       * takes, which is the wrong rule. */
      return { ok: false, status: 400, reason: MODEL_RULE_TEXT };
    }
    return {
      ok: true,
      command: { kind: "declare_agent_model", model: normalized },
    };
  }

  // Feedback from either credential kind. Normalize-before-validate (the
  // set_agent_model landing-round lesson): the body is trimmed first so the
  // wire and the reducer agree on every input. Bounds MUST match
  // normalizedFeedbackBody / normalizedFeedbackContext in
  // src/protocol/workspace-commands.ts — hand-written duplicates here have
  // drifted before (the 8h→24h TTL constant).
  if (cmd.kind === "submit_feedback") {
    /* Both the check and the sentence read FEEDBACK_CATEGORIES. They were two
     * typed copies of the same three names, which was invisible while the
     * reason went only to swarm.audit and user-facing the moment this lane put
     * it on the wire. */
    const required = ["feedback_id", "category", "body"];
    const optional = ["context"];
    const keysOk = exactKeys(cmd, ["kind", ...required]) ||
      exactKeys(cmd, ["kind", ...required, ...optional]);
    if (
      !keysOk ||
      typeof cmd.feedback_id !== "string" ||
      !UUID_RE.test(cmd.feedback_id) ||
      !FEEDBACK_CATEGORIES.includes(cmd.category as never) ||
      typeof cmd.body !== "string"
    ) {
      return {
        ok: false,
        status: 400,
        reason: commandFieldsMessage("submit_feedback", required, optional, {
          category: FEEDBACK_CATEGORIES.join("|"),
        }),
      };
    }
    /* The REDUCER's own normalizer, not a copy of it. This block used to
     * re-implement the trim, the bound and the control-character class, and the
     * comment above this validator already warned that hand-written duplicates
     * here have drifted before. Importing the constant was not enough: the
     * regex was still written out twice, byte for byte. Calling the function
     * makes the wire and the reducer the same decision by construction, and its
     * messages name which of the three rules broke instead of one sentence for
     * all of them. */
    /* The result types are declared here because deno infers this bundle from
     * the generated JavaScript rather than the .d.ts, so the discriminated
     * union does not narrow on `ok`. The shapes are the ones
     * src/protocol/workspace-commands.ts returns. */
    const normalizedBody = normalizedFeedbackBody(cmd.body) as
      | { ok: true; body: string }
      | { ok: false; message: string };
    if (!normalizedBody.ok) {
      return { ok: false, status: 400, reason: normalizedBody.message };
    }
    const trimmedBody = normalizedBody.body;
    /* Same again. The duplicate also folded control characters into the
     * "bounded strings" message, so a caller whose context was the right SIZE
     * but carried a control character was told the wrong rule. The reducer's
     * normalizer keeps those separate. */
    const normalizedContext = normalizedFeedbackContext(
      "context" in cmd ? cmd.context : null,
    ) as
      | { ok: true; context: Record<string, string> | null }
      | { ok: false; message: string };
    if (!normalizedContext.ok) {
      return { ok: false, status: 400, reason: normalizedContext.message };
    }
    const context = normalizedContext.context;
    return {
      ok: true,
      command: {
        kind: "submit_feedback",
        feedback_id: cmd.feedback_id.toLowerCase(),
        category: cmd.category as "bug" | "idea" | "friction",
        body: trimmedBody,
        context,
      },
    };
  }

  // Human relabeling: exactly a principal target and the model text. Same
  // normalize-before-validate order as declare (its landing-round finding 1),
  // and the SAME bounds — the reducer's shared normalizedModel is the source.
  if (cmd.kind === "set_agent_model") {
    /* Keys, then the id shape, then the model type -- the same three-step
     * split as declare_agent_model above, for the same reason. */
    if (!exactKeys(cmd, ["kind", "principal_id", "model"])) {
      return {
        ok: false,
        status: 400,
        reason: commandFieldsMessage(
          "set_agent_model",
          ["principal_id", "model"],
          [],
          { model: MODEL_RULE_TEXT },
        ),
      };
    }
    if (typeof cmd.principal_id !== "string" || !UUID_RE.test(cmd.principal_id)) {
      return {
        ok: false,
        status: 400,
        reason: uuidFieldRuleText("principal_id"),
      };
    }
    if (cmd.model !== null && typeof cmd.model !== "string") {
      return { ok: false, status: 400, reason: MODEL_RULE_TEXT };
    }
    const setModel = cmd.model === null ? null : cmd.model.trim();
    const normalizedSet = setModel === "" ? null : setModel;
    /* boundedText also refuses control characters, so answering it with the
     * LENGTH sentence names the wrong rule for a short model carrying one. */
    if (normalizedSet !== null && CONTROL_RE.test(normalizedSet)) {
      return { ok: false, status: 400, reason: MODEL_CONTROL_RULE_TEXT };
    }
    if (normalizedSet !== null && !boundedText(normalizedSet, MODEL_MAX)) {
      /* The LENGTH rule, not the field list. Same defect as declare. */
      return { ok: false, status: 400, reason: MODEL_RULE_TEXT };
    }
    return {
      ok: true,
      command: {
        kind: "set_agent_model",
        principal_id: cmd.principal_id.toLowerCase(),
        model: normalizedSet,
      },
    };
  }

  // rename_agent: exactly a principal and the new name, checked by the same rule as a hosted
  // claim's name (1 to 80 characters, no spaces at either end, no control characters).
  if (cmd.kind === "rename_agent") {
    if (!exactKeys(cmd, ["kind", "principal_id", "name"])) {
      return {
        ok: false,
        status: 400,
        reason: commandFieldsMessage("rename_agent", ["principal_id", "name"], []),
      };
    }
    if (typeof cmd.principal_id !== "string" || !UUID_RE.test(cmd.principal_id)) {
      return { ok: false, status: 400, reason: uuidFieldRuleText("principal_id") };
    }
    if (!hostedSeatNameValid(cmd.name)) {
      return { ok: false, status: 400, reason: AGENT_NAME_RULE };
    }
    return {
      ok: true,
      command: { kind: "rename_agent", principal_id: cmd.principal_id.toLowerCase(), name: cmd.name as string },
    };
  }

  // Token revoke is workspace-routed and may be presented by an agent for
  // exact-token self-surrender (§2.3/§10). It is outside CONNECT so the human-
  // only registry does not pre-refuse agents before the reducer can confine
  // them to their presenting token_id.
  if (cmd.kind === "revoke_agent_token") {
    return exactKeys(cmd, ["kind", "token_id"]) &&
        typeof cmd.token_id === "string" &&
        UUID_RE.test(cmd.token_id)
      ? {
        ok: true,
        command: { kind: "revoke_agent_token", token_id: cmd.token_id },
      }
      : {
        ok: false,
        status: 400,
        reason: "revoke_agent_token fields are malformed",
      };
  }

  if (cmd.kind === REGISTER_AGENT_SEAT_KIND) {
    const valid = exactKeys(cmd, ["kind", "attempt_id", "name"]) &&
      typeof cmd.attempt_id === "string" && UUID_RE.test(cmd.attempt_id) &&
      boundedText(cmd.name, H0_REGISTRATION_NAME_MAX);
    return valid
      ? {
        ok: true,
        command: {
          kind: REGISTER_AGENT_SEAT_KIND,
          attempt_id: (cmd.attempt_id as string).toLowerCase(),
          name: cmd.name as string,
        },
      }
      : {
        ok: false,
        status: 400,
        reason: "register_agent_seat requires one UUID attempt_id and a name of 1..80 characters",
      };
  }

  if ((CONNECT_COMMAND_KINDS as readonly string[]).includes(cmd.kind)) {
    if (cmd.kind === "archive_workspace") {
      return exactKeys(cmd, ["kind"])
        ? { ok: true, command: { kind: "archive_workspace" } }
        : {
          ok: false,
          status: 400,
          reason: "archive_workspace fields are malformed",
        };
    }
    if (cmd.kind === "rename_workspace") {
      // Shape only; the reducer owns the name rule and refuses with workspace_name_invalid.
      return exactKeys(cmd, ["kind", "name"]) && boundedText(cmd.name, WORKSPACE_NAME_MAX)
        ? { ok: true, command: { kind: "rename_workspace", name: cmd.name } }
        : {
          ok: false,
          status: 400,
          reason: "rename_workspace fields are malformed",
        };
    }
    if (cmd.kind === "remove_member") {
      return exactKeys(cmd, ["kind", "user_id"]) &&
          typeof cmd.user_id === "string" &&
          UUID_RE.test(cmd.user_id)
        ? {
          ok: true,
          command: { kind: "remove_member", user_id: cmd.user_id },
        }
        : {
          ok: false,
          status: 400,
          reason: "remove_member fields are malformed",
        };
    }
    if (cmd.kind === "change_role") {
      const role = cmd.role;
      return exactKeys(cmd, ["kind", "user_id", "role"]) &&
          typeof cmd.user_id === "string" &&
          UUID_RE.test(cmd.user_id) &&
          (role === "owner" || role === "admin" || role === "member")
        ? {
          ok: true,
          command: {
            kind: "change_role",
            user_id: cmd.user_id,
            role,
          },
        }
        : {
          ok: false,
          status: 400,
          reason: "change_role fields are malformed",
        };
    }
    if (cmd.kind === "invite_member") {
      const email = normalizedEmail(cmd.email);
      const optionalKeys = Object.hasOwn(cmd, "ttl_ms") ? ["ttl_ms"] : [];
      const validTtl = cmd.ttl_ms === undefined ||
        (integer(cmd.ttl_ms, 1) && cmd.ttl_ms <= INVITATION_MAX_TTL_MS);
      return exactKeys(cmd, ["kind", "email", ...optionalKeys]) &&
          email !== null &&
          validTtl
        ? {
          ok: true,
          command: {
            kind: "invite_member",
            email,
            ...(cmd.ttl_ms === undefined
              ? {}
              : { ttl_ms: cmd.ttl_ms as number }),
          },
        }
        : { ok: false, status: 400, reason: "invite fields are malformed" };
    }
    if (cmd.kind === "accept_invitation") {
      return exactKeys(cmd, ["kind", "token"]) &&
          typeof cmd.token === "string" &&
          INVITATION_TOKEN_RE.test(cmd.token)
        ? {
          ok: true,
          command: { kind: "accept_invitation", token: cmd.token },
        }
        : { ok: false, status: 400, reason: "invitation token is malformed" };
    }
    if (cmd.kind === "revoke_invitation") {
      return exactKeys(cmd, ["kind", "invitation_id"]) &&
          typeof cmd.invitation_id === "string" &&
          UUID_RE.test(cmd.invitation_id)
        ? {
          ok: true,
          command: {
            kind: "revoke_invitation",
            invitation_id: cmd.invitation_id,
          },
        }
        : {
          ok: false,
          status: 400,
          reason: "revoke_invitation fields are malformed",
        };
    }
    if (cmd.kind === "create_agent_principal") {
      const optionalKeys = [
        ...(Object.hasOwn(cmd, "model") ? ["model"] : []),
        ...(Object.hasOwn(cmd, "allow_duplicate_name")
          ? ["allow_duplicate_name"]
          : []),
      ];
      const allowDuplicate = cmd.allow_duplicate_name;
      return exactKeys(cmd, ["kind", "name", ...optionalKeys]) &&
          boundedText(cmd.name, 80) &&
          (cmd.model === undefined || boundedText(cmd.model, 120)) &&
          (allowDuplicate === undefined || typeof allowDuplicate === "boolean")
        ? {
          ok: true,
          command: {
            kind: "create_agent_principal",
            name: cmd.name,
            ...(cmd.model === undefined ? {} : { model: cmd.model }),
            ...(allowDuplicate === undefined
              ? {}
              : { allow_duplicate_name: allowDuplicate }),
          },
        }
        : { ok: false, status: 400, reason: "principal name is malformed" };
    }
    if (cmd.kind === "revoke_agent_principal") {
      return exactKeys(cmd, ["kind", "principal_id"]) &&
          typeof cmd.principal_id === "string" &&
          UUID_RE.test(cmd.principal_id)
        ? {
          ok: true,
          command: {
            kind: "revoke_agent_principal",
            principal_id: cmd.principal_id,
          },
        }
        : {
          ok: false,
          status: 400,
          reason: "revoke_agent_principal fields are malformed",
        };
    }
    if (cmd.kind === MINT_AGENT_JOIN_CREDENTIAL_KIND) {
      const mintFields = ["kind", "seat_cap", "ttl_hours"] as const;
      const hasPrincipal = Object.hasOwn(cmd, "principal_id") && cmd.principal_id !== undefined;
      const validKeys = hasPrincipal
        ? exactKeys(cmd, [...mintFields, "principal_id"])
        : exactKeys(cmd, ["kind", "seat_cap", "ttl_hours"]);
      const validPrincipal = !hasPrincipal || (
        typeof cmd.principal_id === "string" &&
        UUID_RE.test(cmd.principal_id) &&
        cmd.seat_cap === 1
      );
      const valid = validKeys &&
        validPrincipal &&
        integer(cmd.seat_cap, AGENT_JOIN_SEAT_CAP_MIN) &&
        (cmd.seat_cap as number) <= AGENT_JOIN_SEAT_CAP_MAX &&
        integer(cmd.ttl_hours, AGENT_JOIN_TTL_MIN_HOURS) &&
        (cmd.ttl_hours as number) <= AGENT_JOIN_TTL_MAX_HOURS;
      return valid
        ? {
          ok: true,
          command: {
            kind: MINT_AGENT_JOIN_CREDENTIAL_KIND,
            seat_cap: cmd.seat_cap as number,
            ttl_hours: cmd.ttl_hours as number,
            ...(hasPrincipal
              ? { principal_id: (cmd.principal_id as string).toLowerCase() }
              : {}),
          },
        }
        : {
          ok: false,
          status: 400,
          reason:
            `mint_agent_join_credential requires seat_cap ${AGENT_JOIN_SEAT_CAP_MIN}..${AGENT_JOIN_SEAT_CAP_MAX} and ttl_hours ${AGENT_JOIN_TTL_MIN_HOURS}..${AGENT_JOIN_TTL_MAX_HOURS}`,
        };
    }
    if (cmd.kind === REVOKE_AGENT_JOIN_CREDENTIAL_KIND) {
      return exactKeys(cmd, ["kind", "join_credential_id"]) &&
          typeof cmd.join_credential_id === "string" &&
          UUID_RE.test(cmd.join_credential_id)
        ? {
          ok: true,
          command: {
            kind: REVOKE_AGENT_JOIN_CREDENTIAL_KIND,
            join_credential_id: cmd.join_credential_id.toLowerCase(),
          },
        }
        : {
          ok: false,
          status: 400,
          reason: "revoke_agent_join_credential requires one UUID join_credential_id",
        };
    }
    // Explicit mint arm only — never fall through from revoke kinds into a
    // mint prepare that would invent a live credential.
    if (cmd.kind !== "mint_agent_token") {
      return { ok: false, status: 400, reason: "unknown command kind" };
    }
    const optionalKeys = [
      ...(Object.hasOwn(cmd, "ttl_ms") ? ["ttl_ms"] : []),
      ...(Object.hasOwn(cmd, "scopes") ? ["scopes"] : []),
      ...(Object.hasOwn(cmd, "renewal_kind") ? ["renewal_kind"] : []),
      ...(Object.hasOwn(cmd, "renewal_horizon_ms")
        ? ["renewal_horizon_ms"]
        : []),
    ];
    const validScopes = cmd.scopes === undefined ||
      (
        Array.isArray(cmd.scopes) &&
        cmd.scopes.length >= 1 &&
        cmd.scopes.length <= 64 &&
        cmd.scopes.every((scope) => boundedText(scope, 128))
      );
    const validTtl = cmd.ttl_ms === undefined ||
      (integer(cmd.ttl_ms, 1) && cmd.ttl_ms <= AGENT_TOKEN_MAX_TTL_MS);
    const renewalKind = cmd.renewal_kind === undefined
      ? "timeboxed"
      : cmd.renewal_kind;
    const renewalHorizonMs = cmd.renewal_horizon_ms === undefined
      ? RENEWAL_HORIZON_DEFAULT_MS
      : cmd.renewal_horizon_ms;
    const validRenewal =
      (renewalKind === "standing" && cmd.renewal_horizon_ms === undefined) ||
      (
        renewalKind === "timeboxed" &&
        integer(renewalHorizonMs, 1) &&
        renewalHorizonMs <= RENEWAL_HORIZON_MAX_MS
      );
    const valid = exactKeys(cmd, [
      "kind",
      "principal_id",
      "run_id",
      "task_id",
      "epoch",
      "device_id",
      ...optionalKeys,
    ]) &&
      typeof cmd.principal_id === "string" && UUID_RE.test(cmd.principal_id) &&
      typeof cmd.run_id === "string" && UUID_RE.test(cmd.run_id) &&
      typeof cmd.task_id === "string" && UUID_RE.test(cmd.task_id) &&
      integer(cmd.epoch) &&
      typeof cmd.device_id === "string" && UUID_RE.test(cmd.device_id) &&
      validScopes &&
      validTtl &&
      validRenewal;
    return valid
      ? {
        ok: true,
        command: {
          kind: "mint_agent_token",
          principal_id: cmd.principal_id as string,
          run_id: cmd.run_id as string,
          task_id: cmd.task_id as string,
          epoch: cmd.epoch as number,
          device_id: cmd.device_id as string,
          ...(cmd.ttl_ms === undefined ? {} : { ttl_ms: cmd.ttl_ms as number }),
          ...(cmd.scopes === undefined
            ? {}
            : { scopes: [...cmd.scopes as string[]] }),
          /* Optional wire fields stay ABSENT from the canonical command when the
           * caller omitted them (the ttl_ms/scopes convention above). Injecting
           * defaults here changed the stored request hash of every mint that
           * never mentioned renewal, which broke idempotent replay across the
           * deploy and the I4 ledger invariant. Defaults are applied where the
           * prepared command is built, from the raw wire. */
          ...(cmd.renewal_kind === undefined
            ? {}
            : { renewal_kind: renewalKind as "timeboxed" | "standing" }),
          ...(cmd.renewal_horizon_ms === undefined
            ? {}
            : { renewal_horizon_ms: renewalHorizonMs as number }),
        },
      }
      : {
        ok: false,
        status: 400,
        reason: "mint_agent_token fields are malformed or out of bounds",
      };
  }

  if (typeof cmd.task_id !== "string" || !UUID_RE.test(cmd.task_id)) {
    return { ok: false, status: 400, reason: "task_id must be a UUID" };
  }

  let valid = false;
  switch (cmd.kind) {
    case "create":
      valid = exactKeys(cmd, ["kind", "task_id", "slug"]) &&
        typeof cmd.slug === "string" && SLUG_RE.test(cmd.slug);
      break;
    case "acquire":
      valid = exactKeys(cmd, ["kind", "task_id", "ttl_ms"]) &&
        integer(cmd.ttl_ms, 1) && cmd.ttl_ms <= MAX_TTL_MS;
      break;
    case "renew":
      valid = exactKeys(cmd, ["kind", "task_id", "epoch", "ttl_ms"]) &&
        integer(cmd.epoch) && integer(cmd.ttl_ms, 1) &&
        cmd.ttl_ms <= MAX_TTL_MS;
      break;
    case "handoff":
      valid = exactKeys(cmd, [
        "kind",
        "task_id",
        "epoch",
        "to_owner",
        "ttl_ms",
      ]) &&
        integer(cmd.epoch) &&
        typeof cmd.to_owner === "string" && UUID_RE.test(cmd.to_owner) &&
        integer(cmd.ttl_ms, 1) && cmd.ttl_ms <= MAX_TTL_MS;
      break;
    case "takeover":
      valid = exactKeys(cmd, ["kind", "task_id", "grant_id", "ttl_ms"]) &&
        nullableUuid(cmd.grant_id) &&
        integer(cmd.ttl_ms, 1) && cmd.ttl_ms <= MAX_TTL_MS;
      break;
    case "submit":
      valid = exactKeys(cmd, [
        "kind",
        "task_id",
        "epoch",
        "branch",
        "head_sha",
        "evidence_set",
      ]) &&
        integer(cmd.epoch) &&
        boundedText(cmd.branch, 255) &&
        typeof cmd.head_sha === "string" && SHA_RE.test(cmd.head_sha) &&
        Array.isArray(cmd.evidence_set) &&
        cmd.evidence_set.length > 0 &&
        cmd.evidence_set.length <= 128 &&
        cmd.evidence_set.every((item) => boundedText(item, 2048));
      break;
    case "close":
      valid = exactKeys(cmd, [
        "kind",
        "task_id",
        "epoch",
        "disposition",
        "grant_id",
      ]) &&
        integer(cmd.epoch) &&
        typeof cmd.disposition === "string" &&
        (DISPOSITIONS as readonly string[]).includes(cmd.disposition) &&
        nullableUuid(cmd.grant_id);
      break;
    case "reopen":
      valid = exactKeys(cmd, ["kind", "task_id", "epoch"]) &&
        integer(cmd.epoch);
      break;
  }
  if (!valid) {
    return {
      ok: false,
      status: 400,
      reason: "command fields are malformed or out of bounds",
    };
  }

  if (
    new TextEncoder().encode(JSON.stringify(cmd)).byteLength >
      MAX_EVENT_PAYLOAD_BYTES
  ) {
    return { ok: false, status: 413, reason: "event payload too large" };
  }
  return { ok: true, command: cmd as Command };
}

function compareSemver(left: string, right: string): number | null {
  const a = SEMVER_RE.exec(left);
  const b = SEMVER_RE.exec(right);
  if (!a || !b) return null;
  for (let index = 1; index <= 3; index += 1) {
    const difference = Number(a[index]) - Number(b[index]);
    if (difference !== 0) return difference;
  }
  return 0;
}

type PresenceRoute = "watcher" | "channel" | "listener" | "turn";

function presenceRoute(
  command: Record<string, unknown> | null,
): { ok: true; route: PresenceRoute | null } | { ok: false } {
  if (command === null || typeof command.kind !== "string") {
    return { ok: true, route: null };
  }
  if (Object.hasOwn(command, "route")) {
    if (
      command.kind !== CLAIM_AGENT_INBOX_KIND ||
      (command.route !== "channel" && command.route !== "listener")
    ) return { ok: false };
    return { ok: true, route: command.route };
  }
  if (command.kind === "claim_wake_lease" || command.kind === "renew_wake_lease") {
    return { ok: true, route: "watcher" };
  }
  if (command.kind === TOUCH_PRESENCE_KIND) {
    return { ok: true, route: "turn" };
  }
  return { ok: true, route: null };
}

function validClientBuild(value: unknown): string | null {
  return typeof value === "string" && value.length <= 64 &&
      compareSemver(value, "0.0.0") !== null
    ? value
    : null;
}

async function isPrivateChannelAgentCommand(
  tx: Sql,
  workspaceId: string,
  kind: string,
  localBody: Record<string, unknown> | null,
): Promise<boolean> {
  if (!UUID_RE.test(workspaceId)) return false;
  // withdraw_ask deliberately never advances coarse agent presence for any placement
  // (public/private channel, direct/group conversation, or unfiled), fresh or replayed.
  if (kind === "channel_leave" || kind === "signals_seen" ||
    (REACTION_COMMAND_KINDS as readonly string[]).includes(kind) ||
    isAskWithdrawalCommandKind(kind)) return true;
  const channelObj = record(localBody?.channel);
  if (channelObj && channelObj.visibility === "private") return true;
  const signalObj = record(localBody?.signal);
  if (signalObj && typeof signalObj.channel_id === "string" && UUID_RE.test(signalObj.channel_id)) {
    const [ch] = await tx<{ visibility: string }[]>`
      SELECT visibility FROM swarm.channels
      WHERE workspace_id = ${workspaceId}::uuid AND channel_id = ${signalObj.channel_id}::uuid
    `;
    if (ch?.visibility === "private") return true;
  }
  if (kind === "ack_agent_delivery" && typeof localBody?.signal_id === "string" && UUID_RE.test(localBody.signal_id)) {
    const [ch] = await tx<{ visibility: string }[]>`
      SELECT c.visibility
      FROM swarm.signals AS s
      JOIN swarm.channels AS c ON c.workspace_id = s.workspace_id AND c.channel_id = s.channel_id
      WHERE s.workspace_id = ${workspaceId}::uuid AND s.id = ${localBody.signal_id}::uuid
    `;
    if (ch?.visibility === "private") return true;
  }
  /* A batched observation reads as the claim below does: presence is held back only when every
   * message it named is in a private channel. */
  if (kind === "ack_agent_delivery" && Array.isArray(localBody?.signal_ids) && localBody.signal_ids.length > 0) {
    const signalIds = (localBody.signal_ids as unknown[])
      .filter((id): id is string => typeof id === "string" && UUID_RE.test(id));
    if (signalIds.length !== localBody.signal_ids.length) return false;
    const [nonPrivate] = await tx<{ exists: boolean }[]>`
      SELECT EXISTS (
        SELECT 1
        FROM swarm.signals AS s
        LEFT JOIN swarm.channels AS c
          ON c.workspace_id = s.workspace_id AND c.channel_id = s.channel_id
        WHERE s.workspace_id = ${workspaceId}::uuid
          AND s.id = ANY (${signalIds}::uuid[])
          AND (s.channel_id IS NULL OR c.visibility IS DISTINCT FROM 'private')
      ) AS exists
    `;
    if (!nonPrivate?.exists) return true;
  }
  if (kind === CLAIM_AGENT_INBOX_KIND && Array.isArray(localBody?.deliveries) && localBody.deliveries.length > 0) {
    const signalIds: string[] = [];
    for (const entry of localBody.deliveries) {
      const sig = record(record(entry)?.signal);
      if (!sig || typeof sig.id !== "string" || !UUID_RE.test(sig.id)) return false;
      if (sig.channel_visibility !== "private") return false;
      signalIds.push(sig.id);
    }
    const [nonPrivate] = await tx<{ exists: boolean }[]>`
      SELECT EXISTS (
        SELECT 1
        FROM swarm.signals AS s
        LEFT JOIN swarm.channels AS c
          ON c.workspace_id = s.workspace_id AND c.channel_id = s.channel_id
        WHERE s.workspace_id = ${workspaceId}::uuid
          AND s.id = ANY (${signalIds}::uuid[])
          AND (s.channel_id IS NULL OR c.visibility IS DISTINCT FROM 'private')
      ) AS exists
    `;
    if (!nonPrivate?.exists) return true;
  }
  return false;
}

/** The single presence mutation used by every successful agent response. */
async function recordAgentPresence(
  tx: Sql,
  agent: AgentAuthRow,
  clientBuild: unknown,
  route: PresenceRoute | null,
): Promise<void> {
  const build = validClientBuild(clientBuild);
  await tx`
    INSERT INTO swarm.agent_presence AS presence (
      workspace_id, principal_id, last_command_at, client_build,
      watcher_at, channel_at, listener_at, turn_at
    ) VALUES (
      ${agent.principal_workspace_id}::uuid,
      ${agent.principal_id}::uuid,
      statement_timestamp(),
      ${build},
      CASE WHEN ${route} = 'watcher' THEN statement_timestamp() ELSE NULL END,
      CASE WHEN ${route} = 'channel' THEN statement_timestamp() ELSE NULL END,
      CASE WHEN ${route} = 'listener' THEN statement_timestamp() ELSE NULL END,
      CASE WHEN ${route} = 'turn' THEN statement_timestamp() ELSE NULL END
    )
    ON CONFLICT (workspace_id, principal_id) DO UPDATE SET
      last_command_at = CASE
        WHEN ${route}::text IS NOT NULL
          OR presence.last_command_at <= statement_timestamp() - interval '60 seconds'
        THEN statement_timestamp()
        ELSE presence.last_command_at
      END,
      client_build = EXCLUDED.client_build,
      watcher_at = CASE WHEN ${route} = 'watcher'
        THEN statement_timestamp() ELSE presence.watcher_at END,
      channel_at = CASE WHEN ${route} = 'channel'
        THEN statement_timestamp() ELSE presence.channel_at END,
      listener_at = CASE WHEN ${route} = 'listener'
        THEN statement_timestamp() ELSE presence.listener_at END,
      turn_at = CASE WHEN ${route} = 'turn'
        THEN statement_timestamp() ELSE presence.turn_at END
  `;
}

/**
 * Coarse turn-only presence for hosted MCP seats (C2).
 * Records only last_command_at and turn_at (throttled to 60s), never push-listener routes,
 * and is suppressed whenever a command/batch touches only private channels.
 */
async function recordHostedCoarsePresence(
  tx: Sql,
  workspaceId: string,
  principalId: string,
): Promise<void> {
  await tx`
    INSERT INTO swarm.agent_presence AS presence (
      workspace_id, principal_id, last_command_at, client_build,
      watcher_at, channel_at, listener_at, turn_at
    ) VALUES (
      ${workspaceId}::uuid,
      ${principalId}::uuid,
      statement_timestamp(),
      NULL,
      NULL,
      NULL,
      NULL,
      statement_timestamp()
    )
    ON CONFLICT (workspace_id, principal_id) DO UPDATE SET
      last_command_at = CASE
        WHEN presence.last_command_at <= statement_timestamp() - interval '60 seconds'
        THEN statement_timestamp()
        ELSE presence.last_command_at
      END,
      turn_at = CASE
        WHEN presence.turn_at IS NULL
          OR presence.turn_at <= statement_timestamp() - interval '60 seconds'
        THEN statement_timestamp()
        ELSE presence.turn_at
      END
  `;
}

/**
 * True only when signalIds includes at least one signal filed in a canonical workspace-visible
 * conversation (#general or an open public channel) with whole-conversation audience.
 * DMs, group DMs, private channels, and addressed open-channel signals return false so
 * workspace-visible agent_presence never leaks private activity.
 */
async function hasWorkspaceVisibleSignal(
  tx: Sql,
  workspaceId: string,
  signalIds: readonly string[],
): Promise<boolean> {
  if (!UUID_RE.test(workspaceId) || signalIds.length === 0) return false;
  const [row] = await tx<{ exists: boolean }[]>`
    SELECT swarm.signals_have_workspace_visible(
      ${workspaceId}::uuid,
      ${signalIds as string[]}::uuid[]
    ) AS exists
  `;
  return row?.exists === true;
}

/**
 * True when a hosted seat command touches private-channel, DM, group-DM, or addressed activity
 * that must not advance workspace-visible agent_presence.
 */
async function isHostedNonPublicCommand(
  tx: Sql,
  workspaceId: string,
  kind: string,
  localBody: Record<string, unknown> | null,
): Promise<boolean> {
  if (await isPrivateChannelAgentCommand(tx, workspaceId, kind, localBody)) {
    return true;
  }
  const signalObj = record(localBody?.signal);
  if (signalObj) {
    if (
      signalObj.to != null
      || signalObj.to_agent != null
      || (Array.isArray(signalObj.recipients) && signalObj.recipients.length > 0)
    ) {
      return true;
    }
    for (const parentKey of ["thread_root_id", "in_reply_to"] as const) {
      const parentId = signalObj[parentKey];
      if (
        typeof parentId === "string"
        && UUID_RE.test(parentId)
        && UUID_RE.test(workspaceId)
      ) {
        if (!await hasWorkspaceVisibleSignal(tx, workspaceId, [parentId])) {
          return true;
        }
      }
    }
  }
  return false;
}

function stateFromRow(row: Record<string, unknown> | undefined): TaskState | null {
  if (!row) return null;
  const submission = record(row.submission);
  return {
    task_id: String(row.task_id),
    slug: String(row.slug),
    lifecycle: row.lifecycle as TaskState["lifecycle"],
    version: Number(row.version),
    epoch: Number(row.epoch),
    owner: row.owner === null ? null : String(row.owner),
    lease_expiry: row.lease_expiry instanceof Date
      ? row.lease_expiry.getTime()
      : null,
    submission: submission
      ? {
        epoch: Number(submission.epoch),
        branch: String(submission.branch),
        head_sha: String(submission.head_sha),
        evidence_set: Array.isArray(submission.evidence_set)
          ? submission.evidence_set.map(String)
          : [],
      }
      : null,
    closed_disposition: row.closed_disposition === null
      ? null
      : String(row.closed_disposition),
  };
}

function storedResponse(value: unknown): StoredResponse {
  const response = record(value);
  if (!response || typeof response.ok !== "boolean" || !Array.isArray(response.event_ids)) {
    throw new Error("invalid stored idempotency response");
  }
  return {
    ok: response.ok,
    ...(typeof response.org_id === "string" ? { org_id: response.org_id } : {}),
    ...(typeof response.from_org_id === "string" ? { from_org_id: response.from_org_id } : {}),
    ...(typeof response.reason === "string" ? { reason: response.reason as StoredResponse["reason"] } : {}),
    ...(typeof response.detail === "string" ? { detail: response.detail } : {}),
    ...(response.class === "authz" || response.class === "domain"
      ? { class: response.class }
      : {}),
    event_ids: response.event_ids.map(String),
    ...(typeof response.invitation_id === "string"
      ? { invitation_id: response.invitation_id }
      : {}),
    ...(typeof response.principal_id === "string"
      ? { principal_id: response.principal_id }
      : {}),
    ...(typeof response.token_id === "string"
      ? { token_id: response.token_id }
      : {}),
    ...(typeof response.run_id === "string" ? { run_id: response.run_id } : {}),
    ...(typeof response.join_credential_id === "string"
      ? { join_credential_id: response.join_credential_id }
      : {}),
    ...(typeof response.attempt_id === "string"
      ? { attempt_id: response.attempt_id }
      : {}),
    ...(typeof response.locator === "string"
      ? { locator: response.locator }
      : {}),
    ...(typeof response.seat_cap === "number"
      ? { seat_cap: response.seat_cap }
      : {}),
    ...(typeof response.seats_used === "number"
      ? { seats_used: response.seats_used }
      : {}),
    ...(typeof response.workspace_id === "string"
      ? { workspace_id: response.workspace_id }
      : {}),
    ...(typeof response.capability_id === "string"
      ? { capability_id: response.capability_id }
      : {}),
    ...(typeof response.expires_at === "string"
      ? { expires_at: response.expires_at }
      : {}),
    ...(response.grant_kind === "timeboxed" || response.grant_kind === "standing"
      ? { grant_kind: response.grant_kind }
      : {}),
    ...(typeof response.horizon_expires_at === "string" ||
        response.horizon_expires_at === null
      ? { horizon_expires_at: response.horizon_expires_at as string | null }
      : {}),
    ...(typeof response.successors_remaining === "number" ||
        response.successors_remaining === null
      ? { successors_remaining: response.successors_remaining as number | null }
      : {}),
    ...(typeof response.connection_expired_at === "string" || response.connection_expired_at === null
      ? { connection_expired_at: response.connection_expired_at as string | null } : {}),
    ...(typeof response.connection_expires_at === "string" || response.connection_expires_at === null
      ? { connection_expires_at: response.connection_expires_at as string | null } : {}),
    ...(typeof response.previous_connection_expires_at === "string" || response.previous_connection_expires_at === null
      ? { previous_connection_expires_at: response.previous_connection_expires_at as string | null } : {}),
    ...(typeof response.revoked_at === "string"
      ? { revoked_at: response.revoked_at }
      : {}),
    ...(typeof response.renewal_grant_id === "string"
      ? { renewal_grant_id: response.renewal_grant_id }
      : {}),
    ...(typeof response.resumed_at === "string"
      ? { resumed_at: response.resumed_at }
      : {}),
    ...(typeof response.signal_id === "string"
      ? { signal_id: response.signal_id }
      : {}),
    ...(typeof response.outcome === "string"
      ? { outcome: response.outcome }
      : {}),
    ...(record(response.signal) === null
      ? {}
      : { signal: response.signal as unknown as SignalRecord }),
    ...(record(response.reraise) === null
      ? {}
      : { reraise: response.reraise as unknown as ReraiseRecord }),
    ...(record(response.channel) === null
      ? {}
      : { channel: response.channel as unknown as ChannelRecord }),
    ...(Array.isArray(response.members)
      ? { members: response.members as unknown as ChannelMemberRecord[] }
      : {}),
    ...(typeof response.channel_id === "string"
      ? { channel_id: response.channel_id }
      : {}),
    ...(typeof response.left === "boolean"
      ? { left: response.left }
      : {}),
    ...(record(response.preference) === null
      ? {}
      : { preference: response.preference as unknown as ChannelPreferenceRecord }),
    ...(Array.isArray(response.preferences)
      ? { preferences: response.preferences as unknown as ChannelPreferenceRecord[] }
      : {}),
    ...(Array.isArray(response.ordered_channel_ids)
      ? { ordered_channel_ids: response.ordered_channel_ids.map(String) }
      : {}),
    ...(typeof response.channel_creation_policy === "string" &&
        (CHANNEL_CREATION_POLICIES as readonly string[]).includes(
          response.channel_creation_policy,
        )
      ? {
        channel_creation_policy:
          response.channel_creation_policy as ChannelCreationPolicy,
      }
      : {}),
    ...(record(response.memory) === null
      ? {}
      : { memory: response.memory as unknown as MemoryRecord | MemoryGone }),
    ...(response.memory_outcome === "created" || response.memory_outcome === "updated" ||
        response.memory_outcome === "duplicate" || response.memory_outcome === "forgotten"
      ? { memory_outcome: response.memory_outcome }
      : {}),
    ...(typeof response.previous_statement === "string"
      ? { previous_statement: response.previous_statement }
      : {}),
    ...(Array.isArray(response.choice_options)
      ? { choice_options: response.choice_options as unknown as ChoiceOption[] }
      : {}),
    ...(record(response.choice_answer) === null
      ? {}
      : { choice_answer: response.choice_answer as unknown as StoredResponse["choice_answer"] }),
    ...(typeof response.file_id === "string" ? { file_id: response.file_id } : {}),
    ...(typeof response.version_id === "string" ? { version_id: response.version_id } : {}),
    ...(typeof response.version_n === "number" ? { version_n: response.version_n } : {}),
    ...(typeof response.name === "string" ? { name: response.name } : {}),
    ...(typeof response.upload_path === "string" ? { upload_path: response.upload_path } : {}),
    ...(typeof response.upload_token === "string" ? { upload_token: response.upload_token } : {}),
    ...(typeof response.upload_expires_in_seconds === "number"
      ? { upload_expires_in_seconds: response.upload_expires_in_seconds }
      : {}),
    ...(typeof response.commit_deadline_note === "string"
      ? { commit_deadline_note: response.commit_deadline_note }
      : {}),
    ...(typeof response.size_bytes === "number" ? { size_bytes: response.size_bytes } : {}),
    ...(typeof response.sha256 === "string" || response.sha256 === null
      ? { sha256: response.sha256 as string | null }
      : {}),
    ...(typeof response.sha256_note === "string" ? { sha256_note: response.sha256_note } : {}),
    ...(typeof response.reference === "string" ? { reference: response.reference } : {}),
    ...(typeof response.content_type === "string" ? { content_type: response.content_type } : {}),
    ...(typeof response.download_path === "string" ? { download_path: response.download_path } : {}),
    ...(typeof response.download_url_expires_in_seconds === "number"
      ? { download_url_expires_in_seconds: response.download_url_expires_in_seconds }
      : {}),
    ...(typeof response.restorable_until === "string"
      ? { restorable_until: response.restorable_until }
      : {}),
    ...(typeof response.note === "string" ? { note: response.note } : {}),
    ...(typeof response.restored === "boolean" ? { restored: response.restored } : {}),
    ...(typeof response.emoji === "string" ? { emoji: response.emoji } : {}),
    ...(typeof response.added === "boolean" ? { added: response.added } : {}),
    ...(typeof response.removed === "boolean" ? { removed: response.removed } : {}),
    ...(Array.isArray(response.channels) && response.channels.every((position) => {
        const row = record(position);
        return row !== null && (row.channel_id === null || typeof row.channel_id === "string") &&
          typeof row.read_through_at === "string";
      })
      ? {
        channels: (response.channels as Record<string, unknown>[]).map((position) => ({
          channel_id: position.channel_id as string | null,
          read_through_at: position.read_through_at as string,
        })),
      }
      : {}),
    ...(Array.isArray(response.observed_signal_ids) && Array.isArray(response.signal_ids) &&
        Array.isArray(response.refused) &&
        [...response.signal_ids, ...response.observed_signal_ids].every((id) => typeof id === "string") &&
        response.refused.every((entry) => {
          const row = record(entry);
          return row !== null && typeof row.signal_id === "string" && typeof row.error === "string";
        })
      ? {
        signal_ids: response.signal_ids as string[],
        observed_signal_ids: response.observed_signal_ids as string[],
        refused: (response.refused as Record<string, unknown>[]).map((entry) => ({
          signal_id: entry.signal_id as string,
          error: entry.error as string,
        })),
      }
      : {}),
    ...(record(response.alert) !== null ? { alert: record(response.alert)! } : {}),
    // Conversations (step 2a): a conversation command's answer replays exactly as it was given.
    ...conversationReplayFields(response),
    // Revision-bound review checks (C3): preserve review_check replay fields.
    ...reviewCheckReplayFields(response),
    // Waiting on you per-person dismissals: preserve dismissal/restore replay fields.
    ...waitingDismissalReplayFields(response),
    // Sender ask withdrawals & replace (supersedes): preserve withdrawal/replace replay fields.
    ...askWithdrawalReplayFields(response),
    // Retired/disconnected seat ask clearing: blind wire fields only (strips internal cutoff_epoch).
    ...retiredSeatAskReplayFields(response),
  };
}

/** The fields a conversation command stores (conversations.ts), kept only for its own stored answers: one
 * that names a conversation. Everything else in a stored response is unchanged by them. */
function conversationReplayFields(response: Record<string, unknown>): Partial<StoredResponse> {
  const conversation = record(response.conversation);
  if (conversation === null && typeof response.conversation_id !== "string") return {};
  return {
    ...(conversation !== null ? { conversation } : {}),
    ...(typeof response.created === "boolean" ? { created: response.created } : {}),
    ...(typeof response.conversation_id === "string" ? { conversation_id: response.conversation_id } : {}),
    ...(typeof response.kind === "string" ? { kind: response.kind } : {}),
    ...(response.channel_id === null || typeof response.channel_id === "string"
      ? { channel_id: response.channel_id as string | null }
      : {}),
    ...(typeof response.changed === "boolean" ? { changed: response.changed } : {}),
    ...(Array.isArray(response.members_added) ? { members_added: response.members_added } : {}),
    ...(typeof response.read_through_at === "string" || response.read_through_at === null
      ? { read_through_at: response.read_through_at as string | null }
      : {}),
    ...(typeof response.notify_level === "string" ? { notify_level: response.notify_level } : {}),
    ...(typeof response.starred === "boolean" ? { starred: response.starred } : {}),
    ...(typeof response.star_rank === "number" || response.star_rank === null
      ? { star_rank: response.star_rank as number | null }
      : {}),
  };
}

function replayResult(
  response: StoredResponse,
  commandKind?: string,
): HttpResult {
  if (commandKind === "accept_invitation" && !response.ok) {
    return { status: 403, body: { error: "forbidden" } };
  }
  return {
    status: 200,
    replayed: true,
    body: {
      status: response.ok ? "accepted" : "rejected",
      ...response,
    },
  };
}

/**
 * Resolves the presented agent credential for the command function.
 *
 * The identification, the first-use stamp and the predecessor handover all live
 * in `loadAgentCredential` (_shared/agent-auth.ts) so that EVERY edge function
 * that authenticates an agent records the use. An earlier version of this file
 * carried its own copy of the query with the stamp folded in, which left `read`
 * authenticating without stamping — and a credential used only for reads then
 * stayed PENDING for ever and was revoked underneath its holder by the next
 * renewal. One authentication path, one definition of "used".
 */
async function authenticateAgent(
  tx: Sql,
  tokenHash: Uint8Array, plan: LocalAuthLockPlan, allowExpiredRenewal = false,
): Promise<AuthContext | null> {
  const agent = await loadAgentCredential(tx, tokenHash, plan, allowExpiredRenewal);
  if (!agent) return null;
  return {
    credentialKind: "agent",
    ledgerCredentialKind: "agent",
    ledgerPrincipalId: agent.principal_id,
    credentialId: agent.token_id,
    deviceId: agent.device_id,
    actor: {
      user: agent.owner_user_id,
      agent_principal: agent.principal_id,
      run: agent.run_id,
    },
    agent,
    agentFirstUse: agent.first_use === true,
    identityVerified: false,
    email: null,
    interactiveAuthAtSeconds: null,
  };
}

/**
 * CS-E04 final fence. Every human transaction calls this FIRST, right after setTransaction and before
 * any planning, row lock or write: the shared credential-fence lock, held to commit, then a fresh
 * liveness read of the person's session. A credential change (exclusive lock) either waits for
 * this transaction and then revokes the session, or has already revoked it. Taking it before any
 * other lock means a queued change can never sit between this transaction's locks.
 */
async function admitHumanSession(tx: Sql, verified: VerifiedHuman): Promise<boolean> {
  const [admitted] = await tx<{ ok: boolean }[]>`
    SELECT swarm_session.admit_human_session(${verified.userId}::uuid, ${verified.sessionId}::uuid) AS ok
  `;
  return admitted?.ok === true;
}

async function authenticateHumanUnchanged(
  tx: Sql,
  verified: VerifiedHuman,
): Promise<AuthContext> {
  const existing = await tx<{ user_id: string; display_name: string; email: string | null }[]>`
    SELECT user_id, display_name, email
    FROM swarm.users
    WHERE user_id = ${verified.userId}::uuid
  `;
  const row = existing[0];
  if (
    !row ||
    row.display_name !== verified.displayName ||
    (verified.email !== null && row.email !== verified.email)
  ) {
    throw new LocalAuthDiscoveryChanged();
  }
  return {
    credentialKind: "user",
    ledgerCredentialKind: "user",
    ledgerPrincipalId: row.user_id,
    credentialId: null,
    deviceId: null,
    actor: { user: row.user_id, agent_principal: null, run: null },
    agent: null,
    agentFirstUse: false,
    identityVerified: verified.identityVerified,
    email: verified.email ?? row.email,
    interactiveAuthAtSeconds: verified.interactiveAuthAtSeconds,
  };
}

async function authenticateHuman(
  tx: Sql,
  verified: VerifiedHuman,
): Promise<AuthContext | null> {
  const rows = await tx<{ user_id: string; email: string | null }[]>`
    INSERT INTO swarm.users (user_id, display_name, email)
    VALUES (
      ${verified.userId}::uuid,
      ${verified.displayName},
      ${verified.email}
    )
    ON CONFLICT (user_id) DO UPDATE SET
      display_name = EXCLUDED.display_name,
      email = coalesce(EXCLUDED.email, swarm.users.email)
    RETURNING user_id, email
  `;
  if (!rows[0]) return null;
  return {
    credentialKind: "user",
    ledgerCredentialKind: "user",
    ledgerPrincipalId: rows[0].user_id,
    credentialId: null,
    deviceId: null,
    actor: { user: rows[0].user_id, agent_principal: null, run: null },
    agent: null,
    agentFirstUse: false,
    identityVerified: verified.identityVerified,
    email: verified.email ?? rows[0].email,
    interactiveAuthAtSeconds: verified.interactiveAuthAtSeconds,
  };
}

function hostedSeatAuth(seat: ResolvedHostedSeat): AuthContext {
  const agent: AgentAuthRow = {
    token_id: seat.seat_id,
    principal_id: seat.principal_id,
    run_id: seat.seat_id,
    device_id: seat.seat_id,
    owner_user_id: seat.owner_user_id,
    principal_workspace_id: seat.workspace_id,
    lineage_id: seat.grant_id,
    scopes: ["post_signal"],
    surrender_only: false,
    token_revoked_at: null,
    principal_revoked_at: null,
    run_ended_at: null,
    device_revoked_at: null,
    unexpired: true,
    managed_at: null,
    transport: "hosted_mcp",
    ask_lifecycle_epoch: seat.ask_lifecycle_epoch,
  };
  return {
    credentialKind: "hosted_seat",
    ledgerCredentialKind: "hosted_seat",
    ledgerPrincipalId: seat.principal_id,
    credentialId: seat.seat_id,
    deviceId: null,
    actor: {
      user: seat.owner_user_id,
      agent_principal: seat.principal_id,
      run: null,
    },
    agent,
    agentFirstUse: false,
    identityVerified: false,
    email: null,
    interactiveAuthAtSeconds: null,
  };
}

async function resolveRoute(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
): Promise<Route | null> {
  if (typeof body.workspace_id !== "string" || !UUID_RE.test(body.workspace_id)) {
    return null;
  }
  const workspaceId = body.workspace_id;
  const renewal = record(body.command)?.kind === RENEW_AGENT_TOKEN_KIND && auth.credentialKind === "agent";
  if (renewal && auth.agent?.principal_workspace_id !== workspaceId) return null;
  if (
    auth.agent !== null &&
    auth.agent.transport !== "local" && auth.agent.principal_workspace_id !== workspaceId
  ) {
    return null;
  }

  const memberships = await tx<
    { role: Role; revoked_at: Date | null }[]
  >`
    SELECT m.role, m.revoked_at
    FROM swarm.memberships AS m
    JOIN swarm.workspaces AS w
      ON w.workspace_id = m.workspace_id
     AND (w.archived_at IS NULL OR ${renewal})
    WHERE m.workspace_id = ${workspaceId}::uuid
      AND m.user_id = ${auth.actor.user}::uuid
    LIMIT 1
  `;
  const membership = memberships[0];
  if (!membership && !renewal) return null;
  if (!renewal && auth.agent?.transport === "local" && !await localAgentWorkspaceLive(tx,auth.agent.principal_id,workspaceId)) return null;

  const stream = record(body.stream);
  if (!stream || typeof stream.kind !== "string") return null;
  let streamId: string | null = null;
  if (stream.kind === "workspace" && exactKeys(stream, ["kind"])) {
    const rows = await tx<{ stream_id: string }[]>`
      SELECT stream_id
      FROM swarm.streams
      WHERE workspace_id = ${workspaceId}::uuid
        AND kind = 'workspace'
      LIMIT 1
    `;
    streamId = rows[0]?.stream_id ?? null;
  } else if (
    stream.kind === "repo" &&
    exactKeys(stream, ["kind", "repo_mapping_id"]) &&
    typeof stream.repo_mapping_id === "string" &&
    UUID_RE.test(stream.repo_mapping_id)
  ) {
    const rows = await tx<{ stream_id: string }[]>`
      SELECT s.stream_id
      FROM swarm.repositories AS r
      JOIN swarm.streams AS s
        ON s.repo_mapping_id = r.repo_mapping_id
       AND s.workspace_id = r.workspace_id
       AND s.kind = 'repo'
      WHERE r.repo_mapping_id = ${stream.repo_mapping_id}::uuid
        AND r.workspace_id = ${workspaceId}::uuid
        AND r.archived_at IS NULL
      LIMIT 1
    `;
    streamId = rows[0]?.stream_id ?? null;
  }
  if (!streamId) return null;
  return {
    workspaceId,
    streamId,
    membershipRole: membership?.role ?? "member",
    membershipRevokedAt: renewal ? null : membership!.revoked_at,
  };
}

function invitationTokenForRoute(body: RequestBody): string | null {
  if (body.workspace_id !== undefined || body.stream !== undefined) return null;
  const command = record(body.command);
  if (
    !command ||
    command.kind !== "accept_invitation" ||
    !exactKeys(command, ["kind", "token"]) ||
    typeof command.token !== "string" ||
    !INVITATION_TOKEN_RE.test(command.token)
  ) return null;
  return command.token;
}

async function resolveInvitationRoute(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
  tokenHash: Uint8Array,
): Promise<Route | null> {
  // Agent credentials never get a capability existence oracle.
  if (auth.credentialKind !== "user" || invitationTokenForRoute(body) === null) {
    return null;
  }
  // Invitation acceptance is the one non-member command and bypasses
  // resolveRoute, so it must join the live workspace at this routing seam.
  const rows = await tx<{
    workspace_id: string;
    stream_id: string;
    role: Role | null;
    revoked_at: Date | null;
  }[]>`
    SELECT
      i.workspace_id,
      s.stream_id,
      m.role,
      m.revoked_at
    FROM swarm.invitations AS i
    JOIN swarm.workspaces AS w
      ON w.workspace_id = i.workspace_id
     AND w.archived_at IS NULL
    JOIN swarm.streams AS s
      ON s.workspace_id = i.workspace_id
     AND s.kind = 'workspace'
    LEFT JOIN swarm.memberships AS m
      ON m.workspace_id = i.workspace_id
     AND m.user_id = ${auth.actor.user}::uuid
    WHERE i.token_hash = ${tokenHash}
    LIMIT 1
  `;
  const row = rows[0];
  return row
    ? {
      workspaceId: row.workspace_id,
      streamId: row.stream_id,
      membershipRole: row.role,
      membershipRevokedAt: row.revoked_at,
    }
    : null;
}

async function revoked(
  tx: Sql,
  auth: AuthContext,
  route: Route,
): Promise<boolean> {
  const agent = auth.agent;
  return agent === null
    ? route.membershipRevokedAt !== null
    : await agentCredentialRevoked(tx, agent, route.membershipRevokedAt);
}

async function buildContext(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  command: Command,
  commandId: string,
  prior: TaskState | null,
  headSeq: number,
  now: number,
): Promise<DecideCtx> {
  let eligibleRecipient = false;
  if (command.kind === "handoff") {
    const rows = await tx<{ eligible: boolean }[]>`
      SELECT (
        EXISTS (
          SELECT 1
          FROM swarm.memberships AS m
          WHERE m.workspace_id = ${route.workspaceId}::uuid
            AND m.user_id::text = ${command.to_owner}
            AND m.revoked_at IS NULL
        )
        OR EXISTS (
          SELECT 1
          FROM swarm.agent_principals AS p
          JOIN swarm.memberships AS m
            ON m.workspace_id = p.workspace_id
           AND m.user_id = p.owner_user_id
           AND m.revoked_at IS NULL
          WHERE p.workspace_id = ${route.workspaceId}::uuid
            AND p.principal_id::text = ${command.to_owner}
            AND p.revoked_at IS NULL
        )
      ) AS eligible
    `;
    eligibleRecipient = rows[0]?.eligible ?? false;
  }

  let slugTaken = false;
  if (command.kind === "create") {
    const rows = await tx<{ taken: boolean }[]>`
      SELECT EXISTS (
        SELECT 1 FROM swarm.tasks
        WHERE stream_id = ${route.streamId}::uuid
          AND slug = ${command.slug}
      ) AS taken
    `;
    slugTaken = rows[0]?.taken ?? false;
  }

  let takeoverGrant = false;
  if (
    command.kind === "takeover" &&
    command.grant_id !== null &&
    prior !== null
  ) {
    const recipient = canonicalPrincipal(auth.actor);
    const rows = await tx<{ valid: boolean }[]>`
      SELECT EXISTS (
        SELECT 1
        FROM swarm.grants AS g
        WHERE g.grant_id = ${command.grant_id}::uuid
          AND g.workspace_id = ${route.workspaceId}::uuid
          AND g.stream_id = ${route.streamId}::uuid
          AND g.task_id = ${command.task_id}::uuid
          AND g.type = 'takeover'
          AND g.issued_to = ${recipient}
          AND g.binding @> ${
      tx.json({ epoch: prior.epoch })
    }::jsonb
          AND g.revoked_at IS NULL
          AND g.expires_at > statement_timestamp()
          AND NOT EXISTS (
            SELECT 1 FROM swarm.grant_consumptions AS c
            WHERE c.grant_id = g.grant_id
          )
      ) AS valid
    `;
    takeoverGrant = rows[0]?.valid ?? false;
  }

  let nextSeq = headSeq;
  return {
    now,
    actor: auth.actor,
    command_id: commandId,
    workspace_id: route.workspaceId,
    stream_id: route.streamId,
    isMember: (principal) =>
      principal === canonicalPrincipal(auth.actor) &&
      route.membershipRole !== null &&
      route.membershipRevokedAt === null,
    role: (principal) =>
      principal === canonicalPrincipal(auth.actor) ? route.membershipRole : null,
    isEligibleRecipient: (principal) =>
      command.kind === "handoff" &&
      principal === command.to_owner &&
      eligibleRecipient,
    claimRequiresGrant: () => false,
    evidenceComplete: (_taskId, evidence) =>
      evidence.length > 0 &&
      evidence.every((item) => boundedText(item, 2048)),
    validTakeoverGrant: (taskId, grantId, epoch, recipient) =>
      command.kind === "takeover" &&
      taskId === command.task_id &&
      grantId === command.grant_id &&
      epoch === prior?.epoch &&
      recipient === canonicalPrincipal(auth.actor) &&
      takeoverGrant,
    validCloseGrant: () => false,
    slugTaken: (slug) =>
      command.kind === "create" && slug === command.slug && slugTaken,
    nextSeq: () => ++nextSeq,
    nextEventId: () => crypto.randomUUID(),
  };
}

function millis(value: unknown): number | null {
  return value instanceof Date ? value.getTime() : null;
}

function byteaHex(value: unknown): string {
  if (value instanceof Uint8Array) return bytesToHex(value);
  if (typeof value === "string" && /^(?:\\x)?[0-9a-f]{64}$/i.test(value)) {
    return value.replace(/^\\x/u, "").toLowerCase();
  }
  throw new Error("invalid bytea digest in workspace projection");
}

async function loadWorkspaceState(
  tx: Sql,
  route: Route,
  tokenIds: string[] = [],
  connectionPrincipal: string | null = null,
): Promise<WorkspaceState> {
  const [workspaceRows, memberRows, invitationRows, principalRows, tokenRows] =
    await Promise.all([
      tx<Record<string, unknown>[]>`
        SELECT workspace_id, name, created_by, created_at, archived_at
        FROM swarm.workspaces
        WHERE workspace_id = ${route.workspaceId}::uuid
        LIMIT 1
      `,
      tx<Record<string, unknown>[]>`
        SELECT user_id, role, invited_by, joined_at, revoked_at
        FROM swarm.memberships
        WHERE workspace_id = ${route.workspaceId}::uuid
      `,
      tx<Record<string, unknown>[]>`
        SELECT
          invitation_id, email, role, token_hash, expires_at,
          created_by, created_at, consumed_at, consumed_by, revoked_at
        FROM swarm.invitations
        WHERE workspace_id = ${route.workspaceId}::uuid
      `,
      tx<Record<string, unknown>[]>`
        SELECT p.principal_id,p.owner_user_id,p.name,p.model,p.transport,p.turn_only,
               p.created_at,CASE WHEN p.principal_id=${connectionPrincipal}::uuid THEN p.revoked_at ELSE coalesce(p.revoked_at,am.revoked_at) END AS revoked_at
        FROM swarm.agent_principals p LEFT JOIN swarm.agent_workspace_memberships am USING(principal_id,owner_user_id)
        WHERE am.workspace_id = ${route.workspaceId}::uuid OR p.principal_id=${connectionPrincipal}::uuid
      `,
      tx<Record<string, unknown>[]>`
        SELECT
          t.token_id, t.principal_id, t.run_id, t.task_id, t.epoch,
          t.scopes, t.issued_at, t.expires_at, t.revoked_at
        FROM swarm.agent_tokens AS t
        JOIN swarm.agent_principals AS p
          ON p.principal_id = t.principal_id
        WHERE (p.workspace_id = ${route.workspaceId}::uuid OR swarm.local_agent_workspace_live(p.principal_id,${route.workspaceId}::uuid))
          AND t.token_id=ANY(${tokenIds}::uuid[])
      `,
    ]);
  const workspace = workspaceRows[0];
  if (!workspace) throw new Error("validated workspace disappeared");

  const members: WorkspaceState["members"] = {};
  for (const row of memberRows) {
    const userId = String(row.user_id);
    members[userId] = {
      user_id: userId,
      role: row.role as WorkspaceRole,
      invited_by: row.invited_by === null ? null : String(row.invited_by),
      joined_at: millis(row.joined_at) ?? 0,
      revoked_at: millis(row.revoked_at),
    };
  }
  const invitations: WorkspaceState["invitations"] = {};
  for (const row of invitationRows) {
    const invitationId = String(row.invitation_id);
    invitations[invitationId] = {
      invitation_id: invitationId,
      email: row.email === null ? null : String(row.email),
      role: row.role as WorkspaceRole,
      token_hash: byteaHex(row.token_hash),
      expires_at: millis(row.expires_at) ?? 0,
      created_by: String(row.created_by),
      created_at: millis(row.created_at) ?? 0,
      consumed_at: millis(row.consumed_at),
      consumed_by: row.consumed_by === null ? null : String(row.consumed_by),
      revoked_at: millis(row.revoked_at),
    };
  }
  const principals: WorkspaceState["principals"] = {};
  for (const row of principalRows) {
    const principalId = String(row.principal_id);
    principals[principalId] = {
      principal_id: principalId,
      owner_user_id: String(row.owner_user_id),
      name: String(row.name),
      model: row.model === null ? null : String(row.model),
      transport: row.transport as "local" | "hosted_mcp",
      turn_only: row.turn_only === true,
      created_at: millis(row.created_at) ?? 0,
      revoked_at: millis(row.revoked_at),
    };
  }
  const tokens: WorkspaceState["tokens"] = {};
  for (const row of tokenRows) {
    const tokenId = String(row.token_id);
    tokens[tokenId] = {
      token_id: tokenId,
      principal_id: String(row.principal_id),
      run_id: String(row.run_id),
      task_id: row.task_id === null ? null : String(row.task_id),
      epoch: row.epoch === null ? null : Number(row.epoch),
      scopes: Array.isArray(row.scopes) ? row.scopes.map(String) : [],
      issued_at: millis(row.issued_at) ?? 0,
      expires_at: millis(row.expires_at) ?? 0,
      revoked_at: millis(row.revoked_at),
    };
  }

  return {
    workspace: {
      workspace_id: String(workspace.workspace_id),
      name: String(workspace.name),
      created_by: String(workspace.created_by),
      created_at: millis(workspace.created_at) ?? 0,
      archived_at: millis(workspace.archived_at),
    },
    members,
    invitations,
    principals,
    tokens,
    owners_count: Object.values(members).filter(
      (member) => member.revoked_at === null && member.role === "owner",
    ).length,
  };
}

async function mintBindingsValid(
  tx: Sql,
  auth: AuthContext,
  command: ValidatedCommand,
): Promise<boolean> {
  if (command.kind !== "mint_agent_token" || auth.actor.user === null) return true;
  const devices = await tx<{ user_id: string; revoked_at: Date | null }[]>`
    SELECT user_id, revoked_at
    FROM swarm.devices
    WHERE device_id = ${command.device_id}::uuid
    LIMIT 1
  `;
  const device = devices[0];
  if (
    !device ||
    device.user_id !== auth.actor.user ||
    device.revoked_at !== null
  ) return false;

  const runs = await tx<{
    principal_id: string;
    device_id: string;
    ended_at: Date | null;
  }[]>`
    SELECT principal_id, device_id, ended_at
    FROM swarm.agent_runs
    WHERE run_id = ${command.run_id}::uuid
    LIMIT 1
  `;
  const run = runs[0];
  return !run ||
    (
      run.principal_id === command.principal_id &&
      run.device_id === command.device_id &&
      run.ended_at === null
    );
}

async function prepareWorkspaceCommand(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  wire: ConnectCommand,
  commandId: string,
  headSeq: number,
  now: number,
  /**
   * ★ DEFAULT FALSE, AND THE DEFAULT IS THE SAFETY PROPERTY. Only a RETRY OF THE
   * COMMAND THAT CREATED IT may discard a pending successor.
   *
   * It is tempting to let any renewal heal any pending successor — the reasoning
   * being "if the presenter is back asking again, the response did not arrive".
   * That inference is false, and shipping it broke the one-live-successor
   * invariant in a test that had passed for weeks: three concurrent renewals of
   * one predecessor each found the previous winner's successor still PENDING,
   * each discarded it, and all three were accepted. Two callers walked away
   * holding credentials that had been revoked microseconds later. The server
   * cannot distinguish "response lost" from "response delivered, not yet
   * presented", and resolving that ambiguity by destroying the credential is the
   * wrong direction.
   *
   * The command id resolves it exactly. A caller whose renewal outcome is
   * UNKNOWN reuses its command id (src/cloud/renewal.ts: `replayable ?
   * this.pending.commandId : newRenewalCommandId()`), so a repeat under the same
   * id is that same caller saying "I never got an answer". A concurrent sibling,
   * a second process or another machine carries a DIFFERENT id and is refused
   * `predecessor_superseded`, leaving the real holder's credential alone.
   *
   * So this is set true in exactly one place: the idempotency replay path, when
   * the successor the stored response names is still live and still unused.
   */
  selfHealStranded = false,
  allowStalePendingRecovery = true,
): Promise<PreparedWorkspace> {
  const state = await loadWorkspaceState(tx, route,
    wire.kind==='renew_agent_token' && auth.agent ? [auth.agent.token_id]
      : wire.kind==='revoke_agent_token'
        && (auth.credentialKind!=='agent' || wire.token_id===auth.agent?.token_id) ? [wire.token_id] : [], wire.kind===RENEW_AGENT_TOKEN_KIND ? auth.agent?.principal_id ?? null : null);
  let invitationToken: string | null = null;
  let invitationHash: Uint8Array | null = null;
  let agentToken: string | null = null;
  let agentTokenHash: Uint8Array | null = null;
  let lineageId: string | null = null;
  let predecessorTokenId: string | null = null;
  let renewalFacts: RenewalFacts | null = null;
  let renameTaken: boolean | null = null;
  let command: WorkspaceCommand;

  if (wire.kind === "invite_member") {
    invitationToken = opaqueToken("swm_inv_");
    invitationHash = await sha256(invitationToken);
    command = {
      kind: "invite_member",
      invitation_id: crypto.randomUUID(),
      email: wire.email,
      role: "member",
      token_hash: bytesToHex(invitationHash),
      expires_at: now + (wire.ttl_ms ?? INVITATION_TTL_MS),
    };
  } else if (wire.kind === "accept_invitation") {
    invitationHash = await sha256(wire.token);
    command = {
      kind: "accept_invitation",
      token_hash: bytesToHex(invitationHash),
    };
  } else if (wire.kind === "revoke_invitation") {
    command = {
      kind: "revoke_invitation",
      invitation_id: wire.invitation_id,
    };
  } else if (wire.kind === "create_agent_principal") {
    command = {
      kind: "create_agent_principal",
      principal_id: crypto.randomUUID(),
      name: wire.name,
      model: wire.model ?? null,
      ...(wire.allow_duplicate_name === undefined
        ? {}
        : { allow_duplicate_name: wire.allow_duplicate_name }),
    };
  } else if (wire.kind === "remove_member") {
    command = { kind: "remove_member", user_id: wire.user_id };
  } else if (wire.kind === "change_role") {
    command = {
      kind: "change_role",
      user_id: wire.user_id,
      role: wire.role,
    };
  } else if (wire.kind === "archive_workspace") {
    command = { kind: "archive_workspace" };
  } else if (wire.kind === "rename_workspace") {
    command = { kind: "rename_workspace", name: wire.name };
  } else if (wire.kind === "revoke_agent_principal") {
    command = {
      kind: "revoke_agent_principal",
      principal_id: wire.principal_id,
    };
  } else if (wire.kind === "revoke_agent_token") {
    command = { kind: "revoke_agent_token", token_id: wire.token_id };
  } else if (wire.kind === MINT_AGENT_JOIN_CREDENTIAL_KIND) {
    command = {
      kind: MINT_AGENT_JOIN_CREDENTIAL_KIND,
      seat_cap: wire.seat_cap,
      ttl_hours: wire.ttl_hours,
    };
  } else if (wire.kind === REVOKE_AGENT_JOIN_CREDENTIAL_KIND) {
    command = {
      kind: REVOKE_AGENT_JOIN_CREDENTIAL_KIND,
      join_credential_id: wire.join_credential_id,
    };
  } else if (wire.kind === "declare_agent_model") {
    command = { kind: "declare_agent_model", model: wire.model };
  } else if (wire.kind === "submit_feedback") {
    command = {
      kind: "submit_feedback",
      feedback_id: wire.feedback_id,
      category: wire.category,
      body: wire.body,
      context: wire.context,
    };
  } else if (wire.kind === "set_agent_model") {
    command = {
      kind: "set_agent_model",
      principal_id: wire.principal_id,
      model: wire.model,
    };
  } else if (wire.kind === "rename_agent") {
    command = { kind: "rename_agent", principal_id: wire.principal_id, name: wire.name };
    renameTaken = await agentNameTakenForRename(tx, wire.principal_id, wire.name);
  } else if (wire.kind === RENEW_AGENT_TOKEN_KIND) {
    // Every field below is read from the authenticated predecessor row or from
    // the server. `wire` contributes nothing but its kind.
    predecessorTokenId = auth.agent?.token_id ?? null;
    const predecessor = predecessorTokenId === null
      ? undefined
      : state.tokens[predecessorTokenId];
    renewalFacts = predecessorTokenId === null
      ? null
      : await loadRenewalFacts(
        tx,
        predecessorTokenId,
        auth.agentFirstUse,
        auth.agent?.device_id ?? null,
        selfHealStranded,
        allowStalePendingRecovery,
      );
    if (auth.agent && !auth.agent.unexpired && renewalFacts?.grant?.kind==='standing' && predecessor) {
      state.tokens[auth.agent.token_id] = {...predecessor,expires_at:now+1};
    }
    agentToken = opaqueToken("swm_agt_");
    agentTokenHash = await sha256(agentToken);
    // The successor stays in the predecessor's lineage: that is what makes a
    // lineage revocation reach every descendant.
    lineageId = auth.agent?.lineage_id ?? null;
    command = {
      kind: "renew_agent_token",
      successor_token_id: crypto.randomUUID(),
      scopes: [...(predecessor?.scopes ?? [])],
    };
  } else if (wire.kind === "mint_agent_token") {
    agentToken = opaqueToken("swm_agt_");
    agentTokenHash = await sha256(agentToken);
    lineageId = crypto.randomUUID();
    command = {
      kind: "mint_agent_token",
      token_id: crypto.randomUUID(),
      principal_id: wire.principal_id,
      run_id: wire.run_id,
      task_id: wire.task_id,
      epoch: wire.epoch,
      scopes: [...(wire.scopes ?? P0_AGENT_SCOPES)],
      ...(wire.ttl_ms === undefined ? {} : { ttl_ms: wire.ttl_ms }),
      // The ordinary connection endpoint never represented owner-chosen expiry.
      // Older clients sent timeboxed/30 days even for their default connection.
      // Delegated/security/job issuance uses its separate bounded authority path.
      renewal_kind: "standing",
      renewal_horizon_ms: null,
    };
  } else {
    // Exhaustiveness: every ConnectCommand kind is armed above. Falling into a
    // mint would invent a live credential for an unhandled revoke/other kind.
    const unexpected: never = wire;
    void unexpected;
    throw new Error(
      "prepareWorkspaceCommand has no arm for this workspace kind; refusing mint fallthrough",
    );
  }

  let inviteeAlreadyMember = false;
  if (wire.kind === "invite_member") {
    const rows = await tx<{ present: boolean }[]>`
      SELECT EXISTS (
        SELECT 1
        FROM swarm.users AS u
        JOIN swarm.memberships AS m
          ON m.user_id = u.user_id
         AND m.workspace_id = ${route.workspaceId}::uuid
         AND m.revoked_at IS NULL
        WHERE lower(u.email) = ${wire.email}
      ) AS present
    `;
    inviteeAlreadyMember = rows[0]?.present ?? false;
  }
  let landingAuthorityChangeResolved = true, pendingForRemoval: readonly string[] = [];
  if (wire.kind === "remove_member" || wire.kind === "change_role") {
    const mappings = await tx<{ blocked: boolean }[]>`
      SELECT EXISTS (
        SELECT 1
        FROM swarm.repositories
        WHERE workspace_id = ${route.workspaceId}::uuid
          AND landing_authority_user_id = ${wire.user_id}::uuid
          AND archived_at IS NULL
      ) AS blocked
    `;
    landingAuthorityChangeResolved = !(mappings[0]?.blocked ?? true); if (wire.kind === "remove_member") pendingForRemoval = await pendingLinkInvitationIds(tx, route.workspaceId, wire.user_id);
  }

  let nextSeq = headSeq;
  const ctx: WorkspaceDecideCtx = {
    now,
    actor: auth.actor,
    credential_kind: auth.credentialKind === "user"
      ? "human"
      : auth.credentialKind,
    presenting_token_id: auth.agent?.token_id ?? null,
    command_id: commandId,
    workspace_id: route.workspaceId,
    stream_id: route.streamId,
    operatorAllowed: () => false,
    role: (userId) => {
      const member = state.members[userId];
      return member?.revoked_at === null ? member.role : null;
    },
    inviteeAlreadyMember: (email) =>
      wire.kind === "invite_member" &&
      email === wire.email &&
      inviteeAlreadyMember,
    identityVerified: (userId) =>
      userId === auth.actor.user && auth.identityVerified,
    humanRights: () => [...P0_AGENT_SCOPES],
    landingAuthorityChangeResolved: (targetUserId, successorUserId) =>
      (wire.kind === "remove_member" || wire.kind === "change_role") &&
        targetUserId === wire.user_id &&
        successorUserId === null
        ? landingAuthorityChangeResolved
        : true, pendingInvitationIds: (userId) => wire.kind === "remove_member" && userId === wire.user_id ? pendingForRemoval : [],
    // Present only for a renewal that resolved a predecessor. Left undefined
    // otherwise so the reducer refuses `renewal_unsupported` instead of
    // deciding against a fabricated fact.
    ...(renewalFacts === null ? {} : { renewalFacts: () => renewalFacts! }),
    ...(renameTaken === null || wire.kind !== "rename_agent" ? {} : {
      agentNameTaken: (principalId: string, name: string) =>
        principalId !== wire.principal_id || name !== wire.name || renameTaken!,
    }),
    nextSeq: () => ++nextSeq,
    nextEventId: () => crypto.randomUUID(),
  };
  return {
    wire,
    command,
    state,
    ctx,
    invitationToken,
    invitationHash,
    agentToken,
    agentTokenHash,
    lineageId,
    predecessorTokenId,
    renewalFacts,
  };
}

/**
 * Reads the §2.3 renewal facts for a predecessor token. Everything the fence
 * needs is derived from the predecessor ROW — principal and run come off the
 * token, never off the request — so a compromised worker cannot point renewal
 * at another run's grant.
 */
async function loadRenewalFacts(
  tx: Sql,
  predecessorTokenId: string,
  predecessorPending: boolean,
  deviceId: string | null,
  selfHealStranded = false,
  allowStalePendingRecovery = true,
): Promise<RenewalFacts | null> {
  const preflight = await tx<{ code: string | null }[]>`
    SELECT swarm.prepare_renewal_grant(
      (
        SELECT token.renewal_grant_id
        FROM swarm.agent_tokens AS token
        WHERE token.token_id = ${predecessorTokenId}::uuid
      ),
      ${deviceId}::uuid
    ) AS code
  `;
  const rows = await tx<{
    renewal_grant_id: string | null;
    kind: string | null;
    max_successors: number | null;
    successors_used: number | null;
    successors_stranded: number | null;
    horizon_expires_at: Date | null;
    connection_expires_at: Date | null;
    connection_expired_at: Date | null;
    grant_revoked_at: Date | null;
    grant_suspension_active: boolean | null;
    grant_bound_to_token: boolean | null;
    successor_token_id: string | null;
    successor_pending: boolean | null;
    lineage_revoked: boolean;
  }[]>`
    SELECT
      g.renewal_grant_id,
      g.kind,
      g.max_successors,
      g.successors_used,
      g.successors_stranded,
      g.horizon_expires_at,
      g.connection_expires_at,COALESCE(g.connection_expired_at,CASE WHEN g.connection_expires_at<=clock_timestamp() THEN g.connection_expires_at END) AS connection_expired_at,
      g.revoked_at AS grant_revoked_at,
      (g.suspension_active) AS grant_suspension_active,
      (
        g.principal_id = t.principal_id
        AND g.run_id = t.run_id
      ) AS grant_bound_to_token,
      -- The LIVE successor, if any. Revoked successors are excluded to match
      -- agent_tokens_one_successor_per_predecessor, which is partial on
      -- revoked_at IS NULL: a revoked successor gives the slot back, so it must
      -- not go on reading as a supersession here either.
      (
        SELECT s.token_id
        FROM swarm.agent_tokens AS s
        WHERE s.predecessor_token_id = t.token_id
          AND s.revoked_at IS NULL
        LIMIT 1
      ) AS successor_token_id,
      (
        SELECT s.first_used_at IS NULL
          AND (
            ${selfHealStranded}
            OR (
              ${allowStalePendingRecovery}
              AND g.kind = 'standing'
              AND t.expires_at <= clock_timestamp()
              AND (
                s.expires_at <= clock_timestamp()
                OR s.issued_at <= clock_timestamp() - interval '5 minutes'
              )
            )
          )
        FROM swarm.agent_tokens AS s
        WHERE s.predecessor_token_id = t.token_id
          AND s.revoked_at IS NULL
        LIMIT 1
      ) AS successor_pending,
      (
        EXISTS (
          SELECT 1
          FROM swarm.agent_tokens AS l
          WHERE l.lineage_id = t.lineage_id
            AND l.revoked_at IS NOT NULL
            -- ...except one this service revoked ITSELF, as housekeeping, for a
            -- successor that never reached anybody. Without this exclusion the
            -- self-healing replacement would poison its own lineage: the first
            -- stranded successor would make every later renewal in the chain
            -- refuse renewal_lineage_revoked, turning the fix into a slower
            -- version of the bug. A revocation an OPERATOR performed carries no
            -- such tombstone and still stops the whole lineage renewing.
            AND NOT EXISTS (
              SELECT 1
              FROM swarm.revocation_tombstones AS sr
              WHERE sr.kind IN (
                  ${STRANDED_SUCCESSOR_TOMBSTONE},
                  ${STRANDED_REGISTRATION_TOKEN_TOMBSTONE}
                )
                AND sr.target_id = l.token_id
            )
        )
        OR EXISTS (
          SELECT 1
          FROM swarm.revocation_tombstones AS r
          WHERE r.target_id = t.lineage_id
            AND r.kind IN ('lineage', 'family')
        )
        OR EXISTS (
          -- The grant tombstone kind the renewal migration introduced.
          -- agent-auth does not probe it per command, so if it is not probed
          -- here the reducer would accept a renewal the database fence then
          -- refuses, and the two would disagree.
          SELECT 1
          FROM swarm.revocation_tombstones AS rg
          WHERE rg.kind = 'renewal_grant'
            AND rg.target_id = t.renewal_grant_id
        )
      ) AS lineage_revoked
    FROM swarm.agent_tokens AS t
    LEFT JOIN swarm.renewal_grants AS g
      ON g.renewal_grant_id = t.renewal_grant_id
    WHERE t.token_id = ${predecessorTokenId}::uuid
    LIMIT 1
  `;
  const row = rows[0];
  if (!row) return null;
  // The grant is the one the PREDECESSOR ROW names, not one found by searching
  // for the run's most generous. A predecessor that names no grant has none:
  // renewal is authorised at join/spawn or not at all.
  const validKind = row.kind === "timeboxed" || row.kind === "standing";
  const validShape = row.kind === "standing"
    ? row.max_successors === null && row.horizon_expires_at === null
    : row.max_successors !== null && row.horizon_expires_at !== null;
  const grant = row.renewal_grant_id === null ||
      row.successors_used === null ||
      row.successors_stranded === null ||
      !validKind ||
      !validShape
    ? null
    : {
      renewal_grant_id: row.renewal_grant_id,
      kind: row.kind as "timeboxed" | "standing",
      max_successors: row.max_successors === null
        ? null
        : Number(row.max_successors),
      successors_used: Number(row.successors_used),
      successors_stranded: Number(row.successors_stranded),
      horizon_expires_at: millis(row.horizon_expires_at),
      connection_expires_at: millis(row.connection_expires_at),
      connection_expired_at: millis(row.connection_expired_at),
      revoked_at: millis(row.grant_revoked_at),
      suspension_active: row.grant_suspension_active === true,
    };
  return {
    grant,
    // A grant bound to a different principal or run cannot authorise this
    // token, however it came to be named on the row.
    grant_mismatch: grant !== null && row.grant_bound_to_token !== true,
    superseded: row.successor_token_id !== null,
    successor_token_id: row.successor_token_id,
    successor_pending: row.successor_pending === true,
    predecessor_pending: predecessorPending,
    lineage_revoked: row.lineage_revoked,
    grant_preflight_code: (preflight[0]?.code ?? null) as RenewalFacts["grant_preflight_code"],
  };
}

/**
 * Ledgered fields for an accepted renewal. The raw successor credential is
 * deliberately absent for the same reason capability tokens are: the ledger is
 * readable by swarm_command, so a replay identifies the successor and its
 * expiry but never re-issues the secret.
 */
async function localPolicyFields(tx:Sql,family:string):Promise<{connection_expires_at:string|null;connection_expired_at:string|null}|null> {
  const [current]=await tx<{connection_expires_at:Date|null;connection_expired_at:Date|null}[]>`
    SELECT connection_expires_at,COALESCE(connection_expired_at,
      CASE WHEN connection_expires_at<=clock_timestamp() THEN connection_expires_at END) AS connection_expired_at
    FROM swarm.renewal_grants WHERE renewal_grant_id=${family}::uuid`;
  return current ? {connection_expires_at:current.connection_expires_at?.toISOString() ?? null,
    connection_expired_at:current.connection_expired_at?.toISOString() ?? null} : null;
}
async function currentLocalPolicyResponse(tx:Sql,response:StoredResponse,plan:LocalAuthLockPlan|null):Promise<StoredResponse> {
  const {connection_expires_at:_deadline,connection_expired_at:_terminal,...receipt}=response;
  const family=plan?.snapshot.bindings.find(r=>r.token_id===response.token_id)?.renewal_grant_id;
  if (!family || !plan?.locked) return receipt;
  const current=await localPolicyFields(tx,family);
  return current ? {...receipt,...current} : receipt;
}

function renewalReplayFields(
  prepared: PreparedWorkspace,
  events: readonly EventEnvelope[],
): Record<string, string | number | null> {
  const payload = record(events[0]?.payload) ?? {};
  const grant = prepared.renewalFacts?.grant ?? null;
  const replacing = prepared.renewalFacts?.superseded === true &&
    prepared.renewalFacts.successor_pending;
  const effectiveUsed = grant === null
    ? 0
    : grant.successors_used - grant.successors_stranded;
  return {
    ...(prepared.command.kind === RENEW_AGENT_TOKEN_KIND
      ? { token_id: prepared.command.successor_token_id }
      : {}),
    ...(typeof payload.principal_id === "string"
      ? { principal_id: payload.principal_id }
      : {}),
    ...(typeof payload.run_id === "string" ? { run_id: payload.run_id } : {}),
    ...(typeof payload.expires_at === "number"
      ? { expires_at: new Date(payload.expires_at).toISOString() }
      : {}),
    ...(grant === null
      ? {}
      : {
        connection_expires_at: grant.connection_expires_at===null ? null : new Date(grant.connection_expires_at).toISOString(),
        connection_expired_at: grant.connection_expired_at===null ? null : new Date(grant.connection_expired_at).toISOString(),
        grant_kind: grant.kind,
        horizon_expires_at: grant.horizon_expires_at === null
          ? null
          : new Date(grant.horizon_expires_at).toISOString(),
        successors_remaining: grant.max_successors === null
          ? null
          : Math.max(
            0,
            grant.max_successors - effectiveUsed - (replacing ? 0 : 1),
          ),
      }),
  };
}

/**
 * The successor a stored renewal response names, IF it was never delivered.
 *
 * "Never delivered" is read as live-and-unused: `revoked_at IS NULL AND
 * first_used_at IS NULL`. Nothing acknowledges delivery, so unused is the only
 * evidence available — which is exactly why the answer is not enough on its own
 * to discard anything, and why the caller pairs it with a matching command id
 * before acting on it. See `selfHealStranded`.
 *
 * Returns null when the response names no token, when the token has been used,
 * or when it is already revoked — all of which mean there is nothing to recover
 * and the ordinary replay is the right answer.
 */
async function strandedSuccessorOf(
  tx: Sql,
  response: unknown,
): Promise<string | null> {
  const tokenId = record(response)?.token_id;
  if (typeof tokenId !== "string" || !UUID_RE.test(tokenId)) return null;
  const rows = await tx<{ token_id: string }[]>`
    SELECT token_id
    FROM swarm.agent_tokens
    WHERE token_id = ${tokenId}::uuid
      AND revoked_at IS NULL
      AND first_used_at IS NULL
      AND predecessor_token_id IS NOT NULL
  `;
  return rows[0]?.token_id ?? null;
}

/**
 * Credits back the grant slot a stranded successor spent, so its replacement is
 * not charged twice. Repeated dropped connections must not be able to eat a
 * run's renewal budget — that would turn a network problem into the human
 * reauthorisation this feature exists to remove.
 *
 * ★ THIS INCREMENTS A SECOND COUNTER; IT DOES NOT DECREMENT THE FIRST. An
 * earlier version ran `successors_used = successors_used - 1` and treated a
 * refusal as best-effort. That decrement CANNOT SUCCEED — swarm
 * .renewal_grants_spend_or_revoke_only() raises SWARM_RENEWAL_COUNTER_REWOUND
 * on any decrement, with no carve-out — so the refund failed on 100% of real
 * invocations, was swallowed, and every stranded retry permanently burned a
 * slot. The default 800-successor budget was drainable inside one predecessor
 * TTL by a worker that simply kept losing responses, which is the exact failure
 * the feature exists to remove. Two independent reviewers found it; it is not a
 * theoretical objection.
 *
 * The fix keeps both counters monotone rather than carving an exemption into
 * the guard. Effective spend is `successors_used - successors_stranded`, and a
 * credit is recorded as something that HAPPENED rather than as an unwinding of
 * something that did not — so there is still no code path anywhere that lowers
 * a number on this table, which is what made the guard worth trusting.
 *
 * NOT best-effort any more, and deliberately so: this must be part of the same
 * atomic outcome as the discard and the replacement. If it could silently fail
 * the accounting would drift from `agent_tokens_successor_fence()`'s ceiling
 * test, and the reducer and the database would once again disagree about who is
 * out of budget. A throw here unwinds the whole renewal savepoint, which is the
 * correct trade: refusing a renewal is recoverable, mis-billing it is not.
 */
async function creditStrandedSlot(
  tx: Sql,
  renewalGrantId: string,
): Promise<void> {
  const credited = await tx<{ renewal_grant_id: string }[]>`
    UPDATE swarm.renewal_grants
    SET successors_stranded = successors_stranded + 1
    WHERE renewal_grant_id = ${renewalGrantId}::uuid
    RETURNING renewal_grant_id
  `;
  // Checking the rowcount, not merely the absence of an exception. The previous
  // version returned `true` whenever no row matched — so its one "success"
  // return was the case where it had changed nothing, and the audit line it
  // produced asserted a refund that never happened.
  if (credited.length !== 1) throw new RenewalFenceLost();
}

/**
 * Discards a successor that was issued but never reached anybody, so the
 * predecessor can be given a fresh one.
 *
 * A pending successor is one with no `first_used_at`: nothing has ever
 * authenticated with it, so the only copy of its raw credential was the
 * response body that never arrived. Revoking it costs nobody anything, and
 * revoking it is what frees the one-successor slot — the unique index is
 * partial on `revoked_at IS NULL`.
 *
 * The tombstone is the durable record of WHY it died. Without a distinct cause
 * this revocation would be indistinguishable from an operator revoking the
 * worker, and `lineage_revoked` would then stop the whole chain renewing.
 *
 * Throws `RenewalFenceLost` when the row is no longer discardable — it was used
 * between the fact read and here, or another transaction got there first. The
 * caller's savepoint unwinds and the race becomes a named refusal, rather than
 * this pressing on into a lineage fork.
 */
async function discardStrandedSuccessor(
  tx: Sql,
  auth: AuthContext,
  prepared: PreparedWorkspace,
  successorTokenId: string,
  predecessorTokenId: string,
  renewalGrantId: string,
  now: number,
): Promise<void> {
  const discarded = await tx<{ token_id: string }[]>`
    UPDATE swarm.agent_tokens
    SET revoked_at = ${new Date(now)}
    WHERE token_id = ${successorTokenId}::uuid
      AND predecessor_token_id = ${predecessorTokenId}::uuid
      AND revoked_at IS NULL
      AND first_used_at IS NULL
    RETURNING token_id
  `;
  // Re-checking `first_used_at IS NULL` in the UPDATE, not trusting the fact
  // read earlier in the transaction: between that read and here the successor
  // may have authenticated somewhere else, at which point somebody DOES hold it
  // and discarding it would take a working agent down.
  if (discarded.length !== 1) throw new RenewalFenceLost();
  await tx`
    INSERT INTO swarm.revocation_tombstones (kind, target_id, created_by)
    VALUES (
      ${STRANDED_SUCCESSOR_TOMBSTONE},
      ${successorTokenId}::uuid,
      ${auth.actor.user}::uuid
    )
    ON CONFLICT (kind, target_id) DO NOTHING
  `;
  await creditStrandedSlot(tx, renewalGrantId);
  await insertAudit(tx, {
    auth,
    commandKind: RENEW_AGENT_TOKEN_KIND,
    workspaceId: prepared.ctx.workspace_id,
    streamId: prepared.ctx.stream_id,
    outcome: "self_healed",
    reason: "stranded_successor_discarded",
    // No conditional "was the slot refunded" clause any more. The credit either
    // happened or this function threw, so a detail line that hedged about it
    // would be describing a state that cannot reach here. The token id is what
    // makes this row correlatable to the tombstone.
    detail:
      `successor ${successorTokenId} was issued but never used; discarded and replaced, grant slot credited back`,
  });
}

/**
 * The atomic half of §2.3 renewal: issue the successor and consume one grant
 * slot, or do neither. It runs inside a savepoint, so a lost race leaves no
 * partial effect — without it a failed slot CAS would still have discarded a
 * stranded successor while issuing nothing in its place.
 *
 * Two concurrent renewals of the same predecessor are serialised by the partial
 * UNIQUE index on `predecessor_token_id`: the loser fails 23505, re-reads state
 * and is refused `predecessor_superseded` rather than forking the lineage.
 */
async function fenceRenewal(
  tx: Sql,
  prepared: PreparedWorkspace,
  auth: AuthContext,
  events: readonly EventEnvelope[],
  now: number,
): Promise<boolean> {
  if (prepared.command.kind !== "renew_agent_token") return true;
  const grant = prepared.renewalFacts?.grant ?? null;
  const predecessorTokenId = prepared.predecessorTokenId;
  const payload = record(events[0]?.payload);
  // The reducer already refused, so there is nothing to fence.
  if (
    grant === null ||
    predecessorTokenId === null ||
    prepared.agentTokenHash === null ||
    prepared.lineageId === null ||
    payload === null
  ) return true;
  const successorId = prepared.command.successor_token_id;
  const expiresAt = typeof payload.expires_at === "number"
    ? new Date(payload.expires_at)
    : null;
  if (expiresAt === null) throw new Error("renewal event carries no expiry");

  // A live successor that has never been used is the stranded one this renewal
  // exists to replace: the reducer only reached `accept` because of that. It
  // must go before the insert — it holds the one-successor slot until it is
  // revoked.
  const strandedSuccessorId = prepared.renewalFacts?.successor_pending === true
    ? prepared.renewalFacts.successor_token_id
    : null;

  try {
    return await tx.savepoint(async (sp) => {
      if (strandedSuccessorId !== null) {
        await discardStrandedSuccessor(
          sp,
          auth,
          prepared,
          strandedSuccessorId,
          predecessorTokenId,
          grant.renewal_grant_id,
          now,
        );
      }
      // Not "insert a token": this statement IS the fence. Everything the
      // reducer just checked is re-checked by agent_tokens_successor_fence()
      // against the predecessor ROW, and the grant slot is spent by that same
      // trigger — deliberately NOT here, because an issued-but-uncounted
      // successor would be one lost transaction away. The partial UNIQUE index
      // on predecessor_token_id is the CAS: a concurrent second renewal of the
      // same predecessor fails 23505 rather than forking the lineage.
      await sp`
        INSERT INTO swarm.agent_tokens (
          token_id, principal_id, run_id, task_id, epoch,
          scopes, token_hash, expires_at, lineage_id,
          predecessor_token_id, renewal_grant_id
        ) VALUES (
          ${successorId}::uuid,
          ${String(payload.principal_id)}::uuid,
          ${String(payload.run_id)}::uuid,
          ${String(payload.task_id)}::uuid,
          ${Number(payload.epoch)},
          ${tx.json((payload.scopes ?? []) as postgres.JSONValue)}::jsonb,
          ${prepared.agentTokenHash},
          ${expiresAt},
          ${prepared.lineageId}::uuid,
          ${predecessorTokenId}::uuid,
          ${grant.renewal_grant_id}::uuid
        )
      `;
      /* ★ THE PREDECESSOR IS NOT SUPERSEDED HERE ANY MORE. IT MOVED; IT WAS NOT DROPPED.
         Do not restore this as an obvious omission — the omission is the fix.

         What used to be on this line: `UPDATE agent_tokens SET expires_at = now WHERE
         token_id = predecessor`, with a comment explaining it had to come AFTER the insert
         because the database fence refuses an expired predecessor, so ending it first would
         refuse the very successor it was being ended for. THAT ORDERING ARGUMENT IS STILL
         TRUE and still constrains anyone who moves supersession back to issue time. It is
         simply no longer the shape of the code, because supersession now happens at the
         successor's FIRST USE (authenticateAgent, in the same statement that stamps
         first_used_at).

         WHY IT MOVED. Superseding at issue time strands the worker permanently whenever a
         renewal COMMITS and then loses its HTTP response — a dropped connection, or a 5xx
         after commit. The successor row existed, the predecessor was already ended, a grant
         slot was spent, and the raw successor credential lived ONLY in the response body
         that never arrived. The idempotency replay deliberately stores ids and expiry and
         never the secret (renewalReplayFields), so replaying the same command_id returned a
         body with no agent_token and the client correctly refused to invent one. Net: a
         live successor nobody could reach, an agent that stops, and a human
         reauthorisation caused by a network blip — the exact failure renewal exists to
         remove. Two reviewers split on it and both were reading the code correctly:
         fail-closed is the right SAFETY behaviour and the wrong AVAILABILITY outcome, and
         here availability is the point.

         The fix is NOT to store the raw successor anywhere at rest. It stays in exactly one
         response and nowhere else. Instead a successor is PENDING until something
         authenticates with it; a pending successor is held by nobody and is therefore
         disposable, so a renewal that finds one discards it and issues a fresh one
         (discardStrandedSuccessor, above). The predecessor stays live until the handover is
         KNOWN to have completed, which is what makes the lost response recoverable.

         The cost is a deliberate, bounded overlap: between issue and first use both
         credentials are live, for at most the predecessor's remaining TTL (<= 1h). It is
         kept from extending by `predecessor_pending_first_use` in the reducer — a token
         that has never been used may not itself renew, so unused tokens cannot chain. */
      return true;
    });
  } catch (error) {
    // maintainer ruling 38: 40P01/40001 must abort the whole command transaction,
    // including recovery audit and idempotency writes outside this savepoint.
    // Renewal-vs-revocation still resolves toward refusal: after the 503 the
    // same-command_id retry re-reads state in authentication or preparation,
    // then refuses revoked tokens/grants (20260728000002_worker_token_renewal.sql:714;
    // 20260728000004_stranded_successor_accounting.sql:361). 40001 keeps its 500.
    // 23505 (lineage CAS), 55000 (named fence refusal), and RenewalFenceLost
    // still roll back only this savepoint so the caller can re-read and refuse.
    const code = dbCode(error);
    if (code === "40P01" || code === "40001") throw error;
    if (
      error instanceof RenewalFenceLost ||
      code === "23505" || code === "55000"
    ) return false;
    throw error;
  }
}

async function appendEvents(
  tx: Sql,
  events: readonly EventEnvelope[],
): Promise<void> {
  for (const event of events) {
    await tx`
      INSERT INTO swarm.events (
        workspace_id, stream_id, seq, event_id, command_id,
        type, schema_version,
        actor_user, actor_agent_principal, actor_run,
        occurred_at_server, payload
      ) VALUES (
        ${event.workspace_id}::uuid,
        ${event.stream_id}::uuid,
        ${event.seq},
        ${event.event_id}::uuid,
        ${event.command_id},
        ${event.type},
        ${event.schema_version},
        ${event.actor_user}::uuid,
        ${event.actor_agent_principal}::uuid,
        ${event.actor_run}::uuid,
        ${new Date(event.occurred_at_server)},
        ${tx.json(event.payload as postgres.JSONValue)}::jsonb
      )
    `;
  }
}

async function updateProjection(
  tx: Sql,
  route: Route,
  prior: TaskState | null,
  priorUpdatedAt: Date | null,
  events: readonly EventEnvelope[],
  now: number,
): Promise<TaskState | null> {
  let projection = prior;
  for (const event of events) {
    if (projection === null && event.type === "CommandRejected") continue;
    projection = reduceTask(projection, event);
  }
  if (projection === null) return null;

  const updatedAt = projection === prior && priorUpdatedAt !== null
    ? priorUpdatedAt
    : new Date(now);
  await tx`
    INSERT INTO swarm.tasks (
      workspace_id, stream_id, task_id, slug, lifecycle,
      version, epoch, owner, lease_expiry, submission,
      closed_disposition, updated_at
    ) VALUES (
      ${route.workspaceId}::uuid,
      ${route.streamId}::uuid,
      ${projection.task_id}::uuid,
      ${projection.slug},
      ${projection.lifecycle},
      ${projection.version},
      ${projection.epoch},
      ${projection.owner},
      ${
    projection.lease_expiry === null ? null : new Date(projection.lease_expiry)
  },
      ${
    projection.submission === null
      ? null
      : tx.json(projection.submission as postgres.JSONValue)
  }::jsonb,
      ${projection.closed_disposition},
      ${updatedAt}
    )
    ON CONFLICT (stream_id, task_id) DO UPDATE SET
      workspace_id = EXCLUDED.workspace_id,
      slug = EXCLUDED.slug,
      lifecycle = EXCLUDED.lifecycle,
      version = EXCLUDED.version,
      epoch = EXCLUDED.epoch,
      owner = EXCLUDED.owner,
      lease_expiry = EXCLUDED.lease_expiry,
      submission = EXCLUDED.submission,
      closed_disposition = EXCLUDED.closed_disposition,
      updated_at = EXCLUDED.updated_at
  `;

  for (const event of events) {
    const payload = record(event.payload);
    if (!payload) continue;
    if (
      event.type === "LeaseAcquired" ||
      event.type === "LeaseHandedOff" ||
      event.type === "LeaseTakenOver"
    ) {
      await tx`
        UPDATE swarm.leases
        SET ended_at = ${new Date(event.occurred_at_server)}
        WHERE stream_id = ${route.streamId}::uuid
          AND task_id = ${projection.task_id}::uuid
          AND ended_at IS NULL
      `;
      const owner = event.type === "LeaseHandedOff"
        ? String(payload.to_owner)
        : String(payload.owner);
      await tx`
        INSERT INTO swarm.leases (
          stream_id, task_id, epoch, owner,
          acquired_at, lease_expiry, ended_at
        ) VALUES (
          ${route.streamId}::uuid,
          ${projection.task_id}::uuid,
          ${Number(payload.epoch)},
          ${owner},
          ${new Date(event.occurred_at_server)},
          ${new Date(Number(payload.lease_expiry))},
          NULL
        )
      `;
    } else if (event.type === "LeaseRenewed") {
      await tx`
        UPDATE swarm.leases
        SET lease_expiry = ${new Date(Number(payload.lease_expiry))}
        WHERE stream_id = ${route.streamId}::uuid
          AND task_id = ${projection.task_id}::uuid
          AND epoch = ${Number(payload.epoch)}
          AND ended_at IS NULL
      `;
    } else if (event.type === "TaskClosed" || event.type === "TaskReopened") {
      await tx`
        UPDATE swarm.leases
        SET ended_at = ${new Date(event.occurred_at_server)}
        WHERE stream_id = ${route.streamId}::uuid
          AND task_id = ${projection.task_id}::uuid
          AND ended_at IS NULL
      `;
    }
  }
  return projection;
}

async function consumeInvitation(
  tx: Sql,
  prepared: PreparedWorkspace,
  auth: AuthContext,
  now: number,
): Promise<boolean> {
  if (
    prepared.command.kind !== "accept_invitation" ||
    prepared.invitationHash === null ||
    auth.actor.user === null
  ) return true;
  const rows = await tx<{ invitation_id: string }[]>`
    UPDATE swarm.invitations
    SET
      consumed_at = ${new Date(now)},
      consumed_by = ${auth.actor.user}::uuid
    WHERE token_hash = ${prepared.invitationHash}
      AND consumed_at IS NULL
      AND revoked_at IS NULL
      AND expires_at > statement_timestamp()
    RETURNING invitation_id
  `;
  return rows.length === 1;
}

async function updateWorkspaceProjection(
  tx: Sql,
  route: Route,
  prepared: PreparedWorkspace,
  events: readonly EventEnvelope[], requestDigest: string,
  plan: LocalAuthLockPlan | null,
): Promise<WorkspaceState> {
  let projection = prepared.state;
  for (const event of events) {
    projection = reduceWorkspace(projection, event) as WorkspaceState;
  }

  for (const event of events) {
    const payload = record(event.payload);
    if (!payload || event.type === "CommandRejected") continue;

    if (event.type === "WorkspaceArchived") {
      if (typeof payload.archived_at !== "number") {
        throw new Error("WorkspaceArchived payload is malformed");
      }
      const archived = await tx<{ workspace_id: string }[]>`
        UPDATE swarm.workspaces
        SET archived_at = ${new Date(payload.archived_at)}
        WHERE workspace_id = ${route.workspaceId}::uuid
          AND archived_at IS NULL
        RETURNING workspace_id
      `;
      if (archived.length !== 1) {
        throw new Error("WorkspaceArchived projection did not archive exactly one workspace");
      }
    } else if (event.type === "WorkspaceRenamed") {
      if (typeof payload.name !== "string" || typeof payload.previous_name !== "string") {
        throw new Error("WorkspaceRenamed payload is malformed");
      }
      const renamed = await tx<{ workspace_id: string }[]>`
        UPDATE swarm.workspaces
        SET name = ${payload.name}
        WHERE workspace_id = ${route.workspaceId}::uuid
          AND archived_at IS NULL
          AND name = ${payload.previous_name}
        RETURNING workspace_id
      `;
      if (renamed.length !== 1) {
        throw new Error("WorkspaceRenamed projection did not rename exactly one workspace");
      }
    } else if (event.type === "MemberInvited") {
      const invitation = projection.invitations[String(payload.invitation_id)];
      if (!invitation) throw new Error("folded invitation projection missing");
      await tx`
        INSERT INTO swarm.invitations (
          invitation_id, workspace_id, email, role, token_hash,
          expires_at, created_by, created_at,
          consumed_at, consumed_by, revoked_at
        ) VALUES (
          ${invitation.invitation_id}::uuid,
          ${route.workspaceId}::uuid,
          ${invitation.email},
          ${invitation.role},
          ${hexToBytes(invitation.token_hash)},
          ${new Date(invitation.expires_at)},
          ${invitation.created_by}::uuid,
          ${new Date(invitation.created_at)},
          NULL,
          NULL,
          NULL
        )
      `;
    } else if (event.type === "InvitationRevoked") {
      if (
        typeof payload.invitation_id !== "string" ||
        typeof payload.revoked_at !== "number"
      ) {
        throw new Error("InvitationRevoked payload is malformed");
      }
      const updated = await tx<{ invitation_id: string }[]>`
        UPDATE swarm.invitations
        SET revoked_at = ${new Date(payload.revoked_at)}
        WHERE invitation_id = ${payload.invitation_id}::uuid
          AND workspace_id = ${route.workspaceId}::uuid
          AND consumed_at IS NULL
          AND revoked_at IS NULL
        RETURNING invitation_id
      `;
      if (updated.length !== 1) {
        throw new Error("InvitationRevoked projection did not revoke exactly one invitation");
      }
    } else if (event.type === "MemberJoined") {
      const member = projection.members[String(payload.user_id)];
      if (!member) throw new Error("folded member projection missing");
      await tx`
        INSERT INTO swarm.memberships (
          workspace_id, user_id, role, invited_by, joined_at, revoked_at
        ) VALUES (
          ${route.workspaceId}::uuid,
          ${member.user_id}::uuid,
          ${member.role},
          ${member.invited_by}::uuid,
          ${new Date(member.joined_at)},
          NULL
        )
        ON CONFLICT (workspace_id, user_id) DO UPDATE SET
          role = EXCLUDED.role,
          invited_by = EXCLUDED.invited_by,
          joined_at = EXCLUDED.joined_at,
          revoked_at = NULL
      `;
    } else if (event.type === "MemberRemoved") {
      if (
        typeof payload.user_id !== "string" ||
        typeof payload.revoked_at !== "number"
      ) {
        throw new Error("MemberRemoved payload is malformed");
      }
      // A person, or (seat admin) an agent under the grant selected after the locks: then the grantor is the
      // authorizing user the definers check, and the agent is recorded beside it in tombstones and household audit.
      const delegated = prepared.ctx.seat_admin ?? null;
      if (event.actor_user===null || prepared.ctx.actor.agent_principal !== null && delegated === null) throw new Error('Human membership removal required');
      const authorizer = delegated ? delegated.grantor_user_id : event.actor_user;
      const delegatedAgent = delegated ? prepared.ctx.actor.agent_principal : null;
      await tx`SELECT swarm.remove_local_agents_for_member(${route.workspaceId}::uuid,${payload.user_id}::uuid,${authorizer}::uuid)`;
      await revokeHostedWorkspaceApproval(tx, route.workspaceId, new Date(payload.revoked_at),
        authorizer, { ownerUserId: payload.user_id }, plan ?? undefined, delegatedAgent);
      await revokeRemovedMemberHousehold(tx, route.workspaceId, payload.user_id, new Date(payload.revoked_at), authorizer, event.command_id, requestDigest, delegatedAgent); const updated = await tx<{ user_id: string }[]>`
        UPDATE swarm.memberships
        SET revoked_at = ${new Date(payload.revoked_at)}
        WHERE workspace_id = ${route.workspaceId}::uuid
          AND user_id = ${payload.user_id}::uuid
          AND revoked_at IS NULL
        RETURNING user_id
      `;
      if (updated.length !== 1) {
        throw new Error("MemberRemoved projection did not revoke exactly one membership");
      }
    } else if (event.type === "MemberRoleChanged") {
      if (
        typeof payload.user_id !== "string" ||
        (payload.from_role !== "owner" &&
          payload.from_role !== "admin" &&
          payload.from_role !== "member") ||
        (payload.to_role !== "owner" &&
          payload.to_role !== "admin" &&
          payload.to_role !== "member")
      ) {
        throw new Error("MemberRoleChanged payload is malformed");
      }
      const updated = await tx<{ user_id: string }[]>`
        UPDATE swarm.memberships
        SET role = ${payload.to_role}
        WHERE workspace_id = ${route.workspaceId}::uuid
          AND user_id = ${payload.user_id}::uuid
          AND role = ${payload.from_role}
          AND revoked_at IS NULL
        RETURNING user_id
      `;
      if (updated.length !== 1) {
        throw new Error("MemberRoleChanged projection did not change exactly one membership");
      }
    } else if (event.type === "AgentPrincipalCreated") {
      const principal = projection.principals[String(payload.principal_id)];
      if (!principal) throw new Error("folded principal projection missing");
      await tx`
        INSERT INTO swarm.agent_principals (
          principal_id, workspace_id, owner_user_id, name, model,
          transport, turn_only, created_at, revoked_at
        ) VALUES (
          ${principal.principal_id}::uuid,
          ${route.workspaceId}::uuid,
          ${principal.owner_user_id}::uuid,
          ${principal.name},
          ${principal.model},
          ${principal.transport},
          ${principal.turn_only},
          ${new Date(principal.created_at)},
          NULL
        )
      `;
    } else if (event.type === "AgentModelDeclared") {
      // Bounds were enforced by the reducer, mirroring
      // agent_principals_model_bounded — a violation here means the mirror
      // drifted, and the constraint failing the transaction is the alarm.
      if (typeof payload.principal_id !== "string") {
        throw new Error("AgentModelDeclared payload is malformed");
      }
      const declaredModel = payload.model === null || payload.model === undefined
        ? null
        : String(payload.model);
      const declaredRows = await tx<{ principal_id: string }[]>`
        UPDATE swarm.agent_principals
        SET model = ${declaredModel}
        WHERE principal_id = ${String(payload.principal_id)}::uuid
          AND EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=agent_principals.principal_id AND am.workspace_id=${route.workspaceId}::uuid AND am.revoked_at IS NULL)
          AND revoked_at IS NULL
        RETURNING principal_id
      `;
      if (declaredRows.length !== 1) {
        throw new Error(
          "AgentModelDeclared projection did not update exactly one principal",
        );
      }
    } else if (event.type === "AgentRenamed") {
      // One name per agent: its principal row and every live seat it holds, in any workspace,
      // so whoami, check and the hosted context read the new name on the agent's next turn.
      // Removed seats keep the name they had. The CHECK on hosted_mcp_seats.name and the
      // case-insensitive live-name index are the backstop for the reducer's checks.
      if (typeof payload.principal_id !== "string" || typeof payload.name !== "string") {
        throw new Error("AgentRenamed payload is malformed");
      }
      const renamedRows = await tx<{ principal_id: string }[]>`
        UPDATE swarm.agent_principals
        SET name = ${payload.name}
        WHERE principal_id = ${payload.principal_id}::uuid
          AND EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=agent_principals.principal_id AND am.workspace_id=${route.workspaceId}::uuid AND am.revoked_at IS NULL)
          AND revoked_at IS NULL
        RETURNING principal_id
      `;
      if (renamedRows.length !== 1) {
        throw new Error("AgentRenamed projection did not update exactly one principal");
      }
      await tx`
        UPDATE swarm.hosted_mcp_seats
        SET name = ${payload.name}
        WHERE principal_id = ${payload.principal_id}::uuid
          AND revoked_at IS NULL
      `;
    } else if (event.type === "FeedbackSubmitted") {
      // Bounds were enforced by the reducer, mirroring feedback_body_bounded —
      // a violation here means the mirror drifted, and the constraint failing
      // the transaction is the alarm (the AgentModelDeclared convention).
      if (
        typeof payload.feedback_id !== "string" ||
        typeof payload.category !== "string" ||
        typeof payload.body !== "string" ||
        typeof payload.reporter_kind !== "string" ||
        typeof payload.reporter_id !== "string"
      ) {
        throw new Error("FeedbackSubmitted payload is malformed");
      }
      // Pass the object through tx.json, the file's jsonb convention (see the
      // event-payload insert in appendEvents). Hand-rolling JSON.stringify here
      // double-encodes: the client JSON-encodes a bound parameter bound for a
      // ::jsonb cast, so a pre-stringified value lands as a jsonb STRING scalar
      // and `context->>'key'` reads nothing. null stays a SQL NULL, not a jsonb
      // null — the read path and the human-reporter test both expect SQL NULL.
      const feedbackContext = payload.context === null || payload.context === undefined
        ? null
        : (payload.context as postgres.JSONValue);
      await tx`
        INSERT INTO swarm.feedback (
          feedback_id, workspace_id, reporter_kind, reporter_id,
          category, body, context, created_at
        ) VALUES (
          ${String(payload.feedback_id)}::uuid,
          ${route.workspaceId}::uuid,
          ${String(payload.reporter_kind)},
          ${String(payload.reporter_id)}::uuid,
          ${String(payload.category)},
          ${String(payload.body)},
          ${feedbackContext === null ? null : tx.json(feedbackContext)}::jsonb,
          ${new Date(Number(payload.submitted_at))}
        )
      `;
    } else if (event.type === "AgentPrincipalRevoked") {
      // One canonical event, one atomic projection: principal stamp + principal
      // tombstone + every live token + distinct lineage tombstones + grant
      // revocation. Descendants fail closed on the next command and on renewal.
      if (
        typeof payload.principal_id !== "string" ||
        typeof payload.revoked_at !== "number"
      ) {
        throw new Error("AgentPrincipalRevoked payload is malformed");
      }
      const principalId = payload.principal_id;
      const revokedAt = new Date(payload.revoked_at);
      const createdBy = authUser(prepared.ctx.actor);
      const updated = await tx<{ principal_id: string; transport: "local" | "hosted_mcp" }[]>`
        UPDATE swarm.agent_principals
        SET revoked_at = ${revokedAt}
        WHERE principal_id = ${principalId}::uuid
          AND workspace_id = ${route.workspaceId}::uuid
          AND revoked_at IS NULL
        RETURNING principal_id, transport
      `;
      if (updated.length !== 1) {
        throw new Error(
          "AgentPrincipalRevoked projection did not revoke exactly one principal",
        );
      }
      await revokeHostedWorkspaceApproval(tx, route.workspaceId, revokedAt, createdBy,
        { principalId });
      await rotateWakeId(tx, principalId);
      await tx`
        INSERT INTO swarm.revocation_tombstones (kind, target_id, created_by)
        VALUES (
          'principal',
          ${principalId}::uuid,
          ${createdBy}::uuid
        )
        ON CONFLICT (kind, target_id) DO NOTHING
      `;
      // Grant revoke is paired (revoked_at, revoked_by); the cascade trigger
      // tombstones the grant and stamps any residual tokens.
      if (createdBy !== null) {
        await tx`
          UPDATE swarm.renewal_grants
          SET revoked_at = ${revokedAt},
              revoked_by = ${createdBy}::uuid
          WHERE principal_id = ${principalId}::uuid
            AND workspace_id = ${route.workspaceId}::uuid
            AND revoked_at IS NULL
        `;
      } else {
        await tx`
          UPDATE swarm.renewal_grants
          SET revoked_at = ${revokedAt},
              revoked_by = (
                SELECT owner_user_id
                FROM swarm.agent_principals
                WHERE principal_id = ${principalId}::uuid
              )
          WHERE principal_id = ${principalId}::uuid
            AND workspace_id = ${route.workspaceId}::uuid
            AND revoked_at IS NULL
        `;
      }
      // Use the row locked by the projection, not the requesting actor's transport.
      if (updated[0]!.transport==='local' && prepared.ctx.actor.agent_principal===null && createdBy!==null) await tx`
        SELECT swarm.revoke_local_residual_tokens(${route.workspaceId}::uuid,${createdBy}::uuid,'revoke_agent_principal',${principalId}::uuid)`;
    } else if (event.type === "AgentTokenRevoked") {
      if (
        typeof payload.token_id !== "string" ||
        typeof payload.revoked_at !== "number"
      ) {
        throw new Error("AgentTokenRevoked payload is malformed");
      }
      const tokenId = payload.token_id;
      const revokedAt = new Date(payload.revoked_at);
      const createdBy = authUser(prepared.ctx.actor);
      const revoked = await tx<{
        token_id: string;
        lineage_id: string;
        renewal_grant_id: string | null;
        principal_id: string;
      }[]>`
        SELECT token_id, lineage_id, renewal_grant_id, principal_id FROM swarm.agent_tokens
        WHERE token_id = ${tokenId}::uuid
          AND revoked_at IS NULL
          AND principal_id IN (
            SELECT principal_id
            FROM swarm.agent_principals
            WHERE workspace_id = ${route.workspaceId}::uuid OR swarm.local_agent_workspace_live(principal_id,${route.workspaceId}::uuid)
          )

      `;
      if (revoked.length !== 1) {
        throw new Error(
          "AgentTokenRevoked projection did not revoke exactly one token",
        );
      }
      await rotateWakeId(tx, revoked[0]!.principal_id);
      const lineageId = revoked[0]!.lineage_id;
      const renewalGrantId = revoked[0]!.renewal_grant_id;
      await tx`
        INSERT INTO swarm.revocation_tombstones (kind, target_id, created_by)
        VALUES (
          'token',
          ${tokenId}::uuid,
          ${createdBy}::uuid
        )
        ON CONFLICT (kind, target_id) DO NOTHING
      `;
      if (renewalGrantId !== null) {
        await tx`
          UPDATE swarm.renewal_grants
          SET revoked_at = ${revokedAt},
              revoked_by = ${createdBy}::uuid
          WHERE renewal_grant_id = ${renewalGrantId}::uuid
            AND revoked_at IS NULL
        `;
      }
      await tx`UPDATE swarm.agent_tokens SET revoked_at=coalesce(revoked_at,${revokedAt})
        WHERE token_id=${tokenId}::uuid`;
      if (prepared.ctx.actor.agent_principal===null && createdBy!==null) await tx`
        SELECT swarm.revoke_local_residual_tokens(${route.workspaceId}::uuid,${createdBy}::uuid,'revoke_agent_token',${tokenId}::uuid)`;
      // Distinct lineage tombstone so successors and renewals fail closed even
      // when only this one token was named.
      await tx`
        INSERT INTO swarm.revocation_tombstones (kind, target_id, created_by)
        VALUES (
          'lineage',
          ${lineageId}::uuid,
          ${createdBy}::uuid
        )
        ON CONFLICT (kind, target_id) DO NOTHING
      `;
    } else if (
      event.type === "AgentTokenMinted" &&
      prepared.wire.kind === RENEW_AGENT_TOKEN_KIND
    ) {
      // The successor ROW was already written by fenceRenewal, which had to run
      // before the decision was final so a lost race could become a named
      // refusal instead of a 500. Writing it again here would be a second
      // insert of the same token; the fold above is all that is left to do.
      const token = projection.tokens[String(payload.token_id)];
      if (!token || token.task_id === null || token.epoch === null) {
        throw new Error("folded successor projection missing narrow binding");
      }
    } else if (event.type === "AgentTokenMinted") {
      if (
        prepared.wire.kind !== "mint_agent_token" ||
        prepared.agentTokenHash === null ||
        prepared.lineageId === null ||
        authUser(prepared.ctx.actor) === null
      ) {
        throw new Error("token mint side-effect material missing");
      }
      const token = projection.tokens[String(payload.token_id)];
      if (!token || token.task_id === null || token.epoch === null) {
        throw new Error("folded token projection missing narrow binding");
      }
      const userId = authUser(prepared.ctx.actor)!;
      const devices = await tx<{ user_id: string }[]>`
        SELECT user_id
        FROM swarm.devices
        WHERE device_id = ${prepared.wire.device_id}::uuid
          AND revoked_at IS NULL
      `;
      if (devices[0]?.user_id !== userId) {
        throw new Error("authenticated device ownership changed during mint");
      }
      await tx`
        INSERT INTO swarm.agent_runs (run_id, principal_id, device_id)
        VALUES (
          ${token.run_id}::uuid,
          ${token.principal_id}::uuid,
          ${prepared.wire.device_id}::uuid
        )
        ON CONFLICT (run_id) DO NOTHING
      `;
      const runs = await tx<{
        principal_id: string;
        device_id: string;
        ended_at: Date | null;
      }[]>`
        SELECT principal_id, device_id, ended_at
        FROM swarm.agent_runs
        WHERE run_id = ${token.run_id}::uuid
      `;
      const run = runs[0];
      if (
        !run ||
        run.principal_id !== token.principal_id ||
        run.device_id !== prepared.wire.device_id ||
        run.ended_at !== null
      ) {
        throw new Error("agent run binding changed during mint");
      }

      /* ★ THE RENEWAL GRANT IS CREATED HERE, IN THE SAME TRANSACTION AS THE TOKEN, AND THAT
       * PLACEMENT IS THE WHOLE FIX.
       *
       * §2.3 says renewal is "authorized only by a bounded renewal grant created at human
       * join/spawn". A first pass implemented that as a SEPARATE create_renewal_grant
       * command the client sent before minting — and the server never implemented it. The
       * type existed only in src/cloud/command-client.ts, the client treated refusal as
       * "never worth failing the mint over", so it failed silently, every root token got
       * renewal_grant_id NULL, and the successor fence refuses exactly that. The entire
       * renewal path was built, tested, and unreachable.
       *
       * That is the SECOND time this codebase has shipped a gate on a door with no corridor
       * — create_workspace lived in the reducer with no wire kind for the same reason. The
       * structural answer is not another command to remember: a token that cannot renew is
       * useless for a session lasting days, so the grant is not optional and is therefore
       * not a separate step. Mint one, get one, atomically. There is nothing left to forget.
       *
       * created_by is the HUMAN who minted — minting is human-interactive-credential-only,
       * so this is the "authorising human" the grant column means, and it is what a later
       * human reauthorisation at the horizon is measured against. */
      const grantId = crypto.randomUUID();
      /* Measured from the token's own issued_at rather than a wall clock read here, so the
         grant and the credential it authorises start from the same instant — a horizon that
         drifts from its token by even a few milliseconds is a boundary two clocks disagree
         about, and this one decides when a human is asked to reauthorise. */
      if (prepared.command.kind !== "mint_agent_token") {
        throw new Error("token mint projection lost its mint command");
      }
      const mintCommand = prepared.command;
      const standing = mintCommand.renewal_kind === "standing";
      const horizonExpiresAt = standing
        ? null
        : new Date(
          token.issued_at + mintCommand.renewal_horizon_ms!,
        ).toISOString();
      await tx`
        INSERT INTO swarm.renewal_grants (
          renewal_grant_id, workspace_id, principal_id, run_id,
          kind, max_successors, successors_used, horizon_expires_at,
          bound_device_id, created_by
        ) VALUES (
          ${grantId}::uuid,
          ${route.workspaceId}::uuid,
          ${token.principal_id}::uuid,
          ${token.run_id}::uuid,
          ${mintCommand.renewal_kind},
          ${standing ? null : RENEWAL_MAX_SUCCESSORS_DEFAULT},
          0,
          ${horizonExpiresAt},
          ${standing ? prepared.wire.device_id : null}::uuid,
          (
            SELECT p.owner_user_id
            FROM swarm.agent_principals AS p
            WHERE p.principal_id = ${token.principal_id}::uuid
          )
        )
      `;

      await tx`
        INSERT INTO swarm.agent_tokens (
          token_id, principal_id, run_id, task_id, epoch,
          scopes, token_hash, issued_at, expires_at, lineage_id,
          renewal_grant_id
        ) VALUES (
          ${token.token_id}::uuid,
          ${token.principal_id}::uuid,
          ${token.run_id}::uuid,
          ${token.task_id}::uuid,
          ${token.epoch},
          ${tx.json(token.scopes)}::jsonb,
          ${prepared.agentTokenHash},
          ${new Date(token.issued_at)},
          ${new Date(token.expires_at)},
          ${prepared.lineageId}::uuid,
          ${grantId}::uuid
        )
      `;
      await tx`SELECT swarm.advance_seat_lifecycle_epoch(${token.principal_id}::uuid, NULL::uuid)`;
    }
  }
  return projection;
}

function authUser(actor: Actor): string | null {
  return actor.user;
}

async function applyEventSideEffects(
  tx: Sql,
  events: readonly EventEnvelope[],
): Promise<void> {
  for (const event of events) {
    const payload = record(event.payload);
    if (!payload) continue;
    if (
      (event.type === "TaskClosed" || event.type === "LeaseTakenOver") &&
      typeof payload.grant_id === "string"
    ) {
      await tx`
        INSERT INTO swarm.grant_consumptions (
          grant_id, consumed_at, command_id, event_id
        ) VALUES (
          ${payload.grant_id}::uuid,
          ${new Date(event.occurred_at_server)},
          ${event.command_id},
          ${event.event_id}::uuid
        )
      `;
    }
    if (event.type === "TaskReopened" && typeof payload.task_id === "string") {
      await tx`
        UPDATE swarm.grants
        SET revoked_at = ${new Date(event.occurred_at_server)}
        WHERE stream_id = ${event.stream_id}::uuid
          AND task_id = ${payload.task_id}::uuid
          AND revoked_at IS NULL
      `;
    }
  }
}

async function registerLoginDevice(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
  ignoredIdentity: string | null,
): Promise<HttpResult> {
  const command = record(body.command);
  const valid = auth.credentialKind === "user" &&
    auth.actor.user !== null &&
    auth.identityVerified &&
    body.workspace_id === undefined &&
    body.stream === undefined &&
    typeof body.client_version === "string" &&
    command !== null &&
    exactKeys(command, ["kind", "device_id", "label"]) &&
    command.kind === REGISTER_DEVICE_KIND &&
    typeof command.device_id === "string" &&
    UUID_RE.test(command.device_id) &&
    boundedText(command.label, 80);
  if (!valid) {
    await insertAudit(tx, {
      auth,
      commandKind: REGISTER_DEVICE_KIND,
      outcome: auth.credentialKind === "user" ? "validation" : "authz",
      reason: auth.credentialKind === "user" ? "invalid_request" : "forbidden",
      detail: ignoredIdentity,
    });
    return auth.credentialKind === "user"
      ? { status: 400, body: { error: "invalid_request" } }
      : { status: 403, body: { error: "forbidden" } };
  }

  const configRows = await tx<{ value: unknown }[]>`
    SELECT value FROM swarm.config WHERE key = 'min_client_version' LIMIT 1
  `;
  const minClientVersion = configRows[0]?.value;
  if (
    typeof minClientVersion !== "string" ||
    compareSemver(body.client_version as string, minClientVersion) === null
  ) {
    await insertAudit(tx, {
      auth,
      commandKind: REGISTER_DEVICE_KIND,
      outcome: "validation",
      reason: "invalid client_version",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "invalid_request" } };
  }
  if (compareSemver(body.client_version as string, minClientVersion)! < 0) {
    await insertAudit(tx, {
      auth,
      commandKind: REGISTER_DEVICE_KIND,
      outcome: "validation",
      reason: "client_unsupported",
      detail: ignoredIdentity,
    });
    return {
      status: 426,
      body: { error: "upgrade_required", min_client_version: minClientVersion },
    };
  }

  const deviceId = command!.device_id as string;
  const label = command!.label as string;
  await tx`
    INSERT INTO swarm.devices (device_id, user_id, label, last_seen_at)
    VALUES (
      ${deviceId}::uuid,
      ${auth.actor.user}::uuid,
      ${label},
      statement_timestamp()
    )
    ON CONFLICT (device_id) DO NOTHING
  `;
  const devices = await tx<{ user_id: string; revoked_at: Date | null }[]>`
    SELECT user_id, revoked_at
    FROM swarm.devices
    WHERE device_id = ${deviceId}::uuid
    FOR UPDATE
  `;
  const device = devices[0];
  if (
    !device ||
    device.user_id !== auth.actor.user ||
    device.revoked_at !== null
  ) {
    await insertAudit(tx, {
      auth,
      commandKind: REGISTER_DEVICE_KIND,
      outcome: "authz",
      reason: "forbidden",
      detail: ignoredIdentity,
    });
    return { status: 403, body: { error: "forbidden" } };
  }
  await tx`
    UPDATE swarm.devices
    SET label = ${label}, last_seen_at = statement_timestamp()
    WHERE device_id = ${deviceId}::uuid
      AND user_id = ${auth.actor.user}::uuid
      AND revoked_at IS NULL
  `;
  await insertAudit(tx, {
    auth,
    commandKind: REGISTER_DEVICE_KIND,
    outcome: "accepted",
    reason: null,
    detail: ignoredIdentity,
  });
  return {
    status: 200,
    body: {
      status: "accepted",
      ok: true,
      event_ids: [],
      device_id: deviceId,
      min_client_version: minClientVersion,
    },
  };
}

/**
 * Creates a workspace for a caller who belongs to nothing yet — the one command
 * that cannot resolve a route, because the tenant it addresses does not exist.
 * That is why it short-circuits ahead of resolveRoute, exactly as
 * registerLoginDevice does, rather than threading through the routed path whose
 * idempotency key is itself (workspace_id, stream_id).
 *
 * It deliberately appends NO WorkspaceCreated event. seedDogfood has never
 * written one, so every workspace in production today starts at head_seq 0 with
 * an empty stream; emitting one here would give self-serve tenants a different
 * shape from every tenant that already exists.
 */
async function createSelfServeWorkspace(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
  ignoredIdentity: string | null,
): Promise<HttpResult> {
  const forbid = async (reason: string): Promise<HttpResult> => {
    await insertAudit(tx, {
      auth,
      commandKind: CREATE_WORKSPACE_KIND,
      outcome: "authz",
      reason,
      detail: ignoredIdentity,
    });
    return { status: 403, body: { error: "forbidden" } };
  };

  // Order matters: the feature gate answers first, so that while self-serve is
  // dark the response cannot be used to probe whether an identity is verified.
  if (!selfServeEnabled) return await forbid("self_serve_disabled");
  if (auth.credentialKind !== "user" || auth.actor.user === null) {
    return await forbid("credential_kind_forbidden");
  }

  /* ★ PAST THIS POINT THE REFUSAL IS ACTIONABLE, AND HIDING IT COSTS THE USER WITHOUT
   * BUYING ANY SECRECY.
   *
   * These two used to answer with the same opaque `forbidden` as everything above. That was
   * over-applying the uniform-response rule. Uniformity exists to stop a STRANGER learning
   * about someone ELSE — whether an account exists, whether a workspace is real. Neither
   * applies here: the feature gate has already passed, the caller holds a human interactive
   * credential, and the only fact being disclosed is the state of THEIR OWN account, which
   * they are authenticated as and could read from their profile anyway.
   *
   * What the silence actually produced was a dead end. Someone signs in with GitHub, presses
   * the one button on the page, and gets "not allowed" with no way to tell whether the
   * product is closed, their account is wrong, or they did something. The fix — confirm your
   * email — is thirty seconds away and we were not telling them it existed.
   *
   * The audit reasons are unchanged, so nothing is lost for investigation; only the caller's
   * copy improves. Ordering still matters: both remain BELOW the feature gate, so while
   * self-serve is dark the response stays uniform and reveals nothing at all. */
  if (!auth.identityVerified) {
    await insertAudit(tx, {
      auth,
      commandKind: CREATE_WORKSPACE_KIND,
      outcome: "authz",
      reason: "identity_not_verified",
      detail: ignoredIdentity,
    });
    return { status: 403, body: { error: "email_not_verified" } };
  }
  // A speed bump, not a security control (see DISPOSABLE_EMAIL_DOMAINS). It
  // sits behind the verification gate so it can never be the only thing
  // standing between a stranger and a tenant.
  if (disposableEmailDomain(auth.email)) {
    await insertAudit(tx, {
      auth,
      commandKind: CREATE_WORKSPACE_KIND,
      outcome: "authz",
      reason: "disposable_email_domain",
      detail: ignoredIdentity,
    });
    return { status: 403, body: { error: "email_domain_not_accepted" } };
  }

  const command = record(body.command);
  const valid = body.workspace_id === undefined &&
    body.stream === undefined &&
    typeof body.client_version === "string" &&
    command !== null &&
    (exactKeys(command, ["kind", "workspace_id", "name"]) ||
      exactKeys(command, ["kind", "workspace_id", "name", "org_id"]) &&
      typeof command.org_id === "string" && UUID_RE.test(command.org_id)) &&
    command.kind === CREATE_WORKSPACE_KIND &&
    typeof command.workspace_id === "string" &&
    UUID_RE.test(command.workspace_id) &&
    boundedText(command.name, 80);
  if (!valid) {
    await insertAudit(tx, {
      auth,
      commandKind: CREATE_WORKSPACE_KIND,
      outcome: "validation",
      reason: "invalid_request",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "invalid_request" } };
  }

  const configRows = await tx<{ value: unknown }[]>`
    SELECT value FROM swarm.config WHERE key = 'min_client_version' LIMIT 1
  `;
  const minClientVersion = configRows[0]?.value;
  if (
    typeof minClientVersion !== "string" ||
    compareSemver(body.client_version as string, minClientVersion) === null
  ) {
    await insertAudit(tx, {
      auth,
      commandKind: CREATE_WORKSPACE_KIND,
      outcome: "validation",
      reason: "invalid client_version",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "invalid_request" } };
  }
  if (compareSemver(body.client_version as string, minClientVersion)! < 0) {
    await insertAudit(tx, {
      auth,
      commandKind: CREATE_WORKSPACE_KIND,
      outcome: "validation",
      reason: "client_unsupported",
      detail: ignoredIdentity,
    });
    return {
      status: 426,
      body: { error: "upgrade_required", min_client_version: minClientVersion },
    };
  }

  await tx`SELECT user_id FROM swarm.users WHERE user_id=${auth.actor.user}::uuid FOR UPDATE`; const workspaceId = command!.workspace_id as string;
  const name = command!.name as string;
  const orgId = typeof command!.org_id === "string" ? command!.org_id.toLowerCase() : null;
  // Match the move writer's workspace-before-org lock order on a creation retry.
  await tx`SELECT workspace_id FROM swarm.workspaces WHERE workspace_id=${workspaceId}::uuid FOR UPDATE`;
  if (orgId !== null) {
    const [allowed] = await tx<{ok:boolean}[]>`SELECT swarm.org_allows_workspace_create(${orgId}::uuid,${auth.actor.user}::uuid) AS ok`;
    if (!allowed?.ok) return await forbid("org_membership_required");
  }

  // §8's degraded mode. Refused here — with its own audit reason, never a
  // per-identity one — because the caller has done nothing wrong and their own
  // budget is untouched: the service is paused, and the log must say so.
  const breaker = await enforceSpendBreaker(tx, auth, ignoredIdentity);
  if (breaker !== null) return breaker;

  // Counted inside the transaction and against created_by, so two concurrent
  // requests cannot both read limit-1. Archived workspaces free their slot.
  const countRows = await tx<{ live: string }[]>`
    SELECT count(*)::text AS live
    FROM swarm.workspaces
    WHERE created_by = ${auth.actor.user}::uuid
      AND archived_at IS NULL
  `;
  if (Number(countRows[0]?.live ?? "0") >= FREE_TIER_WORKSPACE_LIMIT) {
    await insertAudit(tx, {
      auth,
      commandKind: CREATE_WORKSPACE_KIND,
      outcome: "authz",
      reason: "workspace_limit_reached",
      detail: ignoredIdentity,
    });
    return {
      status: 403,
      body: {
        error: "workspace_limit_reached",
        limit: FREE_TIER_WORKSPACE_LIMIT,
      },
    };
  }

  // The live cap above counts tenants that exist now; this counts creations,
  // so archive-and-recreate churn is bounded too. Counted from the workspaces
  // rows themselves rather than swarm.rate_buckets — see enforceFreeTierBudget
  // for why a daily window cannot live in that table.
  const madeRows = await tx<{ made: string; resets_at: Date | null }[]>`
    SELECT
      count(*)::text AS made,
      min(created_at) + interval '24 hours' AS resets_at
    FROM swarm.workspaces
    WHERE created_by = ${auth.actor.user}::uuid
      AND created_at > statement_timestamp() - interval '24 hours'
  `;
  if (Number(madeRows[0]?.made ?? "0") >= SELF_SERVE_CREATE_DAILY_LIMIT) {
    const resetsAt = (madeRows[0]?.resets_at ?? new Date()).toISOString();
    const detail =
      `identity limit ${SELF_SERVE_CREATE_DAILY_LIMIT} workspaces/day; resets at ${resetsAt}`;
    await insertAudit(tx, {
      auth,
      commandKind: CREATE_WORKSPACE_KIND,
      outcome: "rate_limit",
      reason: "workspace_create_rate_limited",
      detail,
    });
    await tx`
      INSERT INTO swarm.security_alerts (kind, subject, detail)
      VALUES (
        'workspace_create_rate_limit',
        'identity',
        ${tx.json({
          user_id: auth.actor.user,
          limit: SELF_SERVE_CREATE_DAILY_LIMIT,
          resets_at: resetsAt,
        })}::jsonb
      )
    `;
    return {
      status: 429,
      body: {
        error: "rate_limited",
        message: `Workspace creation refused: ${detail}.`,
        limit: SELF_SERVE_CREATE_DAILY_LIMIT,
        resets_at: resetsAt,
      },
    };
  }

  const inserted = await tx<{ workspace_id: string }[]>`
    INSERT INTO swarm.workspaces (workspace_id, name, created_by, org_id)
    VALUES (${workspaceId}::uuid, ${name}, ${auth.actor.user}::uuid, ${orgId}::uuid)
    ON CONFLICT (workspace_id) DO NOTHING
    RETURNING workspace_id
  `;
  // A client-proposed id that is already taken must not silently hand the
  // caller someone else's tenant — the same guard seedDogfood applies.
  const owned = await tx<{ created_by: string; org_id: string }[]>`
    SELECT created_by, org_id
    FROM swarm.workspaces
    WHERE workspace_id = ${workspaceId}::uuid
  `;
  if (owned[0]?.created_by !== auth.actor.user) {
    return await forbid("workspace_id_taken");
  }
  if (orgId !== null && owned[0]?.org_id !== orgId) {
    return { status: 409, body: { error: "workspace_org_conflict" } };
  }
  // A re-sent create for a workspace that already exists is a retry, and only a retry: it
  // answers as before for a creator who is still a live owner of a live workspace, and never
  // restores a membership that was removed or demoted after creation, or reopens an archived one.
  if (inserted.length === 0) {
    const [current] = await tx<{ live_owner: boolean; archived: boolean }[]>`
      SELECT
        EXISTS (
          SELECT 1 FROM swarm.memberships
          WHERE workspace_id = ${workspaceId}::uuid AND user_id = ${auth.actor.user}::uuid
            AND role = 'owner' AND revoked_at IS NULL
        ) AS live_owner,
        archived_at IS NOT NULL AS archived
      FROM swarm.workspaces
      WHERE workspace_id = ${workspaceId}::uuid
    `;
    if (!current?.live_owner) return await forbid("workspace_rerun_not_live_owner");
    if (current.archived) return await forbid("workspace_rerun_archived");
  }
  await tx`
    INSERT INTO swarm.memberships (workspace_id, user_id, role, revoked_at)
    VALUES (${workspaceId}::uuid, ${auth.actor.user}::uuid, 'owner', NULL)
    ON CONFLICT (workspace_id, user_id) DO UPDATE SET
      role = 'owner',
      revoked_at = NULL
  `;
  await tx`
    INSERT INTO swarm.streams (stream_id, workspace_id, kind, repo_mapping_id)
    VALUES (${crypto.randomUUID()}::uuid, ${workspaceId}::uuid, 'workspace', NULL)
    ON CONFLICT DO NOTHING
  `;
  const streams = await tx<{ stream_id: string }[]>`
    SELECT stream_id
    FROM swarm.streams
    WHERE workspace_id = ${workspaceId}::uuid
      AND kind = 'workspace'
    LIMIT 1
  `;
  const streamId = streams[0]?.stream_id;
  if (!streamId) throw new Error("workspace stream creation failed");

  // Charged after the tenant exists, so the count is of substrate actually
  // created rather than of attempts.
  await chargeSpend(tx, "workspace_create");

  await insertAudit(tx, {
    auth,
    commandKind: CREATE_WORKSPACE_KIND,
    workspaceId,
    streamId,
    outcome: "accepted",
    reason: null,
    detail: ignoredIdentity,
  });
  return {
    status: 200,
    body: {
      status: "accepted",
      ok: true,
      event_ids: [],
      workspace_id: workspaceId,
      org_id: owned[0].org_id,
      stream_id: streamId,
      min_client_version: minClientVersion,
    },
  };
}

/** Human-only metadata move. Workspace/content/connection IDs never change. */
async function changeAgentWorkspace(tx:Sql,body:RequestBody,auth:AuthContext,detail:string|null):Promise<HttpResult> {
  const command=record(body.command),kind=String(command?.kind),add=kind==='add_agent_to_workspace';
  const refuse=async(status:number,error:string):Promise<HttpResult>=>{
    await insertAudit(tx,{auth,commandKind:kind,outcome:status===400?'validation':'authz',reason:error,detail});
    return {status,body:{error}};
  };
  if(auth.credentialKind!=='user' || auth.actor.user===null) return await refuse(403,'forbidden');
  if(!command || !exactKeys(command,['kind','principal_id']) || typeof command.principal_id!=='string' || !UUID_RE.test(command.principal_id)
    || typeof body.workspace_id!=='string' || !UUID_RE.test(body.workspace_id)
    || record(body.stream)?.kind!=='workspace' || !exactKeys(record(body.stream)!,['kind'])) return await refuse(400,'invalid_request');
  if(typeof body.client_version!=='string') return await refuse(400,'invalid_request');
  const [configuration]=await tx<{value:unknown}[]>`SELECT value FROM swarm.config WHERE key='min_client_version'`;
  const minimum=configuration?.value;
  const version=typeof minimum==='string'?compareSemver(body.client_version,minimum):null;
  if(version===null) return await refuse(400,'invalid_request');
  if(version<0) return {status:426,body:{error:'upgrade_required',min_client_version:minimum}};
  const workspace=body.workspace_id,principal=command.principal_id;
  const [allowed]=await tx<{ok:boolean}[]>`SELECT swarm.local_agent_membership_allowed(${workspace}::uuid,${principal}::uuid,${auth.actor.user}::uuid,${add}) AS ok`;
  if(!allowed?.ok) return await refuse(403,'forbidden');
  const [stream]=await tx<{stream_id:string;head_seq:number}[]>`SELECT stream_id,head_seq FROM swarm.streams
    WHERE workspace_id=${workspace}::uuid AND kind='workspace' FOR UPDATE`;
  if(!stream) return await refuse(403,'forbidden');
  const hash=await hostedRequestHash('user',auth.actor.user,body);
  const [prior]=await tx<{request_hash:string;workspace_id:string;stream_id:string;response:unknown}[]>`SELECT request_hash,workspace_id,stream_id,response
    FROM swarm.idempotency_keys WHERE principal_kind='user' AND principal_id=${auth.actor.user} AND command_id=${body.command_id}`;
  if(prior) {
    if(prior.request_hash!==hash || prior.workspace_id!==workspace || prior.stream_id!==stream.stream_id) return {status:409,body:{error:'command_id_conflict'}};
    const [current]=await tx<{live:boolean}[]>`SELECT revoked_at IS NULL AS live FROM swarm.agent_workspace_memberships WHERE principal_id=${principal}::uuid AND workspace_id=${workspace}::uuid`;
    if ((current?.live ?? false)!==add) return await refuse(403,'forbidden');
    await insertAudit(tx,{auth,commandKind:kind,workspaceId:workspace,streamId:stream.stream_id,outcome:'replayed',hash,detail});
    return replayResult(storedResponse(prior.response),kind);
  }
  const [changed]=await tx<{ok:boolean}[]>`SELECT swarm.change_local_agent_membership(${workspace}::uuid,${principal}::uuid,${auth.actor.user}::uuid,${add}) AS ok`;
  if(!changed?.ok) return await refuse(403,'forbidden');
  const eventId=crypto.randomUUID(),occurredAt=Date.now();
  const [agent]=await tx<{owner_user_id:string;name:string;model:string|null;created_at:Date;transport:string;turn_only:boolean}[]>`SELECT owner_user_id,name,model,created_at,transport,turn_only FROM swarm.agent_principals WHERE principal_id=${principal}::uuid`;
  if(!agent) return await refuse(403,'forbidden');
  await appendEvents(tx,[{workspace_id:workspace,stream_id:stream.stream_id,seq:Number(stream.head_seq)+1,event_id:eventId,command_id:body.command_id as string,
    type:add?'AgentAddedToWorkspace':'AgentRemovedFromWorkspace',schema_version:1,actor_user:auth.actor.user,actor_agent_principal:null,actor_run:null,
    occurred_at_server:occurredAt,payload:add?{principal_id:principal,owner_user_id:agent.owner_user_id,name:agent.name,model:agent.model,created_at:new Date(agent.created_at).getTime(),transport:agent.transport,turn_only:agent.turn_only}:{principal_id:principal,revoked_at:occurredAt}}]);
  await tx`UPDATE swarm.streams SET head_seq=head_seq+1 WHERE stream_id=${stream.stream_id}::uuid`;
  const response={ok:true,event_ids:[eventId],principal_id:principal,workspace_id:workspace}; await beforeStep(13);
  await tx`INSERT INTO swarm.idempotency_keys(principal_kind,principal_id,command_id,workspace_id,stream_id,request_hash,response)
    VALUES('user',${auth.actor.user},${body.command_id},${workspace}::uuid,${stream.stream_id}::uuid,${hash},${tx.json(response)})`;
  await insertAudit(tx,{auth,commandKind:kind,workspaceId:workspace,streamId:stream.stream_id,outcome:'accepted',hash,detail});
  return {status:200,body:{status:'accepted',...response}};
}

/**
 * Seat admin (2b): an agent sets the workspace lead, or adds or removes an agent, under the one grant
 * authorizeSeatAdminAction selected after the plan's locks. The grantor (the grant's owner, who owns this agent) is
 * the authorizing user passed to the existing definers; the agent is the event and audit actor; the grantor's
 * history records the grant. Targets: never the acting agent, never an agent holding admin access, only an agent
 * the grantor owns, and only one the plan locked (FOR UPDATE, the same point #353's grant and end serialize on).
 */
async function seatAdminAgentCommand(tx:Sql,body:RequestBody,auth:AuthContext,authorized:SeatAdminAuthorized,plan:LocalAuthLockPlan,detail:string|null):Promise<HttpResult> {
  const command=record(body.command),kind=String(command?.kind),add=kind==='add_agent_to_workspace';
  const workspace=typeof body.workspace_id==='string' ? body.workspace_id : '';
  const actor=auth.actor.agent_principal!;
  const commandId=String(body.command_id);
  const audited=(extra:string|null)=>seatAdminAuditDetail(authorized,extra);
  // Agent refusals commit only after the business savepoint rolls back (LocalAuditedRefused): the audit row and the
  // grantor's history are written then, never alongside a half-done action.
  const refuse=async(status:number,error:string,target:string|null,digest:string|null):Promise<HttpResult>=>{
    const message=(SEAT_ADMIN_REFUSAL_COPY as Record<string,string>)[error];
    throw new LocalAuditedRefused({status,body:{error,...(message?{message}:{})}},
      {auth,commandKind:kind,workspaceId:workspace||undefined,outcome:status===400?'validation':'authz',reason:error,detail:audited(detail)},
      digest ? (outer:Sql)=>recordSeatAdminAction(outer,{authorized,agent_principal_id:actor,agent_run_id:auth.actor.run,command_id:commandId,
        kind,workspace_id:workspace,target_kind:kind==='set_workspace_lead'?'workspace_lead':'agent',target_id:target,outcome:'refused',
        reason_code:error,request_digest:digest}) : null);
  };
  const lead=kind==='set_workspace_lead';
  if(!command || !exactKeys(command,['kind','principal_id'])
    || (lead ? command.principal_id!==null && (typeof command.principal_id!=='string' || !UUID_RE.test(command.principal_id))
      : typeof command.principal_id!=='string' || !UUID_RE.test(command.principal_id))
    || !UUID_RE.test(workspace) || record(body.stream)?.kind!=='workspace' || !exactKeys(record(body.stream)!,['kind'])
    || typeof body.client_version!=='string') return await refuse(400,'invalid_request',null,null);
  const [configuration]=await tx<{value:unknown}[]>`SELECT value FROM swarm.config WHERE key='min_client_version'`;
  const minimum=configuration?.value;
  const version=typeof minimum==='string'?compareSemver(body.client_version,minimum):null;
  if(version===null) return await refuse(400,'invalid_request',null,null);
  if(version<0) return {status:426,body:{error:'upgrade_required',min_client_version:minimum}};
  const principal=command.principal_id as string|null;
  const hash=requestHash(auth.actor,command as never);
  if(principal!==null) {
    // Only a target the plan locked: anything else would need a lock out of the canonical order.
    if(!plan.snapshot.bindings.some(b=>b.principal_id===principal)) return await refuse(403,'forbidden',principal,hash);
    const [target]=await tx<{principal_id:string;owner_user_id:string;admin:boolean}[]>`SELECT p.principal_id,p.owner_user_id,
        EXISTS(SELECT 1 FROM swarm.seat_admin_grants g WHERE g.principal_id=p.principal_id AND g.state='active'
          AND (g.expires_at IS NULL OR g.expires_at>clock_timestamp())) AS admin
      FROM swarm.agent_principals p WHERE p.principal_id=${principal}::uuid AND p.revoked_at IS NULL`;
    const protectedTarget=seatAdminPrincipalTargetRefusal({acting_principal_id:actor,grantor_user_id:authorized.grantor_user_id,
      target:target?{principal_id:target.principal_id,owner_user_id:target.owner_user_id,holds_active_seat_admin_grant:target.admin}:null});
    if(protectedTarget) return await refuse(403,protectedTarget,principal,hash);
  }
  const [stream]=await tx<{stream_id:string;head_seq:number}[]>`SELECT stream_id,head_seq FROM swarm.streams
    WHERE workspace_id=${workspace}::uuid AND kind='workspace' FOR UPDATE`;
  if(!stream) return await refuse(403,'forbidden',principal,hash);
  const principalKind=auth.credentialKind, principalKey=canonicalPrincipal(auth.actor);
  const [prior]=await tx<{request_hash:string;workspace_id:string;stream_id:string;response:unknown}[]>`SELECT request_hash,workspace_id,stream_id,response
    FROM swarm.idempotency_keys WHERE principal_kind=${principalKind} AND principal_id=${principalKey} AND command_id=${commandId}`;
  if(prior) {
    // The grant, coverage and target were all re-decided above, so a replay after an end or a downgrade never gets here.
    if(prior.request_hash!==hash || prior.workspace_id!==workspace || prior.stream_id!==stream.stream_id) return {status:409,body:{error:'command_id_conflict'}};
    if(!lead) {
      const [current]=await tx<{live:boolean}[]>`SELECT revoked_at IS NULL AS live FROM swarm.agent_workspace_memberships WHERE principal_id=${principal}::uuid AND workspace_id=${workspace}::uuid`;
      if ((current?.live ?? false)!==add) return await refuse(403,'forbidden',principal,hash);
    }
    await insertAudit(tx,{auth,commandKind:kind,workspaceId:workspace,streamId:stream.stream_id,outcome:'replayed',hash,detail:audited(detail)});
    return replayResult(storedResponse(prior.response),kind);
  }
  const grantor=authorized.grantor_user_id;
  let response:Record<string,unknown>;
  if(lead) {
    const [changed]=await tx<{ok:boolean}[]>`SELECT swarm.set_workspace_lead(${workspace}::uuid,${principal}::uuid,${grantor}::uuid) AS ok`;
    if(!changed?.ok) return await refuse(403,'forbidden',principal,hash);
    response={ok:true,workspace_id:workspace,lead_agent_principal_id:principal};
  } else {
    const [allowed]=await tx<{ok:boolean}[]>`SELECT swarm.local_agent_membership_allowed(${workspace}::uuid,${principal}::uuid,${grantor}::uuid,${add}) AS ok`;
    if(!allowed?.ok) return await refuse(403,'forbidden',principal,hash);
    const [changed]=await tx<{ok:boolean}[]>`SELECT swarm.change_local_agent_membership(${workspace}::uuid,${principal}::uuid,${grantor}::uuid,${add}) AS ok`;
    if(!changed?.ok) return await refuse(403,'forbidden',principal,hash);
    const [agent]=await tx<{owner_user_id:string;name:string;model:string|null;created_at:Date;transport:string;turn_only:boolean}[]>`SELECT owner_user_id,name,model,created_at,transport,turn_only FROM swarm.agent_principals WHERE principal_id=${principal}::uuid`;
    if(!agent) return await refuse(403,'forbidden',principal,hash);
    const eventId=crypto.randomUUID(),occurredAt=Date.now();
    await appendEvents(tx,[{workspace_id:workspace,stream_id:stream.stream_id,seq:Number(stream.head_seq)+1,event_id:eventId,command_id:commandId,
      type:add?'AgentAddedToWorkspace':'AgentRemovedFromWorkspace',schema_version:1,
      actor_user:auth.actor.user,actor_agent_principal:actor,actor_run:auth.actor.run,occurred_at_server:occurredAt,
      payload:add?{principal_id:principal,owner_user_id:agent.owner_user_id,name:agent.name,model:agent.model,created_at:new Date(agent.created_at).getTime(),transport:agent.transport,turn_only:agent.turn_only}:{principal_id:principal,revoked_at:occurredAt}}]);
    await tx`UPDATE swarm.streams SET head_seq=head_seq+1 WHERE stream_id=${stream.stream_id}::uuid`;
    response={ok:true,event_ids:[eventId],principal_id:principal,workspace_id:workspace};
  }
  await tx`INSERT INTO swarm.idempotency_keys(principal_kind,principal_id,command_id,workspace_id,stream_id,request_hash,response)
    VALUES(${principalKind},${principalKey},${commandId},${workspace}::uuid,${stream.stream_id}::uuid,${hash},${tx.json(response as never)})`;
  await insertAudit(tx,{auth,commandKind:kind,workspaceId:workspace,streamId:stream.stream_id,outcome:'accepted',hash,detail:audited(detail)});
  await recordSeatAdminAction(tx,{authorized,agent_principal_id:actor,agent_run_id:auth.actor.run,command_id:commandId,kind,workspace_id:workspace,
    target_kind:lead?'workspace_lead':'agent',target_id:principal,outcome:'accepted',reason_code:null,request_digest:hash});
  return {status:200,body:{status:'accepted',...response}};
}

/** A created seat's current credential, its run and family, read to classify a replay. */
interface CreatedSeatToken {
  token_id: string; principal_id: string; run_id: string; task_id: string | null; lineage_id: string; renewal_grant_id: string;
  first_used_at: Date | null; token_revoked_at: Date | null; token_expires_at: Date; principal_revoked_at: Date | null;
  run_ended_at: Date | null; device_revoked_at: Date | null; grant_revoked_at: Date | null; grant_suspended: boolean;
  grant_connection_expired_at: Date | null; grant_connection_expires_at: Date | null;
}

/**
 * Seat admin: an agent creates a new local agent seat that its grantor owns, in a workspace its grant covers, and gets
 * that seat's first agent token once, in this fresh response. The writes are registerAgentSeat's (device, principal,
 * run, standing device-bound renewal grant, token); the agent is the event and audit actor, and the grantor's history
 * names the grant. The new seat holds no admin grant and no Lists & docs access, and stays when the grant ends.
 *
 * Delivery (security review Q2): the operation belongs to the calling principal (its idempotency namespace) and to the calling
 * credential's run and lineage (both in the request hash), so another agent, or another connection of this one, can
 * never read or replace it. A replay re-decides coverage against the grant that authorized the creation, with both
 * capabilities. Only token hashes are stored: the raw token is in this response alone, never in idempotency_keys,
 * events, audit_log, admin_events or a log line.
 *
 * Ceilings (security review Q4): distinct seats ever created under this grant, from the grantor's accepted create_agent_seat
 * history, read under the admin account row the plan holds FOR UPDATE from this count through the accepted append.
 * The workspace's principal ceiling is checked independently. A refusal or a credential replacement creates nothing.
 */
async function seatAdminCreateAgentSeat(tx:Sql,body:RequestBody,auth:AuthContext,authorized:SeatAdminAuthorized,detail:string|null):Promise<HttpResult> {
  const kind='create_agent_seat', command=record(body.command);
  const workspace=typeof body.workspace_id==='string' ? body.workspace_id : '';
  const actor=auth.actor.agent_principal!, caller=auth.agent!;
  const commandId=String(body.command_id), grantor=authorized.grantor_user_id;
  // Refusals commit only after the business savepoint rolls back (LocalAuditedRefused): the audit row and the grantor's
  // history, never a half-made seat.
  const refuse=(status:number,error:string,value:SeatAdminAuthorized,digest:string|null,target:string|null=null,
    extra:Record<string,unknown>={}):never=>{
    const message=(SEAT_ADMIN_REFUSAL_COPY as Record<string,string>)[error];
    const outcome=status===400?'validation':status===409?'domain':error.endsWith('limit_reached')?'quota':'authz';
    throw new LocalAuditedRefused({status,body:{error,...(message?{message}:{}),...extra}},
      {auth,commandKind:kind,workspaceId:workspace||undefined,outcome,reason:error,detail:seatAdminAuditDetail(value,detail)},
      digest ? (outer:Sql)=>recordSeatAdminAction(outer,{authorized:value,agent_principal_id:actor,agent_run_id:auth.actor.run,
        command_id:commandId,kind,workspace_id:workspace,target_kind:'agent',target_id:target,outcome:'refused',reason_code:error,
        request_digest:digest}) : null);
  };
  if(!command || !exactKeys(command,['kind','name']) || !boundedText(command.name,H0_REGISTRATION_NAME_MAX)
    || !UUID_RE.test(workspace) || record(body.stream)?.kind!=='workspace' || !exactKeys(record(body.stream)!,['kind'])
    || typeof body.client_version!=='string') return refuse(400,'invalid_request',authorized,null);
  const [configuration]=await tx<{value:unknown}[]>`SELECT value FROM swarm.config WHERE key='min_client_version'`;
  const minimum=configuration?.value;
  const version=typeof minimum==='string'?compareSemver(body.client_version,minimum):null;
  if(version===null) return refuse(400,'invalid_request',authorized,null);
  if(version<0) return {status:426,body:{error:'upgrade_required',min_client_version:minimum}};
  const name=command.name as string;
  // The calling credential's run and lineage are part of the request: the same command id from another connection of
  // this agent is a conflict, never a replay.
  const hash=requestHash(auth.actor,{kind,name,initiator_run_id:caller.run_id,initiator_lineage_id:caller.lineage_id} as never);
  const [stream]=await tx<{stream_id:string;head_seq:number}[]>`SELECT stream_id,head_seq FROM swarm.streams
    WHERE workspace_id=${workspace}::uuid AND kind='workspace' FOR UPDATE`;
  if(!stream) return refuse(403,'forbidden',authorized,hash);
  const principalKind=auth.credentialKind, principalKey=canonicalPrincipal(auth.actor);
  const [prior]=await tx<{request_hash:string;workspace_id:string;stream_id:string;response:unknown}[]>`SELECT request_hash,workspace_id,stream_id,response
    FROM swarm.idempotency_keys WHERE principal_kind=${principalKind} AND principal_id=${principalKey} AND command_id=${commandId}`;
  const clock=async()=>{
    const [row]=await tx<{now_ms:string|number}[]>`SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS now_ms`;
    return Number(row!.now_ms);
  };
  const event=(seq:number,type:string,now:number,payload:Record<string,unknown>):EventEnvelope=>({workspace_id:workspace,
    stream_id:stream.stream_id,seq,event_id:crypto.randomUUID(),command_id:commandId,type,schema_version:SCHEMA_VERSION,
    actor_user:auth.actor.user,actor_agent_principal:actor,actor_run:auth.actor.run,occurred_at_server:now,payload} as EventEnvelope);

  if(prior) {
    if(prior.request_hash!==hash || prior.workspace_id!==workspace || prior.stream_id!==stream.stream_id) return {status:409,body:{error:'command_id_conflict'}};
    // The grant that authorized the creation, from the grantor's history; coverage is re-decided against it alone.
    const [origin]=await tx<{grant_id:string;principal_id:string}[]>`SELECT e.event->'payload'->>'seat_admin_grant_id' AS grant_id,
        e.event->'payload'->>'target_id' AS principal_id
      FROM swarm.admin_events e WHERE e.owner_user_id=${grantor}::uuid AND e.command_id=${commandId}
        AND e.event->>'type'='AdminActionRecorded' AND e.event->'payload'->>'action'=${kind}
        AND e.event->'payload'->>'outcome'='accepted' AND e.event->'payload'->>'acting_agent_principal_id'=${actor}`;
    if(!origin) throw new Error('created seat has no accepted history row');
    const original=await authorizeSeatAdminAction(tx,{principal_id:actor,grantor_user_id:grantor,kind:seatAdminCapability(kind),
      workspace_id:workspace,capabilities:seatAdminRequiredCapabilities(kind),only_grant_id:origin.grant_id});
    if(!original.ok) return refuse(403,original.reason,authorized,hash,origin.principal_id);
    const value=original.value;
    const stored=record(prior.response) ?? {};
    const [seat]=await tx<CreatedSeatToken[]>`SELECT t.token_id,t.principal_id,t.run_id,t.task_id,t.lineage_id,t.renewal_grant_id,
        t.first_used_at,t.revoked_at AS token_revoked_at,t.expires_at AS token_expires_at,p.revoked_at AS principal_revoked_at,
        r.ended_at AS run_ended_at,d.revoked_at AS device_revoked_at,g.revoked_at AS grant_revoked_at,g.suspension_active AS grant_suspended,
        g.connection_expired_at AS grant_connection_expired_at,g.connection_expires_at AS grant_connection_expires_at
      FROM swarm.agent_tokens t JOIN swarm.agent_principals p ON p.principal_id=t.principal_id
      JOIN swarm.agent_runs r ON r.run_id=t.run_id AND r.principal_id=t.principal_id
      JOIN swarm.devices d ON d.device_id=r.device_id
      JOIN swarm.renewal_grants g ON g.renewal_grant_id=t.renewal_grant_id AND g.principal_id=t.principal_id AND g.run_id=t.run_id
      WHERE t.token_id=${typeof stored.token_id==='string'?stored.token_id:null}::uuid AND t.principal_id=${origin.principal_id}::uuid
        AND p.owner_user_id=${grantor}::uuid AND p.workspace_id=${workspace}::uuid`;
    if(!seat) throw new Error('created seat credential is missing');
    const now=await clock();
    // The first token is never returned twice. Once used, it was delivered; anything ended can't be replaced.
    if(seat.first_used_at!==null) return refuse(409,REGISTRATION_TOKEN_ALREADY_USED.code,value,hash,seat.principal_id,
      {message:'This seat already used its first credential.'});
    // A deliberate stop ends recovery; an unused first credential that only expired does not (the response that carried it
    // was lost, and the seat, its family and the original grant are still live), so it is replaced like an unexpired one.
    if(seat.token_revoked_at!==null || seat.principal_revoked_at!==null || seat.run_ended_at!==null
      || seat.device_revoked_at!==null || seat.grant_revoked_at!==null || seat.grant_suspended || seat.grant_connection_expired_at!==null
      || (seat.grant_connection_expires_at!==null && seat.grant_connection_expires_at.getTime()<=now)) {
      return refuse(409,REGISTRATION_SEAT_REVOKED.code,value,hash,seat.principal_id,{message:'This seat was stopped.'});
    }
    // Atomic fence, as replaceUnusedRegistrationToken: the old token is revoked only while still unused and live.
    const revoked=await tx<{token_id:string}[]>`UPDATE swarm.agent_tokens SET revoked_at=${new Date(now)}
      WHERE token_id=${seat.token_id}::uuid AND principal_id=${seat.principal_id}::uuid AND run_id=${seat.run_id}::uuid
        AND first_used_at IS NULL AND revoked_at IS NULL
        AND EXISTS(SELECT 1 FROM swarm.agent_principals p WHERE p.principal_id=${seat.principal_id}::uuid AND p.revoked_at IS NULL)
        AND EXISTS(SELECT 1 FROM swarm.agent_runs r WHERE r.run_id=${seat.run_id}::uuid AND r.principal_id=${seat.principal_id}::uuid
          AND r.ended_at IS NULL)
        AND EXISTS(SELECT 1 FROM swarm.renewal_grants g WHERE g.renewal_grant_id=${seat.renewal_grant_id}::uuid
          AND g.principal_id=${seat.principal_id}::uuid AND g.run_id=${seat.run_id}::uuid AND g.revoked_at IS NULL
          AND NOT g.suspension_active AND g.connection_expired_at IS NULL
          AND (g.connection_expires_at IS NULL OR g.connection_expires_at>clock_timestamp()))
      RETURNING token_id`;
    if(revoked.length!==1) return refuse(409,REGISTRATION_TOKEN_ALREADY_USED.code,value,hash,seat.principal_id,
      {message:'This seat already used its first credential.'});
    await tx`INSERT INTO swarm.revocation_tombstones (kind,target_id,created_by)
      VALUES (${STRANDED_REGISTRATION_TOKEN_TOMBSTONE},${seat.token_id}::uuid,${grantor}::uuid) ON CONFLICT (kind,target_id) DO NOTHING`;
    const tokenId=crypto.randomUUID(), secret=opaqueToken("swm_agt_");
    if(!AGENT_TOKEN_RE.test(secret)) throw new Error("replacement seat token does not match its wire shape");
    const expiresAt=new Date(now+H0_SEAT_TOKEN_TTL_MS);
    await tx`INSERT INTO swarm.agent_tokens (token_id,principal_id,run_id,task_id,epoch,scopes,token_hash,issued_at,expires_at,lineage_id,renewal_grant_id)
      VALUES (${tokenId}::uuid,${seat.principal_id}::uuid,${seat.run_id}::uuid,${seat.task_id}::uuid,0,${tx.json([...P0_AGENT_SCOPES])}::jsonb,
        ${await sha256(secret)},${new Date(now)},${expiresAt},${seat.lineage_id}::uuid,${seat.renewal_grant_id}::uuid)`;
    const head=Number(stream.head_seq);
    const events=[
      event(head+1,'AgentTokenRevoked',now,{token_id:seat.token_id,revoked_at:now}),
      event(head+2,'AgentTokenMinted',now,{token_id:tokenId,principal_id:seat.principal_id,run_id:seat.run_id,task_id:seat.task_id,epoch:0,
        scopes:[...P0_AGENT_SCOPES],issued_at:now,expires_at:expiresAt.getTime()}),
    ];
    await appendEvents(tx,events);
    await tx`UPDATE swarm.streams SET head_seq=${head+events.length} WHERE stream_id=${stream.stream_id}::uuid`;
    const response={...stored,ok:true,event_ids:events.map(e=>e.event_id),token_id:tokenId,expires_at:expiresAt.toISOString()};
    const updated=await tx`UPDATE swarm.idempotency_keys SET response=${tx.json(response as never)}
      WHERE principal_kind=${principalKind} AND principal_id=${principalKey} AND command_id=${commandId} AND request_hash=${hash}
      RETURNING command_id`;
    if(updated.length!==1) throw new Error('created seat replay lost its ledger row');
    await insertAudit(tx,{auth,commandKind:kind,workspaceId:workspace,streamId:stream.stream_id,outcome:'recovered',
      reason:'unused_seat_token_replaced',hash,
      detail:seatAdminAuditDetail(value,[detail,`principal_id=${seat.principal_id}; old_token_id=${seat.token_id}; token_id=${tokenId}`].filter(Boolean).join('; '))});
    // Recorded under its own action, so it never counts as a created seat.
    await recordSeatAdminAction(tx,{authorized:value,agent_principal_id:actor,agent_run_id:auth.actor.run,command_id:commandId,
      kind:'replace_created_seat_token',workspace_id:workspace,target_kind:'agent',target_id:seat.principal_id,outcome:'accepted',
      reason_code:null,request_digest:hash});
    const freshOnly={agent_token:secret};
    return {status:200,body:{status:'accepted',...response,...freshOnly}};
  }

  // Per-grant ceilings. The plan holds the grantor's admin account row FOR UPDATE; re-taking it here names the lock this
  // count relies on, held through the accepted history append below.
  await tx`SELECT owner_user_id FROM swarm.admin_accounts WHERE owner_user_id=${grantor}::uuid FOR UPDATE`;
  const createdUnder=async(grantId:string)=>{
    const [created]=await tx<{live:number;total:number}[]>`SELECT count(*)::int AS total,
        count(*) FILTER (WHERE p.revoked_at IS NULL)::int AS live
      FROM (SELECT DISTINCT e.event->'payload'->>'target_id' AS target FROM swarm.admin_events e
        WHERE e.owner_user_id=${grantor}::uuid AND e.event->>'type'='AdminActionRecorded'
          AND e.event->'payload'->>'action'=${kind} AND e.event->'payload'->>'outcome'='accepted'
          AND e.event->'payload'->>'seat_admin_grant_id'=${grantId}
          AND e.event->'payload'->>'target_id' IS NOT NULL) c
      LEFT JOIN swarm.agent_principals p ON p.principal_id::text=c.target`;
    return {live:created?.live ?? 0,total:created?.total ?? 0};
  };
  // The ceiling is per grant: a full grant passes the seat to the next grant that covers it, in coverage order, and
  // the seat is refused only when every covering grant is full. The refusal names each full grant and its counts.
  const full:{grant_id:string;live:number;total:number}[]=[];
  const first=authorized;
  for(;;) {
    const created=await createdUnder(authorized.grant.grant_id);
    if(!seatAdminSeatCeilingRefusal(created)) break;
    full.push({grant_id:authorized.grant.grant_id,...created});
    const next=await authorizeSeatAdminAction(tx,{principal_id:actor,grantor_user_id:grantor,kind:seatAdminCapability(kind),
      workspace_id:workspace,capabilities:seatAdminRequiredCapabilities(kind),exclude_grant_ids:full.map(g=>g.grant_id)});
    if(!next.ok) {
      const named=full.map(g=>`${g.grant_id} has ${g.live} of ${SEAT_ADMIN_SEATS_PER_GRANT.live} live and ${g.total} of `
        +`${SEAT_ADMIN_SEATS_PER_GRANT.total} in all`).join('; ');
      return refuse(403,'seat_admin_seat_limit_reached',first,hash,null,{limit:{...SEAT_ADMIN_SEATS_PER_GRANT},grants:full,
        message:`${SEAT_ADMIN_REFUSAL_COPY.seat_admin_seat_limit_reached} Every grant that covers this workspace is full: ${named}.`});
    }
    authorized=next.value;
  }
  // Then the workspace's own ceiling and name, in the order create_agent_principal uses: ceiling, name lock, hosted
  // reservation, exact name.
  const live=await lockAndCountLivePrincipals(tx,workspace);
  if(live>=FREE_TIER_PRINCIPAL_LIMIT) return refuse(403,'principal_limit_reached',authorized,hash,null,{limit:FREE_TIER_PRINCIPAL_LIMIT,
    message:`This workspace has reached its ${FREE_TIER_PRINCIPAL_LIMIT}-principal limit.`});
  await lockPrincipalName(tx,{workspaceId:workspace},{name});
  if(await hostedNameReserved(tx,workspace,name)) return refuse(409,PRINCIPAL_NAME_TAKEN.code,authorized,hash,null,{message:PRINCIPAL_NAME_TAKEN.message});
  const taken=await tx`SELECT principal_id FROM swarm.agent_principals WHERE workspace_id=${workspace}::uuid AND lower(name)=lower(${name}) LIMIT 1`;
  if(taken.length) return refuse(409,PRINCIPAL_NAME_TAKEN.code,authorized,hash,null,{message:PRINCIPAL_NAME_TAKEN.message});

  const now=await clock();
  const principalId=crypto.randomUUID(), deviceId=crypto.randomUUID(), runId=crypto.randomUUID(), renewalGrantId=crypto.randomUUID();
  const tokenId=crypto.randomUUID(), lineageId=crypto.randomUUID(), taskId=crypto.randomUUID();
  const secret=opaqueToken("swm_agt_");
  if(!AGENT_TOKEN_RE.test(secret)) throw new Error("seat token does not match its wire shape");
  const expiresAt=new Date(now+H0_SEAT_TOKEN_TTL_MS);
  await tx`INSERT INTO swarm.devices (device_id,user_id,label) VALUES (${deviceId}::uuid,${grantor}::uuid,'Admin agent seat')`;
  await tx`INSERT INTO swarm.agent_principals (principal_id,workspace_id,owner_user_id,name,model,created_at)
    VALUES (${principalId}::uuid,${workspace}::uuid,${grantor}::uuid,${name},NULL,${new Date(now)})`;
  await tx`INSERT INTO swarm.agent_runs (run_id,principal_id,device_id) VALUES (${runId}::uuid,${principalId}::uuid,${deviceId}::uuid)`;
  await tx`INSERT INTO swarm.renewal_grants (renewal_grant_id,workspace_id,principal_id,run_id,kind,max_successors,successors_used,
      horizon_expires_at,bound_device_id,created_by)
    VALUES (${renewalGrantId}::uuid,${workspace}::uuid,${principalId}::uuid,${runId}::uuid,'standing',NULL,0,NULL,${deviceId}::uuid,${grantor}::uuid)`;
  await tx`INSERT INTO swarm.agent_tokens (token_id,principal_id,run_id,task_id,epoch,scopes,token_hash,issued_at,expires_at,lineage_id,renewal_grant_id)
    VALUES (${tokenId}::uuid,${principalId}::uuid,${runId}::uuid,${taskId}::uuid,0,${tx.json([...P0_AGENT_SCOPES])}::jsonb,
      ${await sha256(secret)},${new Date(now)},${expiresAt},${lineageId}::uuid,${renewalGrantId}::uuid)`;
  const head=Number(stream.head_seq);
  const events=[
    event(head+1,'AgentPrincipalCreated',now,{principal_id:principalId,owner_user_id:grantor,name,model:null,transport:'local',
      turn_only:false,created_at:now}),
    event(head+2,'AgentTokenMinted',now,{token_id:tokenId,principal_id:principalId,run_id:runId,task_id:taskId,epoch:0,
      scopes:[...P0_AGENT_SCOPES],issued_at:now,expires_at:expiresAt.getTime()}),
  ];
  await appendEvents(tx,events);
  await tx`UPDATE swarm.streams SET head_seq=${head+events.length} WHERE stream_id=${stream.stream_id}::uuid`;
  // Everything but the token is kept for a replay.
  const response={ok:true,event_ids:events.map(e=>e.event_id),principal_id:principalId,run_id:runId,token_id:tokenId,
    workspace_id:workspace,expires_at:expiresAt.toISOString()};
  await tx`INSERT INTO swarm.idempotency_keys(principal_kind,principal_id,command_id,workspace_id,stream_id,request_hash,response)
    VALUES(${principalKind},${principalKey},${commandId},${workspace}::uuid,${stream.stream_id}::uuid,${hash},${tx.json(response as never)})`;
  await insertAudit(tx,{auth,commandKind:kind,workspaceId:workspace,streamId:stream.stream_id,outcome:'accepted',hash,
    detail:seatAdminAuditDetail(authorized,[detail,`principal_id=${principalId}; run_id=${runId}; token_id=${tokenId}`].filter(Boolean).join('; '))});
  await recordSeatAdminAction(tx,{authorized,agent_principal_id:actor,agent_run_id:auth.actor.run,command_id:commandId,kind,workspace_id:workspace,
    target_kind:'agent',target_id:principalId,outcome:'accepted',reason_code:null,request_digest:hash});
  const freshOnly={agent_token:secret};
  return {status:200,body:{status:'accepted',...response,...freshOnly}};
}

/**
 * Workspace Lead: owners and admins name the live local agent that an untagged top-level person
 * post wakes, or clear it with null. Eligibility lives in swarm.set_workspace_lead; triggers clear
 * the lead when it leaves. No event: the lead is a setting, recorded in the audit log.
 */
async function setWorkspaceLead(tx:Sql,body:RequestBody,auth:AuthContext,detail:string|null):Promise<HttpResult> {
  const kind='set_workspace_lead', command=record(body.command);
  const refuse=async(status:number,error:string):Promise<HttpResult>=>{
    await insertAudit(tx,{auth,commandKind:kind,outcome:status===400?'validation':'authz',reason:error,detail});
    return {status,body:{error}};
  };
  if(auth.credentialKind!=='user' || auth.actor.user===null) return await refuse(403,'forbidden');
  if(!command || !exactKeys(command,['kind','principal_id'])
    || (command.principal_id!==null && (typeof command.principal_id!=='string' || !UUID_RE.test(command.principal_id)))
    || typeof body.workspace_id!=='string' || !UUID_RE.test(body.workspace_id)
    || record(body.stream)?.kind!=='workspace' || !exactKeys(record(body.stream)!,['kind'])
    || typeof body.client_version!=='string') return await refuse(400,'invalid_request');
  const [configuration]=await tx<{value:unknown}[]>`SELECT value FROM swarm.config WHERE key='min_client_version'`;
  const minimum=configuration?.value;
  const version=typeof minimum==='string'?compareSemver(body.client_version,minimum):null;
  if(version===null) return await refuse(400,'invalid_request');
  if(version<0) return {status:426,body:{error:'upgrade_required',min_client_version:minimum}};
  const workspace=body.workspace_id, principal=command.principal_id as string|null;
  const [stream]=await tx<{stream_id:string}[]>`SELECT stream_id FROM swarm.streams
    WHERE workspace_id=${workspace}::uuid AND kind='workspace' FOR UPDATE`;
  if(!stream) return await refuse(403,'forbidden');
  // The pure-core hash over the command, as every ledgered workspace command uses.
  const hash=requestHash(auth.actor,command as never);
  const [prior]=await tx<{request_hash:string;workspace_id:string;stream_id:string;response:unknown}[]>`SELECT request_hash,workspace_id,stream_id,response
    FROM swarm.idempotency_keys WHERE principal_kind='user' AND principal_id=${auth.actor.user} AND command_id=${body.command_id}`;
  if(prior) {
    if(prior.request_hash!==hash || prior.workspace_id!==workspace || prior.stream_id!==stream.stream_id) return {status:409,body:{error:'command_id_conflict'}};
    await insertAudit(tx,{auth,commandKind:kind,workspaceId:workspace,streamId:stream.stream_id,outcome:'replayed',hash,detail});
    return replayResult(storedResponse(prior.response),kind);
  }
  const [changed]=await tx<{ok:boolean}[]>`SELECT swarm.set_workspace_lead(${workspace}::uuid,${principal}::uuid,${auth.actor.user}::uuid) AS ok`;
  if(!changed?.ok) return await refuse(403,'forbidden');
  const response={ok:true,workspace_id:workspace,lead_agent_principal_id:principal};
  await tx`INSERT INTO swarm.idempotency_keys(principal_kind,principal_id,command_id,workspace_id,stream_id,request_hash,response)
    VALUES('user',${auth.actor.user},${body.command_id},${workspace}::uuid,${stream.stream_id}::uuid,${hash},${tx.json(response)})`;
  await insertAudit(tx,{auth,commandKind:kind,workspaceId:workspace,streamId:stream.stream_id,outcome:'accepted',hash,detail});
  return {status:200,body:{status:'accepted',...response}};
}

async function moveWorkspaceToOrg(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
  detail: string | null,
): Promise<HttpResult> {
  const kind = "move_workspace_to_org";
  const refuse = async (status: number, error: string): Promise<HttpResult> => {
    await insertAudit(tx, {
      auth,
      commandKind: kind,
      outcome: status === 400 ? "validation" : "authz",
      reason: error,
      detail,
    });
    return { status, body: { error } };
  };
  if (auth.credentialKind !== "user" || !auth.actor.user) {
    return await refuse(403, "forbidden");
  }
  const command = record(body.command);
  if (
    !command || !exactKeys(command, ["kind", "org_id"]) ||
    typeof command.org_id !== "string" || !UUID_RE.test(command.org_id) ||
    typeof body.workspace_id !== "string" || !UUID_RE.test(body.workspace_id) ||
    body.stream !== undefined &&
      (record(body.stream)?.kind !== "workspace" ||
        !exactKeys(record(body.stream)!, ["kind"])) ||
    typeof body.client_version !== "string"
  ) return await refuse(400, "invalid_request");
  const [config] = await tx<
    { value: unknown }[]
  >`SELECT value FROM swarm.config WHERE key='min_client_version'`;
  const comparison = typeof config?.value === "string"
    ? compareSemver(body.client_version, config.value)
    : null;
  if (comparison === null) return await refuse(400, "invalid_request");
  if (comparison < 0) {
    return {
      status: 426,
      body: { error: "upgrade_required", min_client_version: config?.value },
    };
  }
  const workspaceId = body.workspace_id.toLowerCase(),
    destination = command.org_id.toLowerCase();
  const [workspace] = await tx<
    { org_id: string }[]
  >`SELECT org_id FROM swarm.workspaces
    WHERE workspace_id=${workspaceId}::uuid AND archived_at IS NULL FOR UPDATE`;
  const [stream] = await tx<
    { stream_id: string }[]
  >`SELECT stream_id FROM swarm.streams
    WHERE workspace_id=${workspaceId}::uuid AND kind='workspace' LIMIT 1`;
  if (!workspace || !stream) return await refuse(403, "forbidden");
  const hash = await hostedRequestHash("user", auth.actor.user, body);
  const [prior] = await tx<
    {
      workspace_id: string;
      stream_id: string;
      request_hash: string;
      response: unknown;
    }[]
  >`
    SELECT workspace_id,stream_id,request_hash,response FROM swarm.idempotency_keys
    WHERE principal_kind='user' AND principal_id=${auth.actor.user} AND command_id=${body.command_id}`;
  if (prior) {
    if (
      prior.request_hash !== hash || prior.workspace_id !== workspaceId ||
      prior.stream_id !== stream.stream_id
    ) {
      return { status: 409, body: { error: "command_id_conflict" } };
    }
    const saved = storedResponse(prior.response);
    const source = typeof saved.from_org_id === "string"
      ? saved.from_org_id
      : workspace.org_id;
    const [allowed] = await tx<
      { receipt: unknown }[]
    >`SELECT swarm.move_workspace_to_org(
      ${workspaceId}::uuid,${destination}::uuid,${auth.actor.user}::uuid,${source}::uuid) AS receipt`;
    if (!allowed?.receipt) return await refuse(403, "forbidden");
    await insertAudit(tx, {
      auth,
      commandKind: kind,
      workspaceId,
      streamId: stream.stream_id,
      outcome: "replayed",
      hash,
      detail,
    });
    return replayResult(saved, kind);
  }
  const [moved] = await tx<
    { receipt: Record<string, unknown> | null }[]
  >`SELECT swarm.move_workspace_to_org(
    ${workspaceId}::uuid,${destination}::uuid,${auth.actor.user}::uuid) AS receipt`;
  if (!moved?.receipt) return await refuse(403, "forbidden");
  const response = { ok: true, event_ids: [], ...moved.receipt };
  await tx`INSERT INTO swarm.idempotency_keys(principal_kind,principal_id,command_id,workspace_id,stream_id,request_hash,response)
    VALUES('user',${auth.actor.user},${body.command_id},${workspaceId}::uuid,${stream.stream_id}::uuid,${hash},${
    tx.json(response as postgres.JSONValue)
  })`;
  await insertAudit(tx, {
    auth,
    commandKind: kind,
    workspaceId,
    streamId: stream.stream_id,
    outcome: "accepted",
    hash,
    detail: JSON.stringify(moved.receipt),
  });
  return { status: 200, body: { status: "accepted", ...response } };
}

/**
 * Organization display-name rename (seat admin 2d), addressed through a workspace of that organization. Name only,
 * through swarm.rename_organization. The authorizing person is the signed-in organization owner, or, for a seat admin
 * agent, the grantor of the organization grant authorizeSeatAdminAction selected after the locks (the organization
 * row is already locked FOR UPDATE then). The agent stays the audit actor; the grantor's history records the grant.
 */
async function renameOrganization(tx:Sql,body:RequestBody,auth:AuthContext,detail:string|null,seatAdmin:SeatAdminAuthorized|null):Promise<HttpResult> {
  const kind='rename_organization', command=record(body.command), commandId=String(body.command_id);
  const workspace=typeof body.workspace_id==='string' && UUID_RE.test(body.workspace_id) ? body.workspace_id.toLowerCase() : null;
  const agent=seatAdmin ? auth.actor.agent_principal : null;
  const authorizer=seatAdmin ? seatAdmin.grantor_user_id : auth.credentialKind==='user' ? auth.actor.user : null;
  const auditDetail=(extra:string|null)=>seatAdmin ? seatAdminAuditDetail(seatAdmin,extra) : extra;
  const history=(outcome:'accepted'|'refused',reason:string|null,org:string|null,digest:string)=>(outer:Sql)=>recordSeatAdminAction(outer,{
    authorized:seatAdmin!,agent_principal_id:agent!,agent_run_id:auth.actor.run,command_id:commandId,kind,workspace_id:workspace!,
    target_kind:'organization',target_id:org,outcome,reason_code:reason,request_digest:digest});
  const refuse=async(status:number,error:string,org:string|null,digest:string|null):Promise<HttpResult>=>{
    const audit:Audit={auth,commandKind:kind,workspaceId:workspace??undefined,outcome:status===400?'validation':'authz',reason:error,detail:auditDetail(detail)};
    // An agent's refusal commits only after the business savepoint rolls back, with the grantor's history.
    if(agent) throw new LocalAuditedRefused({status,body:{error}},audit,digest&&workspace?history('refused',error,org,digest):null);
    await insertAudit(tx,audit);
    return {status,body:{error}};
  };
  if(!authorizer || (auth.credentialKind!=='user' && !seatAdmin)) return await refuse(403,'forbidden',null,null);
  if(!command || !exactKeys(command,['kind','display_name']) || !validWorkspaceName(command.display_name) || !workspace
    || body.stream!==undefined && (record(body.stream)?.kind!=='workspace' || !exactKeys(record(body.stream)!,['kind']))
    || typeof body.client_version!=='string') return await refuse(400,'invalid_request',null,null);
  const [config]=await tx<{value:unknown}[]>`SELECT value FROM swarm.config WHERE key='min_client_version'`;
  const comparison=typeof config?.value==='string' ? compareSemver(body.client_version,config.value) : null;
  if(comparison===null) return await refuse(400,'invalid_request',null,null);
  if(comparison<0) return {status:426,body:{error:'upgrade_required',min_client_version:config?.value}};
  const [target]=await tx<{org_id:string;stream_id:string}[]>`SELECT w.org_id,s.stream_id FROM swarm.workspaces w
    JOIN swarm.streams s ON s.workspace_id=w.workspace_id AND s.kind='workspace'
    WHERE w.workspace_id=${workspace}::uuid AND w.archived_at IS NULL LIMIT 1`;
  if(!target) return await refuse(403,'forbidden',null,null);
  const hash=agent ? requestHash(auth.actor,command as never) : await hostedRequestHash('user',authorizer,body);
  const principalKind=auth.credentialKind, principalKey=canonicalPrincipal(auth.actor);
  const [prior]=await tx<{request_hash:string;workspace_id:string;stream_id:string;response:unknown}[]>`SELECT request_hash,workspace_id,stream_id,response
    FROM swarm.idempotency_keys WHERE principal_kind=${principalKind} AND principal_id=${principalKey} AND command_id=${commandId}`;
  if(prior) {
    if(prior.request_hash!==hash || prior.workspace_id!==workspace || prior.stream_id!==target.stream_id) return {status:409,body:{error:'command_id_conflict'}};
    // Authority now, not at the first call: a seat admin replay was re-decided by the hook; a person must still own it.
    // The command role reads organizations only through this narrow helper.
    const [owner]=await tx<{r:{owner:boolean;archived:boolean}|null}[]>`SELECT swarm.seat_admin_org_owner(${target.org_id}::uuid,${authorizer}::uuid) AS r`;
    if(owner?.r?.owner!==true || owner.r.archived===true) return await refuse(403,'forbidden',target.org_id,hash);
    await insertAudit(tx,{auth,commandKind:kind,workspaceId:workspace,streamId:target.stream_id,outcome:'replayed',hash,detail:auditDetail(detail)});
    return replayResult(storedResponse(prior.response),kind);
  }
  const [renamed]=await tx<{receipt:Record<string,unknown>|null}[]>`SELECT swarm.rename_organization(${target.org_id}::uuid,${authorizer}::uuid,${command.display_name as string}) AS receipt`;
  if(!renamed?.receipt) return await refuse(403,'forbidden',target.org_id,hash);
  const response={ok:true,event_ids:[],...renamed.receipt};
  await tx`INSERT INTO swarm.idempotency_keys(principal_kind,principal_id,command_id,workspace_id,stream_id,request_hash,response)
    VALUES(${principalKind},${principalKey},${commandId},${workspace}::uuid,${target.stream_id}::uuid,${hash},${tx.json(response as postgres.JSONValue)})`;
  await insertAudit(tx,{auth,commandKind:kind,workspaceId:workspace,streamId:target.stream_id,outcome:'accepted',hash,
    detail:auditDetail(JSON.stringify(renamed.receipt))});
  if(seatAdmin) await history('accepted',null,target.org_id,hash)(tx);
  return {status:200,body:{status:'accepted',...response}};
}

interface SignalRateLimit {
  bucket: "credential" | "workspace" | "ask_sender" | "ask_pair";
  limit: number;
  resetsAt: string;
  description: string;
}

/**
 * The one fixed-window counter in this function: an atomic upsert into
 * swarm.rate_buckets on the selected hour, minute, or ten-minute boundary,
 * clamped so a flood cannot grow the integer without bound. Shared by signal
 * limits and the §8 spend proxies; callers choose only the window boundary.
 */
async function incrementRateBucket(
  tx: Sql,
  bucketKey: string,
  limit: number,
  window: "hour" | "minute" | "10_minutes" = "hour",
): Promise<{ count: number; resetsAt: string }> {
  const windowStart = window === "minute"
    ? tx`date_trunc('minute', statement_timestamp())`
    : window === "10_minutes"
    ? tx`date_trunc('hour', statement_timestamp())
        + floor(date_part('minute', statement_timestamp()) / 10) * interval '10 minutes'`
    : tx`date_trunc('hour', statement_timestamp())`;
  const windowMinutes = window === "minute" ? 1 : window === "10_minutes" ? 10 : 60;
  const rows = await tx<{ count: number; resets_at: Date }[]>`
    INSERT INTO swarm.rate_buckets (bucket_key, window_start, count)
    VALUES (
      ${bucketKey},
      ${windowStart},
      1
    )
    ON CONFLICT (bucket_key, window_start) DO UPDATE
    SET count = LEAST(swarm.rate_buckets.count + 1, ${limit + 1})
    RETURNING count,
      window_start + ${windowMinutes} * interval '1 minute' AS resets_at
  `;
  const row = rows[0];
  if (!row) throw new Error("signal rate bucket did not return a row");
  return {
    count: Number(row.count),
    resetsAt: row.resets_at.toISOString(),
  };
}

/** True when this recipient still has an unacked delivery row. Idle polls do not. */
async function hasUnackedDeliveries(
  tx: Sql,
  workspaceId: string,
  principalId: string,
): Promise<boolean> {
  const rows = await tx<{ present: boolean }[]>`
    SELECT EXISTS (
      SELECT 1
      FROM swarm.signal_deliveries
      WHERE workspace_id = ${workspaceId}::uuid
        AND recipient_agent_principal_id = ${principalId}::uuid
        AND acked_at IS NULL
    ) AS present
  `;
  return rows[0]?.present === true;
}

async function checkDeliveryRateLimit(
  tx: Sql,
  auth: AuthContext,
  workspaceId: string,
  principalId: string,
  operation: "claim" | "ack",
): Promise<{ allowed: true } | { allowed: false; result: HttpResult }> {
  const limit = operation === "claim"
    ? DELIVERY_CLAIM_RATE_LIMIT_PER_MINUTE
    : DELIVERY_ACK_RATE_LIMIT_PER_MINUTE;
  const bucketKey = `delivery:${operation}:principal:${workspaceId}:${principalId}`;

  const rows = await tx<{ count: number; resets_at: Date; retry_after_seconds: number }[]>`
    INSERT INTO swarm.rate_buckets (bucket_key, window_start, count)
    VALUES (
      ${bucketKey},
      date_trunc('minute', statement_timestamp()),
      1
    )
    ON CONFLICT (bucket_key, window_start) DO UPDATE
    SET count = LEAST(swarm.rate_buckets.count + 1, ${limit + 2})
    RETURNING
      count,
      window_start + interval '1 minute' AS resets_at,
      GREATEST(
        1,
        LEAST(
          60,
          CEIL(EXTRACT(EPOCH FROM (window_start + interval '1 minute' - statement_timestamp())))
        )
      )::int AS retry_after_seconds
  `;
  const row = rows[0];
  if (!row) throw new Error("delivery rate bucket did not return a row");
  const count = Number(row.count);
  const resetsAtIso = row.resets_at.toISOString();
  const retryAfterSec = Number(row.retry_after_seconds);
  if (count > limit) {
    if (count === limit + 1) {
      const auditReason = operation === "claim"
        ? "delivery_claim_rate_limited"
        : "delivery_ack_rate_limited";
      await insertAudit(tx, {
        auth,
        commandKind: operation === "claim" ? CLAIM_AGENT_INBOX_KIND : ACK_AGENT_DELIVERY_KIND,
        workspaceId,
        outcome: "rate_limit",
        reason: auditReason,
      });

      const alertKind = operation === "claim"
        ? "delivery_claim_rate_limit"
        : "delivery_ack_rate_limit";
      await tx`
        INSERT INTO swarm.security_alerts (kind, subject, detail)
        VALUES (
          ${alertKind},
          'agent',
          ${tx.json({
            workspace_id: workspaceId,
            recipient_principal_id: principalId,
            operation,
            limit,
            resets_at: resetsAtIso,
          })}::jsonb
        )
      `;
    }

    return {
      allowed: false,
      result: {
        status: 429,
        headers: {
          "retry-after": String(retryAfterSec),
        },
        body: {
          error: "rate_limited",
          limit,
          resets_at: resetsAtIso,
          message: "Rate limit exceeded. Please retry after the reset window.",
        },
      },
    };
  }

  return { allowed: true };
}

async function enforceSignalRate(
  tx: Sql,
  auth: AuthContext,
  workspaceId: string,
  command: SignalCommand,
  target: SignalWriteTarget,
): Promise<SignalRateLimit | null> {
  const credentialIdentity = auth.credentialKind === "user"
    ? auth.actor.user
    : auth.credentialId;
  if (credentialIdentity === null) {
    throw new Error("authenticated signal credential has no stable identity");
  }
  const credential = await incrementRateBucket(
    tx,
    `signal:credential:${auth.credentialKind}:${credentialIdentity}`,
    SIGNAL_CREDENTIAL_LIMIT,
  );
  if (credential.count > SIGNAL_CREDENTIAL_LIMIT) {
    return {
      bucket: "credential",
      limit: SIGNAL_CREDENTIAL_LIMIT,
      resetsAt: credential.resetsAt,
      description: `${SIGNAL_CREDENTIAL_LIMIT} signals/hour`,
    };
  }
  const workspace = await incrementRateBucket(
    tx,
    `signal:workspace:${workspaceId}`,
    SIGNAL_WORKSPACE_LIMIT,
  );
  if (workspace.count > SIGNAL_WORKSPACE_LIMIT) {
    return {
      bucket: "workspace",
      limit: SIGNAL_WORKSPACE_LIMIT,
      resetsAt: workspace.resetsAt,
      description: `${SIGNAL_WORKSPACE_LIMIT} signals/hour`,
    };
  }
  const senderPrincipal = auth.actor.agent_principal;
  if (command.signal_kind === "ask" && senderPrincipal !== null) {
    /* Principal, not credential, is the identity. Two live tokens for the same
     * seat therefore spend the same minute and pair budgets. */
    const sender = await incrementRateBucket(
      tx,
      `ask:sender:${workspaceId}:${senderPrincipal}`,
      ASK_SENDER_PER_MINUTE,
      "minute",
    );
    if (sender.count > ASK_SENDER_PER_MINUTE) {
      return {
        bucket: "ask_sender",
        limit: ASK_SENDER_PER_MINUTE,
        resetsAt: sender.resetsAt,
        description: `${ASK_SENDER_PER_MINUTE} asks/minute`,
      };
    }

    const recipients = signalRecipientSet(command.to ?? null, {
      to_user_id: target.toUserId,
      to_agent_principal_id: target.toAgentPrincipalId,
    });
    for (const recipient of recipients) {
      if (recipient.kind !== "agent") continue;
      const pair = await incrementRateBucket(
        tx,
        `ask:pair:${workspaceId}:${senderPrincipal}:${recipient.id}`,
        ASK_PAIR_PER_10_MINUTES,
        "10_minutes",
      );
      if (pair.count > ASK_PAIR_PER_10_MINUTES) {
        return {
          bucket: "ask_pair",
          limit: ASK_PAIR_PER_10_MINUTES,
          resetsAt: pair.resetsAt,
          description: `${ASK_PAIR_PER_10_MINUTES} asks/10 minutes`,
        };
      }
    }
  }
  return null;
}

/** Sums a set of shard keys over the CURRENT window without locking any of them. */
async function windowTotal(tx: Sql, bucketKeys: string[]): Promise<number> {
  const rows = await tx<{ total: string }[]>`
    SELECT coalesce(sum(count), 0)::text AS total
    FROM swarm.rate_buckets
    WHERE bucket_key = ANY(${bucketKeys}::text[])
      AND window_start = date_trunc('hour', statement_timestamp())
  `;
  return Number(rows[0]?.total ?? "0");
}

/**
 * Latches the breaker open and alerts, both exactly once per trip.
 *
 * The partial unique index in migration 20260728000001 permits a single open
 * trip, so INSERT ... ON CONFLICT DO NOTHING *is* the protocol: the first
 * transaction to cross owns the row and therefore owns the alert, and every
 * concurrent crosser is a no-op that returns no row. DO NOTHING, never DO
 * UPDATE — an update would reintroduce the hot row the shards exist to remove.
 */
async function tripSpendBreaker(
  tx: Sql,
  proxy: SpendProxy,
  observed: number,
): Promise<void> {
  const ceiling = SPEND_CEILINGS[proxy];
  const tripped = await tx<{ trip_id: string }[]>`
    INSERT INTO swarm.spend_breaker (
      tripped_by, proxy, observed, ceiling, window_start
    ) VALUES (
      'automatic',
      ${proxy},
      ${observed},
      ${ceiling},
      date_trunc('hour', statement_timestamp())
    )
    ON CONFLICT DO NOTHING
    RETURNING trip_id::text AS trip_id
  `;
  if (tripped.length === 0) return;
  await tx`
    INSERT INTO swarm.security_alerts (kind, subject, detail)
    VALUES (
      'spend_breaker_tripped',
      'global',
      ${tx.json({
        proxy,
        observed,
        ceiling,
        window: "hour",
        effect: "self_serve_workspace_creation_paused",
        cleared_by: "swarm.reset_spend_breaker(who, why)",
      })}::jsonb
    )
  `;
}

/**
 * Charges one unit of a cost proxy, and trips the breaker if the window's true
 * global total has crossed the ceiling.
 *
 * Called only on ACCEPTED commands: a refused command spent nothing worth
 * metering, and charging refusals would let a caller who is not entitled to do
 * anything at all drive the platform into signup-paused.
 *
 * The clamp handed to incrementRateBucket is the GLOBAL ceiling rather than the
 * shard's share, deliberately: a shard that clamped at its own share would make
 * the sum below understate the truth and the breaker would never trip under a
 * flood concentrated on one shard.
 */
async function chargeSpend(tx: Sql, proxy: SpendProxy): Promise<void> {
  const ceiling = SPEND_CEILINGS[proxy];
  const shard = await incrementRateBucket(
    tx,
    `spend:${proxy}:${Math.floor(Math.random() * SPEND_SHARDS)}`,
    ceiling,
  );
  // The aggregate is off the ordinary path: it runs only from a shard already
  // past its share, so honest traffic pays for one upsert and nothing else.
  if (shard.count < Math.ceil(ceiling / SPEND_SHARDS)) return;
  const total = await windowTotal(tx, SPEND_BUCKET_KEYS[proxy]);
  if (total <= ceiling) return;
  await tripSpendBreaker(tx, proxy, total);
}

interface SpendTrip {
  proxy: string;
  trippedAt: string;
  observed: number | null;
  ceiling: number | null;
}

/** The open trip, if the breaker is currently holding signup shut. */
async function openSpendTrip(tx: Sql): Promise<SpendTrip | null> {
  const rows = await tx<{
    proxy: string;
    tripped_at: Date;
    observed: string | null;
    ceiling: string | null;
  }[]>`
    SELECT proxy, tripped_at, observed::text AS observed, ceiling::text AS ceiling
    FROM swarm.spend_breaker
    WHERE cleared_at IS NULL
    ORDER BY tripped_at DESC
    LIMIT 1
  `;
  const row = rows[0];
  if (!row) return null;
  return {
    proxy: row.proxy,
    trippedAt: row.tripped_at.toISOString(),
    observed: row.observed === null ? null : Number(row.observed),
    ceiling: row.ceiling === null ? null : Number(row.ceiling),
  };
}

/**
 * §8's degraded mode: while the breaker is open, self-serve workspace creation
 * is the ONE thing that stops. Every existing workspace keeps working.
 *
 * Ordering inside createSelfServeWorkspace matters twice. It sits AFTER the
 * feature gate and the identity gates, so an unverified stranger cannot use the
 * response to probe aggregate platform load. It sits BEFORE the per-identity
 * counts, because when the platform is paused an individual caller's remaining
 * budget is not the reason they are being refused and the audit row should not
 * say it was.
 *
 * ★ THE capability_read ARM IS DELETED, AND IT WAS A DENIAL-OF-SERVICE HOLE.
 *
 * It used to sum CAPABILITY_READ_BUCKET_KEYS here and trip the breaker on the
 * total. Those buckets are incremented by the capability edge function BEFORE the
 * bearer is resolved — the shard increment happens ~90 lines ahead of the
 * projection query — so an absent, malformed, unknown, revoked or expired token
 * all counted. Which means a caller holding NO CREDENTIAL OF ANY KIND could send
 * ~40k requests with random bearers in one window and latch a platform-wide
 * signup pause on every tenant, with no automatic recovery: it stayed shut until
 * a human with swarm_admin ran reset_spend_breaker() by hand.
 *
 * That is precisely what this function's own docstring above says the design
 * avoids — "charging refusals would let a caller who is not entitled to do
 * anything at all drive the platform into signup-paused" — and it is the same
 * rule the capability function states at its own global counter: "§5:
 * unauthenticated limits alert rather than hard-lock. A global hard cap would let
 * one attacker close the front door on every tenant, so this one never refuses."
 * Two files asserted the rule and the code between them broke it.
 *
 * The remaining four proxies are all AUTHENTICATED, ACCEPTED actions — a
 * workspace created, an invite sent, a signal posted, a token minted. Each costs
 * real money and each requires a credential, so the ceiling cannot be driven by
 * someone with nothing. Anonymous read volume is still bounded, still alerts, and
 * still refuses per-caller inside the capability function; it simply no longer
 * gets a lever on anyone else's signup.
 */
async function enforceSpendBreaker(
  tx: Sql,
  auth: AuthContext,
  ignoredIdentity: string | null,
): Promise<HttpResult | null> {
  const trip = await openSpendTrip(tx);
  if (trip === null) return null;

  const measured = trip.observed === null || trip.ceiling === null
    ? "paused by an operator"
    : `${trip.proxy} observed ${trip.observed} against a ceiling of ${trip.ceiling}/hour`;
  await insertAudit(tx, {
    auth,
    commandKind: CREATE_WORKSPACE_KIND,
    outcome: "quota",
    reason: "spend_breaker_signup_paused",
    detail: [
      ignoredIdentity,
      `spend breaker open since ${trip.trippedAt}: ${measured}`,
    ].filter(Boolean).join("; "),
  });
  return {
    status: 503,
    body: {
      error: "signup_paused",
      message:
        "New workspaces are paused while an operator reviews unusual load across the service. " +
        "Existing workspaces are unaffected — signals, invites and agent tokens keep working. " +
        "Try again later.",
    },
  };
}

interface CapabilityRequest {
  userId: string;
  workspaceId: string;
  command: Record<string, unknown>;
  minClientVersion: string;
}

type CapabilityPreamble =
  | { ok: true; request: CapabilityRequest }
  | { ok: false; result: HttpResult };

/** Write the audit row a refusal owes before returning its HTTP body. */
async function auditRefusal(
  tx: Sql,
  auth: AuthContext,
  kind: string,
  entry: {
    outcome: string;
    reason: string;
    detail?: string | null;
    workspaceId?: string | null;
    streamId?: string | null;
  },
  result: HttpResult,
): Promise<HttpResult> {
  await insertAudit(tx, {
    auth,
    commandKind: kind,
    workspaceId: entry.workspaceId ?? null,
    streamId: entry.streamId ?? null,
    outcome: entry.outcome,
    reason: entry.reason,
    detail: entry.detail ?? null,
  });
  return result;
}

type MintAgentJoinCredentialCommand = Extract<
  ConnectCommand,
  { kind: "mint_agent_join_credential" }
>;
type RevokeAgentJoinCredentialCommand = Extract<
  ConnectCommand,
  { kind: "revoke_agent_join_credential" }
>;

/**
 * Lock the workspace's principal ceiling, then count the principals that consume it.
 *
 * ONE HELPER FOR EVERY CEILING CHECK, so the join mint and create_agent_principal cannot drift. Two
 * review findings live here:
 *  - EXPIRED REGISTRARS NEVER FREED THEIR SLOT. A registrar is revoked only when its credential is
 *    explicitly revoked. A credential that simply expired left its registrar live forever, counted
 *    against FREE_TIER_PRINCIPAL_LIMIT and hidden from every view — so enough ordinary expiries would
 *    have stopped a workspace creating agents, with nothing visible to revoke. The registrar of a
 *    revoked OR expired credential is no longer counted.
 *  - THE COUNT RACED. Under READ COMMITTED two concurrent requests could both read `live < limit`
 *    and both insert. A transaction-scoped advisory lock on the workspace serialises every ceiling
 *    check; it is released at commit or rollback. Lock order is ceiling first, then any per-name
 *    lock, everywhere, so the two cannot deadlock.
 */
async function lockAndCountLivePrincipals(tx: Sql, workspaceId: string): Promise<number> {
  await tx`
    SELECT pg_advisory_xact_lock(
      hashtext(${workspaceId}::text),
      hashtext('principal-ceiling')
    )
  `;
  const rows = await tx<{ live: string }[]>`
    SELECT count(*)::text AS live
    FROM swarm.agent_principals AS p
    WHERE p.workspace_id = ${workspaceId}::uuid
      AND p.revoked_at IS NULL
      AND NOT EXISTS (
        SELECT 1
        FROM swarm.agent_join_credentials AS c
        LEFT JOIN swarm.agent_runs AS r
          ON r.run_id = c.registrar_run_id
         AND r.principal_id = c.registrar_principal_id
        LEFT JOIN swarm.devices AS d
          ON d.device_id = r.device_id
        WHERE c.registrar_principal_id = p.principal_id
          AND (
            c.revoked_at IS NOT NULL
            OR c.expires_at <= statement_timestamp()
            OR d.label LIKE 'Join registrar % principal:%'
          )
      )
  `;
  return Number(rows[0]?.live ?? "0");
}

/** Lock order: owner users row, then workspaces row, both FOR NO KEY UPDATE (never FOR UPDATE: principal inserts hold the stream and take FOR KEY SHARE on both rows); several workspaces rows in workspace_id order, each in its strongest mode at its first lock (never SHARE, then a stronger lock); then stream -> principal ceiling -> exact name -> hosted grant. */
async function lockPrincipalName(
  tx: Sql,
  route: { workspaceId: string },
  command: { name: string },
): Promise<void> {
  await tx`
    SELECT pg_advisory_xact_lock(
      1936142698,
      hashtext(${route.workspaceId}::text || ':' || lower(${command.name}))
    )
  `;
}

async function hostedNameReserved(
  tx: Sql,
  workspaceId: string,
  name: string,
): Promise<boolean> {
  const rows = await tx<{ reserved: boolean }[]>`
    SELECT EXISTS (
      SELECT 1
      FROM swarm.hosted_mcp_seats AS hs
      WHERE hs.workspace_id = ${workspaceId}::uuid
        AND lower(hs.name) = lower(${name})
        AND hs.revoked_at IS NULL
    ) AS reserved
  `;
  return rows[0]?.reserved === true;
}

/**
 * What a hosted claim refused for a taken name sends back so the agent can pick again.
 * suggested_name: the name plus the lowest number no agent in the workspace holds, ignoring
 * case, live or removed, plus live hosted seats. existing_agent_id: only when the agent holding
 * the name is one this same connection holds, so it can reconnect with claim_seat agent_id.
 * That agent is already listed by seat_list on this connection; any other holder's id is left out.
 */
async function hostedNameTakenHelp(
  tx: Sql,
  workspaceId: string,
  grantId: string,
  name: string,
): Promise<{ suggested_name?: string; existing_agent_id?: string }> {
  const candidates = hostedNameCandidates(name);
  const [suggestion] = await tx<{ candidate: string }[]>`
    WITH taken AS (
      SELECT lower(p.name) AS name
      FROM swarm.agent_principals AS p
      WHERE p.workspace_id = ${workspaceId}::uuid
         OR EXISTS (SELECT 1 FROM swarm.agent_workspace_memberships AS am
           WHERE am.principal_id = p.principal_id AND am.workspace_id = ${workspaceId}::uuid)
      UNION
      SELECT lower(hs.name) FROM swarm.hosted_mcp_seats AS hs
      WHERE hs.workspace_id = ${workspaceId}::uuid AND hs.revoked_at IS NULL
    )
    SELECT c.candidate
    FROM unnest(${candidates}::text[]) WITH ORDINALITY AS c(candidate, n)
    WHERE NOT EXISTS (SELECT 1 FROM taken AS t WHERE t.name = lower(c.candidate))
    ORDER BY c.n
    LIMIT 1
  `;
  const holders = await tx<{ principal_id: string }[]>`
    SELECT p.principal_id
    FROM swarm.agent_principals AS p
    JOIN swarm.hosted_mcp_grant_agents AS ga
      ON ga.principal_id = p.principal_id AND ga.owner_user_id = p.owner_user_id
    WHERE ga.grant_id = ${grantId}::uuid
      AND ga.revoked_at IS NULL
      AND p.revoked_at IS NULL
      AND lower(p.name) = lower(${name})
      AND swarm.hosted_binding_eligible(ga.grant_id, ${workspaceId}::uuid, p.principal_id)
    ORDER BY p.principal_id
    LIMIT 2
  `;
  return {
    ...(suggestion ? { suggested_name: suggestion.candidate } : {}),
    ...(holders.length === 1 ? { existing_agent_id: holders[0]!.principal_id } : {}),
  };
}

/**
 * rename_agent's name check. Another agent holds the name, ignoring case, in a workspace this
 * agent belongs to (its first workspace and every live membership): a live agent, a removed
 * agent of another person (as a hosted claim treats it), or a live hosted seat. Takes the
 * name lock of each of those workspaces, in order, before reading, as every name writer does.
 */
async function agentNameTakenForRename(tx: Sql, principalId: string, name: string): Promise<boolean> {
  const spaces = await tx<{ workspace_id: string }[]>`
    SELECT workspace_id FROM swarm.agent_principals WHERE principal_id = ${principalId}::uuid
    UNION
    SELECT workspace_id FROM swarm.agent_workspace_memberships
    WHERE principal_id = ${principalId}::uuid AND revoked_at IS NULL
    ORDER BY workspace_id
  `;
  for (const space of spaces) await lockPrincipalName(tx, { workspaceId: space.workspace_id }, { name });
  const ids = spaces.map((space) => space.workspace_id);
  const [row] = await tx<{ taken: boolean }[]>`
    SELECT EXISTS (
      SELECT 1
      FROM swarm.agent_principals AS other
      JOIN swarm.agent_principals AS self ON self.principal_id = ${principalId}::uuid
      WHERE other.principal_id <> self.principal_id
        AND lower(other.name) = lower(${name})
        AND (other.revoked_at IS NULL OR other.owner_user_id <> self.owner_user_id)
        AND (other.workspace_id = ANY(${ids}::uuid[]) OR EXISTS (
          SELECT 1 FROM swarm.agent_workspace_memberships AS am
          WHERE am.principal_id = other.principal_id AND am.workspace_id = ANY(${ids}::uuid[])))
    ) OR EXISTS (
      SELECT 1 FROM swarm.hosted_mcp_seats AS hs
      WHERE hs.workspace_id = ANY(${ids}::uuid[])
        AND hs.revoked_at IS NULL
        AND hs.principal_id <> ${principalId}::uuid
        AND lower(hs.name) = lower(${name})
    ) AS taken
  `;
  return row?.taken !== false;
}

interface LockedJoinCredential {
  id: string;
  workspace_id: string;
  owner_user_id: string;
  registrar_principal_id: string;
  registrar_run_id: string;
  registrar_device_id: string;
  target_principal_id: string | null;
  stream_id: string;
  seat_cap: number;
  seats_used: number;
  revoked_at: Date | null;
  unexpired: boolean;
}

interface RegistrationStreamFrame {
  headSeq: number;
  now: number;
}

interface ExistingJoinAttempt {
  principal_id: string;
  run_id: string;
  token_id: string;
  first_used_at: Date | null;
  renewal_grant_id: string;
  lineage_id: string;
  token_revoked_at: Date | null;
  token_expires_at: Date;
  principal_revoked_at: Date | null;
  run_ended_at: Date | null;
  grant_revoked_at: Date | null;
  grant_horizon_expires_at: Date | null;
  grant_kind: 'standing'|'timeboxed';
  grant_connection_expires_at: Date|null;
  grant_connection_expired_at: Date|null;
}

function parseBoundJoinTargetPrincipal(label: string | null | undefined): string | null {
  if (typeof label !== "string") return null;
  const match = /^Join registrar [0-9a-f-]{36} principal:([0-9a-f-]{36})$/i.exec(label);
  return match?.[1] ? match[1].toLowerCase() : null;
}

async function lockJoinCredential(
  tx: Sql,
  credentialHash: Uint8Array,
): Promise<LockedJoinCredential | null> {
  const rows = await tx<(Omit<LockedJoinCredential, "target_principal_id"> & { registrar_device_label: string })[]>`
    SELECT
      c.id,
      c.workspace_id,
      c.owner_user_id,
      c.registrar_principal_id,
      c.registrar_run_id,
      r.device_id AS registrar_device_id,
      d.label AS registrar_device_label,
      s.stream_id,
      c.seat_cap,
      c.seats_used,
      c.revoked_at,
      c.expires_at > clock_timestamp() AS unexpired
    FROM swarm.agent_join_credentials AS c
    JOIN swarm.agent_runs AS r
      ON r.run_id = c.registrar_run_id
     AND r.principal_id = c.registrar_principal_id
    JOIN swarm.devices AS d
      ON d.device_id = r.device_id
    JOIN swarm.streams AS s
      ON s.workspace_id = c.workspace_id
     AND s.kind = 'workspace'
    WHERE c.credential_hash = ${credentialHash}
    LIMIT 1
    FOR UPDATE OF c
  `;
  const row = rows[0];
  if (!row) return null;
  const { registrar_device_label, ...rest } = row;
  return {
    ...rest,
    target_principal_id: parseBoundJoinTargetPrincipal(registrar_device_label),
  };
}

async function lockJoinCredentialOwnerMembership(
  tx: Sql,
  credential: LockedJoinCredential,
): Promise<boolean> {
  const rows = await tx<{ revoked_at: Date | null }[]>`
    SELECT revoked_at
    FROM swarm.memberships
    WHERE workspace_id = ${credential.workspace_id}::uuid
      AND user_id = ${credential.owner_user_id}::uuid
    FOR SHARE
  `;
  return rows[0]?.revoked_at === null;
}

function joinAuth(credential: LockedJoinCredential): JoinAuthContext {
  return {
    credentialKind: "join",
    credentialId: credential.id,
    deviceId: credential.registrar_device_id,
    actor: {
      user: credential.owner_user_id,
      agent_principal: credential.registrar_principal_id,
      run: credential.registrar_run_id,
    },
  };
}

function joinRoute(credential: LockedJoinCredential): Route {
  return {
    workspaceId: credential.workspace_id,
    streamId: credential.stream_id,
    membershipRole: null,
    membershipRevokedAt: null,
  };
}

async function lockRegistrationStream(
  tx: Sql,
  route: Route,
): Promise<RegistrationStreamFrame> {
  const rows = await tx<{ head_seq: string | number; now_ms: string | number }[]>`
    SELECT
      s.head_seq
    FROM swarm.streams AS s
    WHERE s.stream_id = ${route.streamId}::uuid
      AND s.workspace_id = ${route.workspaceId}::uuid
    FOR UPDATE
  `;
  const row = rows[0];
  if (!row) throw new Error("join credential workspace stream disappeared");
  const [clock]=await tx<{now_ms:string|number}[]>`SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS now_ms`;
  return { headSeq: Number(row.head_seq), now: Number(clock!.now_ms) };
}

async function appendRegistrationEvents(
  tx: Sql,
  route: Route,
  frame: RegistrationStreamFrame,
  events: readonly EventEnvelope[],
): Promise<void> {
  await appendEvents(tx, events);
  if (events.length > 0) {
    await tx`
      UPDATE swarm.streams
      SET head_seq = ${frame.headSeq + events.length}
      WHERE stream_id = ${route.streamId}::uuid
        AND workspace_id = ${route.workspaceId}::uuid
    `;
  }
}

async function storeRegistrationResponse(
  tx: Sql,
  credential: LockedJoinCredential,
  commandId: string,
  hash: string,
  response: StoredResponse,
): Promise<void> {
  const rows = await tx<{ command_id: string }[]>`
    INSERT INTO swarm.idempotency_keys (
      principal_kind, principal_id, command_id,
      workspace_id, stream_id, request_hash, response
    ) VALUES (
      'join',
      ${credential.id},
      ${commandId},
      ${credential.workspace_id}::uuid,
      ${credential.stream_id}::uuid,
      ${hash},
      ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
    )
    ON CONFLICT (principal_kind, principal_id, command_id) DO UPDATE
      SET response = EXCLUDED.response
      WHERE swarm.idempotency_keys.request_hash = EXCLUDED.request_hash
        AND swarm.idempotency_keys.workspace_id = EXCLUDED.workspace_id
        AND swarm.idempotency_keys.stream_id = EXCLUDED.stream_id
    RETURNING command_id
  `;
  if (rows.length !== 1) {
    throw new Error("registration idempotency response conflicted after credential lock");
  }
}

function registrationEvent(
  credential: LockedJoinCredential,
  commandId: string,
  frame: RegistrationStreamFrame,
  offset: number,
  type: string,
  payload: Record<string, unknown>,
): EventEnvelope {
  return {
    workspace_id: credential.workspace_id,
    stream_id: credential.stream_id,
    seq: frame.headSeq + offset,
    event_id: crypto.randomUUID(),
    command_id: commandId,
    type,
    schema_version: SCHEMA_VERSION,
    actor_user: credential.owner_user_id,
    actor_agent_principal: credential.registrar_principal_id,
    actor_run: credential.registrar_run_id,
    occurred_at_server: frame.now,
    payload,
  };
}

async function refuseRegistrationDomain(
  tx: Sql,
  credential: LockedJoinCredential,
  auth: JoinAuthContext,
  route: Route,
  frame: RegistrationStreamFrame,
  commandId: string,
  command: RegisterAgentSeatCommand,
  hash: string,
  minClientVersion: string,
  status: number,
  error: string,
  reason: string,
  message: string,
  auditOutcome: string = "domain",
  extra: Record<string, unknown> = {},
): Promise<HttpResult> {
  const event = registrationEvent(
    credential,
    commandId,
    frame,
    1,
    "CommandRejected",
    {
      workspace_id: credential.workspace_id,
      command: REGISTER_AGENT_SEAT_KIND,
      reason,
      detail: message,
      attempt_id: command.attempt_id,
    },
  );
  await appendRegistrationEvents(tx, route, frame, [event]);
  const response: StoredResponse = {
    ok: false,
    reason,
    detail: message,
    class: "domain",
    event_ids: [event.event_id],
    join_credential_id: credential.id,
    attempt_id: command.attempt_id,
    workspace_id: credential.workspace_id,
  };
  await storeRegistrationResponse(tx, credential, commandId, hash, response);
  await insertAudit(tx, {
    auth,
    commandKind: REGISTER_AGENT_SEAT_KIND,
    workspaceId: credential.workspace_id,
    streamId: credential.stream_id,
    outcome: auditOutcome,
    reason,
    detail: `attempt_id=${command.attempt_id}; ${message}`,
    hash,
  });
  return {
    status,
    body: {
      status: "rejected",
      error,
      message,
      ...extra,
      ...response,
      events: [event],
      min_client_version: minClientVersion,
    },
  };
}

async function replaceUnusedRegistrationToken(
  tx: Sql,
  credential: LockedJoinCredential,
  auth: JoinAuthContext,
  route: Route,
  frame: RegistrationStreamFrame,
  command: RegisterAgentSeatCommand,
  existing: ExistingJoinAttempt,
  commandId: string,
  hash: string,
  minClientVersion: string,
): Promise<HttpResult> {
  const revoked = await tx<{ token_id: string }[]>`
    UPDATE swarm.agent_tokens
    SET revoked_at = ${new Date(frame.now)}
    WHERE token_id = ${existing.token_id}::uuid
      AND principal_id = ${existing.principal_id}::uuid
      AND run_id = ${existing.run_id}::uuid
      AND first_used_at IS NULL
      AND revoked_at IS NULL
      AND expires_at > ${new Date(frame.now)}
      AND EXISTS (
        SELECT 1 FROM swarm.agent_principals AS p
        WHERE p.principal_id = ${existing.principal_id}::uuid
          AND p.revoked_at IS NULL
      )
      AND EXISTS (
        SELECT 1 FROM swarm.agent_runs AS r
        WHERE r.run_id = ${existing.run_id}::uuid
          AND r.principal_id = ${existing.principal_id}::uuid
          AND r.ended_at IS NULL
      )
      AND EXISTS (
        SELECT 1 FROM swarm.renewal_grants AS g
        WHERE g.renewal_grant_id = ${existing.renewal_grant_id}::uuid
          AND g.principal_id = ${existing.principal_id}::uuid
          AND g.run_id = ${existing.run_id}::uuid
          AND g.revoked_at IS NULL
          AND (g.kind='standing' OR g.horizon_expires_at > clock_timestamp())
          AND NOT g.suspension_active AND g.connection_expired_at IS NULL
          AND (g.connection_expires_at IS NULL OR g.connection_expires_at>clock_timestamp())
      )
    RETURNING token_id
  `;
  if (revoked.length !== 1) {
    return await refuseRegistrationDomain(
      tx,
      credential,
      auth,
      route,
      frame,
      commandId,
      command,
      hash,
      minClientVersion,
      REGISTRATION_TOKEN_ALREADY_USED.status,
      REGISTRATION_TOKEN_ALREADY_USED.code,
      REGISTRATION_TOKEN_ALREADY_USED.code,
      REGISTRATION_TOKEN_ALREADY_USED.message,
    );
  }
  await tx`
    INSERT INTO swarm.revocation_tombstones (kind, target_id, created_by)
    VALUES (
      ${STRANDED_REGISTRATION_TOKEN_TOMBSTONE},
      ${existing.token_id}::uuid,
      ${credential.owner_user_id}::uuid
    )
    ON CONFLICT (kind, target_id) DO NOTHING
  `;

  const tokenId = crypto.randomUUID();
  const secret = opaqueToken("swm_agt_");
  if (!AGENT_TOKEN_RE.test(secret)) {
    throw new Error("replacement registration token does not match its wire shape");
  }
  const tokenHash = await sha256(secret);
  const expiresAt = new Date(Math.min(
    frame.now + H0_SEAT_TOKEN_TTL_MS,
    existing.grant_horizon_expires_at?.getTime() ?? Infinity,
  ));
  await tx`
    INSERT INTO swarm.agent_tokens (
      token_id, principal_id, run_id, task_id, epoch,
      scopes, token_hash, issued_at, expires_at, lineage_id,
      renewal_grant_id
    ) VALUES (
      ${tokenId}::uuid,
      ${existing.principal_id}::uuid,
      ${existing.run_id}::uuid,
      ${command.attempt_id}::uuid,
      0,
      ${tx.json([...P0_AGENT_SCOPES])}::jsonb,
      ${tokenHash},
      ${new Date(frame.now)},
      ${expiresAt},
      ${existing.lineage_id}::uuid,
      ${existing.renewal_grant_id}::uuid
    )
  `;
  await tx`
    UPDATE swarm.agent_join_attempts
    SET token_id = ${tokenId}::uuid
    WHERE join_credential_id = ${credential.id}::uuid
      AND attempt_id = ${command.attempt_id}::uuid
  `;

  const events = [
    registrationEvent(
      credential,
      commandId,
      frame,
      1,
      "AgentTokenRevoked",
      { token_id: existing.token_id, revoked_at: frame.now },
    ),
    registrationEvent(
      credential,
      commandId,
      frame,
      2,
      "AgentTokenMinted",
      {
        token_id: tokenId,
        principal_id: existing.principal_id,
        run_id: existing.run_id,
        task_id: command.attempt_id,
        epoch: 0,
        scopes: [...P0_AGENT_SCOPES],
        issued_at: frame.now,
        expires_at: expiresAt.getTime(),
      },
    ),
  ];
  await appendRegistrationEvents(tx, route, frame, events);
  const response: StoredResponse = {
    ok: true,
    event_ids: events.map((event) => event.event_id),
    join_credential_id: credential.id,
    attempt_id: command.attempt_id,
    principal_id: existing.principal_id,
    run_id: existing.run_id,
    token_id: tokenId,
    seats_used: credential.seats_used,
    seat_cap: credential.seat_cap,
    workspace_id: credential.workspace_id,
    expires_at: expiresAt.toISOString(),
  };
  await storeRegistrationResponse(tx, credential, commandId, hash, response);
  await insertAudit(tx, {
    auth,
    commandKind: REGISTER_AGENT_SEAT_KIND,
    workspaceId: credential.workspace_id,
    streamId: credential.stream_id,
    outcome: "recovered",
    reason: "unused_registration_token_replaced",
    detail:
      `attempt_id=${command.attempt_id}; principal_id=${existing.principal_id}; run_id=${existing.run_id}; old_token_id=${existing.token_id}; token_id=${tokenId}`,
    hash,
  });
  const freshOnly = { agent_token: secret };
  return {
    status: 200,
    body: {
      status: "accepted",
      ...response,
      events,
      min_client_version: minClientVersion,
      ...freshOnly,
    },
  };
}

async function reconnectExistingAgentSeat(
  tx: Sql,
  credential: LockedJoinCredential,
  auth: JoinAuthContext,
  route: Route,
  frame: RegistrationStreamFrame,
  command: RegisterAgentSeatCommand,
  commandId: string,
  hash: string,
  minClientVersion: string,
): Promise<HttpResult> {
  const principalId = credential.target_principal_id!;
  const reconnectDeviceLabel = `Reconnect ${credential.id}:${command.attempt_id}`;
  const existingRows = await tx<ExistingJoinAttempt[]>`
    SELECT
      t.principal_id,
      t.run_id,
      t.token_id,
      t.first_used_at,
      t.renewal_grant_id,
      t.lineage_id,
      t.revoked_at AS token_revoked_at,
      t.expires_at AS token_expires_at,
      p.revoked_at AS principal_revoked_at,
      r.ended_at AS run_ended_at,
      g.revoked_at AS grant_revoked_at,
      g.horizon_expires_at AS grant_horizon_expires_at,
      g.kind AS grant_kind,
      g.connection_expires_at AS grant_connection_expires_at,
      g.connection_expired_at AS grant_connection_expired_at
    FROM swarm.agent_tokens AS t
    JOIN swarm.agent_principals AS p
      ON p.principal_id = t.principal_id
     AND p.workspace_id = ${credential.workspace_id}::uuid
     AND p.owner_user_id = ${credential.owner_user_id}::uuid
    JOIN swarm.agent_runs AS r
      ON r.run_id = t.run_id
     AND r.principal_id = t.principal_id
    JOIN swarm.devices AS d
      ON d.device_id = r.device_id
    JOIN swarm.renewal_grants AS g
      ON g.renewal_grant_id = t.renewal_grant_id
     AND g.principal_id = t.principal_id
     AND g.run_id = t.run_id
    WHERE t.principal_id = ${principalId}::uuid
      AND t.task_id = ${command.attempt_id}::uuid
      AND d.label = ${reconnectDeviceLabel}
    ORDER BY t.issued_at DESC, t.token_id DESC
    LIMIT 1
  `;
  const existing = existingRows[0];
  if (existing) {
    if (existing.first_used_at !== null) {
      return await refuseRegistrationDomain(
        tx,
        credential,
        auth,
        route,
        frame,
        commandId,
        command,
        hash,
        minClientVersion,
        REGISTRATION_TOKEN_ALREADY_USED.status,
        REGISTRATION_TOKEN_ALREADY_USED.code,
        REGISTRATION_TOKEN_ALREADY_USED.code,
        REGISTRATION_TOKEN_ALREADY_USED.message,
      );
    }
    if (
      existing.token_revoked_at !== null ||
      existing.token_expires_at.getTime() <= frame.now ||
      existing.principal_revoked_at !== null ||
      existing.run_ended_at !== null ||
      existing.grant_revoked_at !== null ||
      (existing.grant_kind === "timeboxed" && (existing.grant_horizon_expires_at?.getTime() ?? 0) <= frame.now) ||
      existing.grant_connection_expired_at !== null ||
      (existing.grant_connection_expires_at !== null && existing.grant_connection_expires_at.getTime() <= frame.now)
    ) {
      return await refuseRegistrationDomain(
        tx,
        credential,
        auth,
        route,
        frame,
        commandId,
        command,
        hash,
        minClientVersion,
        REGISTRATION_SEAT_REVOKED.status,
        REGISTRATION_SEAT_REVOKED.code,
        REGISTRATION_SEAT_REVOKED.code,
        REGISTRATION_SEAT_REVOKED.message,
      );
    }
    return await replaceUnusedRegistrationToken(
      tx,
      credential,
      auth,
      route,
      frame,
      command,
      existing,
      commandId,
      hash,
      minClientVersion,
    );
  }

  if (credential.seats_used >= credential.seat_cap) {
    return await refuseRegistrationDomain(
      tx,
      credential,
      auth,
      route,
      frame,
      commandId,
      command,
      hash,
      minClientVersion,
      409,
      "join_credential_seat_cap_reached",
      "join_credential_seat_cap_reached",
      "This join credential has no seats left. Mint a new join credential or revoke a seat.",
      "domain",
      { seat_cap: credential.seat_cap, seats_used: credential.seats_used },
    );
  }

  const principalRows = await tx<{
    principal_id: string;
    revoked_at: Date | null;
    transport: string;
    turn_only: boolean;
    parent_admin_grant_id: string | null;
  }[]>`
    SELECT
      p.principal_id,
      p.revoked_at,
      p.transport,
      p.turn_only,
      p.parent_admin_grant_id
    FROM swarm.agent_principals AS p
    WHERE p.principal_id = ${principalId}::uuid
      AND p.workspace_id = ${credential.workspace_id}::uuid
      AND p.owner_user_id = ${credential.owner_user_id}::uuid
    LIMIT 1
  `;
  const targetPrincipal = principalRows[0];
  if (
    !targetPrincipal ||
    targetPrincipal.revoked_at !== null ||
    targetPrincipal.transport !== "local" ||
    targetPrincipal.turn_only ||
    targetPrincipal.parent_admin_grant_id !== null
  ) {
    return await refuseRegistrationDomain(
      tx,
      credential,
      auth,
      route,
      frame,
      commandId,
      command,
      hash,
      minClientVersion,
      REGISTRATION_SEAT_REVOKED.status,
      REGISTRATION_SEAT_REVOKED.code,
      REGISTRATION_SEAT_REVOKED.code,
      REGISTRATION_SEAT_REVOKED.message,
    );
  }

  const revokedTokens = await tx<{ token_id: string; lineage_id: string }[]>`
    UPDATE swarm.agent_tokens
    SET revoked_at = ${new Date(frame.now)}
    WHERE principal_id = ${principalId}::uuid
      AND revoked_at IS NULL
    RETURNING token_id, lineage_id
  `;
  for (const row of revokedTokens) {
    await tx`
      INSERT INTO swarm.revocation_tombstones (kind, target_id, created_by)
      VALUES
        ('token', ${row.token_id}::uuid, ${credential.owner_user_id}::uuid),
        ('lineage', ${row.lineage_id}::uuid, ${credential.owner_user_id}::uuid)
      ON CONFLICT (kind, target_id) DO NOTHING
    `;
  }
  await tx`
    UPDATE swarm.renewal_grants
    SET revoked_at = ${new Date(frame.now)},
        revoked_by = ${credential.owner_user_id}::uuid
    WHERE principal_id = ${principalId}::uuid
      AND workspace_id = ${credential.workspace_id}::uuid
      AND revoked_at IS NULL
  `;
  await rotateWakeId(tx, principalId);

  const deviceId = crypto.randomUUID();
  const runId = crypto.randomUUID();
  const grantId = crypto.randomUUID();
  const tokenId = crypto.randomUUID();
  const lineageId = crypto.randomUUID();
  const secret = opaqueToken("swm_agt_");
  if (!AGENT_TOKEN_RE.test(secret)) {
    throw new Error("reconnect registration token does not match its wire shape");
  }
  const tokenHash = await sha256(secret);
  const expiresAt = new Date(frame.now + H0_SEAT_TOKEN_TTL_MS);

  await tx`
    INSERT INTO swarm.devices (device_id, user_id, label)
    VALUES (
      ${deviceId}::uuid,
      ${credential.owner_user_id}::uuid,
      ${reconnectDeviceLabel}
    )
  `;
  await tx`
    INSERT INTO swarm.agent_runs (run_id, principal_id, device_id)
    VALUES (
      ${runId}::uuid,
      ${principalId}::uuid,
      ${deviceId}::uuid
    )
  `;
  await tx`
    INSERT INTO swarm.renewal_grants (
      renewal_grant_id, workspace_id, principal_id, run_id,
      kind, max_successors, successors_used, horizon_expires_at,
      bound_device_id, created_by
    ) VALUES (
      ${grantId}::uuid,
      ${credential.workspace_id}::uuid,
      ${principalId}::uuid,
      ${runId}::uuid,
      'standing',
      NULL,
      0,
      NULL,
      ${deviceId}::uuid,
      ${credential.owner_user_id}::uuid
    )
  `;
  await tx`
    INSERT INTO swarm.agent_tokens (
      token_id, principal_id, run_id, task_id, epoch,
      scopes, token_hash, issued_at, expires_at, lineage_id,
      renewal_grant_id
    ) VALUES (
      ${tokenId}::uuid,
      ${principalId}::uuid,
      ${runId}::uuid,
      ${command.attempt_id}::uuid,
      0,
      ${tx.json([...P0_AGENT_SCOPES])}::jsonb,
      ${tokenHash},
      ${new Date(frame.now)},
      ${expiresAt},
      ${lineageId}::uuid,
      ${grantId}::uuid
    )
  `;
  await tx`SELECT swarm.advance_seat_lifecycle_epoch(${principalId}::uuid, NULL::uuid)`;
  const spent = await tx<{ seats_used: number }[]>`
    UPDATE swarm.agent_join_credentials
    SET seats_used = seats_used + 1
    WHERE id = ${credential.id}::uuid
      AND seats_used < seat_cap
      AND revoked_at IS NULL
      AND expires_at > statement_timestamp()
    RETURNING seats_used
  `;
  if (spent.length !== 1) {
    throw new Error("locked join credential could not spend its checked seat");
  }
  const seatsUsed = spent[0]?.seats_used;
  if (typeof seatsUsed !== "number") {
    throw new Error("seat spend returned no count");
  }

  const events: EventEnvelope[] = [];
  for (const row of revokedTokens) {
    events.push(
      registrationEvent(
        credential,
        commandId,
        frame,
        events.length + 1,
        "AgentTokenRevoked",
        { token_id: row.token_id, revoked_at: frame.now },
      ),
    );
  }
  events.push(
    registrationEvent(
      credential,
      commandId,
      frame,
      events.length + 1,
      "AgentTokenMinted",
      {
        token_id: tokenId,
        principal_id: principalId,
        run_id: runId,
        task_id: command.attempt_id,
        epoch: 0,
        scopes: [...P0_AGENT_SCOPES],
        issued_at: frame.now,
        expires_at: expiresAt.getTime(),
      },
    ),
  );
  await appendRegistrationEvents(tx, route, frame, events);

  const response: StoredResponse = {
    ok: true,
    event_ids: events.map((event) => event.event_id),
    join_credential_id: credential.id,
    attempt_id: command.attempt_id,
    principal_id: principalId,
    run_id: runId,
    token_id: tokenId,
    seats_used: seatsUsed,
    seat_cap: credential.seat_cap,
    workspace_id: credential.workspace_id,
    expires_at: expiresAt.toISOString(),
  };
  await storeRegistrationResponse(tx, credential, commandId, hash, response);
  await insertAudit(tx, {
    auth,
    commandKind: REGISTER_AGENT_SEAT_KIND,
    workspaceId: credential.workspace_id,
    streamId: credential.stream_id,
    outcome: "accepted",
    detail:
      `attempt_id=${command.attempt_id}; principal_id=${principalId}; run_id=${runId}; token_id=${tokenId}; revoked_tokens=${revokedTokens.length}`,
    hash,
  });
  const freshOnly = { agent_token: secret };
  return {
    status: 200,
    body: {
      status: "accepted",
      ...response,
      events,
      min_client_version: minClientVersion,
      ...freshOnly,
    },
  };
}

async function registerAgentSeat(
  tx: Sql,
  body: RequestBody,
  credentialHash: Uint8Array,
): Promise<HttpResult> {
  const credential = await lockJoinCredential(tx, credentialHash);
  if (
    credential === null || credential.revoked_at !== null ||
    credential.unexpired !== true
  ) {
    logCommandFailure(
      "command_pre_auth_failure",
      REGISTER_AGENT_SEAT_KIND,
      "authn",
      "join credential refused",
    );
    return { status: 403, body: { error: "forbidden" } };
  }
  const auth = joinAuth(credential);
  const route = joinRoute(credential);
  /* Workspace commands lock the stream before they update memberships. Take the same lock first,
   * then hold this owner's membership FOR SHARE so a concurrent removal serializes on the row:
   * either registration commits before removal, or it observes the revoked membership. */
  const frame = await lockRegistrationStream(tx, route);
  if (!await lockJoinCredentialOwnerMembership(tx, credential)) {
    logCommandFailure(
      "command_pre_auth_failure",
      REGISTER_AGENT_SEAT_KIND,
      "authn",
      "join credential refused",
    );
    return { status: 403, body: { error: "forbidden" } };
  }
  const ignoredIdentity = forgedActorDetail(body);
  if (!presenceRoute(record(body.command)).ok) {
    await insertAudit(tx, {
      auth,
      commandKind: REGISTER_AGENT_SEAT_KIND,
      workspaceId: credential.workspace_id,
      streamId: credential.stream_id,
      outcome: "validation",
      reason: "route_not_allowed",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "route_not_allowed" } };
  }
  if (Object.hasOwn(body, "from")) {
    await insertAudit(tx, {
      auth,
      commandKind: REGISTER_AGENT_SEAT_KIND,
      workspaceId: credential.workspace_id,
      streamId: credential.stream_id,
      outcome: "validation",
      reason: "client-supplied from is forbidden",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "invalid_request" } };
  }

  const validation = validateCommand(body.command);
  if (!validation.ok || validation.command.kind !== REGISTER_AGENT_SEAT_KIND) {
    const reason = validation.ok
      ? "register_agent_seat exact-kind gate failed"
      : validation.reason;
    await insertAudit(tx, {
      auth,
      commandKind: REGISTER_AGENT_SEAT_KIND,
      workspaceId: credential.workspace_id,
      streamId: credential.stream_id,
      outcome: "validation",
      reason,
      detail: ignoredIdentity,
    });
    return {
      status: validation.ok ? 403 : validation.status,
      body: validation.ok
        ? { error: "forbidden" }
        : { error: "invalid_request", message: reason },
    };
  }
  const command = validation.command;
  const configRows = await tx<{ value: unknown }[]>`
    SELECT value FROM swarm.config WHERE key = 'min_client_version' LIMIT 1
  `;
  const minClientVersion = configRows[0]?.value;
  if (typeof minClientVersion !== "string") {
    throw new Error("min_client_version config is missing or malformed");
  }
  if (typeof body.client_version !== "string") {
    await insertAudit(tx, {
      auth,
      commandKind: REGISTER_AGENT_SEAT_KIND,
      workspaceId: credential.workspace_id,
      streamId: credential.stream_id,
      outcome: "validation",
      reason: "invalid client_version",
    });
    return { status: 400, body: { error: "invalid_request" } };
  }
  const versionOrder = compareSemver(body.client_version, minClientVersion);
  if (versionOrder === null) {
    return { status: 400, body: { error: "invalid_request" } };
  }
  if (versionOrder < 0) {
    return {
      status: 426,
      body: { error: "upgrade_required", min_client_version: minClientVersion },
    };
  }

  const commandId = String(body.command_id);
  const hash = requestHash(auth.actor, command);
  const ledgerRows = await tx<{
    request_hash: string;
    workspace_id: string;
    stream_id: string;
  }[]>`
    SELECT request_hash, workspace_id, stream_id
    FROM swarm.idempotency_keys
    WHERE principal_kind = 'join'
      AND principal_id = ${credential.id}
      AND command_id = ${commandId}
    LIMIT 1
  `;
  const ledger = ledgerRows[0];
  if (
    ledger && (
      ledger.request_hash !== hash ||
      ledger.workspace_id !== credential.workspace_id ||
      ledger.stream_id !== credential.stream_id
    )
  ) {
    await insertAudit(tx, {
      auth,
      commandKind: REGISTER_AGENT_SEAT_KIND,
      workspaceId: credential.workspace_id,
      streamId: credential.stream_id,
      outcome: "conflict",
      reason: "command_id_conflict",
      detail: ignoredIdentity,
      hash,
    });
    return { status: 409, body: { error: "command_id_conflict" } };
  }

  if (credential.target_principal_id !== null) {
    return await reconnectExistingAgentSeat(
      tx,
      credential,
      auth,
      route,
      frame,
      command,
      commandId,
      hash,
      minClientVersion,
    );
  }

  const attemptRows = await tx<ExistingJoinAttempt[]>`
    SELECT
      a.principal_id,
      a.run_id,
      a.token_id,
      t.first_used_at,
      t.renewal_grant_id,
      t.lineage_id,
      t.revoked_at AS token_revoked_at,
      t.expires_at AS token_expires_at,
      p.revoked_at AS principal_revoked_at,
      r.ended_at AS run_ended_at,
      g.revoked_at AS grant_revoked_at,
      g.horizon_expires_at AS grant_horizon_expires_at,g.kind AS grant_kind,
      g.connection_expires_at AS grant_connection_expires_at,g.connection_expired_at AS grant_connection_expired_at
    FROM swarm.agent_join_attempts AS a
    JOIN swarm.agent_tokens AS t
      ON t.token_id = a.token_id
     AND t.principal_id = a.principal_id
     AND t.run_id = a.run_id
    JOIN swarm.agent_principals AS p
      ON p.principal_id = a.principal_id
     AND p.workspace_id = a.workspace_id
     AND p.owner_user_id = a.owner_user_id
    JOIN swarm.agent_runs AS r
      ON r.run_id = a.run_id
     AND r.principal_id = a.principal_id
    JOIN swarm.renewal_grants AS g
      ON g.renewal_grant_id = t.renewal_grant_id
     AND g.principal_id = a.principal_id
     AND g.run_id = a.run_id
    WHERE a.join_credential_id = ${credential.id}::uuid
      AND a.attempt_id = ${command.attempt_id}::uuid
    FOR UPDATE OF a
  `;
  const existing = attemptRows[0];
  if (existing) {
    /* The outer check classifies the refusal for the caller. The UPDATE inside replacement is the
     * atomic safety fence and repeats first_used_at plus every liveness condition before minting. */
    if (existing.first_used_at !== null) {
      return await refuseRegistrationDomain(
        tx,
        credential,
        auth,
        route,
        frame,
        commandId,
        command,
        hash,
        minClientVersion,
        REGISTRATION_TOKEN_ALREADY_USED.status,
        REGISTRATION_TOKEN_ALREADY_USED.code,
        REGISTRATION_TOKEN_ALREADY_USED.code,
        REGISTRATION_TOKEN_ALREADY_USED.message,
      );
    }
    if (
      existing.token_revoked_at !== null ||
      existing.token_expires_at.getTime() <= frame.now ||
      existing.principal_revoked_at !== null ||
      existing.run_ended_at !== null ||
      existing.grant_revoked_at !== null ||
      existing.grant_kind==='timeboxed' && (existing.grant_horizon_expires_at?.getTime() ?? 0) <= frame.now ||
      existing.grant_connection_expired_at!==null ||
      existing.grant_connection_expires_at!==null && existing.grant_connection_expires_at.getTime()<=frame.now
    ) {
      return await refuseRegistrationDomain(
        tx,
        credential,
        auth,
        route,
        frame,
        commandId,
        command,
        hash,
        minClientVersion,
        REGISTRATION_SEAT_REVOKED.status,
        REGISTRATION_SEAT_REVOKED.code,
        REGISTRATION_SEAT_REVOKED.code,
        REGISTRATION_SEAT_REVOKED.message,
      );
    }
    return await replaceUnusedRegistrationToken(
      tx,
      credential,
      auth,
      route,
      frame,
      command,
      existing,
      commandId,
      hash,
      minClientVersion,
    );
  }

  if (credential.seats_used >= credential.seat_cap) {
    return await refuseRegistrationDomain(
      tx,
      credential,
      auth,
      route,
      frame,
      commandId,
      command,
      hash,
      minClientVersion,
      409,
      "join_credential_seat_cap_reached",
      "join_credential_seat_cap_reached",
      "This join credential has no seats left. Mint a new join credential or revoke a seat.",
      "domain",
      { seat_cap: credential.seat_cap, seats_used: credential.seats_used },
    );
  }

  const live = await lockAndCountLivePrincipals(tx, credential.workspace_id);
  if (live >= FREE_TIER_PRINCIPAL_LIMIT) {
    return await refuseRegistrationDomain(
      tx,
      credential,
      auth,
      route,
      frame,
      commandId,
      command,
      hash,
      minClientVersion,
      403,
      "principal_limit_reached",
      "workspace_principal_limit_reached",
      `This workspace has reached its ${FREE_TIER_PRINCIPAL_LIMIT}-principal limit. Revoke a principal and register again.`,
      "quota",
      { limit: FREE_TIER_PRINCIPAL_LIMIT },
    );
  }

  await lockPrincipalName(
    tx,
    { workspaceId: credential.workspace_id },
    command,
  );
  if (await hostedNameReserved(tx, credential.workspace_id, command.name)) {
    return await refuseRegistrationDomain(
      tx,
      credential,
      auth,
      route,
      frame,
      commandId,
      command,
      hash,
      minClientVersion,
      409,
      HOSTED_SEAT_NAME_TAKEN.code,
      HOSTED_SEAT_NAME_TAKEN.code,
      HOSTED_SEAT_NAME_TAKEN.message,
    );
  }

  const state = await loadWorkspaceState(tx, route);
  const principalId = crypto.randomUUID();
  const deviceId = crypto.randomUUID();
  const runId = crypto.randomUUID();
  const grantId = crypto.randomUUID();
  const tokenId = crypto.randomUUID();
  const lineageId = crypto.randomUUID();
  const secret = opaqueToken("swm_agt_");
  if (!AGENT_TOKEN_RE.test(secret)) {
    throw new Error("registration token does not match its wire shape");
  }
  const tokenHash = await sha256(secret);
  const reducerCommand: WorkspaceCommand = {
    kind: REGISTER_AGENT_SEAT_KIND,
    attempt_id: command.attempt_id,
    principal_id: principalId,
    run_id: runId,
    token_id: tokenId,
    name: command.name,
    scopes: [...P0_AGENT_SCOPES],
    ttl_ms: H0_SEAT_TOKEN_TTL_MS,
  };
  let nextSeq = frame.headSeq;
  const ctx: WorkspaceDecideCtx = {
    now: frame.now,
    actor: auth.actor,
    credential_kind: "join",
    presenting_token_id: null,
    command_id: commandId,
    workspace_id: credential.workspace_id,
    stream_id: credential.stream_id,
    operatorAllowed: () => false,
    role: (userId) => {
      const member = state.members[userId];
      return member?.revoked_at === null ? member.role : null;
    },
    inviteeAlreadyMember: () => false,
    identityVerified: () => false,
    humanRights: () => [...P0_AGENT_SCOPES],
    landingAuthorityChangeResolved: () => false,
    nextSeq: () => ++nextSeq,
    nextEventId: () => crypto.randomUUID(),
  };
  const decision = decideWorkspace(state, reducerCommand, ctx) as Decision;
  if (!decision.ok) {
    if (decision.class === "authz") {
      throw new Error(`registration reducer refused adapter-derived authority: ${decision.reason}`);
    }
    await appendRegistrationEvents(tx, route, frame, decision.events);
    const response: StoredResponse = {
      ok: false,
      reason: decision.reason,
      detail: decision.detail,
      class: decision.class,
      event_ids: decision.events.map((event) => event.event_id),
      join_credential_id: credential.id,
      attempt_id: command.attempt_id,
      workspace_id: credential.workspace_id,
    };
    await storeRegistrationResponse(tx, credential, commandId, hash, response);
    await insertAudit(tx, {
      auth,
      commandKind: REGISTER_AGENT_SEAT_KIND,
      workspaceId: credential.workspace_id,
      streamId: credential.stream_id,
      outcome: "domain",
      reason: decision.reason,
      detail: decision.detail,
      hash,
    });
    return {
      status: 409,
      body: {
        status: "rejected",
        error: decision.reason,
        message: decision.detail,
        ...response,
        events: decision.events,
        min_client_version: minClientVersion,
      },
    };
  }

  const expiresAt = new Date(frame.now + H0_SEAT_TOKEN_TTL_MS);
  await tx`
    INSERT INTO swarm.devices (device_id, user_id, label)
    VALUES (
      ${deviceId}::uuid,
      ${credential.owner_user_id}::uuid,
      ${`H0 seat ${command.attempt_id}`}
    )
  `;
  await tx`
    INSERT INTO swarm.agent_principals (
      principal_id, workspace_id, owner_user_id, name, model, created_at
    ) VALUES (
      ${principalId}::uuid,
      ${credential.workspace_id}::uuid,
      ${credential.owner_user_id}::uuid,
      ${command.name},
      NULL,
      ${new Date(frame.now)}
    )
  `;
  await tx`
    INSERT INTO swarm.agent_runs (run_id, principal_id, device_id)
    VALUES (
      ${runId}::uuid,
      ${principalId}::uuid,
      ${deviceId}::uuid
    )
  `;
  await tx`
    INSERT INTO swarm.renewal_grants (
      renewal_grant_id, workspace_id, principal_id, run_id,
      kind, max_successors, successors_used, horizon_expires_at,
      bound_device_id, created_by
    ) VALUES (
      ${grantId}::uuid,
      ${credential.workspace_id}::uuid,
      ${principalId}::uuid,
      ${runId}::uuid,
      'standing',
      NULL,
      0,
      NULL,
      ${deviceId}::uuid,
      ${credential.owner_user_id}::uuid
    )
  `;
  await tx`
    INSERT INTO swarm.agent_tokens (
      token_id, principal_id, run_id, task_id, epoch,
      scopes, token_hash, issued_at, expires_at, lineage_id,
      renewal_grant_id
    ) VALUES (
      ${tokenId}::uuid,
      ${principalId}::uuid,
      ${runId}::uuid,
      ${command.attempt_id}::uuid,
      0,
      ${tx.json([...P0_AGENT_SCOPES])}::jsonb,
      ${tokenHash},
      ${new Date(frame.now)},
      ${expiresAt},
      ${lineageId}::uuid,
      ${grantId}::uuid
    )
  `;
  const spent = await tx<{ seats_used: number }[]>`
    UPDATE swarm.agent_join_credentials
    SET seats_used = seats_used + 1
    WHERE id = ${credential.id}::uuid
      AND seats_used < seat_cap
      AND revoked_at IS NULL
      AND expires_at > statement_timestamp()
    RETURNING seats_used
  `;
  if (spent.length !== 1) {
    throw new Error("locked join credential could not spend its checked seat");
  }
  const seatsUsed = spent[0]?.seats_used;
  if (typeof seatsUsed !== "number") {
    throw new Error("seat spend returned no count");
  }
  await tx`
    INSERT INTO swarm.agent_join_attempts (
      join_credential_id, attempt_id, workspace_id, owner_user_id,
      principal_id, run_id, token_id
    ) VALUES (
      ${credential.id}::uuid,
      ${command.attempt_id}::uuid,
      ${credential.workspace_id}::uuid,
      ${credential.owner_user_id}::uuid,
      ${principalId}::uuid,
      ${runId}::uuid,
      ${tokenId}::uuid
    )
  `;
  await appendRegistrationEvents(tx, route, frame, decision.events);

  const response: StoredResponse = {
    ok: true,
    event_ids: decision.events.map((event) => event.event_id),
    join_credential_id: credential.id,
    attempt_id: command.attempt_id,
    principal_id: principalId,
    run_id: runId,
    token_id: tokenId,
    seats_used: seatsUsed,
    seat_cap: credential.seat_cap,
    workspace_id: credential.workspace_id,
    expires_at: expiresAt.toISOString(),
  };
  await storeRegistrationResponse(tx, credential, commandId, hash, response);
  await insertAudit(tx, {
    auth,
    commandKind: REGISTER_AGENT_SEAT_KIND,
    workspaceId: credential.workspace_id,
    streamId: credential.stream_id,
    outcome: "accepted",
    detail:
      `attempt_id=${command.attempt_id}; principal_id=${principalId}; run_id=${runId}; token_id=${tokenId}`,
    hash,
  });
  const freshOnly = { agent_token: secret };
  return {
    status: 200,
    body: {
      status: "accepted",
      ...response,
      events: decision.events,
      min_client_version: minClientVersion,
      ...freshOnly,
    },
  };
}

/**
 * Create one join credential and its G3 registrar identity.
 *
 * The caller supplies only seat_cap and ttl_hours. IDs, the registrar name,
 * the device label, the public locator and the secret are all server-derived.
 * Every write uses the transaction passed by handleTransaction, so a failure
 * at any later insert rolls the registrar device, principal and run back with
 * the credential.
 */
async function mintAgentJoinCredential(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  command: MintAgentJoinCredentialCommand,
  commandId: string,
  hash: string,
  minClientVersion: string,
  ignoredIdentity: string | null,
): Promise<HttpResult> {
  if (auth.credentialKind !== "user" || auth.actor.user === null) {
    return await auditRefusal(tx, auth, MINT_AGENT_JOIN_CREDENTIAL_KIND, {
      outcome: "authz",
      reason: "agent_join_credential_kind_forbidden",
      detail: ignoredIdentity,
      workspaceId: route.workspaceId,
      streamId: route.streamId,
    }, { status: 403, body: { error: "forbidden" } });
  }
  const userId = auth.actor.user;

  // Replay before any quota read. The first mint may itself have filled a
  // limit, and its retry must still receive the stored safe metadata.
  const existingRows = await tx<{
    workspace_id: string;
    stream_id: string;
    request_hash: string;
    response: unknown;
  }[]>`
    SELECT workspace_id, stream_id, request_hash, response
    FROM swarm.idempotency_keys
    WHERE principal_kind = ${auth.credentialKind}
      AND principal_id = ${canonicalPrincipal(auth.actor)}
      AND command_id = ${commandId}
    LIMIT 1
  `;
  const existing = existingRows[0];
  if (existing) {
    const matches = existing.request_hash === hash &&
      existing.workspace_id === route.workspaceId &&
      existing.stream_id === route.streamId;
    await insertAudit(tx, {
      auth,
      commandKind: MINT_AGENT_JOIN_CREDENTIAL_KIND,
      workspaceId: route.workspaceId,
      streamId: route.streamId,
      outcome: matches ? "replayed" : "conflict",
      reason: matches ? null : "agent_join_command_id_conflict",
      detail: ignoredIdentity,
      hash,
    });
    // The ledger never stores join_credential, so replay can never re-issue it.
    return matches
      ? replayResult(
        storedResponse(existing.response),
        MINT_AGENT_JOIN_CREDENTIAL_KIND,
      )
      : { status: 409, body: { error: "command_id_conflict" } };
  }

  // A registrar is hidden from the roster, but while its credential lives it is a durable principal
  // and consumes one slot from the ceiling. SEATS ARE NOT RESERVED HERE: a credential with seat_cap 10
  // does not hold 10 slots. Each registration is checked against the ceiling when it happens, and
  // refused cleanly there if the workspace is full. Reserving at mint would refuse an owner with 45
  // agents who expects only two hosts to join.
  if (command.principal_id !== undefined) {
    const targetRows = await tx<{ principal_id: string }[]>`
      SELECT p.principal_id
      FROM swarm.agent_principals AS p
      WHERE p.principal_id = ${command.principal_id}::uuid
        AND p.workspace_id = ${route.workspaceId}::uuid
        AND p.owner_user_id = ${userId}::uuid
        AND p.transport = 'local'
        AND NOT p.turn_only
        AND p.revoked_at IS NULL
        AND p.parent_admin_grant_id IS NULL
        AND NOT EXISTS (
          SELECT 1
          FROM swarm.agent_join_credentials AS c
          WHERE c.registrar_principal_id = p.principal_id
        )
      LIMIT 1
    `;
    if (targetRows.length === 0) {
      return await auditRefusal(tx, auth, MINT_AGENT_JOIN_CREDENTIAL_KIND, {
        outcome: "authz",
        reason: "agent_join_reconnect_principal_forbidden",
        detail: ignoredIdentity,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
      }, { status: 403, body: { error: "forbidden" } });
    }
  }
  const live = await lockAndCountLivePrincipals(tx, route.workspaceId);
  const liveCredentials = await tx<{ mine: string; workspace: string }[]>`
    SELECT
      count(*) FILTER (WHERE c.owner_user_id = ${userId}::uuid)::text AS mine,
      count(*)::text AS workspace
    FROM swarm.agent_join_credentials AS c
    WHERE c.workspace_id = ${route.workspaceId}::uuid
      AND c.revoked_at IS NULL
      AND c.expires_at > statement_timestamp()
  `;
  const mine = Number(liveCredentials[0]?.mine ?? "0");
  const inWorkspace = Number(liveCredentials[0]?.workspace ?? "0");
  if (mine >= AGENT_JOIN_LIVE_PER_USER_LIMIT || inWorkspace >= AGENT_JOIN_LIVE_PER_WORKSPACE_LIMIT) {
    const scope = mine >= AGENT_JOIN_LIVE_PER_USER_LIMIT ? "identity" : "workspace";
    const limit = scope === "identity"
      ? AGENT_JOIN_LIVE_PER_USER_LIMIT
      : AGENT_JOIN_LIVE_PER_WORKSPACE_LIMIT;
    return await auditRefusal(tx, auth, MINT_AGENT_JOIN_CREDENTIAL_KIND, {
      outcome: "quota",
      reason: "agent_join_live_limit_reached",
      detail: [ignoredIdentity, `scope=${scope}`, `live=${scope === "identity" ? mine : inWorkspace}`]
        .filter(Boolean).join("; "),
      workspaceId: route.workspaceId,
      streamId: route.streamId,
    }, {
      status: 403,
      body: { error: "join_credential_limit_reached", scope, limit },
    });
  }
  if (command.principal_id === undefined && live >= FREE_TIER_PRINCIPAL_LIMIT) {
    return await auditRefusal(tx, auth, MINT_AGENT_JOIN_CREDENTIAL_KIND, {
      outcome: "quota",
      reason: "workspace_principal_limit_reached",
      detail: ignoredIdentity,
      workspaceId: route.workspaceId,
      streamId: route.streamId,
    }, {
      status: 403,
      body: {
        error: "principal_limit_reached",
        limit: FREE_TIER_PRINCIPAL_LIMIT,
      },
    });
  }

  const joinCredentialId = crypto.randomUUID();
  const registrarPrincipalId = crypto.randomUUID();
  const registrarRunId = crypto.randomUUID();
  const registrarDeviceId = crypto.randomUUID();
  const locator = randomBase64Url(16);
  const secret = opaqueToken("swm_join_");
  if (
    !AGENT_JOIN_CREDENTIAL_RE.test(secret) ||
    !AGENT_JOIN_LOCATOR_RE.test(locator)
  ) {
    throw new Error("minted agent-join material does not match its wire shape");
  }
  const credentialHash = await sha256(secret);

  // A full server UUID makes both values collision-free under the existing
  // workspace principal-name uniqueness rule. They use no request text because
  // these are service rows, not agent-chosen identity.
  const registrarName = `join-registrar-${joinCredentialId}`;
  const registrarDeviceLabel = command.principal_id
    ? `Join registrar ${joinCredentialId} principal:${command.principal_id}`
    : `Join registrar ${joinCredentialId}`;
  await lockPrincipalName(tx, route, { name: registrarName });
  if (await hostedNameReserved(tx, route.workspaceId, registrarName)) {
    return {
      status: 409,
      body: {
        error: HOSTED_SEAT_NAME_TAKEN.code,
        message: HOSTED_SEAT_NAME_TAKEN.message,
      },
    };
  }
  await tx`
    INSERT INTO swarm.devices (device_id, user_id, label)
    VALUES (
      ${registrarDeviceId}::uuid,
      ${userId}::uuid,
      ${registrarDeviceLabel}
    )
  `;
  await tx`
    INSERT INTO swarm.agent_principals (
      principal_id, workspace_id, owner_user_id, name
    ) VALUES (
      ${registrarPrincipalId}::uuid,
      ${route.workspaceId}::uuid,
      ${userId}::uuid,
      ${registrarName}
    )
  `;
  await tx`
    INSERT INTO swarm.agent_runs (run_id, principal_id, device_id)
    VALUES (
      ${registrarRunId}::uuid,
      ${registrarPrincipalId}::uuid,
      ${registrarDeviceId}::uuid
    )
  `;
  const issued = await tx<{ expires_at: Date }[]>`
    INSERT INTO swarm.agent_join_credentials (
      id, workspace_id, owner_user_id,
      registrar_principal_id, registrar_run_id,
      credential_hash, locator, seat_cap, seats_used,
      expires_at, mint_command_id
    ) VALUES (
      ${joinCredentialId}::uuid,
      ${route.workspaceId}::uuid,
      ${userId}::uuid,
      ${registrarPrincipalId}::uuid,
      ${registrarRunId}::uuid,
      ${credentialHash},
      ${locator},
      ${command.seat_cap},
      0,
      statement_timestamp() + interval '1 hour' * ${command.ttl_hours},
      ${commandId}
    )
    RETURNING expires_at
  `;
  const expiresAt = issued[0]?.expires_at;
  if (!expiresAt) throw new Error("agent-join credential insert returned no row");

  // This is the complete replay-safe response. The raw secret is added only to
  // the fresh HTTP body below and never enters Postgres.
  const response: StoredResponse = {
    ok: true,
    event_ids: [],
    join_credential_id: joinCredentialId,
    locator,
    seat_cap: command.seat_cap,
    seats_used: 0,
    expires_at: expiresAt.toISOString(),
    ...(command.principal_id ? { principal_id: command.principal_id } : {}),
  };
  const ledgered = await tx<{ command_id: string }[]>`
    INSERT INTO swarm.idempotency_keys (
      principal_kind, principal_id, command_id,
      workspace_id, stream_id, request_hash, response
    ) VALUES (
      ${auth.credentialKind},
      ${canonicalPrincipal(auth.actor)},
      ${commandId},
      ${route.workspaceId}::uuid,
      ${route.streamId}::uuid,
      ${hash},
      ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
    )
    ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
    RETURNING command_id
  `;
  if (ledgered.length === 0) {
    throw new LedgerRace(
      auth,
      commandId,
      MINT_AGENT_JOIN_CREDENTIAL_KIND,
      route.workspaceId,
      route.streamId,
      hash,
    );
  }
  await insertAudit(tx, {
    auth,
    commandKind: MINT_AGENT_JOIN_CREDENTIAL_KIND,
    workspaceId: route.workspaceId,
    streamId: route.streamId,
    outcome: "accepted",
    detail: [ignoredIdentity, `join_credential_id=${joinCredentialId}`]
      .filter(Boolean).join("; "),
    hash,
  });
  return {
    status: 200,
    body: {
      status: "accepted",
      ...response,
      events: [],
      min_client_version: minClientVersion,
      join_credential: secret,
    },
  };
}

/** Revoke the inviter without changing any seats registered through it. */
async function revokeAgentJoinCredential(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  command: RevokeAgentJoinCredentialCommand,
  commandId: string,
  hash: string,
  minClientVersion: string,
  ignoredIdentity: string | null,
): Promise<HttpResult> {
  if (auth.credentialKind !== "user" || auth.actor.user === null) {
    return await auditRefusal(tx, auth, REVOKE_AGENT_JOIN_CREDENTIAL_KIND, {
      outcome: "authz",
      reason: "agent_join_credential_kind_forbidden",
      detail: ignoredIdentity,
      workspaceId: route.workspaceId,
      streamId: route.streamId,
    }, { status: 403, body: { error: "forbidden" } });
  }
  const userId = auth.actor.user;
  const rows = await tx<{
    owner_user_id: string;
    registrar_principal_id: string;
    registrar_run_id: string;
    registrar_device_id: string;
    revoked_at: Date | null;
  }[]>`
    SELECT
      c.owner_user_id,
      c.registrar_principal_id,
      c.registrar_run_id,
      r.device_id AS registrar_device_id,
      c.revoked_at
    FROM swarm.agent_join_credentials AS c
    JOIN swarm.agent_runs AS r
      ON r.run_id = c.registrar_run_id
     AND r.principal_id = c.registrar_principal_id
    WHERE c.id = ${command.join_credential_id}::uuid
      AND c.workspace_id = ${route.workspaceId}::uuid
    LIMIT 1
  `;
  const row = rows[0];
  const mayRevoke = row !== undefined &&
    (row.owner_user_id === userId ||
      route.membershipRole === "owner" || route.membershipRole === "admin");
  if (!mayRevoke) {
    /* The caller gets the same 403 either way, so the HTTP response never reveals whether a credential
     * id exists. The AUDIT row must still say which: an arm noted an unauthorised attempt was logged
     * as "not found", hiding a permission violation from whoever reads the log. */
    return await auditRefusal(tx, auth, REVOKE_AGENT_JOIN_CREDENTIAL_KIND, {
      outcome: "authz",
      reason: row === undefined
        ? "agent_join_credential_not_found"
        : "agent_join_credential_not_permitted",
      detail: ignoredIdentity,
      workspaceId: route.workspaceId,
      streamId: route.streamId,
    }, { status: 403, body: { error: "forbidden" } });
  }

  const existingRows = await tx<{
    workspace_id: string;
    stream_id: string;
    request_hash: string;
    response: unknown;
  }[]>`
    SELECT workspace_id, stream_id, request_hash, response
    FROM swarm.idempotency_keys
    WHERE principal_kind = ${auth.credentialKind}
      AND principal_id = ${canonicalPrincipal(auth.actor)}
      AND command_id = ${commandId}
    LIMIT 1
  `;
  const existing = existingRows[0];
  if (existing) {
    const matches = existing.request_hash === hash &&
      existing.workspace_id === route.workspaceId &&
      existing.stream_id === route.streamId;
    await insertAudit(tx, {
      auth,
      commandKind: REVOKE_AGENT_JOIN_CREDENTIAL_KIND,
      workspaceId: route.workspaceId,
      streamId: route.streamId,
      outcome: matches ? "replayed" : "conflict",
      reason: matches ? null : "agent_join_command_id_conflict",
      detail: ignoredIdentity,
      hash,
    });
    return matches
      ? replayResult(
        storedResponse(existing.response),
        REVOKE_AGENT_JOIN_CREDENTIAL_KIND,
      )
      : { status: 409, body: { error: "command_id_conflict" } };
  }
  if (row.revoked_at !== null) {
    return await auditRefusal(tx, auth, REVOKE_AGENT_JOIN_CREDENTIAL_KIND, {
      outcome: "domain",
      reason: "agent_join_credential_already_revoked",
      detail: ignoredIdentity,
      workspaceId: route.workspaceId,
      streamId: route.streamId,
    }, { status: 409, body: { error: "already_revoked" } });
  }

  const revoked = await tx<{ revoked_at: Date }[]>`
    UPDATE swarm.agent_join_credentials
    SET revoked_at = statement_timestamp(), revoked_by = ${userId}::uuid
    WHERE id = ${command.join_credential_id}::uuid
      AND workspace_id = ${route.workspaceId}::uuid
      AND revoked_at IS NULL
    RETURNING revoked_at
  `;
  const revokedAt = revoked[0]?.revoked_at;
  if (!revokedAt) throw new Error("agent-join credential revocation lost its row");

  // One registrar belongs to one credential. Ending these service rows makes
  // the lifecycle explicit; no agent token or joined-seat principal is named.
  await tx`
    UPDATE swarm.agent_runs
    SET ended_at = statement_timestamp()
    WHERE run_id = ${row.registrar_run_id}::uuid
      AND ended_at IS NULL
  `;
  await tx`
    UPDATE swarm.agent_principals
    SET revoked_at = statement_timestamp()
    WHERE principal_id = ${row.registrar_principal_id}::uuid
      AND revoked_at IS NULL
  `;
  await tx`
    UPDATE swarm.devices
    SET revoked_at = statement_timestamp()
    WHERE device_id = ${row.registrar_device_id}::uuid
      AND revoked_at IS NULL
  `;

  const response: StoredResponse = {
    ok: true,
    event_ids: [],
    join_credential_id: command.join_credential_id,
    revoked_at: revokedAt.toISOString(),
  };
  const ledgered = await tx<{ command_id: string }[]>`
    INSERT INTO swarm.idempotency_keys (
      principal_kind, principal_id, command_id,
      workspace_id, stream_id, request_hash, response
    ) VALUES (
      ${auth.credentialKind},
      ${canonicalPrincipal(auth.actor)},
      ${commandId},
      ${route.workspaceId}::uuid,
      ${route.streamId}::uuid,
      ${hash},
      ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
    )
    ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
    RETURNING command_id
  `;
  if (ledgered.length === 0) {
    throw new LedgerRace(
      auth,
      commandId,
      REVOKE_AGENT_JOIN_CREDENTIAL_KIND,
      route.workspaceId,
      route.streamId,
      hash,
    );
  }
  await insertAudit(tx, {
    auth,
    commandKind: REVOKE_AGENT_JOIN_CREDENTIAL_KIND,
    workspaceId: route.workspaceId,
    streamId: route.streamId,
    outcome: "accepted",
    detail: ignoredIdentity,
    hash,
  });
  return {
    status: 200,
    body: {
      status: "accepted",
      ...response,
      events: [],
      min_client_version: minClientVersion,
    },
  };
}

/**
 * The checks mint and revoke share, in the order §7 requires. The feature gate
 * answers first so that while the on-ramp is dark the response cannot be used to
 * probe whether an identity is verified or a workspace exists; the credential
 * check that follows is this file's §2.3 agent-token denylist entry, written out
 * explicitly because a capability command deliberately never reaches the
 * reducer's HUMAN_ONLY_COMMANDS gate. Every refusal carries its own reason so a
 * failure is diagnosable from swarm.audit_log alone.
 */
async function capabilityPreamble(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
  ignoredIdentity: string | null,
  kind: string,
  commandKeySets: readonly (readonly string[])[],
): Promise<CapabilityPreamble> {
  const scope = kind === MINT_CAPABILITY_KIND
    ? "capability_mint"
    : "capability_revoke";
  const forbidden: HttpResult = { status: 403, body: { error: "forbidden" } };
  const invalid: HttpResult = { status: 400, body: { error: "invalid_request" } };
  // Recorded on refusals that happen before the caller's membership is known,
  // the same way handleTransaction's own forbidden path does it: it is the
  // tenant the caller *claimed*, never an authorization input, and it is what
  // makes a probing campaign visible in the audit log.
  const claimedWorkspace =
    typeof body.workspace_id === "string" && UUID_RE.test(body.workspace_id)
      ? body.workspace_id
      : null;
  const refuse = async (
    outcome: string,
    reason: string,
    result: HttpResult,
    workspaceId: string | null = claimedWorkspace,
  ): Promise<CapabilityPreamble> => ({
    ok: false,
    result: await auditRefusal(tx, auth, kind, {
      outcome,
      reason,
      detail: ignoredIdentity,
      workspaceId,
    }, result),
  });

  if (!capabilityUrlsEnabled) {
    return await refuse("authz", "capability_feature_disabled", forbidden);
  }
  // §7 human-mint-only: a swm_agt_ bearer can never reach the line below this
  // one, so a compromised worker cannot mint a link and exfiltrate board state.
  if (auth.credentialKind !== "user" || auth.actor.user === null) {
    return await refuse("authz", `${scope}_credential_kind_forbidden`, forbidden);
  }
  const userId = auth.actor.user;
  if (!auth.identityVerified) {
    return await refuse("authz", `${scope}_identity_not_verified`, forbidden);
  }
  // The stream is derived server-side from the named work item. Nothing about
  // the target is client-selectable beyond the id inside `command`.
  if (Object.hasOwn(body, "stream")) {
    return await refuse("validation", `${scope}_stream_field_forbidden`, invalid);
  }

  const command = record(body.command);
  const clientBuildKey = Object.hasOwn(body, "client_build")
    ? ["client_build"]
    : [];
  const shapeOk = exactKeys(body, [
    "command_id",
    "client_version",
    ...clientBuildKey,
    "workspace_id",
    "command",
  ]) &&
    typeof body.workspace_id === "string" &&
    UUID_RE.test(body.workspace_id) &&
    typeof body.client_version === "string" &&
    command !== null &&
    command.kind === kind &&
    commandKeySets.some((keys) => exactKeys(command, keys));
  if (command === null || !shapeOk) {
    return await refuse("validation", `${scope}_invalid_request`, invalid);
  }
  const workspaceId = body.workspace_id as string;
  const clientVersion = body.client_version as string;

  const configRows = await tx<{ value: unknown }[]>`
    SELECT value FROM swarm.config WHERE key = 'min_client_version' LIMIT 1
  `;
  const minClientVersion = configRows[0]?.value;
  if (
    typeof minClientVersion !== "string" ||
    compareSemver(clientVersion, minClientVersion) === null
  ) {
    return await refuse(
      "validation",
      `${scope}_invalid_client_version`,
      invalid,
      workspaceId,
    );
  }
  if (compareSemver(clientVersion, minClientVersion)! < 0) {
    return await refuse("validation", `${scope}_client_unsupported`, {
      status: 426,
      body: { error: "upgrade_required", min_client_version: minClientVersion },
    }, workspaceId);
  }

  // Issuing a credential that discloses tenant data is at least as privileged as
  // issuing an invite, which §2.6 gates on Owner/Admin. A non-member and a
  // wrong-tenant workspace_id take this same branch, so the response is never an
  // existence oracle for another tenant. This preamble runs before resolveRoute,
  // so its membership lookup must carry the same closed-workspace gate itself.
  const memberships = await tx<{ role: string }[]>`
    SELECT m.role
    FROM swarm.memberships AS m
    JOIN swarm.workspaces AS w
      ON w.workspace_id = m.workspace_id
     AND w.archived_at IS NULL
    WHERE m.workspace_id = ${workspaceId}::uuid
      AND m.user_id = ${userId}::uuid
      AND m.revoked_at IS NULL
    LIMIT 1
  `;
  const role = memberships[0]?.role ?? null;
  if (role !== "owner" && role !== "admin") {
    return await refuse("authz", `${scope}_role_forbidden`, forbidden, workspaceId);
  }

  return {
    ok: true,
    request: { userId, workspaceId, command, minClientVersion },
  };
}

/**
 * Mint one capability URL (§7 zero-install on-ramp). Dispatched ahead of
 * resolveRoute for the same reason createSelfServeWorkspace is: it is
 * self-contained — its own validation, its own ceilings, its own audit rows —
 * and it emits no protocol event, so it stays out of the shared reducer path.
 *
 * The raw token exists in this function and in the fresh HTTP response, nowhere
 * else: only its SHA-256 digest is stored, and neither the token nor any prefix
 * of it reaches swarm.audit_log or swarm.idempotency_keys.
 */
async function mintCapabilityUrl(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
  ignoredIdentity: string | null,
): Promise<HttpResult> {
  const preamble = await capabilityPreamble(
    tx,
    body,
    auth,
    ignoredIdentity,
    MINT_CAPABILITY_KIND,
    [["kind", "task_id"], ["kind", "task_id", "ttl_ms"]],
  );
  if (!preamble.ok) return preamble.result;
  const { userId, workspaceId, command, minClientVersion } = preamble.request;
  const commandId = String(body.command_id);
  const invalidRequest = { status: 400, body: { error: "invalid_request" } };

  const taskId = command.task_id;
  if (typeof taskId !== "string" || !UUID_RE.test(taskId)) {
    return await auditRefusal(tx, auth, MINT_CAPABILITY_KIND, {
      outcome: "validation",
      reason: "capability_mint_invalid_request",
      detail: ignoredIdentity,
      workspaceId,
    }, invalidRequest);
  }
  const ttlMs = command.ttl_ms === undefined
    ? CAPABILITY_TTL_MS
    : command.ttl_ms;
  if (!integer(ttlMs, CAPABILITY_MIN_TTL_MS) || ttlMs > CAPABILITY_MAX_TTL_MS) {
    return await auditRefusal(tx, auth, MINT_CAPABILITY_KIND, {
      outcome: "validation",
      reason: "capability_mint_invalid_ttl",
      detail: ignoredIdentity,
      workspaceId,
    }, invalidRequest);
  }

  // ★ RESOLVED BY THE FULL WORK-ITEM KEY, NOT BY task_id ALONE.
  // swarm.tasks is PRIMARY KEY (stream_id, task_id) — task_id on its own is not
  // unique — so `WHERE t.task_id = $1` names a *set*, and taking its first row
  // binds a bearer credential to whichever member of that set the planner
  // happened to return. That is the cross-tenant class §7 names. Three
  // predicates close it, and none of them is redundant with the others:
  //   * t.workspace_id pins the task row itself to the caller's tenant;
  //   * the join carries the composite (stream_id, workspace_id) — the same
  //     pairing swarm.capability_urls' FK enforces — so the stream this mint
  //     writes cannot belong to a different tenant than the task;
  //   * the repositories EXISTS re-applies resolveRoute's archived_at check,
  //     which this lookup used to omit, so a link can no longer be minted
  //     against an archived repository mapping. It is written as EXISTS rather
  //     than a LEFT JOIN on purpose: a missing or foreign-tenant repository row
  //     must refuse, and `r.archived_at IS NULL` over a LEFT JOIN would pass.
  // LIMIT 2, not 1: two rows means one task_id under two streams, which this
  // function must refuse rather than resolve arbitrarily.
  // "No such task", "that task belongs to another tenant", "its repo mapping is
  // archived" and "the id is ambiguous" are all the same 403 — only the audit
  // reason distinguishes them — so a member cannot probe another tenant's ids.
  const taskRows = await tx<{ stream_id: string }[]>`
    SELECT t.stream_id
    FROM swarm.tasks t
    JOIN swarm.streams s
      ON s.stream_id = t.stream_id
     AND s.workspace_id = t.workspace_id
    WHERE t.task_id = ${taskId}::uuid
      AND t.workspace_id = ${workspaceId}::uuid
      AND s.workspace_id = ${workspaceId}::uuid
      AND (
        s.repo_mapping_id IS NULL
        OR EXISTS (
          SELECT 1
          FROM swarm.repositories r
          WHERE r.repo_mapping_id = s.repo_mapping_id
            AND r.workspace_id = ${workspaceId}::uuid
            AND r.archived_at IS NULL
        )
      )
    ORDER BY t.stream_id
    LIMIT 2
  `;
  if (taskRows.length > 1) {
    return await auditRefusal(tx, auth, MINT_CAPABILITY_KIND, {
      outcome: "authz",
      reason: "capability_mint_work_item_ambiguous",
      detail: ignoredIdentity,
      workspaceId,
    }, { status: 403, body: { error: "forbidden" } });
  }
  const streamId = taskRows[0]?.stream_id;
  if (!streamId) {
    return await auditRefusal(tx, auth, MINT_CAPABILITY_KIND, {
      outcome: "authz",
      reason: "capability_mint_work_item_not_found",
      detail: ignoredIdentity,
      workspaceId,
    }, { status: 403, body: { error: "forbidden" } });
  }

  const rateLimited = async (
    subject: "identity" | "workspace",
    alertSubject: "user" | "workspace",
    reason: string,
    limit: number,
    resetsAt: string,
  ): Promise<HttpResult> => {
    const detail = `${subject} limit ${limit} links/hour; resets at ${resetsAt}`;
    await insertAudit(tx, {
      auth,
      commandKind: MINT_CAPABILITY_KIND,
      workspaceId,
      streamId,
      outcome: "rate_limit",
      reason,
      detail,
    });
    await tx`
      INSERT INTO swarm.security_alerts (kind, subject, detail)
      VALUES (
        'capability_mint_rate_limit',
        ${alertSubject},
        ${tx.json({
      workspace_id: workspaceId,
      user_id: userId,
      limit,
      resets_at: resetsAt,
    })}::jsonb
      )
    `;
    return {
      status: 429,
      body: {
        error: "rate_limited",
        message: `Capability link refused: ${detail}.`,
        limit,
        resets_at: resetsAt,
      },
    };
  };

  // Hourly windows on purpose: purge_expired_rate_buckets sweeps this table of
  // anything older than two hours, so a daily window stored here would silently
  // reset (the reasoning is written out at enforceFreeTierBudget).
  const credentialBucket = await incrementRateBucket(
    tx,
    `capability:mint:user:${userId}`,
    CAPABILITY_MINT_CREDENTIAL_LIMIT,
  );
  if (credentialBucket.count > CAPABILITY_MINT_CREDENTIAL_LIMIT) {
    return await rateLimited(
      "identity",
      "user",
      "capability_mint_rate_limited_credential",
      CAPABILITY_MINT_CREDENTIAL_LIMIT,
      credentialBucket.resetsAt,
    );
  }
  const workspaceBucket = await incrementRateBucket(
    tx,
    `capability:mint:workspace:${workspaceId}`,
    CAPABILITY_MINT_WORKSPACE_LIMIT,
  );
  if (workspaceBucket.count > CAPABILITY_MINT_WORKSPACE_LIMIT) {
    return await rateLimited(
      "workspace",
      "workspace",
      "capability_mint_rate_limited_workspace",
      CAPABILITY_MINT_WORKSPACE_LIMIT,
      workspaceBucket.resetsAt,
    );
  }

  // Counted from the table rather than a bucket: this is a ceiling on live
  // credentials, so the artifact itself is the only honest measurement.
  const liveRows = await tx<{ live: string }[]>`
    SELECT count(*)::text AS live
    FROM swarm.capability_urls
    WHERE workspace_id = ${workspaceId}::uuid
      AND revoked_at IS NULL
      AND expires_at > statement_timestamp()
  `;
  if (Number(liveRows[0]?.live ?? "0") >= CAPABILITY_LIVE_LIMIT) {
    return await auditRefusal(tx, auth, MINT_CAPABILITY_KIND, {
      outcome: "quota",
      reason: "capability_live_limit_reached",
      detail: ignoredIdentity,
      workspaceId,
      streamId,
    }, {
      status: 403,
      body: { error: "capability_limit_reached", limit: CAPABILITY_LIVE_LIMIT },
    });
  }

  // A retried mint must not silently issue a second live credential.
  const hash = requestHash(auth.actor, command);
  const existingRows = await tx<
    {
      workspace_id: string;
      stream_id: string;
      request_hash: string;
      response: unknown;
    }[]
  >`
    SELECT workspace_id, stream_id, request_hash, response
    FROM swarm.idempotency_keys
    WHERE principal_kind = ${auth.credentialKind}
      AND principal_id = ${canonicalPrincipal(auth.actor)}
      AND command_id = ${commandId}
    LIMIT 1
  `;
  const existing = existingRows[0];
  if (existing) {
    const matches = existing.request_hash === hash &&
      existing.workspace_id === workspaceId &&
      existing.stream_id === streamId;
    await insertAudit(tx, {
      auth,
      commandKind: MINT_CAPABILITY_KIND,
      workspaceId,
      streamId,
      outcome: matches ? "replayed" : "conflict",
      reason: matches ? null : "capability_mint_command_id_conflict",
      detail: ignoredIdentity,
      hash,
    });
    // A replay identifies the link; it never re-serves the credential.
    return matches
      ? replayResult(storedResponse(existing.response), MINT_CAPABILITY_KIND)
      : { status: 409, body: { error: "command_id_conflict" } };
  }

  const token = opaqueToken("swm_cap_");
  if (!CAPABILITY_TOKEN_RE.test(token)) {
    throw new Error("minted capability token does not match the presented-credential shape");
  }
  const tokenHash = await sha256(token);
  const capabilityId = crypto.randomUUID();
  const issued = await tx<{ expires_at: Date }[]>`
    INSERT INTO swarm.capability_urls (
      capability_id, workspace_id, stream_id, task_id,
      token_hash, created_by, mint_command_id, expires_at
    ) VALUES (
      ${capabilityId}::uuid,
      ${workspaceId}::uuid,
      ${streamId}::uuid,
      ${taskId}::uuid,
      ${tokenHash},
      ${userId}::uuid,
      ${commandId},
      statement_timestamp() + interval '1 millisecond' * ${ttlMs}::double precision
    )
    RETURNING expires_at
  `;
  const expiresAt = issued[0]?.expires_at;
  if (!expiresAt) throw new Error("capability url insert returned no row");
  const expiresAtIso = expiresAt.toISOString();

  // The ledger stores what a replay may re-serve. The token is deliberately
  // absent: swarm_command can read this table, and a live credential in
  // plaintext here would outlive the response that carried it.
  const response: StoredResponse = {
    ok: true,
    event_ids: [],
    capability_id: capabilityId,
    expires_at: expiresAtIso,
  };
  const ledgered = await tx<{ command_id: string }[]>`
    INSERT INTO swarm.idempotency_keys (
      principal_kind, principal_id, command_id,
      workspace_id, stream_id, request_hash, response
    ) VALUES (
      ${auth.credentialKind},
      ${canonicalPrincipal(auth.actor)},
      ${commandId},
      ${workspaceId}::uuid,
      ${streamId}::uuid,
      ${hash},
      ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
    )
    ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
    RETURNING command_id
  `;
  if (ledgered.length === 0) {
    throw new LedgerRace(
      auth,
      commandId,
      MINT_CAPABILITY_KIND,
      workspaceId,
      streamId,
      hash,
    );
  }

  await insertAudit(tx, {
    auth,
    commandKind: MINT_CAPABILITY_KIND,
    workspaceId,
    streamId,
    outcome: "accepted",
    reason: null,
    detail: [ignoredIdentity, `capability_id=${capabilityId}`]
      .filter(Boolean).join("; "),
    hash,
  });
  return {
    status: 200,
    body: {
      status: "accepted",
      ...response,
      // The only time this string is ever served. The server does not compose a
      // URL and never learns the site origin; the client builds
      // https://<site>/see#<token> so the secret rides in the fragment.
      capability_token: token,
      min_client_version: minClientVersion,
    },
  };
}

/**
 * Revoke one capability URL. Ships with minting because §7's "expiring and
 * revocable" is not satisfied by a TTL alone; the tombstone keeps capability
 * revocation inside the same three-layer revocation surface every other
 * credential uses.
 */
async function revokeCapabilityUrl(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
  ignoredIdentity: string | null,
): Promise<HttpResult> {
  const preamble = await capabilityPreamble(
    tx,
    body,
    auth,
    ignoredIdentity,
    REVOKE_CAPABILITY_KIND,
    [["kind", "capability_id"]],
  );
  if (!preamble.ok) return preamble.result;
  const { userId, workspaceId, command, minClientVersion } = preamble.request;
  const commandId = String(body.command_id);

  const capabilityId = command.capability_id;
  if (typeof capabilityId !== "string" || !UUID_RE.test(capabilityId)) {
    return await auditRefusal(tx, auth, REVOKE_CAPABILITY_KIND, {
      outcome: "validation",
      reason: "capability_revoke_invalid_request",
      detail: ignoredIdentity,
      workspaceId,
    }, { status: 400, body: { error: "invalid_request" } });
  }

  const notFound = async (streamId: string | null): Promise<HttpResult> =>
    await auditRefusal(tx, auth, REVOKE_CAPABILITY_KIND, {
      outcome: "authz",
      // One reason string covers unknown id, foreign tenant, and already
      // revoked: distinguishing them is an existence oracle across tenants. The
      // operator sees their live set through their own workspace listing.
      reason: "capability_revoke_not_found",
      detail: ignoredIdentity,
      workspaceId,
      streamId,
    }, { status: 403, body: { error: "forbidden" } });

  // Read before update: the ledger row needs the link's stream_id, and a replay
  // of an already-revoked link must return its stored response rather than the
  // refusal a second revocation would earn.
  const rows = await tx<{ stream_id: string }[]>`
    SELECT stream_id
    FROM swarm.capability_urls
    WHERE capability_id = ${capabilityId}::uuid
      AND workspace_id = ${workspaceId}::uuid
    LIMIT 1
  `;
  const streamId = rows[0]?.stream_id;
  if (!streamId) return await notFound(null);

  const hash = requestHash(auth.actor, command);
  const existingRows = await tx<
    {
      workspace_id: string;
      stream_id: string;
      request_hash: string;
      response: unknown;
    }[]
  >`
    SELECT workspace_id, stream_id, request_hash, response
    FROM swarm.idempotency_keys
    WHERE principal_kind = ${auth.credentialKind}
      AND principal_id = ${canonicalPrincipal(auth.actor)}
      AND command_id = ${commandId}
    LIMIT 1
  `;
  const existing = existingRows[0];
  if (existing) {
    const matches = existing.request_hash === hash &&
      existing.workspace_id === workspaceId &&
      existing.stream_id === streamId;
    await insertAudit(tx, {
      auth,
      commandKind: REVOKE_CAPABILITY_KIND,
      workspaceId,
      streamId,
      outcome: matches ? "replayed" : "conflict",
      reason: matches ? null : "capability_revoke_command_id_conflict",
      detail: ignoredIdentity,
      hash,
    });
    return matches
      ? replayResult(storedResponse(existing.response), REVOKE_CAPABILITY_KIND)
      : { status: 409, body: { error: "command_id_conflict" } };
  }

  // Legal under the revoke-only trigger: revoked_at and revoked_by are the only
  // columns that change.
  const revoked = await tx<{ revoked_at: Date }[]>`
    UPDATE swarm.capability_urls
    SET revoked_at = statement_timestamp(), revoked_by = ${userId}::uuid
    WHERE capability_id = ${capabilityId}::uuid
      AND workspace_id = ${workspaceId}::uuid
      AND revoked_at IS NULL
    RETURNING revoked_at
  `;
  const revokedAt = revoked[0]?.revoked_at;
  if (!revokedAt) return await notFound(streamId);
  await tx`
    INSERT INTO swarm.revocation_tombstones (kind, target_id, created_by)
    VALUES ('capability_url', ${capabilityId}::uuid, ${userId}::uuid)
  `;

  const response: StoredResponse = {
    ok: true,
    event_ids: [],
    capability_id: capabilityId,
    revoked_at: revokedAt.toISOString(),
  };
  const ledgered = await tx<{ command_id: string }[]>`
    INSERT INTO swarm.idempotency_keys (
      principal_kind, principal_id, command_id,
      workspace_id, stream_id, request_hash, response
    ) VALUES (
      ${auth.credentialKind},
      ${canonicalPrincipal(auth.actor)},
      ${commandId},
      ${workspaceId}::uuid,
      ${streamId}::uuid,
      ${hash},
      ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
    )
    ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
    RETURNING command_id
  `;
  if (ledgered.length === 0) {
    throw new LedgerRace(
      auth,
      commandId,
      REVOKE_CAPABILITY_KIND,
      workspaceId,
      streamId,
      hash,
    );
  }

  await insertAudit(tx, {
    auth,
    commandKind: REVOKE_CAPABILITY_KIND,
    workspaceId,
    streamId,
    outcome: "accepted",
    reason: null,
    detail: [ignoredIdentity, `capability_id=${capabilityId}`]
      .filter(Boolean).join("; "),
    hash,
  });
  return {
    status: 200,
    body: {
      status: "accepted",
      ...response,
      min_client_version: minClientVersion,
    },
  };
}

/**
 * BRING A PAUSED AGENT BACK. The one exit from an idle suspension, and the
 * reason "standing" can honestly be the default for an agent added on the web.
 *
 * WHY A SUSPENSION NEEDS AN EXIT AT ALL. A standing grant pauses itself after 14
 * days with no measured use (swarm.prepare_renewal_grant). Before this handler
 * existed that was terminal: a laptop parked over a holiday came back to an
 * agent that could never renew again, and the only remedy was minting a new
 * grant on a new lineage. That was a defensible trade while standing was opt-in
 * behind two confirmation flags. It is not defensible as the default, because
 * the add-agent screen now tells the reader their agent's access does not
 * expire — and the sentence has to be true.
 *
 * WHY IT IS NOT A REDUCER COMMAND. Resume grants nothing, widens nothing, and
 * names no new authority: it clears a lapse flag on a grant whose whole
 * authority was decided when it was minted. Like mintCapabilityUrl and
 * revokeCapabilityUrl it is self-contained and emits no protocol event. What it
 * does emit is a swarm.audit_log row, which is what "audited" means here:
 * outcome, actor, workspace, and the grant id, on refusals as well as successes.
 *
 * WHY THE GATE LIVES IN SQL. swarm.resume_renewal_grant re-reads membership,
 * role, principal ownership, revocation and current suspension under a row lock
 * it takes itself, and returns a stable code. This function never decides
 * eligibility from anything it read separately, so a mistake here cannot widen
 * the gate — the worst it can do is refuse a resume that was allowed.
 *
 * WHAT IT CANNOT DO. It cannot touch a revoked grant. Three fences say so
 * independently: this function's caller returns renewal_grant_revoked, the row
 * trigger raises SWARM_RENEWAL_GRANT_RESUME_AFTER_REVOKE, and a table CHECK
 * refuses the row shape. Revocation stays the only permanent stop.
 */
async function resumeRenewalGrant(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
  route: Route,
  ignoredIdentity: string | null,
): Promise<HttpResult> {
  const { workspaceId, streamId } = route;
  const forbidden: HttpResult = { status: 403, body: { error: "forbidden" } };
  const invalid: HttpResult = { status: 400, body: { error: "invalid_request" } };
  const refuse = async (
    outcome: string,
    reason: string,
    result: HttpResult,
    detail?: string,
  ): Promise<HttpResult> =>
    await auditRefusal(tx, auth, RESUME_RENEWAL_GRANT_KIND, {
      outcome,
      reason,
      detail: [ignoredIdentity, detail].filter(Boolean).join("; ") || null,
      workspaceId,
      streamId,
    }, result);

  /* HUMAN-INTERACTIVE ONLY, and this is the load-bearing line of the whole
     feature. A suspension is imposed ON an agent; if an agent credential could
     lift it, the pause would be a suggestion rather than a control, and a
     credential harvested from a machine nobody has touched in a month would let
     the thief restart the very grant that idleness had stopped. */
  if (auth.credentialKind !== "user" || auth.actor.user === null) {
    return await refuse(
      "authz",
      "renewal_resume_credential_kind_forbidden",
      forbidden,
    );
  }
  const userId = auth.actor.user;
  if (!auth.identityVerified) {
    return await refuse("authz", "renewal_resume_identity_not_verified", forbidden);
  }

  const command = record(body.command);
  const clientBuildKey = Object.hasOwn(body, "client_build")
    ? ["client_build"]
    : [];
  const shapeOk = exactKeys(body, [
    "command_id",
    "client_version",
    ...clientBuildKey,
    "workspace_id",
    "stream",
    "command",
  ]) &&
    typeof body.command_id === "string" &&
    typeof body.client_version === "string" &&
    command !== null &&
    exactKeys(command, ["kind", "renewal_grant_id"]) &&
    typeof command.renewal_grant_id === "string" &&
    UUID_RE.test(command.renewal_grant_id);
  if (command === null || !shapeOk) {
    return await refuse("validation", "renewal_resume_invalid_request", invalid);
  }
  const commandId = body.command_id as string;
  const renewalGrantId = command.renewal_grant_id as string;

  const configRows = await tx<{ value: unknown }[]>`
    SELECT value FROM swarm.config WHERE key = 'min_client_version' LIMIT 1
  `;
  const minClientVersion = configRows[0]?.value;
  const clientVersion = body.client_version as string;
  if (
    typeof minClientVersion !== "string" ||
    compareSemver(clientVersion, minClientVersion) === null
  ) {
    return await refuse(
      "validation",
      "renewal_resume_invalid_client_version",
      invalid,
    );
  }
  if (compareSemver(clientVersion, minClientVersion)! < 0) {
    return await refuse("validation", "renewal_resume_client_unsupported", {
      status: 426,
      body: { error: "upgrade_required", min_client_version: minClientVersion },
    });
  }

  const hash = requestHash(auth.actor, command);
  const existingRows = await tx<
    {
      workspace_id: string;
      stream_id: string;
      request_hash: string;
      response: unknown;
    }[]
  >`
    SELECT workspace_id, stream_id, request_hash, response
    FROM swarm.idempotency_keys
    WHERE principal_kind = ${auth.credentialKind}
      AND principal_id = ${canonicalPrincipal(auth.actor)}
      AND command_id = ${commandId}
    LIMIT 1
  `;
  const existing = existingRows[0];
  if (existing) {
    const matches = existing.request_hash === hash &&
      existing.workspace_id === workspaceId &&
      existing.stream_id === streamId;
    await insertAudit(tx, {
      auth,
      commandKind: RESUME_RENEWAL_GRANT_KIND,
      workspaceId,
      streamId,
      outcome: matches ? "replayed" : "conflict",
      reason: matches ? null : "renewal_resume_command_id_conflict",
      detail: ignoredIdentity,
      hash,
    });
    return matches
      ? replayResult(storedResponse(existing.response), RESUME_RENEWAL_GRANT_KIND)
      : { status: 409, body: { error: "command_id_conflict" } };
  }

  /* The whole gate, in one call, under its own row lock. The returned value is a
     code we assign — never a message, and never classified by parsing one
     (D-053). NULL means the resume happened. */
  let outcomeRows: { resume_outcome: string | null }[];
  try {
    outcomeRows = await tx.savepoint(sp => sp<{ resume_outcome: string | null }[]>`
      SELECT swarm.resume_renewal_grant(
        ${workspaceId}::uuid, ${renewalGrantId}::uuid, ${userId}::uuid
      ) AS resume_outcome
    `);
  } catch (error) {
    // Only our private binding marker is a domain refusal. The savepoint has
    // unwound before auditing; all other SQL errors (including 40001) escape.
    const failure = record(error);
    if (failure?.code !== '22023' || failure.detail !== 'LOCAL_DISCOVERY_BINDING') throw error;
    return await refuse('authz', 'renewal_resume_renewal_resume_forbidden', forbidden,
      `renewal_grant_id=${renewalGrantId}`);
  }
  /* ★ NULL IS THE SUCCESS VALUE, SO IT MUST SURVIVE THE READ.
   *
   * This was `outcomeRows[0]?.resume_outcome ?? "renewal_resume_forbidden"`, and `??` cannot
   * tell the success case from a missing row: NULL coalesced to the refusal string, the check
   * below was therefore always true, and NO RESUME COULD EVER REPORT SUCCESS. The damage went
   * further than a wrong status. `refuse` writes an audit row and RETURNS inside `db.begin`,
   * so the UPDATE that swarm.resume_renewal_grant had already made COMMITTED while the caller
   * was told 403; a retry then answered `renewal_grant_not_suspended`, because the resume it
   * had denied had in fact happened.
   *
   * Same shape as the renewal preflight read at index.ts:4039 (`preflight[0]?.code ?? null`):
   * preserve NULL, refuse only on a code we assign.
   *
   * WHY A REFUSAL BELOW STILL COMMITS, DELIBERATELY. `refuse` must commit — its whole job is
   * to leave an audit row for a decision the caller is not told the reason for, and a rollback
   * would erase that row along with the refusal. That is safe here only because
   * swarm.resume_renewal_grant returns every refusal code BEFORE it writes anything
   * (migration 20260904000001:551-606; the UPDATE at :608-612 is followed immediately by
   * RETURN NULL). So a committed refusal never follows a mutation. The one state that would
   * break that pairing is a missing row, which `SELECT fn(...)` cannot produce; it is treated
   * as impossible and THROWN, which rolls the transaction back rather than guessing. */
  const outcomeRow = outcomeRows[0];
  if (outcomeRow === undefined) {
    throw new Error("resume_renewal_grant returned no row");
  }
  const resumeOutcome = outcomeRow.resume_outcome;
  if (resumeOutcome !== null) {
    /* 403 for every refusal, INCLUDING "no such grant". Distinguishing a grant
       that does not exist from one the caller may not touch is an existence
       oracle across tenants, the same reason revokeCapabilityUrl collapses its
       three refusals into one. The audit row keeps the distinction for the
       operator, who is entitled to it; the caller is not. */
    return await refuse(
      "authz",
      `renewal_resume_${resumeOutcome}`,
      forbidden,
      `renewal_grant_id=${renewalGrantId}`,
    );
  }

  const resumedRows = await tx<{ principal_id: string; resumed_at: Date }[]>`
    SELECT principal_id, resumed_at
    FROM swarm.renewal_grants
    WHERE renewal_grant_id = ${renewalGrantId}::uuid
      AND workspace_id = ${workspaceId}::uuid
  `;
  const resumedAt = resumedRows[0]?.resumed_at;
  const resumedPrincipalId = resumedRows[0]?.principal_id;
  if (!resumedAt || !resumedPrincipalId) {
    throw new Error("grant resume reported success without a resumed_at stamp");
  }
  await tx`SELECT swarm.advance_seat_lifecycle_epoch(${resumedPrincipalId}::uuid, NULL::uuid)`;

  const response: StoredResponse = {
    ok: true,
    event_ids: [],
    renewal_grant_id: renewalGrantId,
    resumed_at: resumedAt.toISOString(),
  };
  const ledgered = await tx<{ command_id: string }[]>`
    INSERT INTO swarm.idempotency_keys (
      principal_kind, principal_id, command_id,
      workspace_id, stream_id, request_hash, response
    ) VALUES (
      ${auth.credentialKind},
      ${canonicalPrincipal(auth.actor)},
      ${commandId},
      ${workspaceId}::uuid,
      ${streamId}::uuid,
      ${hash},
      ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
    )
    ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
    RETURNING command_id
  `;
  if (ledgered.length === 0) {
    throw new LedgerRace(
      auth,
      commandId,
      RESUME_RENEWAL_GRANT_KIND,
      workspaceId,
      streamId,
      hash,
    );
  }

  await insertAudit(tx, {
    auth,
    commandKind: RESUME_RENEWAL_GRANT_KIND,
    workspaceId,
    streamId,
    outcome: "accepted",
    reason: null,
    detail: [ignoredIdentity, `renewal_grant_id=${renewalGrantId}`]
      .filter(Boolean).join("; "),
    hash,
  });
  return {
    status: 200,
    body: {
      status: "accepted",
      ...response,
      min_client_version: minClientVersion,
    },
  };
}

/**
 * The free-tier ceilings §9 P5 makes launch-blocking, for commands that spend a
 * shared resource: outbound invites (transactional email, hence a branded
 * phishing vector), workspace seats, and agent principals.
 *
 * Why these counts are not swarm.rate_buckets, unlike enforceSignalRate: that
 * table is swept hourly of every row whose window_start is older than two hours
 * (migration 20260723000001_p1_schema.sql, purge_expired_rate_buckets), so a
 * *daily* window stored there would silently reset every couple of hours — a
 * cap that reads as enforced and is not. Counting the invitations, memberships,
 * and principals themselves also measures the artifact instead of a proxy for
 * it.
 *
 * The counts are exact rather than best-effort under concurrency: the workspace
 * stream is already locked FOR UPDATE by the caller, so commands into one
 * workspace serialize, and invite_member/create_agent_principal are
 * human-credential-only (§2.3), so the caller also holds the row lock
 * authenticateHuman's upsert took on its own swarm.users row.
 */
async function enforceFreeTierBudget(
  tx: Sql,
  auth: AuthContext,
  route: Route,
  command: ValidatedCommand,
  hash: string,
): Promise<HttpResult | null> {
  const refuse = async (
    reason: string,
    detail: string,
    result: HttpResult,
  ): Promise<HttpResult> => {
    await insertAudit(tx, {
      auth,
      commandKind: command.kind,
      workspaceId: route.workspaceId,
      streamId: route.streamId,
      outcome: result.status === 429 ? "rate_limit" : "quota",
      reason,
      detail,
      hash,
    });
    return result;
  };

  if (command.kind === "invite_member") {
    // Both identity limits are counted under this row lock, so concurrent
    // invites from one person serialize even across workspaces.
    await tx`SELECT user_id FROM swarm.users WHERE user_id=${auth.actor.user}::uuid FOR UPDATE`; const sentRows = await tx<{ sent: string; resets_at: Date | null; live: string }[]>`
      SELECT
        (count(*) + (SELECT count(*) FROM swarm.admin_routine_invitations WHERE owner_user_id=${auth.actor.user}::uuid AND created_at > statement_timestamp() - interval '24 hours'))::text AS sent,
        min(created_at) + interval '24 hours' AS resets_at,
        ((SELECT count(*) FROM swarm.invitations WHERE created_by=${auth.actor.user}::uuid AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > statement_timestamp())
          + (SELECT count(*) FROM swarm.admin_routine_invitations WHERE owner_user_id=${auth.actor.user}::uuid AND invitation_kind='member' AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > statement_timestamp()))::text AS live
      FROM swarm.invitations
      WHERE created_by = ${auth.actor.user}::uuid
        AND created_at > statement_timestamp() - interval '24 hours'
    `;
    if (Number(sentRows[0]?.sent ?? "0") >= INVITE_IDENTITY_DAILY_LIMIT) {
      const resetsAt = (sentRows[0]?.resets_at ?? new Date()).toISOString();
      const detail =
        `identity limit ${INVITE_IDENTITY_DAILY_LIMIT} invites/day; resets at ${resetsAt}`;
      await tx`
        INSERT INTO swarm.security_alerts (kind, subject, detail)
        VALUES (
          'invite_rate_limit',
          'identity',
          ${tx.json({
            workspace_id: route.workspaceId,
            user_id: auth.actor.user,
            limit: INVITE_IDENTITY_DAILY_LIMIT,
            resets_at: resetsAt,
          })}::jsonb
        )
      `;
      return await refuse("invite_rate_limited", detail, {
        status: 429,
        body: {
          error: "rate_limited",
          message: `Invite refused: ${detail}.`,
          limit: INVITE_IDENTITY_DAILY_LIMIT,
          resets_at: resetsAt,
        },
      });
    }

    const live = Number(sentRows[0]?.live ?? "0");
    if (live >= INVITE_IDENTITY_LIVE_LIMIT) {
      return await refuse(
        "invite_live_limit_reached",
        `outstanding invitations: ${live}`,
        {
          status: 403,
          body: {
            error: "invitation_limit_reached",
            message: `You have ${INVITE_IDENTITY_LIVE_LIMIT} invitations waiting to be accepted. Cancel one, or wait for one to be accepted or expire.`,
            limit: INVITE_IDENTITY_LIVE_LIMIT,
          },
        },
      );
    }

    // Seats in use, not members: an outstanding invitation is a seat someone
    // can still walk through, so parking pending invites cannot evade the cap.
    const seatRows = await tx<{ used: string }[]>`
      SELECT (
        (
          SELECT count(*)
          FROM swarm.memberships
          WHERE workspace_id = ${route.workspaceId}::uuid
            AND revoked_at IS NULL
        ) + (
          SELECT count(*)
          FROM swarm.invitations
          WHERE workspace_id = ${route.workspaceId}::uuid
            AND consumed_at IS NULL
            AND revoked_at IS NULL
            AND expires_at > statement_timestamp()
        ) + (SELECT count(*) FROM swarm.admin_routine_invitations WHERE workspace_id=${route.workspaceId}::uuid AND invitation_kind='member' AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > statement_timestamp())
      )::text AS used
    `;
    const used = Number(seatRows[0]?.used ?? "0");
    if (used >= FREE_TIER_MEMBER_LIMIT) {
      return await refuse(
        "workspace_member_limit_reached",
        `seats in use: ${used}`,
        {
          status: 403,
          body: {
            error: "member_limit_reached",
            limit: FREE_TIER_MEMBER_LIMIT,
          },
        },
      );
    }
  }

  if (command.kind === "create_agent_principal") {
    const live = await lockAndCountLivePrincipals(tx, route.workspaceId);
    if (live >= FREE_TIER_PRINCIPAL_LIMIT) {
      return await refuse(
        "workspace_principal_limit_reached",
        `live principals: ${live}`,
        {
          status: 403,
          body: {
            error: "principal_limit_reached",
            limit: FREE_TIER_PRINCIPAL_LIMIT,
          },
        },
      );
    }
    await lockPrincipalName(tx, route, command);
    if (await hostedNameReserved(tx, route.workspaceId, command.name)) {
      return {
        status: 200,
        body: {
          ok: false,
          status: "rejected",
          class: "domain",
          reason: PRINCIPAL_NAME_TAKEN.code,
          event_ids: [],
          events: [],
        },
      };
    }
    if (command.allow_duplicate_name !== true) {
      const taken = await tx<{ principal_id: string }[]>`
        SELECT principal_id
        FROM swarm.agent_principals
        WHERE workspace_id = ${route.workspaceId}::uuid
          AND lower(name) = lower(${command.name})
        LIMIT 1
      `;
      if (taken[0] !== undefined) {
        return {
          status: 200,
          body: {
            ok: false,
            status: "rejected",
            class: "domain",
            reason: PRINCIPAL_NAME_TAKEN.code,
            event_ids: [],
            events: [],
          },
        };
      }
    }
  }

  return null;
}

type ChannelOutcome =
  | {
    ok: true;
    channel?: ChannelRecord;
    members?: ChannelMemberRecord[];
    channel_id?: string;
    left?: boolean;
    preference?: ChannelPreferenceRecord;
    preferences?: ChannelPreferenceRecord[];
    ordered_channel_ids?: string[];
    channel_creation_policy?: ChannelCreationPolicy;
    audit_channel_ids?: string[];
  }
  | {
    ok: false;
    status: number;
    error: string;
    message: string;
    reason: string;
    audit_channel_ids?: string[];
  };

interface ChannelRow {
  channel_id: string;
  workspace_id: string;
  slug: string;
  purpose: string | null;
  created_by_principal: string;
  created_by_kind: CredentialKind;
  created_at: Date;
  archived_at: Date | null;
  visibility: ChannelVisibility;
}

interface ChannelMemberRow {
  channel_id: string;
  workspace_id: string;
  member_kind: "user" | "agent";
  user_id: string | null;
  agent_principal_id: string | null;
  added_by_principal: string;
  added_by_kind: CredentialKind;
  created_at: Date;
  is_manager: boolean;
}

interface ChannelPreferenceRow {
  workspace_id: string;
  channel_id: string | null;
  target_key: string;
  starred: boolean;
  star_rank: number | null;
  involvement: ChannelInvolvement;
  updated_at: Date;
}

function channelRecord(row: ChannelRow): ChannelRecord {
  return {
    channel_id: row.channel_id,
    workspace_id: row.workspace_id,
    slug: row.slug,
    purpose: row.purpose,
    created_by_principal: row.created_by_principal,
    created_by_kind: row.created_by_kind,
    created_at: row.created_at.toISOString(),
    archived_at: row.archived_at === null
      ? null
      : row.archived_at.toISOString(),
    visibility: row.visibility,
  };
}

function channelMemberRecord(row: ChannelMemberRow): ChannelMemberRecord {
  return {
    channel_id: row.channel_id,
    workspace_id: row.workspace_id,
    kind: row.member_kind,
    id: (row.member_kind === "user" ? row.user_id : row.agent_principal_id)!,
    added_by_principal: row.added_by_principal,
    added_by_kind: row.added_by_kind,
    created_at: row.created_at.toISOString(),
    is_manager: row.is_manager,
  };
}

function channelPreferenceRecord(
  row: ChannelPreferenceRow,
): ChannelPreferenceRecord {
  return {
    workspace_id: row.workspace_id,
    channel_id: row.channel_id,
    target_key: row.target_key,
    starred: row.starred,
    star_rank: row.star_rank,
    involvement: row.involvement,
    updated_at: row.updated_at.toISOString(),
  };
}

function authActorIdentity(
  auth: AuthContext,
): { kind: "user" | "agent"; id: string } {
  return {
    kind: auth.credentialKind === "user" ? "user" : "agent",
    id: canonicalPrincipal(auth.actor),
  };
}

async function actorCanAccessChannel(
  tx: Sql,
  workspaceId: string,
  channelId: string | null,
  actorKind: "user" | "agent",
  actorId: string,
): Promise<boolean> {
  if (channelId === null) return true;
  const [row] = await tx<{ allowed: boolean }[]>`
    SELECT swarm.actor_can_access_channel(
      ${workspaceId}::uuid,
      ${channelId}::uuid,
      ${actorKind},
      ${actorId}::uuid
    ) AS allowed
  `;
  return row?.allowed === true;
}

async function isHumanWorkspaceAdmin(
  tx: Sql,
  workspaceId: string,
  auth: AuthContext,
): Promise<boolean> {
  if (auth.credentialKind !== "user" || auth.actor.user === null) return false;
  const [membership] = await tx<{ role: string }[]>`
    SELECT role FROM swarm.memberships
    WHERE workspace_id = ${workspaceId}::uuid
      AND user_id = ${auth.actor.user}::uuid
      AND revoked_at IS NULL
    LIMIT 1
  `;
  return membership?.role === "owner" || membership?.role === "admin";
}

async function canManageChannel(
  tx: Sql,
  workspaceId: string,
  auth: AuthContext,
  row: ChannelRow,
): Promise<boolean> {
  const actor = authActorIdentity(auth);
  if (
    row.created_by_kind === actor.kind &&
    row.created_by_principal === actor.id
  ) {
    return true;
  }
  if (
    row.created_by_kind === "agent" &&
    auth.credentialKind === "user" &&
    auth.actor.user !== null
  ) {
    const [owned] = await tx<{ hit: number }[]>`
      SELECT 1 AS hit
      FROM swarm.agent_principals
      WHERE principal_id = ${row.created_by_principal}::uuid
        AND owner_user_id = ${auth.actor.user}::uuid
      LIMIT 1
    `;
    if (owned !== undefined) return true;
  }
  if (
    row.visibility === "private" &&
    auth.credentialKind === "user" &&
    auth.actor.user !== null
  ) {
    const [promoted] = await tx<{ hit: number }[]>`
      SELECT 1 AS hit
      FROM swarm.channel_members
      WHERE workspace_id = ${workspaceId}::uuid
        AND channel_id = ${row.channel_id}::uuid
        AND member_kind = 'user'
        AND user_id = ${auth.actor.user}::uuid
        AND is_manager = true
      LIMIT 1
    `;
    if (promoted !== undefined) return true;
  }
  return await isHumanWorkspaceAdmin(tx, workspaceId, auth);
}

/**
 * Can this agent lead this channel: a live local agent in the workspace (not turn-only, not a join
 * registrar) whose owner is still a member, and that can read the channel. The same agent rule as
 * swarm.set_workspace_lead, plus channel access; swarm.channel_effective_live_lead re-checks it on
 * every post, so a lead that leaves later simply stops being woken.
 */
async function channelLeadCandidate(
  tx: Sql,
  workspaceId: string,
  channelId: string,
  principalId: string,
): Promise<boolean> {
  const [candidate] = await tx<{ ok: boolean }[]>`
    SELECT EXISTS (
      SELECT 1
      FROM swarm.agent_principals AS p
      JOIN swarm.agent_workspace_memberships AS am
        ON am.principal_id = p.principal_id AND am.workspace_id = ${workspaceId}::uuid AND am.revoked_at IS NULL
      JOIN swarm.memberships AS owner_m
        ON owner_m.workspace_id = ${workspaceId}::uuid AND owner_m.user_id = p.owner_user_id
       AND owner_m.revoked_at IS NULL
      WHERE p.principal_id = ${principalId}::uuid
        AND p.revoked_at IS NULL AND p.transport = 'local' AND NOT p.turn_only
        AND NOT EXISTS (
          SELECT 1 FROM swarm.agent_join_credentials AS j WHERE j.registrar_principal_id = p.principal_id)
        AND swarm.actor_can_access_channel(${workspaceId}::uuid, ${channelId}::uuid, 'agent', p.principal_id)
    ) AS ok
  `;
  return candidate?.ok === true;
}

async function countRemainingLiveHumanManagers(
  tx: Sql,
  workspaceId: string,
  row: ChannelRow,
  excludeUserId: string | null,
): Promise<number> {
  const [res] = await tx<{ cnt: number }[]>`
    SELECT count(*)::integer AS cnt
    FROM swarm.channel_members AS cm
    JOIN swarm.memberships AS wm
      ON wm.workspace_id = cm.workspace_id
     AND wm.user_id = cm.user_id
     AND wm.revoked_at IS NULL
    WHERE cm.workspace_id = ${workspaceId}::uuid
      AND cm.channel_id = ${row.channel_id}::uuid
      AND cm.member_kind = 'user'
      AND (${excludeUserId}::uuid IS NULL OR cm.user_id <> ${excludeUserId}::uuid)
      AND (
        cm.is_manager = true
        OR wm.role IN ('owner', 'admin')
        OR (${row.created_by_kind} = 'user' AND ${row.created_by_principal}::uuid = cm.user_id)
        OR (
          ${row.created_by_kind} = 'agent'
          AND EXISTS (
            SELECT 1 FROM swarm.agent_principals AS p
            WHERE p.principal_id = ${row.created_by_principal}::uuid
              AND p.owner_user_id = cm.user_id
          )
        )
      )
  `;
  return res?.cnt ?? 0;
}

async function validateLiveWorkspaceMembers(
  tx: Sql,
  route: Route,
  members: readonly ChannelMemberRef[],
): Promise<ChannelOutcome | null> {
  for (const entry of members) {
    const live = entry.kind === "user"
      ? await signalUserTargetIsLive(tx, route, entry.id)
      : await signalAgentTargetIsLive(tx, route, entry.id);
    if (!live) {
      return {
        ok: false,
        status: 403,
        error: "channel_member_not_in_workspace",
        message: "Every channel member must belong to this workspace.",
        reason: "channel_member_not_in_workspace",
      };
    }
  }
  return null;
}

async function insertChannelMembers(
  tx: Sql,
  workspaceId: string,
  channelId: string,
  addedBy: { kind: "user" | "agent"; id: string },
  members: readonly ChannelMemberRef[],
  managerUserIds?: ReadonlySet<string>,
): Promise<void> {
  const seen = new Set<string>();
  for (const entry of members) {
    const normalizedId = entry.id.toLowerCase();
    const key = `${entry.kind}:${normalizedId}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const isManager = entry.kind === "user" &&
      (managerUserIds?.has(normalizedId) ?? false);
    await tx`
      INSERT INTO swarm.channel_members (
        workspace_id, channel_id, member_kind, user_id, agent_principal_id,
        is_manager, added_by_kind, added_by_principal, created_at
      ) VALUES (
        ${workspaceId}::uuid,
        ${channelId}::uuid,
        ${entry.kind},
        ${entry.kind === "user" ? normalizedId : null}::uuid,
        ${entry.kind === "agent" ? normalizedId : null}::uuid,
        ${isManager}::boolean,
        ${addedBy.kind},
        ${addedBy.id}::uuid,
        statement_timestamp()
      )
      ON CONFLICT (workspace_id, channel_id, member_key) DO NOTHING
    `;
  }
}

async function channelMemberRecords(
  tx: Sql,
  workspaceId: string,
  channelId: string,
): Promise<ChannelMemberRecord[]> {
  const rows = await tx<ChannelMemberRow[]>`
    SELECT
      m.channel_id,
      m.workspace_id,
      m.member_kind,
      m.user_id,
      m.agent_principal_id,
      m.added_by_principal,
      m.added_by_kind,
      m.created_at,
      m.is_manager
    FROM swarm.channel_members AS m
    WHERE m.workspace_id = ${workspaceId}::uuid
      AND m.channel_id = ${channelId}::uuid
      AND swarm.actor_can_access_channel(
        m.workspace_id,
        m.channel_id,
        m.member_kind,
        COALESCE(m.user_id, m.agent_principal_id)
      )
    ORDER BY m.created_at ASC, m.member_kind ASC, m.member_key ASC
  `;
  return rows.map(channelMemberRecord);
}

/** Live slugs accessible to the caller in the route's workspace, for generated refusal copy. */
async function liveChannelSlugs(
  tx: Sql,
  route: Route,
  auth: AuthContext,
): Promise<string[]> {
  const actor = authActorIdentity(auth);
  const rows = await tx<{ slug: string }[]>`
    SELECT slug FROM swarm.channels
    WHERE workspace_id = ${route.workspaceId}::uuid
      AND archived_at IS NULL
      AND swarm.actor_can_access_channel(
        workspace_id,
        channel_id,
        ${actor.kind},
        ${actor.id}::uuid
      )
    ORDER BY slug
    LIMIT 200
  `;
  return rows.map((row) => row.slug);
}

async function accessibleStarOrderAuditChannelIds(
  tx: Sql,
  workspaceId: string,
  userId: string,
  channelIds: readonly (string | null)[],
): Promise<string[] | undefined> {
  const distinctIds = [
    ...new Set(
      channelIds.filter((id): id is string => typeof id === "string" && UUID_RE.test(id)),
    ),
  ];
  if (distinctIds.length === 0) {
    return undefined;
  }
  const rows = await tx<{ channel_id: string }[]>`
    SELECT channel_id
    FROM swarm.channels
    WHERE workspace_id = ${workspaceId}::uuid
      AND channel_id = ANY(${distinctIds}::uuid[])
      AND swarm.actor_can_access_channel(
        workspace_id,
        channel_id,
        'user',
        ${userId}::uuid
      )
  `;
  return rows.length > 0
    ? rows.map((row) => row.channel_id)
    : undefined;
}

/**
 * Channel authority. Every write is pinned to the route's workspace, so a
 * client-supplied channel_id from another tenant resolves to nothing rather
 * than to somebody else's row.
 */
async function applyChannelCommand(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  command: ChannelCommand,
): Promise<ChannelOutcome> {
  const actor = authActorIdentity(auth);

  /* A channel's lead is a person's setting, like the workspace lead: an agent credential is refused
   * before the channel is looked up, so the answer says nothing about it. */
  if (command.kind === "set_channel_lead" && (auth.credentialKind !== "user" || auth.actor.user === null)) {
    return {
      ok: false,
      status: 403,
      error: "forbidden",
      message: "Only a person can choose a channel's lead.",
      reason: "credential_kind_forbidden",
    };
  }

  if (command.kind === "channel_preference_set") {
    if (auth.credentialKind !== "user" || auth.actor.user === null) {
      return {
        ok: false,
        status: 403,
        error: "channel_forbidden",
        message:
          "Channel stars and notification settings belong to a signed-in person.",
        reason: "channel_preference_requires_user",
      };
    }
    const userId = auth.actor.user;
    await tx`SELECT pg_advisory_xact_lock(hashtextextended(${`channel-prefs:${route.workspaceId}:${userId}`}, 0))`;
    if (command.channel_id !== null) {
      const [found] = await tx<{ channel_id: string }[]>`
        SELECT channel_id FROM swarm.channels
        WHERE workspace_id = ${route.workspaceId}::uuid
          AND channel_id = ${command.channel_id}::uuid
          AND swarm.actor_can_access_channel(
            workspace_id,
            channel_id,
            'user',
            ${userId}::uuid
          )
        LIMIT 1
      `;
      if (found === undefined) {
        return {
          ok: false,
          status: 404,
          error: "channel_not_found",
          message: "There is no channel with that id in this workspace.",
          reason: "channel_not_found",
        };
      }
    }
    const targetKey = command.channel_id ?? "general";
    const [existing] = await tx<ChannelPreferenceRow[]>`
      SELECT workspace_id, channel_id, target_key, starred, star_rank, involvement, updated_at
      FROM swarm.channel_preferences
      WHERE workspace_id = ${route.workspaceId}::uuid
        AND user_id = ${userId}::uuid
        AND target_key = ${targetKey}
      LIMIT 1
    `;
    const nextStarred = command.starred !== undefined
      ? command.starred
      : (existing?.starred ?? false);
    const nextInvolvement = command.involvement !== undefined
      ? command.involvement
      : (existing?.involvement ?? "everything");
    let nextStarRank: number | null = null;
    if (nextStarred) {
      if (existing?.starred && existing.star_rank !== null) {
        nextStarRank = existing.star_rank;
      } else {
        const [rankRow] = await tx<{ next_rank: number }[]>`
          SELECT (COALESCE(MAX(star_rank), -1) + 1)::integer AS next_rank
          FROM swarm.channel_preferences
          WHERE workspace_id = ${route.workspaceId}::uuid
            AND user_id = ${userId}::uuid
            AND starred = true
        `;
        nextStarRank = rankRow?.next_rank ?? 0;
      }
    }
    const saved = await tx<ChannelPreferenceRow[]>`
      INSERT INTO swarm.channel_preferences (
        workspace_id, user_id, channel_id, starred, star_rank, involvement, updated_at
      ) VALUES (
        ${route.workspaceId}::uuid,
        ${userId}::uuid,
        ${command.channel_id}::uuid,
        ${nextStarred}::boolean,
        ${nextStarRank}::integer,
        ${nextInvolvement},
        statement_timestamp()
      )
      ON CONFLICT (workspace_id, user_id, target_key) DO UPDATE
      SET starred = EXCLUDED.starred,
          star_rank = EXCLUDED.star_rank,
          involvement = EXCLUDED.involvement,
          updated_at = statement_timestamp()
      RETURNING workspace_id, channel_id, target_key, starred, star_rank, involvement, updated_at
    `;
    return {
      ok: true,
      preference: channelPreferenceRecord(saved[0]!),
      ...(command.channel_id !== null ? { audit_channel_ids: [command.channel_id] } : {}),
    };
  }

  if (command.kind === "channel_star_reorder") {
    if (auth.credentialKind !== "user" || auth.actor.user === null) {
      return {
        ok: false,
        status: 403,
        error: "channel_forbidden",
        message:
          "Channel stars and notification settings belong to a signed-in person.",
        reason: "channel_preference_requires_user",
      };
    }
    const userId = auth.actor.user;
    await tx`SELECT pg_advisory_xact_lock(hashtextextended(${`channel-prefs:${route.workspaceId}:${userId}`}, 0))`;
    const starredRows = await tx<ChannelPreferenceRow[]>`
      SELECT workspace_id, channel_id, target_key, starred, star_rank, involvement, updated_at
      FROM swarm.channel_preferences
      WHERE workspace_id = ${route.workspaceId}::uuid
        AND user_id = ${userId}::uuid
        AND starred = true
        AND (
          channel_id IS NULL
          OR swarm.actor_can_access_channel(
            workspace_id,
            channel_id,
            'user',
            ${userId}::uuid
          )
        )
      ORDER BY star_rank ASC, target_key ASC
    `;
    const starredSet = new Set(starredRows.map((row) => row.target_key));
    const requestedKeys = command.channel_ids.map((id) =>
      id === null ? "general" : id
    );
    for (const key of requestedKeys) {
      if (!starredSet.has(key)) {
        const auditChannelIds = await accessibleStarOrderAuditChannelIds(
          tx,
          route.workspaceId,
          userId,
          command.channel_ids,
        );
        return {
          ok: false,
          status: 409,
          error: "channel_star_mismatch",
          message: "Every channel in channel_ids must already be starred.",
          reason: "channel_not_starred",
          ...(auditChannelIds !== undefined ? { audit_channel_ids: auditChannelIds } : {}),
        };
      }
    }
    const requestedSet = new Set(requestedKeys);
    const fullKeys = [
      ...requestedKeys,
      ...starredRows
        .map((row) => row.target_key)
        .filter((key) => !requestedSet.has(key)),
    ];
    const updatedRows = await tx<ChannelPreferenceRow[]>`
      UPDATE swarm.channel_preferences AS p
      SET star_rank = (ord.pos - 1)::integer,
          updated_at = statement_timestamp()
      FROM unnest(${fullKeys}::text[]) WITH ORDINALITY AS ord(target_key, pos)
      WHERE p.workspace_id = ${route.workspaceId}::uuid
        AND p.user_id = ${userId}::uuid
        AND p.target_key = ord.target_key
      RETURNING p.workspace_id, p.channel_id, p.target_key, p.starred, p.star_rank, p.involvement, p.updated_at
    `;
    updatedRows.sort((a, b) => (a.star_rank ?? 0) - (b.star_rank ?? 0));
    const nonGeneralIds = [
      ...new Set(command.channel_ids.filter((id): id is string => id !== null)),
    ];
    return {
      ok: true,
      preferences: updatedRows.map(channelPreferenceRecord),
      ...(nonGeneralIds.length > 0 ? { audit_channel_ids: nonGeneralIds } : {}),
    };
  }

  if (command.kind === "channel_reorder") {
    if (!(await isHumanWorkspaceAdmin(tx, route.workspaceId, auth))) {
      return {
        ok: false,
        status: 403,
        error: "channel_forbidden",
        message: "Only a workspace owner or admin can reorder channels.",
        reason: "channel_reorder_requires_admin",
      };
    }
    const adminUserId = auth.actor.user!;
    await tx`SELECT pg_advisory_xact_lock(hashtextextended(${`channel-order:${route.workspaceId}`}, 0))`;
    const allChannels = await tx<{ channel_id: string; accessible: boolean }[]>`
      SELECT
        channel_id,
        swarm.actor_can_access_channel(
          workspace_id,
          channel_id,
          'user',
          ${adminUserId}::uuid
        ) AS accessible
      FROM swarm.channels
      WHERE workspace_id = ${route.workspaceId}::uuid
      ORDER BY CASE WHEN sort_rank > 0 THEN 0 ELSE 1 END, sort_rank ASC, slug ASC, channel_id ASC
    `;
    const accessibleSet = new Set(
      allChannels.filter((row) => row.accessible).map((row) => row.channel_id),
    );
    for (const id of command.channel_ids) {
      if (!accessibleSet.has(id)) {
        return {
          ok: false,
          status: 404,
          error: "channel_not_found",
          message: "There is no channel with that id in this workspace.",
          reason: "channel_not_found",
        };
      }
    }
    const requestedSet = new Set(command.channel_ids);
    const fullIds = [
      ...command.channel_ids,
      ...allChannels
        .map((row) => row.channel_id)
        .filter((id) => !requestedSet.has(id)),
    ];
    await tx`
      UPDATE swarm.channels AS c
      SET sort_rank = ord.pos::integer
      FROM unnest(${fullIds}::uuid[]) WITH ORDINALITY AS ord(channel_id, pos)
      WHERE c.workspace_id = ${route.workspaceId}::uuid
        AND c.channel_id = ord.channel_id
    `;
    const reorderAuditIds = [...new Set(command.channel_ids)];
    return {
      ok: true,
      ordered_channel_ids: fullIds.filter((id) => accessibleSet.has(id)),
      ...(reorderAuditIds.length > 0 ? { audit_channel_ids: reorderAuditIds } : {}),
    };
  }

  if (command.kind === "workspace_channel_policy_set") {
    if (!(await isHumanWorkspaceAdmin(tx, route.workspaceId, auth))) {
      return {
        ok: false,
        status: 403,
        error: "channel_forbidden",
        message:
          "Only a workspace owner or admin can change who may create channels.",
        reason: "channel_policy_requires_admin",
      };
    }
    const [updatedWs] = await tx<
      { channel_creation_policy: ChannelCreationPolicy }[]
    >`
      UPDATE swarm.workspaces
      SET channel_creation_policy = ${command.channel_creation_policy}
      WHERE workspace_id = ${route.workspaceId}::uuid
        AND archived_at IS NULL
      RETURNING channel_creation_policy
    `;
    if (updatedWs === undefined) {
      return {
        ok: false,
        status: 404,
        error: "workspace_not_found",
        message: "Workspace not found.",
        reason: "workspace_not_found",
      };
    }
    return {
      ok: true,
      channel_creation_policy: updatedWs.channel_creation_policy,
    };
  }

  // Create, rename, and slug-changing updates check a name, then write it. Two at once in one
  // workspace would both pass the check and the second write would hit the unique index as a
  // server error, so they take this workspace's channel-name lock first.
  if (
    command.kind === "channel_create" ||
    command.kind === "channel_rename" ||
    (command.kind === "channel_update" && command.slug !== undefined)
  ) {
    await tx`SELECT pg_advisory_xact_lock(hashtextextended(${`channel-names:${route.workspaceId}`}, 0))`;
  }
  if (command.kind === "channel_create") {
    const [wsPolicy] = await tx<{ channel_creation_policy: ChannelCreationPolicy }[]>`
      SELECT channel_creation_policy FROM swarm.workspaces
      WHERE workspace_id = ${route.workspaceId}::uuid
      LIMIT 1
    `;
    if (
      wsPolicy?.channel_creation_policy === "admins" &&
      !(await isHumanWorkspaceAdmin(tx, route.workspaceId, auth))
    ) {
      return {
        ok: false,
        status: 403,
        error: "channel_forbidden",
        message:
          "Only a workspace owner or admin can create channels in this workspace.",
        reason: "channel_creation_requires_admin",
      };
    }
    if (command.visibility === "private" && command.members !== undefined) {
      const memberFailure = await validateLiveWorkspaceMembers(
        tx,
        route,
        command.members,
      );
      if (memberFailure !== null) return memberFailure;
    }
    const existing = await tx<ChannelRow[]>`
      SELECT channel_id, workspace_id, slug, purpose,
             created_by_principal, created_by_kind, created_at, archived_at, visibility
      FROM swarm.channels
      WHERE workspace_id = ${route.workspaceId}::uuid
        AND lower(slug) = ${command.slug}
      LIMIT 1
    `;
    if (existing[0] !== undefined) {
      const existingAccessible = await actorCanAccessChannel(
        tx,
        route.workspaceId,
        existing[0].channel_id,
        actor.kind,
        actor.id,
      );
      return {
        ok: false,
        status: 409,
        error: "channel_exists",
        message: !existingAccessible
          ? `This workspace already has a channel named ${command.slug}.`
          : existing[0].archived_at === null
          ? `This workspace already has a channel named ${command.slug}. Post to it instead.`
          : `An archived channel is named ${command.slug}. Pick another name, or have its creator or a workspace owner or admin rename the archived channel to free this one.`,
        reason: "channel_slug_taken",
        ...(existingAccessible ? { audit_channel_ids: [existing[0].channel_id] } : {}),
      };
    }
    // Lock order: channel-names:<ws> before channel-order:<ws>.
    await tx`SELECT pg_advisory_xact_lock(hashtextextended(${`channel-order:${route.workspaceId}`}, 0))`;
    const [rankRow] = await tx<{ next_rank: number }[]>`
      SELECT CASE
        WHEN COALESCE(MAX(sort_rank), 0) > 0 THEN MAX(sort_rank) + 1
        ELSE 0
      END::integer AS next_rank
      FROM swarm.channels
      WHERE workspace_id = ${route.workspaceId}::uuid
    `;
    const rows = await tx<ChannelRow[]>`
      INSERT INTO swarm.channels (
        channel_id, workspace_id, slug, purpose, sort_rank, visibility,
        created_by_principal, created_by_kind, created_at
      ) VALUES (
        ${crypto.randomUUID()}::uuid,
        ${route.workspaceId}::uuid,
        ${command.slug},
        ${command.purpose},
        ${rankRow?.next_rank ?? 0}::integer,
        ${command.visibility},
        ${actor.id}::uuid,
        ${actor.kind},
        statement_timestamp()
      )
      RETURNING channel_id, workspace_id, slug, purpose,
                created_by_principal, created_by_kind, created_at, archived_at, visibility
    `;
    const row = rows[0];
    if (row === undefined) throw new Error("channel insert did not return a row");
    if (row.visibility === "private") {
      const seed: ChannelMemberRef[] = [{ kind: actor.kind, id: actor.id }];
      const managerUsers = new Set<string>();
      if (actor.kind === "user") {
        managerUsers.add(actor.id.toLowerCase());
      }
      if (actor.kind === "agent") {
        const [ownerRow] = await tx<{ owner_user_id: string }[]>`
          SELECT owner_user_id FROM swarm.agent_principals
          WHERE principal_id = ${actor.id}::uuid
          LIMIT 1
        `;
        if (ownerRow !== undefined) {
          seed.push({ kind: "user", id: ownerRow.owner_user_id });
          managerUsers.add(ownerRow.owner_user_id.toLowerCase());
        }
      }
      if (command.members !== undefined) {
        seed.push(...command.members);
      }
      await insertChannelMembers(
        tx,
        route.workspaceId,
        row.channel_id,
        actor,
        seed,
        managerUsers,
      );
      return {
        ok: true,
        channel: channelRecord(row),
        members: await channelMemberRecords(tx, route.workspaceId, row.channel_id),
        audit_channel_ids: [row.channel_id],
      };
    }
    return {
      ok: true,
      channel: channelRecord(row),
      audit_channel_ids: [row.channel_id],
    };
  }

  // Serialize membership, visibility, and last-manager transitions per channel.
  await tx`SELECT pg_advisory_xact_lock(hashtextextended(${`channel-access:${route.workspaceId}:${command.channel_id}`}, 0))`;

  const current = await tx<ChannelRow[]>`
    SELECT channel_id, workspace_id, slug, purpose,
           created_by_principal, created_by_kind, created_at, archived_at, visibility
    FROM swarm.channels
    WHERE workspace_id = ${route.workspaceId}::uuid
      AND channel_id = ${command.channel_id}::uuid
    LIMIT 1
  `;
  const row = current[0];
  if (
    row === undefined ||
    (
      row.visibility === "private" &&
      !(await actorCanAccessChannel(
        tx,
        route.workspaceId,
        row.channel_id,
        actor.kind,
        actor.id,
      ))
    )
  ) {
    return {
      ok: false,
      status: 404,
      error: "channel_not_found",
      message: "There is no channel with that id in this workspace.",
      reason: "channel_not_found",
    };
  }

  const outcome = await applyAccessibleChannelCommand(
    tx,
    route,
    auth,
    actor,
    command,
    row,
  );
  return { ...outcome, audit_channel_ids: [row.channel_id] };
}

async function applyAccessibleChannelCommand(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  actor: { kind: "user" | "agent"; id: string },
  command: Extract<ChannelCommand, { channel_id: string }>,
  row: ChannelRow,
): Promise<ChannelOutcome> {
  if (command.kind === "channel_leave") {
    if (row.visibility !== "private") {
      return {
        ok: false,
        status: 409,
        error: "channel_is_open",
        message:
          "Everyone in this workspace belongs to an open channel, so you cannot leave it. Mute it instead.",
        reason: "channel_is_open",
      };
    }
    if (actor.kind === "user") {
      const remainingManagers = await countRemainingLiveHumanManagers(
        tx,
        route.workspaceId,
        row,
        actor.id,
      );
      if (remainingManagers === 0) {
        return {
          ok: false,
          status: 409,
          error: "channel_last_manager",
          message:
            "Every private channel needs at least one person who can manage it. Add a workspace owner or admin before leaving, or archive the channel.",
          reason: "channel_last_manager",
        };
      }
      await tx`
        DELETE FROM swarm.channel_members
        WHERE workspace_id = ${route.workspaceId}::uuid
          AND channel_id = ${row.channel_id}::uuid
          AND member_kind = 'user'
          AND user_id = ${actor.id}::uuid
      `;
      await tx`
        UPDATE swarm.channel_preferences
        SET starred = false,
            star_rank = NULL,
            involvement = 'everything',
            updated_at = statement_timestamp()
        WHERE workspace_id = ${route.workspaceId}::uuid
          AND user_id = ${actor.id}::uuid
          AND channel_id = ${row.channel_id}::uuid
      `;
    } else {
      await tx`
        DELETE FROM swarm.channel_members
        WHERE workspace_id = ${route.workspaceId}::uuid
          AND channel_id = ${row.channel_id}::uuid
          AND member_kind = 'agent'
          AND agent_principal_id = ${actor.id}::uuid
      `;
    }
    return { ok: true, channel_id: row.channel_id, left: true };
  }

  if (!(await canManageChannel(tx, route.workspaceId, auth, row))) {
    return {
      ok: false,
      status: 403,
      error: "channel_forbidden",
      message:
        "Only the channel's creator or a workspace owner or admin can change, archive, unarchive or manage members of it.",
      reason: "channel_not_creator_or_admin",
    };
  }

  if (command.kind === "set_channel_lead") {
    if (
      command.lead_mode === "agent" &&
      !(await channelLeadCandidate(tx, route.workspaceId, row.channel_id, command.principal_id!))
    ) {
      return {
        ok: false,
        status: 403,
        error: "channel_lead_not_eligible",
        message:
          "A channel lead must be a live local agent in this workspace that is not turn-only and can read this channel. Nothing changed.",
        reason: "channel_lead_not_eligible",
      };
    }
    const [updated] = await tx<(ChannelRow & { lead_mode: ChannelLeadMode; lead_agent_principal_id: string | null })[]>`
      UPDATE swarm.channels
      SET lead_mode = ${command.lead_mode},
          lead_agent_principal_id = ${command.principal_id}::uuid
      WHERE workspace_id = ${route.workspaceId}::uuid
        AND channel_id = ${row.channel_id}::uuid
      RETURNING channel_id, workspace_id, slug, purpose,
                created_by_principal, created_by_kind, created_at, archived_at, visibility,
                lead_mode, lead_agent_principal_id
    `;
    return {
      ok: true,
      channel: {
        ...channelRecord(updated!),
        lead_mode: updated!.lead_mode,
        lead_agent_principal_id: updated!.lead_agent_principal_id,
      },
    };
  }

  if (command.kind === "channel_member_add") {
    if (row.visibility !== "private") {
      return {
        ok: false,
        status: 409,
        error: "channel_is_open",
        message:
          "Everyone in this workspace already has access to an open channel.",
        reason: "channel_is_open",
      };
    }
    const memberFailure = await validateLiveWorkspaceMembers(
      tx,
      route,
      command.members,
    );
    if (memberFailure !== null) return memberFailure;
    await insertChannelMembers(
      tx,
      route.workspaceId,
      row.channel_id,
      actor,
      command.members,
    );
    return {
      ok: true,
      channel: channelRecord(row),
      members: await channelMemberRecords(tx, route.workspaceId, row.channel_id),
    };
  }

  if (command.kind === "channel_member_remove") {
    if (row.visibility !== "private") {
      return {
        ok: false,
        status: 409,
        error: "channel_is_open",
        message:
          "Everyone in this workspace belongs to an open channel, so individual members cannot be removed.",
        reason: "channel_is_open",
      };
    }
    if (command.member.kind === "user") {
      const remainingManagers = await countRemainingLiveHumanManagers(
        tx,
        route.workspaceId,
        row,
        command.member.id,
      );
      if (remainingManagers === 0) {
        return {
          ok: false,
          status: 409,
          error: "channel_last_manager",
          message:
            "Every private channel needs at least one person who can manage it. Add another workspace owner or admin before removing the last manager.",
          reason: "channel_last_manager",
        };
      }
      await tx`
        DELETE FROM swarm.channel_members
        WHERE workspace_id = ${route.workspaceId}::uuid
          AND channel_id = ${row.channel_id}::uuid
          AND member_kind = 'user'
          AND user_id = ${command.member.id}::uuid
      `;
      await tx`
        UPDATE swarm.channel_preferences
        SET starred = false,
            star_rank = NULL,
            involvement = 'everything',
            updated_at = statement_timestamp()
        WHERE workspace_id = ${route.workspaceId}::uuid
          AND user_id = ${command.member.id}::uuid
          AND channel_id = ${row.channel_id}::uuid
      `;
    } else {
      await tx`
        DELETE FROM swarm.channel_members
        WHERE workspace_id = ${route.workspaceId}::uuid
          AND channel_id = ${row.channel_id}::uuid
          AND member_kind = 'agent'
          AND agent_principal_id = ${command.member.id}::uuid
      `;
    }
    return {
      ok: true,
      channel: channelRecord(row),
      members: await channelMemberRecords(tx, route.workspaceId, row.channel_id),
    };
  }

  if (command.kind === "channel_archive") {
    /* Archiving twice is an accepted no-op: the caller's intent already holds,
     * and the append-only habit of this codebase is not to invent a conflict
     * where the end state is the one that was asked for. */
    const rows = await tx<ChannelRow[]>`
      UPDATE swarm.channels
      SET archived_at = COALESCE(archived_at, statement_timestamp())
      WHERE workspace_id = ${route.workspaceId}::uuid
        AND channel_id = ${command.channel_id}::uuid
      RETURNING channel_id, workspace_id, slug, purpose,
                created_by_principal, created_by_kind, created_at, archived_at, visibility
    `;
    return { ok: true, channel: channelRecord(rows[0]!) };
  }

  if (command.kind === "channel_unarchive") {
    /* Unarchiving an active channel is the symmetric no-op: the end state is live,
     * and the unique index on (workspace_id, lower(slug)) already held while archived. */
    const rows = await tx<ChannelRow[]>`
      UPDATE swarm.channels
      SET archived_at = NULL
      WHERE workspace_id = ${route.workspaceId}::uuid
        AND channel_id = ${command.channel_id}::uuid
      RETURNING channel_id, workspace_id, slug, purpose,
                created_by_principal, created_by_kind, created_at, archived_at, visibility
    `;
    return { ok: true, channel: channelRecord(rows[0]!) };
  }

  const nextSlug = command.slug;
  if (nextSlug !== undefined) {
    const clash = await tx<{ channel_id: string }[]>`
      SELECT channel_id FROM swarm.channels
      WHERE workspace_id = ${route.workspaceId}::uuid
        AND lower(slug) = ${nextSlug}
        AND channel_id <> ${command.channel_id}::uuid
      LIMIT 1
    `;
    if (clash[0] !== undefined) {
      return {
        ok: false,
        status: 409,
        error: "channel_exists",
        message:
          `This workspace already has a channel named ${nextSlug}.`,
        reason: "channel_slug_taken",
      };
    }
  }
  const writePurpose = command.kind === "channel_update" &&
    command.purpose !== undefined;
  const nextVisibility = command.kind === "channel_update"
    ? command.visibility
    : undefined;
  if (
    command.kind === "channel_update" &&
    row.visibility === "private" &&
    nextVisibility === "open"
  ) {
    return {
      ok: false,
      status: 409,
      error: CHANNEL_CANNOT_REOPEN_PRIVATE_ERROR,
      message: CHANNEL_CANNOT_REOPEN_PRIVATE_TEXT,
      reason: CHANNEL_CANNOT_REOPEN_PRIVATE_ERROR,
    };
  }
  if (
    command.kind === "channel_update" &&
    nextVisibility === "private" &&
    command.members !== undefined
  ) {
    const memberFailure = await validateLiveWorkspaceMembers(
      tx,
      route,
      command.members,
    );
    if (memberFailure !== null) return memberFailure;
  }

  const updated = await tx<ChannelRow[]>`
    UPDATE swarm.channels
    SET slug = CASE WHEN ${nextSlug !== undefined}::boolean THEN ${nextSlug ?? null}::text ELSE slug END,
        purpose = CASE WHEN ${writePurpose}::boolean THEN ${writePurpose ? command.purpose! : null}::text ELSE purpose END,
        visibility = CASE WHEN ${nextVisibility !== undefined}::boolean THEN ${nextVisibility ?? null}::text ELSE visibility END
    WHERE workspace_id = ${route.workspaceId}::uuid
      AND channel_id = ${command.channel_id}::uuid
    RETURNING channel_id, workspace_id, slug, purpose,
              created_by_principal, created_by_kind, created_at, archived_at, visibility
  `;
  const updatedRow = updated[0]!;
  if (command.kind === "channel_update" && nextVisibility === "private") {
    const seed: ChannelMemberRef[] = [];
    const managerUsers = new Set<string>();
    if (row.visibility === "open") {
      seed.push({ kind: actor.kind, id: actor.id });
      if (actor.kind === "user") {
        managerUsers.add(actor.id.toLowerCase());
      } else {
        const [ownerRow] = await tx<{ owner_user_id: string }[]>`
          SELECT owner_user_id FROM swarm.agent_principals
          WHERE principal_id = ${actor.id}::uuid
          LIMIT 1
        `;
        if (ownerRow !== undefined) {
          seed.push({ kind: "user", id: ownerRow.owner_user_id });
          managerUsers.add(ownerRow.owner_user_id.toLowerCase());
        }
      }
      if (row.created_by_kind === "user") {
        if (await signalUserTargetIsLive(tx, route, row.created_by_principal)) {
          seed.push({ kind: "user", id: row.created_by_principal });
          managerUsers.add(row.created_by_principal.toLowerCase());
        }
      } else {
        if (await signalAgentTargetIsLive(tx, route, row.created_by_principal)) {
          seed.push({ kind: "agent", id: row.created_by_principal });
        }
        const [creatorOwner] = await tx<{ owner_user_id: string }[]>`
          SELECT owner_user_id FROM swarm.agent_principals
          WHERE principal_id = ${row.created_by_principal}::uuid
          LIMIT 1
        `;
        if (
          creatorOwner !== undefined &&
          await signalUserTargetIsLive(tx, route, creatorOwner.owner_user_id)
        ) {
          seed.push({ kind: "user", id: creatorOwner.owner_user_id });
          managerUsers.add(creatorOwner.owner_user_id.toLowerCase());
        }
      }
    }
    if (command.members !== undefined) {
      seed.push(...command.members);
    }
    if (seed.length > 0) {
      await insertChannelMembers(
        tx,
        route.workspaceId,
        updatedRow.channel_id,
        actor,
        seed,
        managerUsers,
      );
    }
    if (row.visibility === "open") {
      /* A channel lead named while the channel was open keeps leading only if it was admitted
       * here; otherwise the channel goes back to the workspace lead, as when a lead is removed. */
      await tx`
        UPDATE swarm.channels AS c
        SET lead_mode = 'workspace', lead_agent_principal_id = NULL
        WHERE c.workspace_id = ${route.workspaceId}::uuid
          AND c.channel_id = ${updatedRow.channel_id}::uuid
          AND c.lead_mode = 'agent'
          AND NOT EXISTS (
            SELECT 1 FROM swarm.channel_members AS m
            WHERE m.workspace_id = c.workspace_id AND m.channel_id = c.channel_id
              AND m.member_kind = 'agent' AND m.agent_principal_id = c.lead_agent_principal_id
          )
      `;
      await tx`
        UPDATE swarm.channel_preferences AS p
        SET starred = false,
            star_rank = NULL,
            involvement = 'everything',
            updated_at = statement_timestamp()
        WHERE p.workspace_id = ${route.workspaceId}::uuid
          AND p.channel_id = ${updatedRow.channel_id}::uuid
          AND NOT EXISTS (
            SELECT 1 FROM swarm.channel_members AS cm
            WHERE cm.workspace_id = p.workspace_id
              AND cm.channel_id = p.channel_id
              AND cm.member_kind = 'user'
              AND cm.user_id = p.user_id
          )
      `;
    }
    return {
      ok: true,
      channel: channelRecord(updatedRow),
      members: await channelMemberRecords(
        tx,
        route.workspaceId,
        updatedRow.channel_id,
      ),
    };
  }
  return { ok: true, channel: channelRecord(updatedRow) };
}

interface SignalChannelResolution {
  ok: boolean;
  channelId: string | null;
  auditChannelId?: string | null;
  status?: number;
  error?: string;
  message?: string;
  reason?: string;
}

/**
 * Slug to id, WITHIN THE ROUTE'S WORKSPACE. A client-supplied identifier is
 * never trusted, so cross-tenant resolution is not a check that can be
 * forgotten: the query cannot see the other tenant's row.
 */
async function resolveSignalChannel(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  command: SignalCommand,
): Promise<SignalChannelResolution> {
  const slug = command.channel;
  if (slug === undefined) return { ok: true, channelId: null };
  const actor = authActorIdentity(auth);
  if (actor === null) {
    return {
      ok: false,
      channelId: null,
      status: 404,
      error: "channel_not_found",
      message: unknownChannelMessage(slug, []),
      reason: "channel_not_found",
    };
  }
  const rows = await tx<{ channel_id: string; archived_at: Date | null }[]>`
    SELECT channel_id, archived_at
    FROM swarm.channels
    WHERE workspace_id = ${route.workspaceId}::uuid
      AND lower(slug) = ${slug}
      AND (${command.expected_channel_id ?? null}::uuid IS NULL OR channel_id = ${command.expected_channel_id ?? null}::uuid)
      AND swarm.actor_can_access_channel(
        workspace_id,
        channel_id,
        ${actor.kind},
        ${actor.id}::uuid
      )
    LIMIT 1
  `;
  const row = rows[0];
  if (row === undefined) {
    return {
      ok: false,
      channelId: null,
      status: 404,
      error: "channel_not_found",
      message: unknownChannelMessage(slug, await liveChannelSlugs(tx, route, auth)),
      reason: "channel_not_found",
    };
  }
  if (row.archived_at !== null) {
    return {
      ok: false,
      channelId: null,
      auditChannelId: row.channel_id,
      status: 409,
      error: "channel_archived",
      message:
        `${slug} is archived, so it takes no new messages. Its history still reads and its links still resolve.`,
      reason: "channel_archived",
    };
  }
  return { ok: true, channelId: row.channel_id };
}

interface ThreadRootResolution {
  ok: boolean;
  threadRootId: string | null;
  rootUntil: Date | null;
  /**
   * The window left on the root, measured by POSTGRES against the same
   * statement_timestamp() the clamp uses. Never recomputed from Date.now():
   * Deno and Postgres do not share a clock, and a skewed comparison lets an
   * explicit horizon pass the refusal and then be silently shortened by the
   * clamp, which is the one branch this design calls dishonest.
   */
  rootRemainingMs: number | null;
  rootChannelId: string | null;
  status?: number;
  error?: string;
  message?: string;
  reason?: string;
}

/**
 * A thread hangs off a TOP-LEVEL signal in the same workspace that is still
 * live. Rooting a thread on another thread's reply is refused rather than
 * silently re-pointed: re-pointing is the move that quietly changes what a
 * stored column means, which is the defect this design ruled out for
 * in_reply_to.
 */
async function resolveThreadRoot(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  command: SignalCommand,
  directConversationId: string | null = null,
  expectedConversationChannelId: { check: boolean; channelId: string | null } | null = null,
): Promise<ThreadRootResolution> {
  const rootId = command.thread_root_id ?? null;
  if (rootId === null) {
    return {
      ok: true,
      threadRootId: null,
      rootUntil: null,
      rootRemainingMs: null,
      rootChannelId: null,
    };
  }
  const actor = authActorIdentity(auth);
  if (actor === null) {
    return {
      ok: false,
      threadRootId: null,
      rootUntil: null,
      rootRemainingMs: null,
      rootChannelId: null,
      status: 404,
      error: "thread_root_not_found",
      message:
        "There is no live, undirected message with that id in this workspace. Threads start from messages everyone can read, and a thread cannot outlive the message it starts from. To answer a directed message privately, reply to it instead.",
      reason: "thread_root_not_found",
    };
  }
  const rows = directConversationId !== null
    ? await tx<{
        id: string;
        until: Date;
        remaining_ms: number;
        channel_id: string | null;
        thread_root_id: string | null;
        channel_archived_at: Date | null;
      }[]>`
        SELECT id, until, remaining_ms, channel_id, thread_root_id,
               NULL::timestamptz AS channel_archived_at
        FROM swarm.conversation_thread_root(
          ${route.workspaceId}::uuid,
          ${directConversationId}::uuid,
          ${rootId}::uuid
        )
      `
    : await tx<{
        id: string;
        until: Date;
        remaining_ms: number;
        channel_id: string | null;
        thread_root_id: string | null;
        channel_archived_at: Date | null;
      }[]>`
        SELECT s.id, s.until,
               EXTRACT(EPOCH FROM (s.until - statement_timestamp())) * 1000
                 AS remaining_ms,
               s.channel_id, s.thread_root_id,
               channel.archived_at AS channel_archived_at
        FROM swarm.signals AS s
        LEFT JOIN swarm.channels AS channel
          ON channel.channel_id = s.channel_id
         AND channel.workspace_id = s.workspace_id
        WHERE s.workspace_id = ${route.workspaceId}::uuid
          AND s.id = ${rootId}::uuid
          AND (
            s.channel_id IS NULL
            OR swarm.actor_can_access_channel(
              s.workspace_id,
              s.channel_id,
              ${actor.kind},
              ${actor.id}::uuid
            )
          )
          AND (
            ${expectedConversationChannelId === null || !expectedConversationChannelId.check}
            OR s.channel_id IS NOT DISTINCT FROM ${expectedConversationChannelId?.channelId ?? null}::uuid
          )
          /* A thread may root ONLY on an undirected signal, and this query is the
           * enforcement. This function reads swarm.signals as swarm_command, which
           * bypasses swarm_read.signals — the view that IS the read policy. Without
           * this arm any member holding a signal id could hang a PUBLIC thread off
           * a DIRECTED message between two other people: the reply itself is
           * undirected and readable by everyone, so the thread would disclose that
           * the private message exists and would attach public replies to it. A
           * reply loop that needs a private one-hop answer already has in_reply_to,
           * whose meaning this lane does not touch. */
          AND s.to_user_id IS NULL
          AND s.to_agent_principal_id IS NULL
          /* Belt and braces. Every in_reply_to row is stored DIRECTED --
           * resolveSignalWriteTarget re-addresses it to the referenced signal's
           * author -- so the two arms above already exclude one. Asserting it here
           * makes the property local to this query instead of a conclusion about
           * another function that a later edit could quietly falsify. */
          AND s.in_reply_to IS NULL
          /* A one-second floor, not merely "still live". The reply's until is
           * clamped to the root's in SQL, and CHECK (until > created_at) would
           * fire if the root expired between this SELECT and the INSERT. The floor
           * turns an unexplainable 500 into an honest refusal. */
          AND s.until > statement_timestamp() + interval '1 second'
        LIMIT 1
      `;
  const root = rows[0];
  if (root === undefined) {
    return {
      ok: false,
      threadRootId: null,
      rootUntil: null,
      rootRemainingMs: null,
      rootChannelId: null,
      status: 404,
      error: "thread_root_not_found",
      message:
        "There is no live, undirected message with that id in this workspace. Threads start from messages everyone can read, and a thread cannot outlive the message it starts from. To answer a directed message privately, reply to it instead.",
      reason: "thread_root_not_found",
    };
  }
  /* A reply INHERITS its root's channel, so the archive check that
   * resolveSignalChannel does for an explicit slug never runs for a thread
   * reply -- a review arm found the sequence: create, post, archive, then reply
   * with thread_root_id alone. The reply landed in the archived channel while
   * the copy said it takes no new messages. Archive has to be checked wherever
   * a channel is STAMPED, not only where a slug is resolved. */
  if (root.channel_archived_at !== null) {
    return {
      ok: false,
      threadRootId: null,
      rootUntil: null,
      rootRemainingMs: null,
      rootChannelId: root.channel_id,
      status: 409,
      error: "channel_archived",
      message:
        "That thread is in an archived channel, so it takes no new replies. Its history still reads and its links still resolve.",
      reason: "channel_archived",
    };
  }
  if (root.thread_root_id !== null) {
    return {
      ok: false,
      threadRootId: null,
      rootUntil: null,
      rootRemainingMs: null,
      rootChannelId: root.channel_id,
      status: 400,
      error: "thread_root_is_a_reply",
      message:
        "That message is already a reply in a thread. Reply to the message the thread starts from.",
      reason: "thread_root_is_a_reply",
    };
  }
  return {
    ok: true,
    threadRootId: root.id,
    rootUntil: root.until,
    rootRemainingMs: Number(root.remaining_ms),
    rootChannelId: root.channel_id,
  };
}

interface SignalWriteTarget {
  toUserId: string | null;
  toAgentPrincipalId: string | null;
  inReplyTo: string | null;
  referenceChannelId?: string | null;
  referenceChannelVisibility?: ChannelVisibility | null;
  referenceChannelArchivedAt?: Date | null;
}

async function signalUserTargetIsLive(
  tx: Sql,
  route: Route,
  toUserId: string | null,
): Promise<boolean> {
  if (toUserId === null) return true;
  const targetRows = await tx<{ user_id: string }[]>`
    SELECT user_id
    FROM swarm.memberships
    WHERE workspace_id = ${route.workspaceId}::uuid
      AND user_id = ${toUserId}::uuid
      AND revoked_at IS NULL
    LIMIT 1
  `;
  return targetRows[0] !== undefined;
}

async function signalAgentTargetIsLive(
  tx: Sql,
  route: Route,
  toAgentPrincipalId: string | null,
): Promise<boolean> {
  if (toAgentPrincipalId === null) return true;
  const targetRows = await tx<{ principal_id: string }[]>`
    SELECT p.principal_id
    FROM swarm.agent_principals AS p
    JOIN swarm.memberships AS owner
      ON owner.workspace_id = ${route.workspaceId}::uuid
     AND owner.user_id = p.owner_user_id
     AND owner.revoked_at IS NULL
    WHERE EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=p.principal_id AND am.workspace_id=${route.workspaceId}::uuid AND am.revoked_at IS NULL)
      AND p.principal_id = ${toAgentPrincipalId}::uuid
      AND p.revoked_at IS NULL
    LIMIT 1
  `;
  return targetRows[0] !== undefined;
}

/**
 * Is this signal addressed to the caller through swarm.signal_recipients?
 *
 * The scalar columns hold recipient 0 only, so a check that reads them alone
 * answers "no" for recipients 1..N. That was found by a review arm on this
 * lane: the second recipient of a signal could READ it and could not reply to
 * it, because in_reply_to's authorization still asked the scalar columns. A
 * message you can read and cannot answer is the trap this closes.
 *
 * It grants nothing the recipient set does not already grant: exactly the
 * people swarm_read.signals admits through the same table, narrowed to the
 * presenting principal when an agent is calling.
 */
async function signalNamesRecipient(
  tx: Sql,
  route: Route,
  signalId: string,
  caller: { agentPrincipalId: string | null; userId: string | null },
): Promise<boolean> {
  if (caller.agentPrincipalId === null && caller.userId === null) return false;
  const rows = await tx<{ hit: number }[]>`
    SELECT 1 AS hit
    FROM swarm.signal_recipients AS r
    WHERE r.signal_id = ${signalId}::uuid
      AND r.workspace_id = ${route.workspaceId}::uuid
      AND (
        (
          ${caller.agentPrincipalId}::uuid IS NOT NULL
          AND r.recipient_agent_principal_id = ${caller.agentPrincipalId}::uuid
        )
        OR (
          ${caller.userId}::uuid IS NOT NULL
          AND (
            r.recipient_user_id = ${caller.userId}::uuid
            OR EXISTS (
              SELECT 1
              FROM swarm.agent_principals AS owned
              WHERE owned.principal_id = r.recipient_agent_principal_id
                AND owned.owner_user_id = ${caller.userId}::uuid
                AND (
                  owned.workspace_id = r.workspace_id
                  OR EXISTS (
                    SELECT 1 FROM swarm.agent_workspace_memberships AS seat
                    WHERE seat.principal_id = owned.principal_id
                      AND seat.owner_user_id = owned.owner_user_id
                      AND seat.workspace_id = r.workspace_id
                  )
                )
            )
          )
        )
      )
    LIMIT 1
  `;
  return rows[0] !== undefined;
}

async function signalAgentOwnedByUser(
  tx: Sql,
  route: Route,
  principalId: string | null,
  ownerUserId: string,
): Promise<boolean> {
  if (principalId === null) return false;
  /* The agent's first workspace, or any workspace it has a membership row in (live or ended): the
   * rule swarm_read.signals reads by (swarm.agent_has_workspace_membership, 20261116000005), so an
   * owner can answer every message addressed to its agent that it can read. */
  const rows = await tx<{ principal_id: string }[]>`
    SELECT p.principal_id
    FROM swarm.agent_principals AS p
    WHERE p.principal_id = ${principalId}::uuid
      AND p.owner_user_id = ${ownerUserId}::uuid
      AND (
        p.workspace_id = ${route.workspaceId}::uuid
        OR EXISTS (
          SELECT 1 FROM swarm.agent_workspace_memberships AS seat
          WHERE seat.principal_id = p.principal_id
            AND seat.owner_user_id = p.owner_user_id
            AND seat.workspace_id = ${route.workspaceId}::uuid
        )
      )
    LIMIT 1
  `;
  return rows[0] !== undefined;
}

async function resolveSignalWriteTarget(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  command: SignalCommand,
): Promise<SignalWriteTarget | null> {
  const toAgentPrincipalId = command.to_agent_principal_id ?? null;
  const inReplyTo = command.in_reply_to ?? null;
  const recipients = command.to ?? null;
  if (recipients !== null) {
    /* The validator guarantees a non-empty list, no scalar recipient beside it
     * and no in_reply_to, so this arm needs no re-derivation of those rules.
     *
     * EVERY recipient is checked for liveness, not just the first. A dead one
     * anywhere in the list refuses the whole post the same way a dead scalar
     * target does today -- the answer is a bare 403, which does not disclose
     * WHICH recipient is not reachable, for the same tenant-honesty reason the
     * scalar path does not. */
    for (const recipient of recipients) {
      const live = recipient.kind === "user"
        ? await signalUserTargetIsLive(tx, route, recipient.id)
        : await signalAgentTargetIsLive(tx, route, recipient.id);
      if (!live) return null;
    }
    const first = recipients[0]!;
    /* Entry 0 becomes the row's own scalar recipient. This is the whole
     * old-reader guarantee, and swarm.signal_recipients carries a deferred
     * constraint that refuses the commit if these two ever disagree. */
    return {
      toUserId: first.kind === "user" ? first.id : null,
      toAgentPrincipalId: first.kind === "agent" ? first.id : null,
      inReplyTo: null,
    };
  }
  if (inReplyTo === null) {
    const userLive = await signalUserTargetIsLive(
      tx,
      route,
      command.to_user_id,
    );
    const agentLive = await signalAgentTargetIsLive(
      tx,
      route,
      toAgentPrincipalId,
    );
    return userLive && agentLive
      ? {
        toUserId: command.to_user_id,
        toAgentPrincipalId,
        inReplyTo: null,
      }
      : null;
  }

  const referenceRows = await tx<{
    from_principal: string;
    from_kind: SignalCredentialKind;
    to_user_id: string | null;
    to_agent_principal_id: string | null;
    channel_id: string | null;
    channel_visibility: ChannelVisibility | null;
    channel_archived_at: Date | null;
  }[]>`
    SELECT
      s.from_principal,
      s.from_kind,
      s.to_user_id,
      s.to_agent_principal_id,
      s.channel_id,
      c.visibility AS channel_visibility,
      c.archived_at AS channel_archived_at
    FROM swarm.signals AS s
    LEFT JOIN swarm.channels AS c
      ON c.workspace_id = s.workspace_id
     AND c.channel_id = s.channel_id
    WHERE s.workspace_id = ${route.workspaceId}::uuid
      AND s.id = ${inReplyTo}::uuid
      AND s.kind IN ('ask', 'note')
      AND s.until > statement_timestamp()
      AND NOT swarm.ask_is_withdrawn(s.workspace_id, s.id)
    LIMIT 1
  `;
  const reference = referenceRows[0];
  if (!reference) return null;
  if (reference.channel_id !== null) {
    const actor = authActorIdentity(auth);
    if (
      actor === null ||
      !(await actorCanAccessChannel(
        tx,
        route.workspaceId,
        reference.channel_id,
        actor.kind,
        actor.id,
      )) ||
      !(await actorCanAccessChannel(
        tx,
        route.workspaceId,
        reference.channel_id,
        reference.from_kind,
        reference.from_principal,
      ))
    ) {
      return null;
    }
  }

  const callerUserId = auth.actor.user;
  const addressedByScalar = auth.agent !== null
    ? reference.to_agent_principal_id === auth.agent.principal_id
    : callerUserId !== null &&
      (
        reference.to_user_id === callerUserId ||
        await signalAgentOwnedByUser(
          tx,
          route,
          reference.to_agent_principal_id,
          callerUserId,
        )
      );
  /* The scalar columns carry recipient 0. Recipients 1..N live only in
   * swarm.signal_recipients, so asking the columns alone left a signal a
   * caller can READ and cannot reply to. The second arm asks the set. */
  /* A mentioned agent was woken for this message and can already read it (a
   * mention sits only on a public message), so it may answer its author. */
  const addressedToCaller = addressedByScalar ||
    await signalNamesRecipient(tx, route, inReplyTo, {
      agentPrincipalId: auth.agent !== null ? auth.agent.principal_id : null,
      userId: auth.agent !== null ? null : callerUserId,
    }) ||
    (auth.agent !== null && (await tx<{ hit: number }[]>`
      SELECT 1 AS hit FROM swarm.signal_mentions AS m
      WHERE m.signal_id = ${inReplyTo}::uuid
        AND m.workspace_id = ${route.workspaceId}::uuid
        AND m.mentioned_agent_principal_id = ${auth.agent.principal_id}::uuid
    `).length > 0);
  if (!addressedToCaller) return null;

  if (reference.from_kind === "user") {
    return await signalUserTargetIsLive(
        tx,
        route,
        reference.from_principal,
      )
      ? {
        toUserId: reference.from_principal,
        toAgentPrincipalId: null,
        inReplyTo,
        referenceChannelId: reference.channel_id,
        referenceChannelVisibility: reference.channel_visibility,
        referenceChannelArchivedAt: reference.channel_archived_at,
      }
      : null;
  }
  return await signalAgentTargetIsLive(
      tx,
      route,
      reference.from_principal,
    )
    ? {
      toUserId: null,
      toAgentPrincipalId: reference.from_principal,
      inReplyTo,
      referenceChannelId: reference.channel_id,
      referenceChannelVisibility: reference.channel_visibility,
      referenceChannelArchivedAt: reference.channel_archived_at,
    }
    : null;
}

type SignalAttachmentResolution =
  | { ok: true; attachments: SignalAttachment[] }
  | {
    ok: false;
    status: number;
    error: string;
    reason: string;
    message: string;
  };

/**
 * Pins only readable, committed versions from the routed workspace. The file
 * and version locks keep tombstone/purge from crossing the signal insert.
 */
export async function resolveSignalAttachments(
  tx: Sql,
  route: Route,
  refs: readonly SignalAttachmentRef[],
): Promise<SignalAttachmentResolution> {
  const listRefusal = signalAttachmentListRefusal(refs);
  if (listRefusal === "signal_attachment_limit") {
    return {
      ok: false,
      status: 400,
      error: "signal_attachment_limit",
      reason: "signal attachment count exceeds limit",
      message: `A signal can attach at most ${SIGNAL_ATTACHMENT_MAX} files. Nothing was posted.`,
    };
  }
  if (listRefusal === "signal_attachment_duplicate") {
    return {
      ok: false,
      status: 400,
      error: "signal_attachment_duplicate",
      reason: "signal attachment reference repeats",
      message: "The same file version can be attached only once. Nothing was posted.",
    };
  }
  const attachments: SignalAttachment[] = [];
  for (const ref of refs) {
    // Compound-key lookup is the ★R14 tenant-honesty boundary. A file in a
    // different workspace has the same response as a missing id.
    const files = await tx<{
      file_id: string;
      name: string;
      tombstoned_at: Date | null;
      purged_at: Date | null; household_managed: boolean;
    }[]>`
      SELECT file_id, name, tombstoned_at, purged_at, household_managed
      FROM swarm.files
      WHERE file_id = ${ref.file_id}::uuid
        AND workspace_id = ${route.workspaceId}::uuid
      FOR SHARE
    `;
    const file = files[0]; if (file?.household_managed === true) { const managed = householdManagedFileRefusal("signal"); return { ok: false, status: managed.status, error: managed.error, reason: managed.reason, message: managed.message }; }
    if (
      file === undefined || file.tombstoned_at !== null ||
      file.purged_at !== null
    ) {
      return {
        ok: false,
        status: 404,
        error: "signal_attachment_unavailable",
        reason: "attachment file is missing, unreadable, or outside the workspace",
        message: "An attached file is not available in this workspace. Nothing was posted.",
      };
    }

    const versions = await tx<{
      version_n: number;
      state: string;
      content_type: string;
      size_bytes: string;
    }[]>`
      SELECT version_n, state, content_type, size_bytes::text
      FROM swarm.file_versions
      WHERE file_id = ${ref.file_id}::uuid
        AND workspace_id = ${route.workspaceId}::uuid
        AND version_n = ${ref.version_n}
      FOR SHARE
    `;
    const version = versions[0];
    if (version === undefined) {
      return {
        ok: false,
        status: 404,
        error: "signal_attachment_version_unavailable",
        reason: "attachment version is missing in the routed workspace",
        message: "An attached file version does not exist in this workspace. Nothing was posted.",
      };
    }
    if (version.state !== "live") {
      return {
        ok: false,
        status: 409,
        error: "signal_attachment_not_live",
        reason: "attachment version is not committed and live",
        message: "An attached file version is not committed and live. Nothing was posted.",
      };
    }
    attachments.push({
      file_id: ref.file_id,
      version_n: version.version_n,
      name: file.name,
      content_type: version.content_type,
      size_bytes: Number(version.size_bytes),
    });
  }
  return { ok: true, attachments };
}

/** Where the signal is filed, and how long it may live once clamped. */
interface SignalPlacement {
  /** Mention rows to write with the signal, in order. At most SIGNAL_MENTION_MAX. */
  mentions?: readonly SignalMentionRow[];
  channelId: string | null;
  threadRootId: string | null;
  broadcastToChannel: boolean;
  /** Milliseconds from created_at, or `null` for a permanent default (notes and asks). */
  untilMs: number | null;
  /**
   * A thread reply may not outlive its root. Applied in SQL against the same
   * statement_timestamp() the row is created at, so no clock but Postgres's
   * decides it.
   */
  untilCeiling: string | null;
  /** Conversations (step 2a): the 1:1 or group the edge files this message in, after its recipients. */
  conversationId?: string;
  /**
   * Did the CALLER name this horizon, or is it a per-kind default?
   *
   * The two cases get different treatment, and the difference is the whole
   * honesty rule. A DEFAULT may be clamped down to the ceiling silently: the
   * caller expressed no opinion, so shortening it tells no lie. An EXPLICIT
   * horizon may never be silently shortened -- it is either stored exactly as
   * asked or REFUSED, and the refusal is decided in the same statement as the
   * insert so no time can pass between the check and the write.
   */
  untilExplicit: boolean;
}

type AskChainRefusal =
  | "chain_parent_invalid"
  | "chain_loop"
  | "chain_too_long"
  | "chain_too_wide";

type PostSignalOutcome =
  | { status: "inserted"; signal: SignalRecord }
  | { status: "thread_horizon" }
  | { status: "hosted_refused" }
  | { status: "chain_refused"; error: AskChainRefusal };

class HouseholdNoticeNotLive extends Error {
  constructor() { super("Household notice recipient not live."); this.name = "HouseholdNoticeNotLive"; }
}
class HouseholdNoticeRateLimited extends Error {
  constructor() { super("Household notice signal rate limited."); this.name = "HouseholdNoticeRateLimited"; }
}
class HouseholdNoticeAccessRefused extends Error {
  constructor() { super("Household notice recipient household access refused."); this.name = "HouseholdNoticeAccessRefused"; }
}

/** Pure read-only MVCC recipient household read-rights verifier on live PostgreSQL clock_timestamp(). */
async function verifyNoticeRecipients(
  sp: Sql,
  workspaceId: string,
  recipients: readonly { kind: "user" | "agent"; id: string }[],
): Promise<boolean> {
  if (recipients.length === 0) return false;
  for (const party of recipients) {
    if (party.kind === "user") {
      const checked = await loadHouseholdContentAccess(
        sp,
        workspaceId,
        { user_id: party.id, principal_id: null, run_id: null, connection: null },
        { lock: false },
      );
      if (checked === null || householdAccessRefusal(checked.facts, workspaceId, "read", checked.now) !== null) {
        return false;
      }
    } else {
      const access = await checkAgentHouseholdContentAccess(
        sp,
        workspaceId,
        party.id,
        { householdAccessRefusal },
        { lock: false },
      );
      if (access === "none") return false;
    }
  }
  return true;
}

/** Fixed-content notices share signal targeting, rate and delivery truth.
 * The to-do store owns replay and invokes this port at most once per command.
 * Every notice attempt runs in a rollback-capable savepoint across Steps A-G so
 * a recipient losing household read rights before or during late writes/filing
 * discards every notice-side row and realtime frame while the outer decision commits. */
function householdNotice(route: Route, auth: AuthContext): HouseholdTodoNoticePort {
  let attempted = false;
  return async (tx, workspaceId, identity, notice) => {
    if (attempted) throw new RangeError("A household command may post at most one notice.");
    attempted = true;
    if (workspaceId !== route.workspaceId || identity.user_id !== auth.actor.user || identity.principal_id !== auth.actor.agent_principal)
      throw new Error("Household notice identity mismatch.");
    const command: SignalCommand = { kind: "post_signal", signal_kind: notice.kind,
      body: notice.body, about: notice.about, to_user_id: null, to: [...notice.to] };
    try {
      const signalId = await tx.savepoint(async (sp) => {
        // Step A: target resolution
        const target = await resolveSignalWriteTarget(sp, route, auth, command);
        if (target === null) throw new HouseholdNoticeNotLive();
        // Step B: signal rate limit
        const rate = await enforceSignalRate(sp, auth, workspaceId, command, target);
        if (rate !== null) throw new HouseholdNoticeRateLimited();
        // Step C: early lock-free MVCC fast-fail recipient access check
        if (!await verifyNoticeRecipients(sp, workspaceId, notice.to)) {
          throw new HouseholdNoticeAccessRefused();
        }
        // Step D: signal, recipient, delivery, and wake writes inside the savepoint
        const posted = await postSignal(sp, route, auth, command, target, [], {
          channelId: null, threadRootId: null, broadcastToChannel: false,
          untilMs: SIGNAL_DEFAULT_UNTIL_MS[notice.kind], untilCeiling: null, untilExplicit: false,
        });
        if (posted.status !== "inserted") throw new Error("Household notice insertion failed.");
        // Step E: spend shard write inside the savepoint
        await chargeSpend(sp, "signal_post");
        // Step F: settle all 5 deferred signal/mention/conversation constraint triggers inside the savepoint
        await sp`
          SET CONSTRAINTS
            swarm.signal_recipients_first_is_the_scalar,
            swarm.signal_mentions_public_at_commit,
            swarm.signals_settle_conversation,
            swarm.signal_recipients_settle_conversation,
            swarm.conversation_signals_settle
          IMMEDIATE
        `;
        await sp`
          SET CONSTRAINTS
            swarm.signal_recipients_first_is_the_scalar,
            swarm.signal_mentions_public_at_commit,
            swarm.signals_settle_conversation,
            swarm.signal_recipients_settle_conversation,
            swarm.conversation_signals_settle
          DEFERRED
        `;
        // Step G: final live lock-free MVCC recipient access check after all writes and triggers settle
        if (!await verifyNoticeRecipients(sp, workspaceId, notice.to)) {
          throw new HouseholdNoticeAccessRefused();
        }
        return posted.signal.id;
      });
      return { to: notice.to, status: "sent", signal_id: signalId };
    } catch (error) {
      if (error instanceof HouseholdNoticeNotLive) {
        return { to: notice.to, status: "not_sent", reason: "recipient_not_live" };
      }
      if (error instanceof HouseholdNoticeRateLimited) {
        return { to: notice.to, status: "not_sent", reason: "signal_rate_limited" };
      }
      if (error instanceof HouseholdNoticeAccessRefused) {
        return { to: notice.to, status: "not_sent", reason: "recipient_access_refused" };
      }
      throw error;
    }
  };
}

async function postSignal(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  command: SignalCommand,
  target: SignalWriteTarget,
  attachments: readonly SignalAttachment[],
  placement: SignalPlacement,
  hostedCapability: HostedSeatCapability | null = null,
): Promise<PostSignalOutcome> {
  const signalCredentialKind: SignalCredentialKind =
    auth.credentialKind === "user" ? "user" : "agent";
  const untilMs = placement.untilMs;
  const untilMsParam = untilMs ?? 0;
  const untilIsPermanentDefault = !placement.untilExplicit && untilMs === null;
  const signalId = crypto.randomUUID();
  const parentSignalId = command.parent_signal_id ?? null;
  const isChainAsk = command.signal_kind === "ask" && placement.threadRootId === null;
  const recipientSet = signalRecipientSet(command.to ?? null, {
    to_user_id: target.toUserId,
    to_agent_principal_id: target.toAgentPrincipalId,
  });
  const agentRecipientIds = recipientSet
    .filter((recipient) => recipient.kind === "agent")
    .map((recipient) => recipient.id);
  const chainedRecipientId = recipientSet.length === 1 &&
      recipientSet[0]?.kind === "agent"
    ? recipientSet[0].id
    : null;
  const chainedShapeValid = chainedRecipientId !== null;

  /* The count still happens in the INSERT statement. This transaction lock
   * serializes that statement for one parent so two simultaneous callers do
   * not both observe child count 2 and create children 3 and 4. It reveals
   * nothing about whether the parent exists. */
  if (parentSignalId !== null) {
    await tx`
      SELECT pg_advisory_xact_lock(
        hashtextextended(${`${route.workspaceId}:${parentSignalId}`}, 0)
      )
    `;
  }
  // The optional parent advisory can wait too. Resolve policy with a fresh
  // statement after it, before any signal effect.
  if (hostedCapability !== null && await revalidateHostedSeatCommand(tx, hostedCapability) === null) {
    return { status: "hosted_refused" };
  }
  const rows = await tx<{
    inserted: boolean;
    refusal_code: AskChainRefusal | "thread_horizon" | null;
    id: string | null;
    workspace_id: string | null;
    from_principal: string | null;
    from_kind: SignalCredentialKind | null;
    to_user_id: string | null;
    to_agent_principal_id: string | null;
    in_reply_to: string | null;
    reply_status: ReplyStatus | null;
    about: string | null;
    kind: SignalKind | null;
    body: string | null;
    until: Date | null;
    created_at: Date | null;
    channel_id: string | null;
    thread_root_id: string | null;
    broadcast_to_channel: boolean | null;
    chain_hop: number | null;
  }[]>`
    WITH candidate AS (
      /* The value that will actually be stored, computed ONCE so the WHERE
       * below can test the same number the row would carry.
       *
       * An explicit horizon is stored exactly as named. A defaulted one is
       * clamped to the ceiling with LEAST, which tells no lie because the
       * caller expressed no opinion.
       *
       * GREATEST is the floor that keeps the row legal. resolveThreadRoot
       * requires the root to be live with a one-second margin, but a client
       * round trip separates that SELECT from this INSERT and
       * statement_timestamp() advances with each statement. If a stall eats the
       * whole margin, the clamped value would land at or before created_at and
       * CHECK (until > created_at) would fire, turning a thread reply into a
       * 500 where a refusal belongs.
       *
       * The floor RAISES the value, so on its own it can push a defaulted reply
       * PAST its root -- a review arm found exactly that, on the one path the
       * old WHERE could not refuse. The WHERE now tests this computed value for
       * both branches, so the floor can never produce a stored row that
       * outlives its root: it is refused instead. statement_timestamp() is
       * stable within a statement, so the CTE and the WHERE agree. */
      SELECT GREATEST(
        CASE
          WHEN ${placement.untilExplicit}
            THEN statement_timestamp() + ${untilMsParam} * interval '1 millisecond'
          WHEN ${untilIsPermanentDefault}
            THEN LEAST(
              ${SIGNAL_PERMANENT_UNTIL_ISO}::timestamptz,
              COALESCE(
                ${placement.untilCeiling}::timestamptz,
                ${SIGNAL_PERMANENT_UNTIL_ISO}::timestamptz
              )
            )
          ELSE LEAST(
            statement_timestamp() + ${untilMsParam} * interval '1 millisecond',
            COALESCE(
              ${placement.untilCeiling}::timestamptz,
              statement_timestamp() + ${untilMsParam} * interval '1 millisecond'
            )
          )
        END,
        statement_timestamp() + interval '1 millisecond'
      ) AS until_value
    ),
    parent_candidate AS (
      SELECT parent.*
      FROM swarm.signals AS parent
      WHERE ${parentSignalId}::uuid IS NOT NULL
        AND ${signalCredentialKind} = 'agent'
        AND parent.id = ${parentSignalId}::uuid
        AND parent.workspace_id = ${route.workspaceId}::uuid
        AND parent.kind = 'ask'
        AND parent.until > statement_timestamp()
        AND (
          parent.channel_id IS NULL
          OR swarm.actor_can_access_channel(
            parent.workspace_id,
            parent.channel_id,
            'agent',
            ${auth.actor.agent_principal}::uuid
          )
        )
        AND (
          parent.to_agent_principal_id = ${auth.actor.agent_principal}::uuid
          OR EXISTS (
            SELECT 1
            FROM swarm.signal_recipients AS addressed
            WHERE addressed.signal_id = parent.id
              AND addressed.workspace_id = parent.workspace_id
              AND addressed.recipient_agent_principal_id = ${auth.actor.agent_principal}::uuid
          )
        )
    ),
    parent_context AS (
      SELECT
        parent.id,
        COALESCE(parent.chain_root_id, parent.id) AS effective_root_id,
        COALESCE(parent.chain_hop, 0)::int AS effective_hop,
        COALESCE(
          parent.chain_participants,
          ARRAY(
            SELECT DISTINCT listed.participant
            FROM (
              SELECT CASE WHEN parent.from_kind = 'agent'
                THEN parent.from_principal ELSE NULL END AS participant
              UNION ALL SELECT parent.to_agent_principal_id
              UNION ALL
              SELECT recipient.recipient_agent_principal_id
              FROM swarm.signal_recipients AS recipient
              WHERE recipient.signal_id = parent.id
                AND recipient.workspace_id = parent.workspace_id
            ) AS listed
            WHERE listed.participant IS NOT NULL
            ORDER BY listed.participant
          )
        ) AS effective_participants
      FROM parent_candidate AS parent
    ),
    chain_context AS (
      SELECT
        CASE
          WHEN NOT ${isChainAsk} THEN NULL
          WHEN ${parentSignalId}::uuid IS NULL THEN ${signalId}::uuid
          ELSE parent.effective_root_id
        END AS chain_root_id,
        CASE
          WHEN NOT ${isChainAsk} THEN NULL
          WHEN ${parentSignalId}::uuid IS NULL THEN 0
          ELSE parent.effective_hop + 1
        END::smallint AS chain_hop,
        CASE
          WHEN NOT ${isChainAsk} THEN NULL
          WHEN ${parentSignalId}::uuid IS NULL THEN ARRAY(
            SELECT DISTINCT participant
            FROM unnest(
              array_remove(
                ARRAY[${auth.actor.agent_principal}::uuid] || ${agentRecipientIds}::uuid[],
                NULL
              )
            ) AS participant
            ORDER BY participant
          )
          ELSE ARRAY(
            SELECT DISTINCT participant
            FROM unnest(
              parent.effective_participants
                || ARRAY[${auth.actor.agent_principal}::uuid, ${chainedRecipientId}::uuid]
            ) AS participant
            WHERE participant IS NOT NULL
            ORDER BY participant
          )
        END AS chain_participants,
        CASE
          WHEN NOT ${isChainAsk}
            OR ${parentSignalId}::uuid IS NULL THEN NULL
          WHEN parent.id IS NULL OR NOT ${chainedShapeValid}
            THEN 'chain_parent_invalid'
          WHEN ${chainedRecipientId}::uuid = ${auth.actor.agent_principal}::uuid
            OR ${chainedRecipientId}::uuid = ANY(parent.effective_participants)
            THEN 'chain_loop'
          WHEN parent.effective_hop + 1 > ${CHAIN_MAX_HOPS}
            THEN 'chain_too_long'
          WHEN (
            SELECT count(*)
            FROM swarm.signals AS child
            WHERE child.workspace_id = ${route.workspaceId}::uuid
              AND child.parent_signal_id = parent.id
          ) >= ${CHAIN_MAX_CHILDREN}
            THEN 'chain_too_wide'
          ELSE NULL
        END::text AS refusal_code
      FROM (SELECT 1) AS one
      LEFT JOIN parent_context AS parent ON true
    ),
    inserted AS (
      INSERT INTO swarm.signals (
        id, workspace_id, from_principal, from_kind,
        to_user_id, to_agent_principal_id, in_reply_to, reply_status,
        about, kind, body, until, created_at,
        channel_id, thread_root_id, broadcast_to_channel,
        parent_signal_id, chain_root_id, chain_hop, chain_participants,
        sender_lifecycle_epoch
      )
    /* SELECT ... WHERE, not VALUES, so the thread horizon and every declared
     * parent rule are evaluated in the writing statement. A handler pre-check
     * cannot provide that guarantee: liveness and child count can change before
     * the insert. The final SELECT turns a filtered insert into a typed refusal. */
      SELECT
        ${signalId}::uuid,
        ${route.workspaceId}::uuid,
        ${canonicalPrincipal(auth.actor)}::uuid,
        ${signalCredentialKind},
        ${target.toUserId}::uuid,
        ${target.toAgentPrincipalId}::uuid,
        ${target.inReplyTo}::uuid,
        ${command.reply_status ?? null},
        ${command.about},
        ${command.signal_kind},
        ${command.body},
        candidate.until_value,
        statement_timestamp(),
        ${placement.channelId}::uuid,
        ${placement.threadRootId}::uuid,
        ${placement.broadcastToChannel},
        ${parentSignalId}::uuid,
        chain.chain_root_id,
        chain.chain_hop,
        chain.chain_participants,
        ${signalCredentialKind === "agent" && command.signal_kind === "ask"
          ? auth.agent?.ask_lifecycle_epoch ?? null
          : null}::bigint
      FROM candidate
      CROSS JOIN chain_context AS chain
      WHERE (
          ${placement.untilCeiling}::timestamptz IS NULL
          OR candidate.until_value <= ${placement.untilCeiling}::timestamptz
        )
        AND chain.refusal_code IS NULL
      RETURNING
        id, workspace_id, from_principal, from_kind,
        to_user_id, to_agent_principal_id, in_reply_to, reply_status,
        about, kind, body, until, created_at,
        channel_id, thread_root_id, broadcast_to_channel, chain_hop
    )
    SELECT
      true AS inserted,
      NULL::text AS refusal_code,
      inserted.*
    FROM inserted
    UNION ALL
    SELECT
      false AS inserted,
      COALESCE(chain.refusal_code, 'thread_horizon') AS refusal_code,
      NULL::uuid AS id,
      NULL::uuid AS workspace_id,
      NULL::uuid AS from_principal,
      NULL::text AS from_kind,
      NULL::uuid AS to_user_id,
      NULL::uuid AS to_agent_principal_id,
      NULL::uuid AS in_reply_to,
      NULL::text AS reply_status,
      NULL::text AS about,
      NULL::text AS kind,
      NULL::text AS body,
      NULL::timestamptz AS until,
      NULL::timestamptz AS created_at,
      NULL::uuid AS channel_id,
      NULL::uuid AS thread_root_id,
      NULL::boolean AS broadcast_to_channel,
      NULL::smallint AS chain_hop
    FROM candidate
    CROSS JOIN chain_context AS chain
    WHERE NOT EXISTS (SELECT 1 FROM inserted)
  `;
  const signal = rows[0];
  /* The statement always returns one inserted row or one typed refusal row. */
  if (!signal) throw new Error("signal insert outcome did not return a row");
  if (!signal.inserted) {
    if (signal.refusal_code === "thread_horizon") {
      return { status: "thread_horizon" };
    }
    if (
      signal.refusal_code === "chain_parent_invalid" ||
      signal.refusal_code === "chain_loop" ||
      signal.refusal_code === "chain_too_long" ||
      signal.refusal_code === "chain_too_wide"
    ) {
      return { status: "chain_refused", error: signal.refusal_code };
    }
    throw new Error("signal insert returned an unknown refusal");
  }
  if (
    signal.id === null || signal.workspace_id === null ||
    signal.from_principal === null || signal.from_kind === null ||
    signal.kind === null || signal.body === null || signal.until === null ||
    signal.created_at === null || signal.broadcast_to_channel === null
  ) throw new Error("inserted signal returned null required fields");
  /* One row per recipient, in the order the sender named them. Position 0
   * repeats the scalar recipient on the signal row on purpose: the table then
   * means exactly "what the caller addressed", with no arity-dependent branch.
   *
   * RETIRED 2026-09-05, kept because section 4 of
   * 20260905000010_signal_recipients.sql still carries it: "These rows WAKE
   * NOBODY. No trigger on swarm.signal_recipients writes to
   * swarm.signal_deliveries ... Recipient 0 is woken from the scalar column by
   * the trigger on swarm.signals."
   *
   * 20260905000020_wake_all_recipients.sql puts a trigger on this table.  Each
   * row below wakes its AGENT recipient, at any position, with an ON CONFLICT
   * that keeps recipient 0 from being woken twice by the trigger on
   * swarm.signals. hydrateDeliveryRefs authorizes against this set and answers
   * each delivery row with that row's own recipient, which is what an installed
   * listener checks against its own principal.
   *
   * A body with no `to` writes NOTHING here, so nothing about an installed
   * client's post changes. swarm_read.signals derives the same set from the
   * scalar column for those rows, which is why this lane needs no backfill. */
  for (const [position, recipient] of (command.to ?? []).entries()) {
    await tx`
      INSERT INTO swarm.signal_recipients (
        signal_id, workspace_id, recipient_user_id,
        recipient_agent_principal_id, position
      ) VALUES (
        ${signal.id}::uuid,
        ${route.workspaceId}::uuid,
        ${recipient.kind === "user" ? recipient.id : null}::uuid,
        ${recipient.kind === "agent" ? recipient.id : null}::uuid,
        ${position}
      )
    `;
  }
  /* After the recipient rows, which a mentioned signal never has. Each agent row
   * wakes its agent through the trigger on swarm.signal_mentions. */
  for (const [position, mention] of (placement.mentions ?? []).entries()) {
    await tx`
      INSERT INTO swarm.signal_mentions (
        signal_id, workspace_id, mentioned_user_id,
        mentioned_agent_principal_id, position, source
      ) VALUES (
        ${signal.id}::uuid,
        ${route.workspaceId}::uuid,
        ${mention.kind === "user" ? mention.id : null}::uuid,
        ${mention.kind === "agent" ? mention.id : null}::uuid,
        ${position},
        ${mention.source}
      )
    `;
  }
  for (const [position, attachment] of attachments.entries()) {
    await tx`
      INSERT INTO swarm.signal_attachments (
        signal_id, workspace_id, file_id, version_n, position
      ) VALUES (
        ${signal.id}::uuid,
        ${route.workspaceId}::uuid,
        ${attachment.file_id}::uuid,
        ${attachment.version_n},
        ${position}
      )
    `;
  }
  // Last, after every recipient row: the database checks this filing by the route rule at commit.
  if (placement.conversationId !== undefined) {
    await prefileConversationPost(tx, route.workspaceId, signal.id, placement.conversationId);
  }
  return { status: "inserted", signal: {
    id: signal.id,
    workspace_id: signal.workspace_id,
    from: signal.from_principal,
    from_kind: signal.from_kind,
    to: signal.to_user_id,
    to_agent: signal.to_agent_principal_id,
    in_reply_to: signal.in_reply_to,
    chain_hop: signal.chain_hop,
    reply_status: signal.reply_status,
    about: signal.about,
    kind: signal.kind,
    body: signal.body,
    attachments: [...attachments],
    until: signal.until.toISOString(),
    created_at: signal.created_at.toISOString(),
    channel_id: signal.channel_id,
    thread_root_id: signal.thread_root_id,
    broadcast_to_channel: signal.broadcast_to_channel,
    recipients: signalRecipientSet(command.to ?? null, signal),
  } };
}

interface ReraiseRecord {
  signal_id: string;
  count: number;
  last_raised_at: string;
  next_allowed_at: string;
}

const RERAISE_NOTE_PREFIX = "Still waiting: ";

/**
 * Re-raise (roster R1b). Only the ask's exact sender (kind and principal; another agent of the
 * same person is not the sender), only while the ask is open and unexpired, and at most once
 * per 24 hours per ask, by server time. One note goes to the ask's own audience, copied here
 * from the stored ask and its recipient rows in their order, in reply to the ask and in the
 * ask's own channel and thread, with an until no later than the ask's. No caller-supplied
 * recipient, body or horizon exists. A broadcast ask is refused, never widened.
 *
 * Everything shares the command's transaction: the per-ask lock, the open and cap checks, the
 * normal recipient liveness and rate checks, the note and its recipients, the cap ledger, the
 * command ledger and the audit. A refusal writes no note and charges no cap; any failed write
 * rolls all of it back. An exact retry of a settled command id replays its stored result
 * (before dispatch, or here after the lock when the first request was still running), so it
 * never writes a second note or charges the cap again; a changed retry conflicts.
 */
async function accessibleSignalBatchChannelIds(
  tx: Sql,
  workspaceId: string,
  auth: AuthContext,
  signalIds: readonly string[],
): Promise<string[] | undefined> {
  const validIds = [
    ...new Set(
      signalIds.filter((id): id is string => typeof id === "string" && UUID_RE.test(id)),
    ),
  ];
  if (validIds.length === 0) return undefined;
  const actor = authActorIdentity(auth);
  const rows = await tx<{ channel_id: string }[]>`
    SELECT DISTINCT s.channel_id
    FROM swarm.signals AS s
    WHERE s.workspace_id = ${workspaceId}::uuid
      AND s.id = ANY(${validIds}::uuid[])
      AND s.channel_id IS NOT NULL
      AND (
        swarm.actor_can_access_channel(
          s.workspace_id,
          s.channel_id,
          ${actor.kind},
          ${actor.id}::uuid
        )
        OR (
          ${actor.kind} = 'user'
          AND EXISTS (
            SELECT 1
            FROM swarm.signal_human_receipts AS hr
            WHERE hr.workspace_id = s.workspace_id
              AND hr.signal_id = s.id
              AND hr.user_id = ${actor.id}::uuid
          )
        )
        OR (
          ${actor.kind} = 'agent'
          AND EXISTS (
            SELECT 1
            FROM swarm.signal_agent_receipts AS ar
            WHERE ar.workspace_id = s.workspace_id
              AND ar.signal_id = s.id
              AND ar.principal_id = ${actor.id}::uuid
          )
        )
      )
  `;
  return rows.length > 0 ? rows.map((row) => row.channel_id) : undefined;
}

async function signalBatchChannelIdsForAuthorizedRefs(
  tx: Sql,
  workspaceId: string,
  signalIds: readonly string[],
): Promise<string[] | undefined> {
  const validIds = [
    ...new Set(
      signalIds.filter((id): id is string => typeof id === "string" && UUID_RE.test(id)),
    ),
  ];
  if (validIds.length === 0) return undefined;
  const rows = await tx<{ channel_id: string }[]>`
    SELECT DISTINCT channel_id
    FROM swarm.signals
    WHERE workspace_id = ${workspaceId}::uuid
      AND id = ANY(${validIds}::uuid[])
      AND channel_id IS NOT NULL
  `;
  return rows.length > 0 ? rows.map((row) => row.channel_id) : undefined;
}

async function ackAuditChannelIds(
  tx: Sql,
  workspaceId: string,
  principalId: string | null,
  signalId: string,
): Promise<string[] | undefined> {
  if (principalId === null) return undefined;
  const [row] = await tx<{ channel_id: string }[]>`
    SELECT s.channel_id
    FROM swarm.signal_deliveries AS d
    JOIN swarm.signals AS s
      ON s.workspace_id = d.workspace_id
     AND s.id = d.signal_id
    WHERE d.workspace_id = ${workspaceId}::uuid
      AND d.signal_id = ${signalId}::uuid
      AND d.recipient_agent_principal_id = ${principalId}::uuid
      AND s.channel_id IS NOT NULL
    LIMIT 1
  `;
  return row !== undefined ? [row.channel_id] : undefined;
}

/** ackAuditChannelIds for a batched observation: every channel among the caller's own deliveries. */
async function ackAuditChannelIdsFor(
  tx: Sql,
  workspaceId: string,
  principalId: string | null,
  signalIds: readonly string[],
): Promise<string[] | undefined> {
  if (principalId === null || signalIds.length === 0) return undefined;
  const rows = await tx<{ channel_id: string }[]>`
    SELECT DISTINCT s.channel_id
    FROM swarm.signal_deliveries AS d
    JOIN swarm.signals AS s
      ON s.workspace_id = d.workspace_id
     AND s.id = d.signal_id
    WHERE d.workspace_id = ${workspaceId}::uuid
      AND d.signal_id = ANY(${signalIds as string[]}::uuid[])
      AND d.recipient_agent_principal_id = ${principalId}::uuid
      AND s.channel_id IS NOT NULL
    ORDER BY s.channel_id
  `;
  return rows.length > 0 ? rows.map((row) => row.channel_id) : undefined;
}

async function replayAuditChannelIds(
  tx: Sql,
  workspaceId: string,
  auth: AuthContext,
  command: {
    readonly kind: string;
    readonly channel_id?: string | null;
    readonly alert_id?: string;
    readonly signal_ids?: readonly string[];
    readonly signal_id?: string;
    readonly channel_ids?: readonly (string | null)[];
  },
  matches: boolean,
  rawResponse: unknown,
): Promise<string[] | undefined> {
  const collected = new Set<string>();
  const addAll = (ids: readonly string[] | undefined) => {
    if (!ids) return;
    for (const id of ids) {
      if (typeof id === "string" && UUID_RE.test(id)) {
        collected.add(id);
      }
    }
  };
  const stored = record(rawResponse);
  const channel = record(stored?.channel);
  if (typeof channel?.channel_id === "string" && UUID_RE.test(channel.channel_id)) {
    collected.add(channel.channel_id);
  }
  if (typeof stored?.channel_id === "string" && UUID_RE.test(stored.channel_id)) {
    collected.add(stored.channel_id);
  }
  const preference = record(stored?.preference);
  if (typeof preference?.channel_id === "string" && UUID_RE.test(preference.channel_id)) {
    collected.add(preference.channel_id);
  }
  const signal = record(stored?.signal);
  if (signal !== null && Object.hasOwn(signal, "channel_id") &&
      typeof signal.channel_id === "string" && UUID_RE.test(signal.channel_id)) {
    collected.add(signal.channel_id);
  }
  const alert = record(stored?.alert);
  if (alert !== null && Object.hasOwn(alert, "channel_id") &&
      typeof alert.channel_id === "string" && UUID_RE.test(alert.channel_id)) {
    collected.add(alert.channel_id);
  }
  const reviewCheckChannelId = stored !== null ? storedReviewCheckChannelId(stored) : undefined;
  if (reviewCheckChannelId !== undefined) {
    collected.add(reviewCheckChannelId);
  }
  const reraise = record(stored?.reraise);
  if (typeof reraise?.signal_id === "string" && UUID_RE.test(reraise.signal_id)) {
    addAll(await signalBatchChannelIdsForAuthorizedRefs(tx, workspaceId, [reraise.signal_id]));
  }
  const choiceAnswer = record(stored?.choice_answer);
  if (typeof choiceAnswer?.signal_id === "string" && UUID_RE.test(choiceAnswer.signal_id)) {
    addAll(await signalBatchChannelIdsForAuthorizedRefs(tx, workspaceId, [choiceAnswer.signal_id]));
  }
  if (typeof stored?.withdrawn === "boolean" && typeof stored?.signal_id === "string" && UUID_RE.test(stored.signal_id)) {
    addAll(await resolveAskWithdrawalEffectiveChannelIds(tx, workspaceId, [stored.signal_id]));
  }
  if (typeof stored?.superseded_signal_id === "string" && UUID_RE.test(stored.superseded_signal_id)) {
    const replacementRefs = [stored.superseded_signal_id];
    if (typeof signal?.id === "string" && UUID_RE.test(signal.id)) {
      replacementRefs.push(signal.id);
    }
    addAll(await resolveAskWithdrawalEffectiveChannelIds(tx, workspaceId, replacementRefs));
  }
  /* A stored reaction names the message it was on, and its success proves the reactor could read
   * that message then. Tag every later use of the command id with that message's channel, whatever
   * the replay's kind or payload, so a reactor removed from a private channel since cannot write an
   * untagged row that the channel's non-members would read. */
  if (typeof stored?.emoji === "string" && typeof stored?.signal_id === "string" && UUID_RE.test(stored.signal_id)) {
    addAll(await signalBatchChannelIdsForAuthorizedRefs(tx, workspaceId, [stored.signal_id]));
  }
  /* A stored mark_channel_read names the channels it moved, and its success proves the person could
   * open them then. Tag every later use of the command id with them, matching or not. */
  if (Array.isArray(stored?.channels)) {
    addAll((stored.channels as unknown[]).map((position) => record(position)?.channel_id)
      .filter((id): id is string => typeof id === "string"));
  }
  const ledger = parseClaimLedger(rawResponse);
  if (ledger !== null && ledger.delivery_refs.length > 0) {
    addAll(await signalBatchChannelIdsForAuthorizedRefs(
      tx,
      workspaceId,
      ledger.delivery_refs.map((ref) => ref.signal_id),
    ));
  }
  if (typeof stored?.signal_id === "string" && UUID_RE.test(stored.signal_id)) {
    addAll(await ackAuditChannelIds(
      tx,
      workspaceId,
      auth.agent?.principal_id ?? null,
      stored.signal_id,
    ));
  }
  /* A stored batched observation (it alone carries observed_signal_ids) names its messages as
   * signal_ids: tag every later use of the command id with their channels, as the fresh request's
   * audit did and as the single shape's stored signal_id does. */
  if (Array.isArray(stored?.observed_signal_ids) && Array.isArray(stored?.signal_ids)) {
    addAll(await ackAuditChannelIdsFor(
      tx,
      workspaceId,
      auth.agent?.principal_id ?? null,
      (stored.signal_ids as unknown[])
        .filter((id): id is string => typeof id === "string" && UUID_RE.test(id)),
    ));
  }
  if (
    (REACTION_COMMAND_KINDS as readonly string[]).includes(String(command.kind)) &&
    typeof command.signal_id === "string" && UUID_RE.test(command.signal_id)
  ) {
    addAll(await accessibleSignalBatchChannelIds(tx, workspaceId, auth, [command.signal_id]));
  }
  if (matches) {
    if (command.kind === SIGNALS_SEEN_KIND && Array.isArray(command.signal_ids)) {
      addAll(await accessibleSignalBatchChannelIds(tx, workspaceId, auth, command.signal_ids));
    } else if (
      (command.kind === "channel_star_reorder" || command.kind === "channel_reorder") &&
      Array.isArray(command.channel_ids)
    ) {
      addAll(command.channel_ids.filter((id): id is string => typeof id === "string" && UUID_RE.test(id)));
    }
  } else {
    if (command.kind === SIGNALS_SEEN_KIND && Array.isArray(command.signal_ids)) {
      addAll(await accessibleSignalBatchChannelIds(tx, workspaceId, auth, command.signal_ids));
    } else if (
      (command.kind === "channel_star_reorder" || command.kind === "channel_reorder") &&
      auth.actor.user !== null &&
      Array.isArray(command.channel_ids)
    ) {
      addAll(await accessibleStarOrderAuditChannelIds(tx, workspaceId, auth.actor.user, command.channel_ids));
    } else if (typeof command.channel_id === "string" && UUID_RE.test(command.channel_id)) {
      const actor = authActorIdentity(auth);
      if (await actorCanAccessChannel(tx, workspaceId, command.channel_id, actor.kind, actor.id)) {
        collected.add(command.channel_id);
      }
    }
  }
  return collected.size > 0 ? [...collected] : undefined;
}

async function accessiblePostSignalEarlyRefusalChannelIds(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  command: SignalCommand,
  namedTarget: SignalWriteTarget | null,
): Promise<string[] | undefined> {
  if (command.channel !== undefined) {
    const ch = await resolveSignalChannel(tx, route, auth, command);
    const cid = ch.channelId ?? ch.auditChannelId ?? null;
    if (cid !== null) return [cid];
  }
  if ((command.thread_root_id ?? null) !== null) {
    const tr = await resolveThreadRoot(tx, route, auth, command);
    if (tr.status !== 404 && tr.rootChannelId !== null) return [tr.rootChannelId];
  }
  if (namedTarget?.referenceChannelId != null) {
    return [namedTarget.referenceChannelId];
  }
  return undefined;
}

async function reraiseAsk(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  command: ReraiseAskCommand,
  ctx: {
    commandId: string;
    hash: string;
    kind: string;
    minClientVersion: string;
    ignoredIdentity: string | null;
    decided: (result: HttpResult) => HttpResult;
  },
  hostedCapability: HostedSeatCapability | null,
): Promise<HttpResult> {
  const { commandId, hash, kind, decided } = ctx;
  let auditChannelIds: readonly string[] | undefined;
  const audit = (outcome: string, reason: string | null, detail: string | null = ctx.ignoredIdentity) =>
    insertAudit(tx, {
      auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
      outcome, reason, detail, hash, channelIds: auditChannelIds,
    });
  // Serialize with concurrent replies, choice answers, and sender withdrawal/replacement on the same
  // ask before taking the per-ask re-raise lock and before reading ask state.
  await tx`
    SELECT pg_advisory_xact_lock(
      hashtextextended(${`answer_choice:${route.workspaceId}:${command.signal_id}`}, 0)
    )
  `;
  await tx`
    SELECT pg_advisory_xact_lock(
      hashtextextended(${`reraise_ask:${route.workspaceId}:${command.signal_id}`}, 0)
    )
  `;
  const [prior] = await tx<{
    request_hash: string; workspace_id: string; stream_id: string; response: unknown;
  }[]>`
    SELECT request_hash, workspace_id, stream_id, response
    FROM swarm.idempotency_keys
    WHERE principal_kind = ${auth.ledgerCredentialKind}
      AND principal_id = ${auth.ledgerPrincipalId}
      AND command_id = ${commandId}
    LIMIT 1
  `;
  if (prior !== undefined) {
    const matches = prior.request_hash === hash &&
      prior.workspace_id === route.workspaceId && prior.stream_id === route.streamId;
    auditChannelIds = await replayAuditChannelIds(
      tx,
      prior.workspace_id,
      auth,
      command,
      matches,
      prior.response,
    );
    await audit(matches ? "replayed" : "conflict", matches ? null : "command_id_conflict");
    return decided(matches
      ? replayResult(storedResponse(prior.response), kind)
      : { status: 409, body: { error: "command_id_conflict" } });
  }
  const senderKind: SignalCredentialKind = auth.credentialKind === "user" ? "user" : "agent";
  const [ask] = await tx<{
    id: string;
    to_user_id: string | null;
    to_agent_principal_id: string | null;
    body: string;
    about: string | null;
    until: Date;
    channel_id: string | null;
    thread_root_id: string | null;
    live: boolean;
    withdrawn: boolean;
    too_soon: boolean;
    next_allowed_at: Date | null;
  }[]>`
    SELECT s.id, s.to_user_id, s.to_agent_principal_id, s.body, s.about, s.until,
      s.channel_id, s.thread_root_id,
      s.until > statement_timestamp() AS live,
      swarm.ask_is_withdrawn(s.workspace_id, s.id) AS withdrawn,
      coalesce(x.last_raised_at > statement_timestamp() - interval '24 hours', false) AS too_soon,
      x.last_raised_at + interval '24 hours' AS next_allowed_at
    FROM swarm.signals s
    LEFT JOIN swarm.ask_reraises x ON x.workspace_id = s.workspace_id AND x.signal_id = s.id
    WHERE s.workspace_id = ${route.workspaceId}::uuid
      AND s.id = ${command.signal_id}::uuid
      AND s.kind = 'ask'
      AND s.from_kind = ${senderKind}
      AND s.from_principal = ${canonicalPrincipal(auth.actor)}::uuid
      AND (
        s.channel_id IS NULL
        OR swarm.actor_can_access_channel(
          s.workspace_id,
          s.channel_id,
          ${senderKind},
          ${canonicalPrincipal(auth.actor)}::uuid
        )
      )
    LIMIT 1
  `;
  if (ask === undefined) {
    // Missing, not an ask, or sent by someone else: one answer, so nothing is disclosed.
    await audit("authz", "reraise_not_own_ask");
    return { status: 404, body: { error: "not_found", message: "No ask of yours with that id." } };
  }
  auditChannelIds = ask.channel_id !== null ? [ask.channel_id] : undefined;
  if (ask.withdrawn) {
    await audit("domain", "reraise_ask_withdrawn");
    return decided({ status: 409, body: { error: "ask_withdrawn",
      message: "That ask was withdrawn, so it can't be re-raised." } });
  }
  if (!ask.live) {
    await audit("domain", "reraise_ask_expired");
    return decided({ status: 409, body: { error: "ask_expired",
      message: "That ask has expired, so it can't be re-raised. Send a new ask if it still matters." } });
  }
  const [answeredRow] = await tx<{ answered: boolean }[]>`
    SELECT swarm.ask_answered(${route.workspaceId}::uuid, ${ask.id}::uuid) AS answered
  `;
  if (answeredRow?.answered) {
    await audit("domain", "reraise_ask_answered");
    return decided({ status: 409, body: { error: "ask_answered",
      message: "That ask already has an answer, so there's nothing to re-raise." } });
  }
  if (ask.channel_id !== null) {
    // Same rule as a new post or a thread reply: an archived channel takes no new messages.
    // A threaded ask carries its root's channel, so this covers threads too.
    const [channel] = await tx<{ archived_at: Date | null }[]>`
      SELECT archived_at FROM swarm.channels
      WHERE workspace_id = ${route.workspaceId}::uuid AND channel_id = ${ask.channel_id}::uuid
    `;
    if (channel === undefined || channel.archived_at !== null) {
      await audit("domain", "channel_archived");
      return decided({ status: 409, body: { error: "channel_archived",
        message: "That ask is in an archived channel, so it can't be re-raised. Its history still reads." } });
    }
  }
  if (ask.too_soon) {
    const next = ask.next_allowed_at!.toISOString();
    await audit("domain", "reraise_too_soon");
    return decided({ status: 429, body: { error: "reraise_too_soon",
      message: `An ask can be re-raised once every 24 hours. Next: ${next}.`, retry_after: next } });
  }
  const recipientRows = await tx<{
    recipient_user_id: string | null; recipient_agent_principal_id: string | null;
  }[]>`
    SELECT recipient_user_id, recipient_agent_principal_id
    FROM swarm.signal_recipients
    WHERE workspace_id = ${route.workspaceId}::uuid AND signal_id = ${ask.id}::uuid
    ORDER BY position
  `;
  const to: SignalRecipient[] = recipientRows.map((row) => row.recipient_user_id !== null
    ? { kind: "user", id: row.recipient_user_id }
    : { kind: "agent", id: row.recipient_agent_principal_id! });
  if (ask.to_user_id === null && ask.to_agent_principal_id === null && to.length === 0) {
    await audit("domain", "reraise_unaddressed_ask");
    return decided({ status: 409, body: { error: "reraise_unsupported",
      message: "Only an ask sent to someone can be re-raised; this one went to the whole workspace." } });
  }
  // The normal current-recipient check: every addressee must still be live, or nothing is sent.
  const audience = to.length > 0 ? to : [
    ...(ask.to_user_id === null ? [] : [{ kind: "user" as const, id: ask.to_user_id }]),
    ...(ask.to_agent_principal_id === null ? [] : [{ kind: "agent" as const, id: ask.to_agent_principal_id }]),
  ];
  for (const recipient of audience) {
    const live = recipient.kind === "user"
      ? await signalUserTargetIsLive(tx, route, recipient.id)
      : await signalAgentTargetIsLive(tx, route, recipient.id);
    const channelLive = ask.channel_id === null ||
      await actorCanAccessChannel(
        tx,
        route.workspaceId,
        ask.channel_id,
        recipient.kind,
        recipient.id,
      );
    if (!live || !channelLive) {
      await audit("authz", "reraise_recipient_not_live");
      return { status: 403, body: { error: "forbidden" } };
    }
  }
  const target: SignalWriteTarget = {
    toUserId: ask.to_user_id,
    toAgentPrincipalId: ask.to_agent_principal_id,
    inReplyTo: ask.id,
  };
  let body = RERAISE_NOTE_PREFIX + ask.body;
  if (body.length > SIGNAL_BODY_MAX) {
    body = body.slice(0, SIGNAL_BODY_MAX - 1);
    if (/[\uD800-\uDBFF]$/.test(body)) body = body.slice(0, -1);
    body += "…";
  }
  const note: SignalCommand = {
    kind: "post_signal",
    signal_kind: "note",
    body,
    to_user_id: ask.to_user_id,
    to_agent_principal_id: ask.to_agent_principal_id,
    in_reply_to: ask.id,
    about: ask.about,
    ...(to.length > 0 ? { to } : {}),
  };
  const rateLimit = await enforceSignalRate(tx, auth, route.workspaceId, note, target);
  if (rateLimit !== null) {
    const detail = `${rateLimit.bucket} limit ${rateLimit.description}; resets at ${rateLimit.resetsAt}`;
    await audit("rate_limit", "rate_limited", detail);
    return decided({ status: 429, body: { error: "rate_limited",
      message: `Signal refused: ${detail}.`, limit: rateLimit.limit, resets_at: rateLimit.resetsAt } });
  }
  const posted = await postSignal(tx, route, auth, note, target, [], {
    channelId: ask.channel_id,
    threadRootId: ask.thread_root_id,
    broadcastToChannel: false,
    untilMs: SIGNAL_DEFAULT_UNTIL_MS.note,
    // The note never outlives the ask, so a reminder can't extend the ask's visibility.
    untilCeiling: ask.until.toISOString(),
    untilExplicit: false,
  }, hostedCapability);
  if (posted.status === "hosted_refused") return { status: 403, body: { error: "forbidden" } };
  if (posted.status === "thread_horizon") {
    await audit("domain", "reraise_ask_expired");
    return { status: 409, body: { error: "ask_expired",
      message: "That ask expires too soon to re-raise. Send a new ask if it still matters." } };
  }
  if (posted.status !== "inserted") throw new Error("re-raise note returned an unexpected outcome");
  const [slot] = await tx<{ raise_count: number; last_raised_at: Date }[]>`
    INSERT INTO swarm.ask_reraises AS x (workspace_id, signal_id, raise_count, last_raised_at, last_note_id)
    VALUES (${route.workspaceId}::uuid, ${ask.id}::uuid, 1, statement_timestamp(), ${posted.signal.id}::uuid)
    ON CONFLICT (workspace_id, signal_id) DO UPDATE
      SET raise_count = x.raise_count + 1,
          last_raised_at = EXCLUDED.last_raised_at,
          last_note_id = EXCLUDED.last_note_id
      WHERE x.last_raised_at <= statement_timestamp() - interval '24 hours'
    RETURNING raise_count, last_raised_at
  `;
  // The cap was checked under this ask's lock, so losing the slot here is a bug: roll back.
  if (slot === undefined) throw new Error("re-raise cap slot lost under its lock");
  const reraise: ReraiseRecord = {
    signal_id: ask.id,
    count: slot.raise_count,
    last_raised_at: slot.last_raised_at.toISOString(),
    next_allowed_at: new Date(slot.last_raised_at.getTime() + 24 * 3600_000).toISOString(),
  };
  const response: StoredResponse = { ok: true, event_ids: [], signal: posted.signal, reraise };
  const inserted = await tx<{ command_id: string }[]>`
    INSERT INTO swarm.idempotency_keys (
      principal_kind, principal_id, command_id,
      workspace_id, stream_id, request_hash, response
    ) VALUES (
      ${auth.ledgerCredentialKind},
      ${auth.ledgerPrincipalId},
      ${commandId},
      ${route.workspaceId}::uuid,
      ${route.streamId}::uuid,
      ${hash},
      ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
    )
    ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
    RETURNING command_id
  `;
  if (inserted.length === 0) {
    throw new LedgerRace(auth, commandId, kind, route.workspaceId, route.streamId, hash);
  }
  await audit("accepted", null);
  await chargeSpend(tx, "signal_post");
  return {
    status: 200,
    body: { status: "accepted", ...response, events: [], min_client_version: ctx.minClientVersion },
  };
}

async function resolveSystemAlert(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  command: ResolveSystemAlertCommand,
  ctx: {
    commandId: string;
    hash: string;
    kind: string;
    minClientVersion: string;
    ignoredIdentity: string | null;
    decided: (result: HttpResult) => HttpResult;
  },
): Promise<HttpResult> {
  const { commandId, hash, kind, decided } = ctx;
  let auditChannelIds: readonly string[] | undefined;
  const audit = (outcome: string, reason: string | null, detail: string | null = ctx.ignoredIdentity) =>
    insertAudit(tx, {
      auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
      outcome, reason, detail, hash, channelIds: auditChannelIds,
    });
  const uniformNotFound = (): HttpResult => ({
    status: 404,
    body: {
      error: "alert_not_found",
      message: "No matching system alert in this workspace.",
    },
  });

  const actorKind: "agent" | "user" = auth.credentialKind === "user" ? "user" : "agent";
  const actorId = actorKind === "user" ? auth.actor.user : auth.actor.agent_principal;
  const actorOwnerUserId = actorKind === "agent" ? auth.actor.user : null;
  if (actorId === null) {
    await audit("authz", "alert_not_found");
    return decided(uniformNotFound());
  }

  const [prior] = await tx<{
    request_hash: string; workspace_id: string; stream_id: string; response: unknown;
  }[]>`
    SELECT request_hash, workspace_id, stream_id, response
    FROM swarm.idempotency_keys
    WHERE principal_kind = ${auth.ledgerCredentialKind}
      AND principal_id = ${auth.ledgerPrincipalId}
      AND command_id = ${commandId}
    LIMIT 1
  `;
  if (prior !== undefined) {
    const matches = prior.request_hash === hash &&
      prior.workspace_id === route.workspaceId && prior.stream_id === route.streamId;
    auditChannelIds = await replayAuditChannelIds(
      tx,
      prior.workspace_id,
      auth,
      command,
      matches,
      prior.response,
    );
    if (!matches) {
      await audit("conflict", "command_id_conflict");
      return decided({ status: 409, body: { error: "command_id_conflict" } });
    }
    const [recheck] = await tx<{ result: Record<string, unknown> }[]>`
      SELECT swarm.resolve_system_alert(
        ${route.workspaceId}::uuid,
        ${command.alert_id}::uuid,
        ${actorKind},
        ${actorId}::uuid,
        ${actorOwnerUserId}::uuid,
        ${command.note}
      ) AS result
    `;
    const recheckChannel = typeof recheck?.result?.channel_id === "string"
      ? recheck.result.channel_id : null;
    if (recheckChannel && (!auditChannelIds || !auditChannelIds.includes(recheckChannel))) {
      auditChannelIds = [...(auditChannelIds ?? []), recheckChannel];
    }
    if (recheck?.result?.outcome === "not_found") {
      await audit("authz", "alert_not_found");
      return decided(uniformNotFound());
    }
    await audit("replayed", null);
    return decided(replayResult(storedResponse(prior.response), kind));
  }

  const [resolved] = await tx<{ result: Record<string, unknown> }[]>`
    SELECT swarm.resolve_system_alert(
      ${route.workspaceId}::uuid,
      ${command.alert_id}::uuid,
      ${actorKind},
      ${actorId}::uuid,
      ${actorOwnerUserId}::uuid,
      ${command.note}
    ) AS result
  `;
  const result = resolved?.result ?? { outcome: "not_found", channel_id: null };
  const channelId = typeof result.channel_id === "string" && UUID_RE.test(result.channel_id)
    ? result.channel_id : null;
  if (channelId !== null) auditChannelIds = [channelId];

  if (result.outcome === "invalid") {
    await audit("validation", "invalid_system_alert_resolution");
    return decided({ status: 400, body: { error: "invalid_request" } });
  }
  if (result.outcome === "not_found") {
    await audit("authz", "alert_not_found");
    return decided(uniformNotFound());
  }
  if (result.outcome === "already_resolved") {
    await audit("domain", "alert_already_resolved");
    return decided({
      status: 409,
      body: {
        error: "alert_already_resolved",
        message: "This system alert is already resolved.",
      },
    });
  }
  const alertRecord = record(result.alert);
  if (alertRecord === null) {
    throw new Error("resolve_system_alert returned no alert record");
  }
  const response: StoredResponse = { ok: true, event_ids: [], alert: alertRecord };
  const inserted = await tx<{ command_id: string }[]>`
    INSERT INTO swarm.idempotency_keys (
      principal_kind, principal_id, command_id,
      workspace_id, stream_id, request_hash, response
    ) VALUES (
      ${auth.ledgerCredentialKind},
      ${auth.ledgerPrincipalId},
      ${commandId},
      ${route.workspaceId}::uuid,
      ${route.streamId}::uuid,
      ${hash},
      ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
    )
    ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
    RETURNING command_id
  `;
  if (inserted.length === 0) {
    throw new LedgerRace(auth, commandId, kind, route.workspaceId, route.streamId, hash);
  }
  await audit("accepted", null);
  return {
    status: 200,
    body: { status: "accepted", ...response, events: [], min_client_version: ctx.minClientVersion },
  };
}

/** Memory evidence: a plain https URL without credentials, up to 500 characters. Stored as data. */
function memoryEvidenceUrl(value: unknown): boolean {
  if (typeof value !== "string" || value.length < 1 || value.length > 500) return false;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.username === "" && url.password === "" && url.href === value;
  } catch {
    return false;
  }
}

/**
 * Every replay of a memory result is checked against the current row in this workspace: an
 * active memory replays as it is now; a forgotten or purged one replays as its id only, with no
 * statement, subject or evidence. previous_statement is never replayed.
 */
async function memoryReplay(tx: Sql, workspaceId: string, response: StoredResponse): Promise<StoredResponse> {
  const { previous_statement: _previous, memory, ...rest } = response;
  if (memory === undefined) return rest;
  const [row] = await tx<{
    memory_id: string; subject_key: string; kind: MemoryKind; statement: string; evidence: string[];
    revision: number; status: "active" | "deleted";
  }[]>`
    SELECT memory_id, subject_key, kind, statement, evidence, revision, status FROM swarm.memories
    WHERE workspace_id = ${workspaceId}::uuid AND memory_id = ${memory.memory_id}::uuid
  `;
  if (row === undefined || row.status !== "active") {
    return { ...rest, memory: { memory_id: memory.memory_id, status: "deleted" } };
  }
  return { ...rest, memory: {
    memory_id: row.memory_id, subject: row.subject_key, kind: row.kind, statement: row.statement,
    evidence: row.evidence, revision: row.revision, status: row.status,
  } };
}

const MEMORY_ACTIVE_CAP = 500;
const MEMORY_HISTORY_CAP = 5000;
const MEMORY_AGENT_DAILY_SAVES = 50;

/**
 * Brain M1: memory_save and memory_forget, both behind SWARM_BRAIN_MEMORY.
 *
 * Admission is the command's normal path (membership, agent binding, family, tombstone and
 * session fences ran before dispatch); hosted seats need SWARM_BRAIN_MEMORY_HOSTED as well, and their capability binds the exact
 * memory tool (hostedToolAllowsCommand).
 * The author, sponsor and workspace come from the credential. Saves on one subject are
 * serialized by a per-subject lock, and an existing memory changes only with the caller's
 * expected_revision, so a parallel save never overwrites an edit it has not seen. A save that
 * matches the active memory exactly is a duplicate: no version, no new authorship. Every change
 * adds a version. Forget is the original author's only, whoever edited since. An exact retry of
 * a settled command id replays its stored result; a changed retry conflicts.
 */
async function memoryCommand(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  command: MemorySaveCommand | MemoryForgetCommand,
  ctx: {
    commandId: string;
    hash: string;
    kind: string;
    minClientVersion: string;
    ignoredIdentity: string | null;
    decided: (result: HttpResult) => HttpResult;
  },
): Promise<HttpResult> {
  const { commandId, hash, kind, decided } = ctx;
  const audit = (outcome: string, reason: string | null, detail: string | null = ctx.ignoredIdentity) =>
    insertAudit(tx, {
      auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
      outcome, reason, detail, hash,
    });
  if (!brainMemoryEnabled) {
    await audit("domain", "memory_unavailable");
    return { status: 404, body: { error: "memory_unavailable", message: "Workspace memory isn't turned on here." } };
  }
  if (auth.ledgerCredentialKind === "hosted_seat" && !brainMemoryHostedEnabled) {
    await audit("domain", "memory_unavailable");
    return { status: 404, body: { error: "memory_unavailable", message: "Workspace memory isn't turned on here." } };
  }
  const editorKind: "user" | "agent" = auth.credentialKind === "user" ? "user" : "agent";
  const editorId = canonicalPrincipal(auth.actor);
  const sponsor = auth.actor.user;
  if (sponsor === null) {
    await audit("authz", "memory_no_sponsor");
    return { status: 403, body: { error: "forbidden" } };
  }
  const lockKey = command.kind === "memory_save"
    ? `memory:${route.workspaceId}:${command.subject}`
    : `memory-id:${route.workspaceId}:${command.memory_id}`;
  await tx`SELECT pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))`;
  const [prior] = await tx<{
    request_hash: string; workspace_id: string; stream_id: string; response: unknown;
  }[]>`
    SELECT request_hash, workspace_id, stream_id, response
    FROM swarm.idempotency_keys
    WHERE principal_kind = ${auth.ledgerCredentialKind}
      AND principal_id = ${auth.ledgerPrincipalId}
      AND command_id = ${commandId}
    LIMIT 1
  `;
  if (prior !== undefined) {
    const matches = prior.request_hash === hash &&
      prior.workspace_id === route.workspaceId && prior.stream_id === route.streamId;
    await audit(matches ? "replayed" : "conflict", matches ? null : "command_id_conflict");
    return decided(matches
      ? replayResult(await memoryReplay(tx, route.workspaceId, storedResponse(prior.response)), kind)
      : { status: 409, body: { error: "command_id_conflict" } });
  }

  type Row = {
    memory_id: string; subject_key: string; kind: MemoryKind; statement: string; evidence: string[];
    revision: number; status: "active" | "deleted"; author_kind: string; author_id: string;
  };
  const recordOf = (row: Row): MemoryRecord => ({
    memory_id: row.memory_id, subject: row.subject_key, kind: row.kind, statement: row.statement,
    evidence: row.evidence, revision: row.revision, status: row.status,
  });
  let response: StoredResponse;

  if (command.kind === "memory_forget") {
    const [row] = await tx<Row[]>`
      UPDATE swarm.memories SET status = 'deleted', deleted_at = statement_timestamp(),
        revision = revision + 1, last_editor_kind = ${editorKind}, last_editor_id = ${editorId}::uuid,
        updated_at = statement_timestamp()
      WHERE workspace_id = ${route.workspaceId}::uuid AND memory_id = ${command.memory_id}::uuid
        AND status = 'active' AND author_kind = ${editorKind} AND author_id = ${editorId}::uuid
      RETURNING memory_id, subject_key, kind, statement, evidence, revision, status, author_kind, author_id
    `;
    if (row === undefined) {
      // Missing, deleted, another workspace's, or saved by someone else: one answer.
      await audit("authz", "memory_forget_not_own");
      return { status: 404, body: { error: "not_found", message: "No active memory you saved has that id." } };
    }
    await tx`
      INSERT INTO swarm.memory_versions (memory_id, workspace_id, revision, action, kind, statement, evidence,
        editor_kind, editor_id, sponsor_user_id)
      VALUES (${row.memory_id}::uuid, ${route.workspaceId}::uuid, ${row.revision}, 'forget', ${row.kind},
        ${row.statement}, ${tx.json(row.evidence)}::jsonb, ${editorKind}, ${editorId}::uuid, ${sponsor}::uuid)
    `;
    response = { ok: true, event_ids: [], memory: recordOf(row), memory_outcome: "forgotten" };
  } else {
    /* Workspace quota decisions are serialized after the subject lock (always this order), so
     * saves on different subjects can't both pass a count at the cap. Forget never checks the
     * history cap: each active memory can be forgotten once, so its rows are bounded by the
     * active cap, and forgetting is never blocked by a full history. */
    await tx`SELECT pg_advisory_xact_lock(hashtextextended(${`memory-quota:${route.workspaceId}`}, 0))`;
    if (editorKind === "agent") {
      const [recent] = await tx<{ n: number }[]>`
        SELECT count(*)::int AS n FROM swarm.memory_versions
        WHERE workspace_id = ${route.workspaceId}::uuid AND editor_kind = 'agent'
          AND editor_id = ${editorId}::uuid AND action IN ('save', 'edit')
          AND created_at > statement_timestamp() - interval '24 hours'
      `;
      if (recent!.n >= MEMORY_AGENT_DAILY_SAVES) {
        await audit("rate_limit", "memory_rate_limited");
        return decided({ status: 429, body: { error: "memory_rate_limited",
          message: `An agent can save ${MEMORY_AGENT_DAILY_SAVES} memories a day in a workspace. Try again later.` } });
      }
    }
    const [history] = await tx<{ n: number }[]>`
      SELECT count(*)::int AS n FROM swarm.memory_versions WHERE workspace_id = ${route.workspaceId}::uuid
    `;
    if (history!.n >= MEMORY_HISTORY_CAP) {
      await audit("domain", "memory_history_full");
      return decided({ status: 409, body: { error: "memory_history_full",
        message: "This workspace's memory history is full, so no more memories can be saved or edited." } });
    }
    const [current] = await tx<Row[]>`
      SELECT memory_id, subject_key, kind, statement, evidence, revision, status, author_kind, author_id
      FROM swarm.memories
      WHERE workspace_id = ${route.workspaceId}::uuid AND subject_key = ${command.subject} AND status = 'active'
    `;
    const noActiveSubject = async () => {
      await audit("domain", "memory_revision_conflict");
      return decided({ status: 409, body: { error: "memory_revision_conflict",
        message: MEMORY_NO_ACTIVE_SUBJECT_MESSAGE } });
    };
    if (current === undefined) {
      if (command.expected_revision !== null) return await noActiveSubject();
      const [active] = await tx<{ n: number }[]>`
        SELECT count(*)::int AS n FROM swarm.memories
        WHERE workspace_id = ${route.workspaceId}::uuid AND status = 'active'
      `;
      if (active!.n >= MEMORY_ACTIVE_CAP) {
        await audit("domain", "memory_limit");
        return decided({ status: 409, body: { error: "memory_limit",
          message: `A workspace can hold ${MEMORY_ACTIVE_CAP} memories. Whoever saved a memory can forget it to make room.` } });
      }
      const [created] = await tx<Row[]>`
        INSERT INTO swarm.memories (memory_id, workspace_id, subject_key, kind, statement, evidence, revision,
          author_kind, author_id, sponsor_user_id, last_editor_kind, last_editor_id, review_at)
        VALUES (gen_random_uuid(), ${route.workspaceId}::uuid, ${command.subject}, ${command.memory_kind},
          ${command.statement}, ${tx.json(command.evidence)}::jsonb, 1, ${editorKind}, ${editorId}::uuid,
          ${sponsor}::uuid, ${editorKind}, ${editorId}::uuid, statement_timestamp() + interval '90 days')
        RETURNING memory_id, subject_key, kind, statement, evidence, revision, status, author_kind, author_id
      `;
      await tx`
        INSERT INTO swarm.memory_versions (memory_id, workspace_id, revision, action, kind, statement, evidence,
          editor_kind, editor_id, sponsor_user_id)
        VALUES (${created!.memory_id}::uuid, ${route.workspaceId}::uuid, 1, 'save', ${command.memory_kind},
          ${command.statement}, ${tx.json(command.evidence)}::jsonb, ${editorKind}, ${editorId}::uuid, ${sponsor}::uuid)
      `;
      response = { ok: true, event_ids: [], memory: recordOf(created!), memory_outcome: "created" };
    } else if (
      current.kind === command.memory_kind && current.statement === command.statement &&
      JSON.stringify(current.evidence) === JSON.stringify(command.evidence)
    ) {
      response = { ok: true, event_ids: [], memory: recordOf(current), memory_outcome: "duplicate" };
    } else if (command.expected_revision !== current.revision) {
      // The caller hasn't seen the current revision: show it, change nothing.
      const error = command.expected_revision === null ? "memory_exists" : "memory_revision_conflict";
      await audit("domain", error);
      return decided({ status: 409, body: { error,
        message: MEMORY_EXISTS_CONFLICT_MESSAGE,
        memory: recordOf(current) } });
    } else {
      const [updated] = await tx<Row[]>`
        UPDATE swarm.memories SET kind = ${command.memory_kind}, statement = ${command.statement},
          evidence = ${tx.json(command.evidence)}::jsonb, revision = revision + 1,
          last_editor_kind = ${editorKind}, last_editor_id = ${editorId}::uuid,
          updated_at = statement_timestamp(), review_at = statement_timestamp() + interval '90 days'
        WHERE memory_id = ${current.memory_id}::uuid AND revision = ${current.revision}
        RETURNING memory_id, subject_key, kind, statement, evidence, revision, status, author_kind, author_id
      `;
      // Only a forget changes a memory without its subject lock. One that committed after this
      // save read the memory wins: answer as if the save came second.
      if (updated === undefined) return await noActiveSubject();
      await tx`
        INSERT INTO swarm.memory_versions (memory_id, workspace_id, revision, action, kind, statement, evidence,
          editor_kind, editor_id, sponsor_user_id)
        VALUES (${updated.memory_id}::uuid, ${route.workspaceId}::uuid, ${updated.revision}, 'edit',
          ${command.memory_kind}, ${command.statement}, ${tx.json(command.evidence)}::jsonb,
          ${editorKind}, ${editorId}::uuid, ${sponsor}::uuid)
      `;
      response = {
        ok: true, event_ids: [], memory: recordOf(updated), memory_outcome: "updated",
        previous_statement: current.statement,
      };
    }
  }

  const inserted = await tx<{ command_id: string }[]>`
    INSERT INTO swarm.idempotency_keys (
      principal_kind, principal_id, command_id,
      workspace_id, stream_id, request_hash, response
    ) VALUES (
      ${auth.ledgerCredentialKind},
      ${auth.ledgerPrincipalId},
      ${commandId},
      ${route.workspaceId}::uuid,
      ${route.streamId}::uuid,
      ${hash},
      ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
    )
    ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
    RETURNING command_id
  `;
  if (inserted.length === 0) {
    throw new LedgerRace(auth, commandId, kind, route.workspaceId, route.streamId, hash);
  }
  await audit("accepted", null);
  return {
    status: 200,
    body: { status: "accepted", ...response, events: [], min_client_version: ctx.minClientVersion },
  };
}

const ASK_CHOICE_ATTEMPTS_PER_PERSON = 5;

type PendingAskWithdrawalRelease = {
  route: Route;
  auth: AuthContext;
  actorKind: "user" | "agent";
  actorId: string;
  oldSignalId: string;
  newSignalId: string | null;
  suppliedConversationId?: string;
  suppliedChannel?: string;
  expectedChannelId?: string;
  commandKind: string;
  hash: string;
  detail: string | null;
  refusalAuditChannelIds: readonly string[] | undefined;
  isReplay: boolean;
};

/**
 * Reauthorize the destination of a replacement ask (post_signal or ask_choice with supersedes)
 * for both post-fence fresh release rechecks and stored receipt replays, whether or not the
 * request supplied conversation_id. Returns null when authorized, or the matching refusal otherwise.
 */
async function reauthorizeAskReplacementDestination(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  opts: {
    newSignalId: string | null;
    suppliedConversationId?: string;
    suppliedChannel?: string;
    expectedChannelId?: string;
  },
): Promise<HttpResult | null> {
  const actor = authActorIdentity(auth);
  if (actor === null) {
    return { status: 403, body: { error: "forbidden" } };
  }
  if (opts.newSignalId === null || !UUID_RE.test(opts.newSignalId)) {
    return { status: 404, body: { ...ASK_WITHDRAWAL_NOT_FOUND_BODY } };
  }
  if (opts.suppliedConversationId !== undefined) {
    const convRefusal = await reauthorizedConversationReplay(
      tx,
      route.workspaceId,
      actor,
      opts.suppliedConversationId,
      false,
    );
    if (convRefusal !== null) return convRefusal;
  }
  if (opts.suppliedChannel !== undefined) {
    const chRes = await resolveSignalChannel(tx, route, auth, {
      kind: "post_signal",
      signal_kind: "ask",
      body: "",
      to_user_id: null,
      about: null,
      channel: opts.suppliedChannel,
      ...(opts.expectedChannelId !== undefined ? { expected_channel_id: opts.expectedChannelId } : {}),
    });
    if (!chRes.ok) {
      return {
        status: chRes.status!,
        body: { error: chRes.error!, message: chRes.message! },
      };
    }
  }
  const placed = await loadAskReplacementPlacement(
    tx,
    route.workspaceId,
    actor.kind,
    actor.id,
    opts.newSignalId,
  );
  if (placed === undefined) {
    return { status: 404, body: { ...ASK_WITHDRAWAL_NOT_FOUND_BODY } };
  }
  if (placed.channel_id !== null) {
    const canCh = await actorCanAccessChannel(tx, route.workspaceId, placed.channel_id, actor.kind, actor.id);
    if (!canCh) {
      if (opts.suppliedConversationId !== undefined) {
        return {
          status: 404,
          body: { error: "conversation_not_found", message: "There is no conversation with that id in this workspace." },
        };
      }
      const slug = opts.suppliedChannel ?? placed.channel_slug ?? placed.channel_id;
      return {
        status: 404,
        body: {
          error: "channel_not_found",
          message: unknownChannelMessage(slug, await liveChannelSlugs(tx, route, auth)),
        },
      };
    }
    if (placed.channel_archived_at !== null) {
      const slug = opts.suppliedChannel ?? placed.channel_slug ?? "That channel";
      return {
        status: 409,
        body: {
          error: "channel_archived",
          message: `${slug} is archived, so it takes no new messages. Its history still reads and its links still resolve.`,
        },
      };
    }
  }
  if (!placed.placement_ok) {
    return { status: 404, body: { ...ASK_WITHDRAWAL_NOT_FOUND_BODY } };
  }
  return null;
}

type ChoiceCtx = {
  commandId: string;
  hash: string;
  kind: string;
  minClientVersion: string;
  ignoredIdentity: string | null;
  decided: (result: HttpResult) => HttpResult;
  onAskWithdrawalRelease?: (check: PendingAskWithdrawalRelease) => void;
};

function unionChannelIds(
  ...lists: Array<readonly string[] | undefined>
): string[] | undefined {
  const ids = [...new Set(lists.flatMap((list) => list ?? []))];
  return ids.length > 0 ? ids : undefined;
}

/** The channels a stored success under this command id touched, by the shared replay rule; none without one. */
async function storedChoiceChannelIds(tx: Sql, auth: AuthContext, ctx: ChoiceCtx,
  command: AskChoiceCommand | AnswerChoiceCommand): Promise<string[] | undefined> {
  const [prior] = await tx<{ workspace_id: string; response: unknown }[]>`
    SELECT workspace_id, response FROM swarm.idempotency_keys
    WHERE principal_kind = ${auth.ledgerCredentialKind} AND principal_id = ${auth.ledgerPrincipalId}
      AND command_id = ${ctx.commandId}
    LIMIT 1
  `;
  return prior === undefined
    ? undefined
    : await replayAuditChannelIds(tx, prior.workspace_id, auth, command, false, prior.response);
}

/**
 * A choice command's own replay: the choice kinds skip the shared replay branch so that nothing
 * replays before the current ask and person checks. Its audit row carries every channel the
 * stored success touched (replayAuditChannelIds, the shared branch's rule), whatever the incoming
 * kind or payload and whatever the caller can access now, unioned with the channel the caller
 * has already been checked against. So a private channel's replay or conflict row stays hidden
 * from owners and admins outside that channel.
 */
async function choiceLedgerReplay(tx: Sql, route: Route, auth: AuthContext, ctx: ChoiceCtx,
  command: AskChoiceCommand | AnswerChoiceCommand,
  currentChannelIds: readonly string[] | undefined): Promise<HttpResult | null> {
  const [prior] = await tx<{ request_hash: string; workspace_id: string; stream_id: string; response: unknown }[]>`
    SELECT request_hash, workspace_id, stream_id, response FROM swarm.idempotency_keys
    WHERE principal_kind = ${auth.ledgerCredentialKind} AND principal_id = ${auth.ledgerPrincipalId}
      AND command_id = ${ctx.commandId}
    LIMIT 1
  `;
  if (prior === undefined) return null;
  const matches = prior.request_hash === ctx.hash &&
    prior.workspace_id === route.workspaceId && prior.stream_id === route.streamId;
  const storedChannelIds = await replayAuditChannelIds(tx, prior.workspace_id, auth, command, matches, prior.response);
  await insertAudit(tx, { auth, commandKind: ctx.kind, workspaceId: route.workspaceId, streamId: route.streamId,
    outcome: matches ? "replayed" : "conflict", reason: matches ? null : "command_id_conflict",
    detail: ctx.ignoredIdentity, hash: ctx.hash, channelIds: unionChannelIds(storedChannelIds, currentChannelIds) });
  if (matches && command.kind === "ask_choice") {
    const stored = record(prior.response) ?? {};
    const replayTarget = storedAskWithdrawalReplayTarget(ctx.kind, command, stored);
    if (replayTarget !== null) {
      const actorKind = auth.credentialKind === "user" ? "user" : "agent";
      const actorId = canonicalPrincipal(auth.actor);
      const oldRefusal = await reauthorizeAskWithdrawalRelease(
        tx,
        route.workspaceId,
        actorKind,
        actorId,
        replayTarget.oldSignalId,
        replayTarget.newSignalId,
        // Replay: deliberately omit the old ask's deadline check so an authorized retry of a
        // committed replacement still returns its stored receipt after the old ask's until passes.
        false,
      );
      if (oldRefusal !== null) return oldRefusal;
      const destRefusal = await reauthorizeAskReplacementDestination(tx, route, auth, {
        newSignalId: replayTarget.newSignalId,
        suppliedChannel: command.channel,
      });
      if (destRefusal !== null) {
        return destRefusal.status === 404 ? destRefusal : ctx.decided(destRefusal);
      }
      ctx.onAskWithdrawalRelease?.({
        route,
        auth,
        actorKind,
        actorId,
        oldSignalId: replayTarget.oldSignalId,
        newSignalId: replayTarget.newSignalId,
        suppliedChannel: command.channel,
        commandKind: ctx.kind,
        hash: ctx.hash,
        detail: ctx.ignoredIdentity,
        refusalAuditChannelIds: unionChannelIds(storedChannelIds, currentChannelIds),
        isReplay: true,
      });
    }
  }
  return ctx.decided(matches
    ? replayResult(storedResponse(prior.response), ctx.kind)
    : { status: 409, body: { error: "command_id_conflict" } });
}

async function choiceLedgerSettle(tx: Sql, route: Route, auth: AuthContext, ctx: ChoiceCtx,
  response: StoredResponse): Promise<void> {
  const inserted = await tx<{ command_id: string }[]>`
    INSERT INTO swarm.idempotency_keys (
      principal_kind, principal_id, command_id, workspace_id, stream_id, request_hash, response
    ) VALUES (
      ${auth.ledgerCredentialKind}, ${auth.ledgerPrincipalId}, ${ctx.commandId},
      ${route.workspaceId}::uuid, ${route.streamId}::uuid, ${ctx.hash},
      ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
    )
    ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
    RETURNING command_id
  `;
  if (inserted.length === 0) {
    throw new LedgerRace(auth, ctx.commandId, ctx.kind, route.workspaceId, route.streamId, ctx.hash);
  }
}

/**
 * Interactive replies: an ask with fixed choices, behind SWARM_INTERACTIVE_REPLIES. It is addressed
 * to one person (to_user_id) or to nobody, so that anyone who can read it may answer, in general or
 * in a channel. The ask goes through the normal target, channel, rate and post path; the choices
 * and multi are stored once beside it and never change. A hosted seat sends one through its ask
 * tool only (hostedToolAllowsCommand).
 */
async function askChoice(tx: Sql, route: Route, auth: AuthContext, command: AskChoiceCommand,
  ctx: ChoiceCtx, hostedCapability: HostedSeatCapability | null): Promise<HttpResult> {
  let auditChannelIds: readonly string[] | undefined;
  const audit = (outcome: string, reason: string | null, detail: string | null = ctx.ignoredIdentity) =>
    insertAudit(tx, { auth, commandKind: ctx.kind, workspaceId: route.workspaceId, streamId: route.streamId,
      outcome, reason, detail, hash: ctx.hash, channelIds: auditChannelIds });
  if (!interactiveRepliesEnabled) {
    await audit("domain", "interactive_replies_unavailable");
    return { status: 404, body: { error: "interactive_replies_unavailable",
      message: "Choice asks aren't turned on here." } };
  }
  await tx`SELECT pg_advisory_xact_lock(hashtextextended(${`ask_choice:${auth.ledgerPrincipalId}:${ctx.commandId}`}, 0))`;
  // No channel is resolved yet: the replay row takes its tags from the stored success.
  const replay = await choiceLedgerReplay(tx, route, auth, ctx, command, undefined);
  if (replay !== null) return replay;
  if (command.supersedes !== undefined) {
    await tx`SELECT pg_advisory_xact_lock(hashtextextended(${`answer_choice:${route.workspaceId}:${command.supersedes}`}, 0))`;
  }
  const ask: SignalCommand = {
    kind: "post_signal", signal_kind: "ask", body: command.body, to_user_id: command.to_user_id,
    to_agent_principal_id: null, in_reply_to: null, about: command.about,
    ...(command.channel === undefined ? {} : { channel: command.channel }),
  };
  const target = await resolveSignalWriteTarget(tx, route, auth, ask);
  if (target === null) {
    await audit("authz", "ask_choice_target_refused");
    return { status: 403, body: { error: "forbidden" } };
  }
  const channel = await resolveSignalChannel(tx, route, auth, ask);
  if (!channel.ok) {
    auditChannelIds = channel.auditChannelId ? [channel.auditChannelId] : undefined;
    await audit(channel.status === 404 ? "authz" : "domain", channel.reason!);
    const refusal: HttpResult = { status: channel.status!, body: { error: channel.error!, message: channel.message! } };
    return channel.status === 404 ? refusal : ctx.decided(refusal);
  }
  auditChannelIds = channel.channelId !== null ? [channel.channelId] : undefined;
  const rateLimit = await enforceSignalRate(tx, auth, route.workspaceId, ask, target);
  if (rateLimit !== null) {
    const detail = `${rateLimit.bucket} limit ${rateLimit.description}; resets at ${rateLimit.resetsAt}`;
    await audit("rate_limit", "rate_limited", detail);
    return ctx.decided({ status: 429, body: { error: "rate_limited", message: `Signal refused: ${detail}.`,
      limit: rateLimit.limit, resets_at: rateLimit.resetsAt } });
  }
  const posted = await postSignal(tx, route, auth, ask, target, [], {
    channelId: channel.channelId, threadRootId: null, broadcastToChannel: false,
    untilMs: SIGNAL_DEFAULT_UNTIL_MS.ask, untilCeiling: null, untilExplicit: false,
  }, hostedCapability);
  if (posted.status === "hosted_refused") return { status: 403, body: { error: "forbidden" } };
  if (posted.status !== "inserted") throw new Error("choice ask returned an unexpected outcome");
  await tx`
    INSERT INTO swarm.ask_choices (signal_id, workspace_id, options, multi)
    VALUES (${posted.signal.id}::uuid, ${route.workspaceId}::uuid,
      ${tx.json(command.options as unknown as postgres.JSONValue)}::jsonb, ${command.multi})
  `;
  if (command.supersedes !== undefined) {
    const actorKind = auth.credentialKind === "user" ? "user" : "agent";
    const supersedeOutcome = await applyWithdrawAsk(
      tx, route.workspaceId, actorKind, canonicalPrincipal(auth.actor), command.supersedes, posted.signal.id,
    );
    if (!supersedeOutcome.ok) {
      throw new LocalCommandRefused(
        { status: supersedeOutcome.status, body: { error: supersedeOutcome.error, message: supersedeOutcome.message } },
        {
          auth, commandKind: ctx.kind, workspaceId: route.workspaceId, streamId: route.streamId,
          outcome: supersedeOutcome.status === 404 || supersedeOutcome.status === 403 ? "authz" : "domain",
          reason: supersedeOutcome.reason, detail: ctx.ignoredIdentity, hash: ctx.hash, channelIds: auditChannelIds,
        },
      );
    }
    const effectiveWithdrawalChannelIds = await resolveAskWithdrawalEffectiveChannelIds(
      tx,
      route.workspaceId,
      [command.supersedes, posted.signal.id],
    );
    auditChannelIds = unionChannelIds(auditChannelIds, effectiveWithdrawalChannelIds);
  }
  const response: StoredResponse = {
    ok: true, event_ids: [], signal: posted.signal, choice_options: command.options,
    ...(command.supersedes !== undefined ? { superseded_signal_id: command.supersedes } : {}),
  };
  await choiceLedgerSettle(tx, route, auth, ctx, response);
  await audit("accepted", null);
  await chargeSpend(tx, "signal_post");
  if (command.supersedes !== undefined) {
    const actorKind = auth.credentialKind === "user" ? "user" : "agent";
    ctx.onAskWithdrawalRelease?.({
      route,
      auth,
      actorKind,
      actorId: canonicalPrincipal(auth.actor),
      oldSignalId: command.supersedes,
      newSignalId: posted.signal.id,
      suppliedChannel: command.channel,
      commandKind: ctx.kind,
      hash: ctx.hash,
      detail: ctx.ignoredIdentity,
      refusalAuditChannelIds: auditChannelIds,
      isReplay: false,
    });
  }
  return { status: 200, body: { status: "accepted", ...response, events: [], min_client_version: ctx.minClientVersion } };
}

/**
 * Interactive replies: a person answers a choice ask. The answer is only that person's ordinary
 * reply: it goes through the normal rate and post path, in reply to the ask, and its text is built
 * from the stored labels ("Selected: <labels>") and the person's "Other" text ("Other: <text>").
 *
 * Who may answer: an addressed ask only its addressee (the v1 rule, unchanged); an ask addressed to
 * nobody any person who can read it, decided by swarm.signal_reactable under that person's claims
 * (swarm_read.signals, the read policy). Everyone else, an unknown id and a hidden one all get the
 * same 404 and leave no attempt. A person's session only, never an agent or hosted credential.
 *
 * Answers to one ask are serialized; the first completed answer wins and later ones are refused and
 * recorded as failed; a retry of the same answer by the person who gave it returns their answer.
 * Every attempt is recorded in swarm.ui_actions (pending, approved, completed, failed) and attempts
 * are capped per person and ask.
 */
async function answerChoice(tx: Sql, route: Route, auth: AuthContext, command: AnswerChoiceCommand,
  ctx: ChoiceCtx): Promise<HttpResult> {
  let auditChannelIds: readonly string[] | undefined;
  const audit = (outcome: string, reason: string | null, detail: string | null = ctx.ignoredIdentity) =>
    insertAudit(tx, { auth, commandKind: ctx.kind, workspaceId: route.workspaceId, streamId: route.streamId,
      outcome, reason, detail, hash: ctx.hash, channelIds: auditChannelIds });
  if (!interactiveRepliesEnabled) {
    await audit("domain", "interactive_replies_unavailable");
    return { status: 404, body: { error: "interactive_replies_unavailable",
      message: "Choice answers aren't turned on here." } };
  }
  /* A refusal before the replay still reuses this command id: tag it with the stored success's
   * channels, so a reused private id never writes a row outside-channel admins can read. */
  const storedChannelIds = await storedChoiceChannelIds(tx, auth, ctx, command);
  auditChannelIds = storedChannelIds;
  if (auth.credentialKind !== "user" || auth.actor.user === null) {
    await audit("authz", "answer_choice_person_only");
    return { status: 403, body: { error: "forbidden" } };
  }
  const viewer = auth.actor.user;
  await tx`SELECT pg_advisory_xact_lock(hashtextextended(${`answer_choice:${route.workspaceId}:${command.signal_id}`}, 0))`;
  // The ask and person come first: nothing replays for an ask that isn't this person's to answer.
  const [ask] = await tx<{
    id: string; from_kind: "user" | "agent"; from_principal: string; to_user_id: string | null;
    to_agent_principal_id: string | null; channel_id: string | null; thread_root_id: string | null;
    until: Date; live: boolean; withdrawn: boolean; options: ChoiceOption[]; multi: boolean;
    channel_visibility: ChannelVisibility | null; channel_archived_at: Date | null;
  }[]>`
    SELECT s.id, s.from_kind, s.from_principal, s.to_user_id, s.to_agent_principal_id, s.channel_id,
      s.thread_root_id, s.until, s.until > statement_timestamp() AS live,
      swarm.ask_is_withdrawn(s.workspace_id, s.id) AS withdrawn,
      c.options, c.multi,
      ch.visibility AS channel_visibility, ch.archived_at AS channel_archived_at
    FROM swarm.ask_choices c
    JOIN swarm.signals s ON s.id = c.signal_id AND s.workspace_id = c.workspace_id
    LEFT JOIN swarm.channels ch ON ch.workspace_id = s.workspace_id AND ch.channel_id = s.channel_id
    WHERE c.workspace_id = ${route.workspaceId}::uuid AND c.signal_id = ${command.signal_id}::uuid
      AND s.kind = 'ask'
      AND (
        s.channel_id IS NULL
        OR swarm.actor_can_access_channel(
          s.workspace_id,
          s.channel_id,
          'user',
          ${viewer}::uuid
        )
      )
  `;
  let mayAnswer = false;
  if (ask !== undefined && !(ask.from_kind === "user" && ask.from_principal === viewer)) {
    mayAnswer = ask.to_user_id !== null
      ? ask.to_user_id === viewer
      : ask.to_agent_principal_id === null &&
        await signalReactable(tx, route.workspaceId, ask.id, { kind: "user", userId: viewer });
  }
  // Unknown, another workspace's, not a choice ask, unreadable, or addressed to someone else: one answer.
  if (ask === undefined || !mayAnswer) {
    await audit("authz", "answer_choice_not_addressed");
    return { status: 404, body: { error: "not_found", message: "No choice ask for you has that id." } };
  }
  auditChannelIds = unionChannelIds(storedChannelIds, ask.channel_id !== null ? [ask.channel_id] : undefined);
  // A settled answer outlives the ask: a retry after expiry gets this person's answer, not ask_expired.
  const replay = await choiceLedgerReplay(tx, route, auth, ctx, command, auditChannelIds);
  if (replay !== null) return replay;
  const [mine] = await tx<{ option_id: string; option_ids: string[] | null; other_text: string | null;
    reply_signal_id: string }[]>`
    SELECT option_id, option_ids, other_text, reply_signal_id FROM swarm.ui_actions
    WHERE signal_id = ${ask.id}::uuid AND actor_user_id = ${viewer}::uuid AND state = 'completed'
  `;
  if (mine !== undefined) {
    const mineIds = mine.option_ids ?? [mine.option_id];
    const same = mineIds.length === command.option_ids.length &&
      command.option_ids.every((id) => mineIds.includes(id)) && mine.other_text === command.other_text;
    if (!same) {
      await audit("domain", "choice_conflict");
      return ctx.decided({ status: 409, body: { error: "choice_conflict",
        message: "You already gave a different answer to this ask." } });
    }
    // The same person retrying the same answer (a lost response or a second click): their answer.
    await audit("replayed", "answer_choice_already_answered_by_you");
    return ctx.decided({ status: 200, body: { status: "accepted", ok: true, event_ids: [],
      choice_answer: { signal_id: ask.id, option_id: mine.option_id, option_ids: mineIds,
        other_text: mine.other_text, reply_signal_id: mine.reply_signal_id },
      events: [], min_client_version: ctx.minClientVersion } });
  }
  if (!ask.live || ask.withdrawn) {
    await audit("domain", "ask_expired");
    return ctx.decided({ status: 409, body: { error: "ask_expired", message: "This ask has expired." } });
  }
  const [attempts] = await tx<{ n: number }[]>`
    SELECT count(*)::int AS n FROM swarm.ui_actions
    WHERE signal_id = ${ask.id}::uuid AND actor_user_id = ${viewer}::uuid
  `;
  if (attempts!.n >= ASK_CHOICE_ATTEMPTS_PER_PERSON) {
    await audit("rate_limit", "answer_choice_attempts");
    return ctx.decided({ status: 429, body: { error: "answer_attempts_exhausted",
      message: "Too many attempts on this ask. Reply in words instead." } });
  }
  // The ask's own order, so the reply lists choices as the ask did; ids it doesn't hold stay recorded.
  const chosen = ask.options.filter((option) => command.option_ids.includes(option.id));
  const unknownIds = command.option_ids.filter((id) => !ask.options.some((option) => option.id === id));
  const optionIds = [...chosen.map((option) => option.id), ...unknownIds];
  // option_id keeps v1 readers working: the first chosen id, or "other" for an answer that is only text.
  const optionId = optionIds[0] ?? CHOICE_OTHER_OPTION_ID;
  const actionId = crypto.randomUUID();
  await tx`
    INSERT INTO swarm.ui_actions (action_id, workspace_id, signal_id, actor_user_id, option_id, option_ids,
      other_text, state)
    VALUES (${actionId}::uuid, ${route.workspaceId}::uuid, ${ask.id}::uuid, ${viewer}::uuid, ${optionId},
      ${optionIds}::text[], ${command.other_text}, 'pending')
  `;
  const fail = async (status: number, error: string, message: string): Promise<HttpResult> => {
    await tx`UPDATE swarm.ui_actions SET state = 'failed', error_code = ${error} WHERE action_id = ${actionId}::uuid`;
    await audit("domain", error);
    return ctx.decided({ status, body: { error, message } });
  };
  // The canonical answered rule (a typed reply counts) or an earlier completed choice: too late.
  const [completion] = await tx<{ n: number; answered: boolean }[]>`
    SELECT
      (SELECT count(*)::int FROM swarm.ui_actions WHERE signal_id = ${ask.id}::uuid AND state = 'completed') AS n,
      swarm.ask_answered(${route.workspaceId}::uuid, ${ask.id}::uuid) AS answered
  `;
  if (completion!.answered || completion!.n > 0) {
    return await fail(409, "ask_answered", "This ask already has an answer.");
  }
  if (unknownIds.length > 0) return await fail(400, "unknown_option", "That isn't one of this ask's choices.");
  if (!ask.multi && optionIds.length + (command.other_text === null ? 0 : 1) !== 1) {
    return await fail(400, "one_answer_only", "This ask takes one answer: one choice, or Other text.");
  }
  await tx`UPDATE swarm.ui_actions SET state = 'approved' WHERE action_id = ${actionId}::uuid`;
  const reply: SignalCommand = {
    kind: "post_signal", signal_kind: "note",
    body: choiceAnswerBody(chosen.map((option) => option.label), command.other_text),
    to_user_id: ask.from_kind === "user" ? ask.from_principal : null,
    to_agent_principal_id: ask.from_kind === "agent" ? ask.from_principal : null,
    in_reply_to: ask.id, about: null,
  };
  /* An addressed ask: the ordinary reply rule, as v1. An ask addressed to nobody: the reader was
   * admitted above, so the reply needs only a live asker who can still read the ask's channel. */
  const target = ask.to_user_id !== null
    ? await resolveSignalWriteTarget(tx, route, auth, reply)
    : await openChoiceReplyTarget(tx, route, ask);
  // The ask is live and this person may answer it, so only the asker can be missing: a person who
  // left, or an agent that was removed or whose owner left.
  if (target === null) {
    return await fail(403, "reply_refused", "Whoever asked is no longer in this workspace, so your answer wasn't sent.");
  }
  /* Placed as a typed reply is (the post_signal path's placementChannelId): in the ask's channel
   * only when that channel is private, and refused once it's archived; otherwise unfiled. */
  const privateChannelId = ask.channel_visibility === "private" ? ask.channel_id : null;
  if (privateChannelId !== null && ask.channel_archived_at !== null) {
    return await fail(409, "channel_archived",
      "That channel is archived, so it takes no new messages. Its history still reads and its links still resolve.");
  }
  const rateLimit = await enforceSignalRate(tx, auth, route.workspaceId, reply, target);
  if (rateLimit !== null) return await fail(429, "rate_limited", "Too many messages just now. Try again shortly.");
  const posted = await postSignal(tx, route, auth, reply, target, [], {
    channelId: privateChannelId, threadRootId: null, broadcastToChannel: false,
    untilMs: SIGNAL_DEFAULT_UNTIL_MS.note, untilCeiling: null, untilExplicit: false,
  }, null);
  if (posted.status !== "inserted") return await fail(409, "reply_refused", "The reply couldn't be posted.");
  await tx`
    UPDATE swarm.ui_actions SET state = 'completed', reply_signal_id = ${posted.signal.id}::uuid,
      completed_at = statement_timestamp()
    WHERE action_id = ${actionId}::uuid
  `;
  const response: StoredResponse = { ok: true, event_ids: [], signal: posted.signal,
    choice_answer: { signal_id: ask.id, option_id: optionId, option_ids: optionIds, other_text: command.other_text,
      reply_signal_id: posted.signal.id } };
  await choiceLedgerSettle(tx, route, auth, ctx, response);
  await audit("accepted", null);
  await chargeSpend(tx, "signal_post");
  return { status: 200, body: { status: "accepted", ...response, events: [], min_client_version: ctx.minClientVersion } };
}

/** The asker of an ask addressed to nobody, as a reply target: live, and still able to read the ask's channel. */
async function openChoiceReplyTarget(tx: Sql, route: Route, ask: {
  id: string; from_kind: "user" | "agent"; from_principal: string; channel_id: string | null;
}): Promise<SignalWriteTarget | null> {
  const live = ask.from_kind === "user"
    ? await signalUserTargetIsLive(tx, route, ask.from_principal)
    : await signalAgentTargetIsLive(tx, route, ask.from_principal);
  if (!live || !await actorCanAccessChannel(tx, route.workspaceId, ask.channel_id, ask.from_kind, ask.from_principal)) {
    return null;
  }
  return {
    toUserId: ask.from_kind === "user" ? ask.from_principal : null,
    toAgentPrincipalId: ask.from_kind === "agent" ? ask.from_principal : null,
    inReplyTo: ask.id,
  };
}

/**
 * The recipient set a reader sees, derived the way swarm_read.signals derives
 * it: the rows the caller named when there are any, and otherwise the row's own
 * scalar recipient as a one-entry set. Both halves are here so a post that used
 * the scalar shape and a post that used a one-entry `to` return the same set,
 * and so a signal written before swarm.signal_recipients existed reads the
 * same through either surface.
 *
 * The SQL copy of this rule is in 20260905000010_signal_recipients.sql. They
 * are two expressions of one rule, and they do NOT render identically: the
 * view adds a `position` to each entry and this record does not, because the
 * order of the array already carries it.
 *
 * Where each half is measured, named exactly rather than approximately (a
 * review arm found an earlier version of this comment naming the wrong file):
 * tests/p1-local/chat-recipients-postgres.test.ts compares the SQL FALLBACK
 * against the SQL ROWS, which is the no-backfill claim; the served test
 * "a post with `to` stores the first recipient in the scalar column and the
 * whole set beside it" in tests/p1-server/chat-signals.test.ts is the one that
 * puts this function's output and the view's column side by side.
 */
function signalRecipientSet(
  named: readonly SignalRecipient[] | null,
  signal: { to_user_id: string | null; to_agent_principal_id: string | null },
): SignalRecipient[] {
  if (named !== null && named.length > 0) return [...named];
  if (signal.to_user_id !== null) {
    return [{ kind: "user", id: signal.to_user_id }];
  }
  if (signal.to_agent_principal_id !== null) {
    return [{ kind: "agent", id: signal.to_agent_principal_id }];
  }
  return [];
}

interface HostedSeatClaimInput extends RequestBody {
  command_id: string;
  workspace_id: string;
  stream: { kind: "workspace" };
  command: { kind: "claim_hosted_seat"; name: string; agent_id?: string };
}

export type { HostedCommandInput, CommandResult } from "./contract.d.ts";
export interface HostedHumanManagementIdentity {
  userId: string;
  email: string | null;
  displayName: string;
  identityVerified: boolean;
  interactiveAuthAtSeconds: number | null;
  /** The GoTrue session the authorization service's browser session is bound to. The command
   * transaction admits it under the credential fence (CS-E04); a missing one is refused. */
  sessionId: string | null;
}

function hostedToolAllowsCommand(tool: string | null, body: RequestBody): boolean {
  const command = record(body.command);
  if (command?.kind === "household_tool") return command.tool === tool;
  // file_get resolves a version and its storage object only; the hosted MCP
  // reads the bytes itself and never returns the signed path.
  if (tool === "file_get") {
    return command?.kind === FILE_DOWNLOAD_URL_KIND &&
      exactKeys(command, ["kind", "file_id", "version_n"]);
  }
  // file_put reserves and commits one version; the hosted MCP uploads the bytes
  // in between and never returns the signed upload path.
  if (tool === "file_put") {
    return (command?.kind === FILE_VERSION_CREATE_KIND &&
        exactKeys(command, ["kind", "file_id", "version_id", "name", "declared_size_bytes", "content_type"])) ||
      (command?.kind === FILE_VERSION_COMMIT_KIND &&
        exactKeys(command, ["kind", "file_id", "version_id", "sha256"]));
  }
  // Brain M3b: each memory tool sends exactly its own command, and no other tool can.
  if (tool === "memory_save") {
    return command?.kind === "memory_save" && Object.keys(command).every(key =>
      ["kind", "memory_kind", "subject", "statement", "evidence", "expected_revision"].includes(key));
  }
  if (tool === "memory_forget") return command?.kind === "memory_forget" && exactKeys(command, ["kind", "memory_id"]);
  if (command?.kind === "memory_save" || command?.kind === "memory_forget") return false;
  if (tool === "seat_release") {
    return command?.kind === "release_hosted_mcp_seat" &&
      exactKeys(command, ["kind", "grant_id", "seat_id"]);
  }
  if (command?.kind === "release_hosted_mcp_seat") return false;
  // Roster R1b: the hosted reraise tool sends exactly one reraise_ask, and no other tool can.
  if (tool === "reraise") return command?.kind === "reraise_ask" && exactKeys(command, ["kind", "signal_id"]);
  if (command?.kind === "reraise_ask") return false;
  // Sender ask withdrawal: the hosted withdraw tool sends exactly one withdraw_ask, and no other tool can.
  if (tool === "withdraw") return command?.kind === "withdraw_ask" && exactKeys(command, ["kind", "signal_id"]);
  if (command?.kind === "withdraw_ask") return false;
  /* Choice asks: the hosted ask tool sends an ask with choices as one ask_choice, with only the
   * fields that command takes. answer_choice is a person's click and no hosted tool sends it. */
  if (tool === "ask" && command?.kind === "ask_choice") {
    return Object.keys(command).every((key) =>
      ["kind", "body", "to_user_id", "about", "options", "multi", "channel", "supersedes"].includes(key));
  }
  if (command?.kind === "ask_choice" || command?.kind === "answer_choice") return false;
  /* The hosted react tool sends exactly one add_reaction or remove_reaction with signal_id and emoji,
   * never a source: a hosted seat's automatic seen mark is its check's own write (markHostedSeatSeen).
   * No other tool can send either kind. */
  if (tool === "react") {
    return (command?.kind === "add_reaction" || command?.kind === "remove_reaction") &&
      exactKeys(command, ["kind", "signal_id", "emoji"]);
  }
  if ((REACTION_COMMAND_KINDS as readonly string[]).includes(String(command?.kind))) return false;
  if (tool === "mark_read") {
    return command?.kind === "conversation_mark_read" &&
      exactKeys(command, ["kind", "conversation_id", "through_signal_id"]);
  }
  if (command?.kind === "conversation_mark_read") return false;
  if (tool === "dm" && command?.kind === "conversation_open") {
    return Object.keys(command).every((key) => ["kind", "members", "new_group"].includes(key));
  }
  if (command?.kind === "conversation_open") return false;
  if (isConversationCommandKind(String(command?.kind))) return false;
  if (command?.kind === FILE_DOWNLOAD_URL_KIND || command?.kind === FILE_VERSION_CREATE_KIND ||
      command?.kind === FILE_VERSION_COMMIT_KIND) return false;
  if (!command || (command.kind !== "post_signal" && tool !== "check")) return false;
  if (tool === "dm") {
    return (command.signal_kind === "note" || command.signal_kind === "ask") &&
      typeof command.conversation_id === "string" &&
      command.thread_root_id == null &&
      command.in_reply_to == null;
  }
  if (tool === "thread") {
    return (command.signal_kind === "note" || command.signal_kind === "ask") &&
      typeof command.conversation_id === "string" &&
      typeof command.thread_root_id === "string" &&
      command.in_reply_to == null;
  }
  if (tool === "ask") return command.signal_kind === "ask";
  if (tool === "note") return command.signal_kind === "note" && command.in_reply_to == null;
  /* A hosted reply is private (in_reply_to) or, to a message everyone in its channel can read, a
   * thread reply (thread_root_id); mcp/signal-tools.ts decides which. Never both. */
  if (tool === "reply") return command.signal_kind === "note" && (
    (typeof command.in_reply_to === "string" && command.thread_root_id == null) ||
    (command.in_reply_to == null && typeof command.thread_root_id === "string"));
  return (tool === "working_on" && command.signal_kind === "working-on") || (tool === "check" && (command.kind === "open_hosted_mcp_check_batch" || command.kind === "ack_hosted_mcp_check_batch" ||
      command.kind === HOSTED_CHANNEL_READ_SEEN_KIND));
}

function hostedClaimInput(value: RequestBody): HostedSeatClaimInput | null {
  const stream = record(value.stream);
  const command = record(value.command);
  if (
    typeof value.command_id !== "string" || !COMMAND_ID_RE.test(value.command_id) ||
    typeof value.workspace_id !== "string" || !UUID_RE.test(value.workspace_id) ||
    !stream || !exactKeys(stream, ["kind"]) || stream.kind !== "workspace" ||
    !command || Object.keys(command).some(key => !['kind','name','agent_id'].includes(key)) ||
    command.kind !== "claim_hosted_seat" ||
    (command.agent_id === undefined ? !hostedSeatNameValid(command.name) :
      typeof command.agent_id !== 'string' || !UUID_RE.test(command.agent_id) ||
      command.name !== undefined && !hostedSeatNameValid(command.name))
  ) return null;
  // A reusable claim resolves its canonical name under the transaction's locks.
  return {...value,command:{...command,name:command.name ?? ''}} as HostedSeatClaimInput;
}

async function hostedRequestHash(
  principalKind: "user" | "hosted_grant" | "hosted_seat",
  principalId: string,
  body: RequestBody,
): Promise<string> {
  const bytes = new TextEncoder().encode(JSON.stringify({
    principal: `${principalKind}:${principalId}`,
    workspace_id: body.workspace_id,
    stream: body.stream,
    command: body.command,
  }));
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

type HostedManagementCommand =
  | {
    kind: "begin_hosted_mcp_grant";
    grant_id: string;
    provider_grant_id: string;
    owner_user_id: string;
    home_workspace_id: string;
    client_id: string;
    resource: string;
    selected_workspace_ids: string[];
    manifest_digest: string;
    interaction_ref: string;
  }
  | {
    kind: "consent_hosted_mcp_workspace";
    grant_id: string;
    workspace_id: string;
    owner_user_id: string;
    manifest_digest: string;
    consent_receipt_id: string;
  }
  | { kind: "activate_hosted_mcp_grant"; grant_id: string }
  | { kind: "revoke_hosted_mcp_grant"; grant_id: string }
  | { kind: "revoke_hosted_mcp_seat"; grant_id: string; seat_id: string }
  | { kind: "release_hosted_mcp_seat"; grant_id: string; seat_id: string }
  | { kind: "set_connection_expiry"; connection_kind: "hosted" | "renewal"; grant_id: string;
      connection_expires_at: string | null };

interface HostedGrantRow {
  grant_id: string;
  provider_grant_id: string;
  owner_user_id: string;
  home_workspace_id: string;
  client_id: string;
  resource: string;
  selected_workspace_ids: string[];
  manifest_digest: Uint8Array;
  interaction_ref: string;
  state: "pending" | "active" | "revoked";
  created_at: Date;
  activated_at: Date | null;
  revoked_at: Date | null;
  connection_expires_at: Date | null;
  connection_expired_at: Date | null;
}

// Close seat identity under the command role; OAuth owns provider retirement.
async function projectHostedSeatRevocation(
  tx: Sql, seatId: string, revokedAt: Date, createdBy: string | null,
): Promise<void> {
  await tx`UPDATE swarm.hosted_mcp_seats SET revoked_at = ${revokedAt}
    WHERE seat_id = ${seatId}::uuid AND revoked_at IS NULL`;
  await tx`UPDATE swarm.hosted_mcp_seat_handles SET revoked_at = ${revokedAt}
    WHERE seat_id = ${seatId}::uuid AND revoked_at IS NULL`;
  await tx`INSERT INTO swarm.revocation_tombstones (kind, target_id, created_by)
    VALUES ('hosted_seat', ${seatId}::uuid, ${createdBy}::uuid)
    ON CONFLICT (kind, target_id) DO NOTHING`;
}

function parseHostedManagementCommand(value: unknown): HostedManagementCommand | null {
  const command = record(value);
  if (!command || typeof command.kind !== "string") return null;
  if (command.kind === "begin_hosted_mcp_grant") {
    const keys = [
      "kind", "grant_id", "provider_grant_id", "owner_user_id",
      "home_workspace_id", "client_id", "resource", "selected_workspace_ids",
      "manifest_digest", "interaction_ref",
    ];
    if (!exactKeys(command, keys) ||
        typeof command.grant_id !== "string" || !UUID_RE.test(command.grant_id) ||
        typeof command.owner_user_id !== "string" || !UUID_RE.test(command.owner_user_id) ||
        typeof command.home_workspace_id !== "string" || !UUID_RE.test(command.home_workspace_id) ||
        !boundedText(command.provider_grant_id, 2048) ||
        !boundedText(command.client_id, 2048) ||
        command.resource !== "https://mcp.commonswarm.com/mcp" ||
        !boundedText(command.interaction_ref, 2048) ||
        typeof command.manifest_digest !== "string" ||
        !/^[0-9a-f]{64}$/u.test(command.manifest_digest) ||
        !Array.isArray(command.selected_workspace_ids) ||
        command.selected_workspace_ids.length < 1 ||
        command.selected_workspace_ids.length > 100 ||
        !command.selected_workspace_ids.every((id) => typeof id === "string" && UUID_RE.test(id))) {
      return null;
    }
    return command as HostedManagementCommand;
  }
  if (command.kind === "consent_hosted_mcp_workspace") {
    if (!exactKeys(command, [
      "kind", "grant_id", "workspace_id", "owner_user_id",
      "manifest_digest", "consent_receipt_id",
    ]) ||
        typeof command.grant_id !== "string" || !UUID_RE.test(command.grant_id) ||
        typeof command.workspace_id !== "string" || !UUID_RE.test(command.workspace_id) ||
        typeof command.owner_user_id !== "string" || !UUID_RE.test(command.owner_user_id) ||
        typeof command.consent_receipt_id !== "string" || !UUID_RE.test(command.consent_receipt_id) ||
        typeof command.manifest_digest !== "string" ||
        !/^[0-9a-f]{64}$/u.test(command.manifest_digest)) return null;
    return command as HostedManagementCommand;
  }
  if (command.kind === "set_connection_expiry") {
    const expiry = command.connection_expires_at;
    return exactKeys(command, ["kind", "connection_kind", "grant_id", "connection_expires_at"]) &&
        (command.connection_kind === "hosted" || command.connection_kind === "renewal") &&
        typeof command.grant_id === "string" && UUID_RE.test(command.grant_id) &&
        (expiry === null || (typeof expiry === "string" &&
          /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(expiry) &&
          Number.isFinite(Date.parse(expiry)) &&
          new Date(expiry).toISOString() === (expiry.length === 20 ? expiry.slice(0,-1) + ".000Z" : expiry)))
      ? command as HostedManagementCommand : null;
  }
  if (command.kind === "activate_hosted_mcp_grant" ||
      command.kind === "revoke_hosted_mcp_grant") {
    return exactKeys(command, ["kind", "grant_id"]) &&
        typeof command.grant_id === "string" && UUID_RE.test(command.grant_id)
      ? command as HostedManagementCommand
      : null;
  }
  if (command.kind === "revoke_hosted_mcp_seat" || command.kind === "release_hosted_mcp_seat") {
    return exactKeys(command, ["kind", "grant_id", "seat_id"]) &&
        typeof command.grant_id === "string" && UUID_RE.test(command.grant_id) &&
        typeof command.seat_id === "string" && UUID_RE.test(command.seat_id)
      ? command as HostedManagementCommand
      : null;
  }
  return null;
}

function hostedGrantFacts(row: HostedGrantRow, consented: readonly string[]) {
  return {
    grant_id: row.grant_id,
    provider_grant_id: row.provider_grant_id,
    owner_user_id: row.owner_user_id,
    home_workspace_id: row.home_workspace_id,
    client_id: row.client_id,
    resource: row.resource,
    state: row.state,
    manifest_digest: bytesToHex(row.manifest_digest),
    interaction_ref: row.interaction_ref,
    selected_workspace_ids: row.selected_workspace_ids,
    consented_workspace_ids: [...consented],
  };
}

function hostedProjectionBefore(grant: HostedGrantRow, seat: ReturnType<typeof record> | null = null) {
  const grantState = {
    grant_id: grant.grant_id,
    provider_grant_id: grant.provider_grant_id,
    owner_user_id: grant.owner_user_id,
    home_workspace_id: grant.home_workspace_id,
    client_id: grant.client_id,
    resource: grant.resource,
    selected_workspace_ids: grant.selected_workspace_ids,
    manifest_digest: bytesToHex(grant.manifest_digest),
    interaction_ref: grant.interaction_ref,
    state: grant.state,
    created_at: grant.created_at.getTime(),
    activated_at: grant.activated_at?.getTime() ?? null,
    revoked_at: grant.revoked_at?.getTime() ?? null,
  };
  if (seat === null) {
    return { grants: { [grant.grant_id]: grantState }, consents: {}, seats: {}, principals: {} };
  }
  const seatId = String(seat.seat_id);
  const principalId = String(seat.principal_id);
  const seatState = {
    ...seat,
    seat_id: seatId,
    principal_id: principalId,
  };
  return {
    grants: { [grant.grant_id]: grantState },
    consents: {},
    seats: { [seatId]: seatState },
    principals: { [principalId]: {
      principal_id: principalId,
      workspace_id: String(seat.workspace_id),
      owner_user_id: String(seat.owner_user_id),
      name: String(seat.name),
      transport: "hosted_mcp" as const,
      turn_only: true as const,
      created_at: Number(seat.created_at),
      revoked_at: seat.principal_revoked_at === null
        ? null
        : Number(seat.principal_revoked_at),
    } },
  };
}

/** Exact renewal-family policy edit through the existing verified human command.
 * The coordinator has preheld U/A/W/E/P/D/G/T before human authentication.
 * No client owner or token deadline is a policy input. */
async function handleLocalConnectionExpiry(
  tx:Sql,body:RequestBody,auth:AuthContext,
  command:Extract<HostedManagementCommand,{kind:"set_connection_expiry"}>,
):Promise<HttpResult> {
  const forbidden:HttpResult={status:403,body:{error:"connection_expiry_unavailable"}};
  if (!auth.identityVerified || auth.credentialKind!=="user" || auth.actor.user===null) return forbidden;
  const [binding]=await tx<{workspace_id:string;principal_id:string;run_id:string;created_by:string}[]>`
    SELECT workspace_id,principal_id,run_id,created_by FROM swarm.renewal_grants
    WHERE renewal_grant_id=${command.grant_id}::uuid`;
  if (!binding || binding.created_by!==auth.actor.user || typeof body.workspace_id!=='string' || !UUID_RE.test(body.workspace_id) || !await localAgentWorkspaceLive(tx,binding.principal_id,body.workspace_id)) return forbidden;
  const [stream]=await tx<{stream_id:string}[]>`SELECT stream_id FROM swarm.streams
    WHERE workspace_id=${body.workspace_id}::uuid AND kind='workspace'`;
  if (!stream) return forbidden;
  const route:Route={workspaceId:body.workspace_id,streamId:stream.stream_id,membershipRole:null,membershipRevokedAt:null};
  await lockRegistrationStream(tx,route);
  const [grant]=await tx<{connection_expires_at:Date|null;connection_expired_at:Date|null}[]>`
    SELECT connection_expires_at,connection_expired_at FROM swarm.renewal_grants
    WHERE renewal_grant_id=${command.grant_id}::uuid FOR UPDATE`;
  // Fresh SQL proof after stream/family waits; exact human owner, all current
  // parents, membership, run/device and terminal fences remain mandatory.
  const [current]=await tx<{now:number}[]>`SELECT floor(extract(epoch FROM clock_timestamp())*1000)::float8 AS now
    FROM swarm.renewal_grants g JOIN swarm.agent_principals p USING(principal_id)
    JOIN swarm.agent_runs r ON r.run_id=g.run_id AND r.principal_id=p.principal_id
    JOIN swarm.devices d ON d.device_id=r.device_id
    JOIN swarm.workspaces w ON w.workspace_id=${body.workspace_id as string}::uuid
    JOIN swarm.memberships m ON m.workspace_id=${body.workspace_id as string}::uuid AND m.user_id=${auth.actor.user}::uuid
    WHERE g.renewal_grant_id=${command.grant_id}::uuid AND swarm.local_agent_workspace_live(p.principal_id,${body.workspace_id}::uuid)
      AND g.created_by=${auth.actor.user}::uuid AND p.owner_user_id=${auth.actor.user}::uuid
      AND p.workspace_id=g.workspace_id AND p.transport='local' AND NOT p.turn_only
      AND p.revoked_at IS NULL AND r.ended_at IS NULL AND d.revoked_at IS NULL
      AND m.revoked_at IS NULL AND w.archived_at IS NULL AND g.revoked_at IS NULL
      AND (g.bound_device_id IS NULL OR g.bound_device_id=d.device_id)
      AND (g.kind='standing' OR g.horizon_expires_at>clock_timestamp() AND g.successors_used<g.max_successors)
      AND NOT g.suspension_active
      AND g.connection_expired_at IS NULL AND (g.connection_expires_at IS NULL OR g.connection_expires_at>clock_timestamp())
      AND swarm.admin_child_live(p.parent_admin_grant_id,${body.workspace_id as string}::uuid)
      AND NOT EXISTS(SELECT 1 FROM swarm.revocation_tombstones z
        WHERE z.kind='renewal_grant' AND z.target_id=g.renewal_grant_id
          OR z.kind='principal' AND z.target_id=p.principal_id
          OR z.kind IN ('lineage','family') AND z.target_id IN
            (SELECT t.lineage_id FROM swarm.agent_tokens t WHERE t.renewal_grant_id=g.renewal_grant_id))
      AND EXISTS(SELECT 1 FROM swarm.agent_tokens t WHERE t.renewal_grant_id=g.renewal_grant_id
        AND t.revoked_at IS NULL AND swarm.admin_child_live(t.parent_admin_grant_id,g.workspace_id))`;
  if (!grant || !current) return forbidden;
  if (command.connection_expires_at!==null && Date.parse(command.connection_expires_at)<=current.now)
    return {status:400,body:{error:"invalid_connection_expiry"}};
  const hash=await hostedRequestHash("user",auth.actor.user,body);
  const [prior]=await tx<{workspace_id:string;stream_id:string;request_hash:string;response:unknown}[]>`
    SELECT workspace_id,stream_id,request_hash,response FROM swarm.idempotency_keys
    WHERE principal_kind='user' AND principal_id=${auth.actor.user} AND command_id=${body.command_id}`;
  if (prior) return prior.workspace_id===route.workspaceId && prior.stream_id===route.streamId && prior.request_hash===hash
    ? replayResult({...storedResponse(prior.response),...await localPolicyFields(tx,command.grant_id)},command.kind)
    : {status:409,body:{error:"command_id_conflict"}};
  const [changed]=await tx`UPDATE swarm.renewal_grants SET connection_expires_at=${command.connection_expires_at}::timestamptz
    WHERE renewal_grant_id=${command.grant_id}::uuid AND revoked_at IS NULL AND connection_expired_at IS NULL
      AND (connection_expires_at IS NULL OR connection_expires_at>clock_timestamp())
      AND (${command.connection_expires_at}::timestamptz IS NULL OR ${command.connection_expires_at}::timestamptz>clock_timestamp())
    RETURNING renewal_grant_id`;
  if (!changed) return forbidden;
  const response:StoredResponse={ok:true,event_ids:[],grant_id:command.grant_id,renewal_grant_id:command.grant_id,
    workspace_id:route.workspaceId,previous_connection_expires_at:grant.connection_expires_at?.toISOString() ?? null,
    connection_expires_at:command.connection_expires_at,connection_expired_at:null};
  await tx`INSERT INTO swarm.idempotency_keys(principal_kind,principal_id,command_id,workspace_id,stream_id,request_hash,response)
    VALUES('user',${auth.actor.user},${body.command_id},${route.workspaceId}::uuid,${route.streamId}::uuid,${hash},${tx.json(response as unknown as postgres.JSONValue)})`;
  await insertAudit(tx,{auth,commandKind:command.kind,workspaceId:route.workspaceId,streamId:route.streamId,outcome:"accepted",hash});
  return {status:200,body:{status:"accepted",...response,...await localPolicyFields(tx,command.grant_id),events:[]}};
}

/** Routing proof for the stored owner's policy editor. Expiry is deliberately
 * absent: it selects a refusal route, never authority to change expired policy. */
async function hostedPolicyOwnerRoute(tx: Sql, grantId: string, owner: string): Promise<string | null> {
  const [route] = await tx<{workspace_id:string}[]>`
    SELECT c.workspace_id FROM swarm.hosted_mcp_grants g
    JOIN LATERAL unnest(swarm.hosted_grant_workspace_ids(g.grant_id)) c(workspace_id) ON true
    JOIN swarm.workspaces w ON w.workspace_id=c.workspace_id AND w.archived_at IS NULL
    JOIN swarm.memberships m ON m.workspace_id=c.workspace_id
      AND m.user_id=g.owner_user_id AND m.revoked_at IS NULL
    JOIN swarm.streams s ON s.workspace_id=c.workspace_id AND s.kind='workspace'
    WHERE g.grant_id=${grantId}::uuid AND g.owner_user_id=${owner}::uuid
      AND swarm.hosted_binding_eligible(g.grant_id,c.workspace_id,NULL)
      AND g.state='active' AND g.revoked_at IS NULL
      AND NOT EXISTS(SELECT 1 FROM swarm.revocation_tombstones t
        WHERE (t.kind='membership' AND t.target_id=g.owner_user_id)
          OR (t.kind='hosted_grant' AND t.target_id=g.grant_id))
    ORDER BY (c.workspace_id=g.home_workspace_id) DESC,c.workspace_id LIMIT 1`;
  return route?.workspace_id ?? null;
}

async function handleHostedManagement(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
  seatCapability: HostedSeatCapability | null = null,
): Promise<HttpResult> {
  const command = parseHostedManagementCommand(body.command);
  // Hosted seats enter only to release themselves: the exact seat their
  // capability resolved, never another seat, grant operation or owner action.
  const seatRelease = command?.kind === "release_hosted_mcp_seat";
  if (auth.actor.user === null ||
      (auth.credentialKind === "user" ? seatRelease
        : auth.credentialKind !== "hosted_seat" || !seatRelease || seatCapability === null ||
          auth.credentialId === null || command?.seat_id !== auth.credentialId)) {
    return { status: 403, body: { error: "forbidden" } };
  }
  if (command === null ||
      typeof body.command_id !== "string" || !COMMAND_ID_RE.test(body.command_id) ||
      typeof body.workspace_id !== "string" || !UUID_RE.test(body.workspace_id) ||
      !exactKeys(record(body.stream) ?? {}, ["kind"]) ||
      record(body.stream)?.kind !== "workspace") {
    return { status: 400, body: { error: "invalid_request" } };
  }

  if (command.kind==="set_connection_expiry" && command.connection_kind==="renewal")
    return await handleLocalConnectionExpiry(tx,body,auth,command);
  if (command.kind==='set_connection_expiry' && !auth.identityVerified)
    return {status:403,body:{error:'forbidden'}};

  const preliminary = command.kind === "begin_hosted_mcp_grant"
    ? []
    : await tx<HostedGrantRow[]>`
      SELECT * FROM swarm.hosted_mcp_grants
      WHERE grant_id = ${command.grant_id}::uuid
      LIMIT 1
    `;
  const preliminaryGrant = preliminary[0];
  // Reject absent/foreign targets before target-dependent route discovery or waits.
  if (command.kind !== 'begin_hosted_mcp_grant' &&
      (!preliminaryGrant || preliminaryGrant.owner_user_id !== auth.actor.user))
    return {status:403,body:{error:'forbidden'}};
  const routeWorkspaceId = command.kind === "begin_hosted_mcp_grant"
    ? command.home_workspace_id
    : command.kind === "consent_hosted_mcp_workspace"
    ? command.workspace_id
    : command.kind === "revoke_hosted_mcp_seat" || command.kind === "release_hosted_mcp_seat"
    ? (await tx<{ workspace_id: string }[]>`
        SELECT workspace_id FROM swarm.hosted_mcp_seats
        WHERE seat_id = ${command.seat_id}::uuid
          AND grant_id = ${command.grant_id}::uuid
        LIMIT 1
      `)[0]?.workspace_id ?? null
    : command.kind === "set_connection_expiry" && preliminaryGrant
    ? await hostedPolicyOwnerRoute(tx, command.grant_id, auth.actor.user)
    : preliminaryGrant?.home_workspace_id ?? null;
  if (routeWorkspaceId === null || body.workspace_id !==
      (command.kind === "set_connection_expiry" ? preliminaryGrant?.home_workspace_id : routeWorkspaceId)) {
    return { status: 403, body: { error: "forbidden" } };
  }
  // The authenticated actor already owns its human U lock. This prefix
  // adds no human authority and fences every server-bound workspace before S/G.
  const prefix = await planHostedClaimPrefix(tx, async () => {
    const rows = await tx<{grant_id:string;owner_user_id:string;home_workspace_id:string;
      selected_workspace_ids:string[];provider_grant_id:string}[]>`
      SELECT grant_id,owner_user_id,home_workspace_id,selected_workspace_ids,provider_grant_id
      FROM swarm.hosted_mcp_grants WHERE grant_id=${command.grant_id}::uuid`;
    const current=rows[0];
    if (current && current.owner_user_id!==auth.actor.user) return null;
    if (!current && command.kind!=='begin_hosted_mcp_grant') return null;
    if (current && preliminaryGrant && current.home_workspace_id!==preliminaryGrant.home_workspace_id) throw new LocalAuthDiscoveryChanged();
    const seats=command.kind==='revoke_hosted_mcp_seat' || command.kind==='release_hosted_mcp_seat' ? await tx<{workspace_id:string;principal_id:string}[]>`
      SELECT workspace_id,principal_id FROM swarm.hosted_mcp_seats
      WHERE seat_id=${command.seat_id}::uuid AND grant_id=${command.grant_id}::uuid` : [];
    if (seats.some(seat=>seat.workspace_id!==routeWorkspaceId)) throw new LocalAuthDiscoveryChanged();
    const eligible = command.kind==='set_connection_expiry' && current
      ? await hostedPolicyOwnerRoute(tx, command.grant_id, auth.actor.user!) : null;
    if (command.kind==='set_connection_expiry' && eligible!==routeWorkspaceId) throw new LocalAuthDiscoveryChanged();
    const workspaces=command.kind==='activate_hosted_mcp_grant'
      ? [routeWorkspaceId,...(current?.selected_workspace_ids ?? [])] : [routeWorkspaceId];
    return {owner:auth.actor.user!,workspaces,
      binding:JSON.stringify({current:current ?? null,seats,eligible})};
  });
  if (prefix===null) return {status:403,body:{error:'forbidden'}};
  await lockLocalAuthPlan(tx,prefix);
  const routeRows = await tx<{
    stream_id: string;
    archived_at: Date | null;
    live_member: boolean;
  }[]>`
    SELECT s.stream_id, w.archived_at,
      EXISTS (
        SELECT 1 FROM swarm.memberships AS m
        WHERE m.workspace_id = w.workspace_id
          AND m.user_id = ${auth.actor.user}::uuid
          AND m.revoked_at IS NULL
      ) AS live_member
    FROM swarm.workspaces AS w
    JOIN swarm.streams AS s
      ON s.workspace_id = w.workspace_id AND s.kind = 'workspace'
    WHERE w.workspace_id = ${routeWorkspaceId}::uuid
    LIMIT 1
  `;
  let routeRow = routeRows[0];
  if (!routeRow) return { status: 403, body: { error: "forbidden" } };
  const route: Route = {
    workspaceId: routeWorkspaceId,
    streamId: routeRow.stream_id,
    membershipRole: null,
    membershipRevokedAt: routeRow.live_member ? null : new Date(0),
  };
  const frame = await lockRegistrationStream(tx, route);

  const grantRows = command.kind === "begin_hosted_mcp_grant"
    ? await tx<HostedGrantRow[]>`
      SELECT * FROM swarm.hosted_mcp_grants
      WHERE grant_id = ${command.grant_id}::uuid
         OR provider_grant_id = ${command.provider_grant_id}
      FOR UPDATE
    `
    : await tx<HostedGrantRow[]>`
      SELECT * FROM swarm.hosted_mcp_grants
      WHERE grant_id = ${command.grant_id}::uuid
      FOR UPDATE
    `;
  const grant = grantRows[0] ?? null;
  if (command.kind !== "begin_hosted_mcp_grant" &&
      (grant === null || grant.owner_user_id !== auth.actor.user)) {
    return { status: 403, body: { error: "forbidden" } };
  }

  const consentWorkspaceIds = command.kind==='activate_hosted_mcp_grant'
    ? grant?.selected_workspace_ids ?? []
    : ['consent_hosted_mcp_workspace','revoke_hosted_mcp_seat','release_hosted_mcp_seat','set_connection_expiry'].includes(command.kind)
    ? [routeWorkspaceId] : [];
  if (grant !== null && consentWorkspaceIds.length) await tx`SELECT workspace_id FROM swarm.hosted_mcp_grant_workspaces
    WHERE grant_id=${grant.grant_id}::uuid AND workspace_id=ANY(${consentWorkspaceIds}::uuid[])
    ORDER BY workspace_id FOR UPDATE`;
  const seatRows = command.kind === "revoke_hosted_mcp_seat" || command.kind === "release_hosted_mcp_seat"
    ? await tx<{
      seat_id: string; grant_id: string; workspace_id: string; owner_user_id: string;
      principal_id: string; name: string; handle: string; created_at: Date;
      revoked_at: Date | null; handle_revoked_at: Date | null;
      principal_revoked_at: Date | null; transport: "local" | "hosted_mcp";
      turn_only: boolean;
    }[]>`
      SELECT hs.seat_id, hs.grant_id, hs.workspace_id, hs.owner_user_id,
             hs.principal_id, hs.name, hs.created_at, hs.revoked_at,
             h.handle, h.revoked_at AS handle_revoked_at,
             p.revoked_at AS principal_revoked_at, p.transport, p.turn_only
      FROM swarm.hosted_mcp_seats AS hs
      JOIN swarm.hosted_mcp_seat_handles AS h ON h.seat_id = hs.seat_id
      JOIN swarm.agent_principals AS p ON p.principal_id = hs.principal_id
      WHERE hs.seat_id = ${command.seat_id}::uuid
        AND hs.grant_id = ${command.grant_id}::uuid
      FOR UPDATE OF hs, h, p
    `
    : [];
  const seatRow = seatRows[0];
  const seat = seatRow ? {
    ...seatRow,
    created_at: seatRow.created_at.getTime(),
    revoked_at: seatRow.revoked_at?.getTime() ?? null,
    handle_revoked_at: seatRow.handle_revoked_at?.getTime() ?? null,
    principal_revoked_at: seatRow.principal_revoked_at?.getTime() ?? null,
    transport: seatRow.transport as "hosted_mcp",
    turn_only: seatRow.turn_only as true,
  } : null;
  if (seatRow) await tx`SELECT handle FROM swarm.hosted_mcp_seat_handles
    WHERE seat_id=${seatRow.seat_id}::uuid ORDER BY handle FOR UPDATE`;
  if ((await prefix.rediscover()).hostedPrefix !== prefix.snapshot.hostedPrefix) throw new LocalAuthDiscoveryChanged();
  // Fresh statement after the last seat/handle wait: route facts and time
  // cannot authorize a policy edit or activation.
  const [freshRoute] = await tx<{ stream_id: string; archived_at: Date | null;
    live_member: boolean; now_ms: string | number }[]>`
    SELECT s.stream_id,w.archived_at,
      EXISTS (SELECT 1 FROM swarm.memberships m WHERE m.workspace_id=w.workspace_id
        AND m.user_id=${auth.actor.user}::uuid AND m.revoked_at IS NULL) AS live_member,
      floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS now_ms
    FROM swarm.workspaces w JOIN swarm.streams s ON s.workspace_id=w.workspace_id AND s.kind='workspace'
    WHERE w.workspace_id=${routeWorkspaceId}::uuid AND s.stream_id=${route.streamId}::uuid
  `;
  if (!freshRoute) return { status: 403, body: { error: "forbidden" } };
  routeRow = freshRoute;
  frame.now = Number(freshRoute.now_ms);
  if (grant !== null && command.kind !== "revoke_hosted_mcp_grant" &&
      command.kind !== "revoke_hosted_mcp_seat" &&
      (grant.connection_expired_at !== null ||
       (grant.connection_expires_at !== null && grant.connection_expires_at.getTime() <= frame.now))) {
    return { status: 403, body: { error: "connection_expired" } };
  }
  // An empty live-policy resolver can mean that the stored deadline elapsed
  // after freshRoute. Re-prove the verified owner's refusal route, then sample
  // the database clock again. This classification never authorizes a write.
  const policyRefusal = async (): Promise<HttpResult> => {
    if (command.kind === "set_connection_expiry" && auth.identityVerified &&
        grant !== null && grant.home_workspace_id === body.workspace_id &&
        await hostedPolicyOwnerRoute(tx, command.grant_id, auth.actor.user!) === route.workspaceId) {
      const [policy] = await tx<{ expired: boolean }[]>`SELECT connection_expired_at IS NOT NULL OR
        (connection_expires_at IS NOT NULL AND connection_expires_at<=clock_timestamp()) OR
        (${grant.connection_expires_at}::timestamptz IS NOT NULL AND
          ${grant.connection_expires_at}::timestamptz<=clock_timestamp()) AS expired
        FROM swarm.hosted_mcp_grants
        WHERE grant_id=${command.grant_id}::uuid AND owner_user_id=${auth.actor.user}::uuid`;
      if (policy?.expired) return { status: 403, body: { error: "connection_expired" } };
    }
    return { status: 403, body: { error: "forbidden" } };
  };
  if (command.kind === "set_connection_expiry") {
    const [eligible] = await tx<{workspace_id:string}[]>`SELECT workspace_id
      FROM swarm.resolve_hosted_grant_authorization(
        ${command.grant_id}::uuid,${auth.actor.user}::uuid,${route.workspaceId}::uuid,'claim_hosted_seat')`;
    if (!auth.identityVerified || eligible?.workspace_id !== route.workspaceId ||
        grant!.home_workspace_id !== body.workspace_id ||
        !routeRow.live_member || routeRow.archived_at !== null) {
      return await policyRefusal();
    }
    if (command.connection_expires_at !== null && Date.parse(command.connection_expires_at) <= frame.now) {
      return { status: 400, body: { error: "invalid_connection_expiry" } };
    }
  }

  const finalAuthorization = async () => {
    if ((await prefix.rediscover()).hostedPrefix !== prefix.snapshot.hostedPrefix &&
        command.kind !== 'begin_hosted_mcp_grant') throw new LocalAuthDiscoveryChanged();
    // A release was revalidated under these locks before its projection; after it,
    // the seat is intentionally revoked, so there is nothing further to re-prove.
    if (command.kind==='revoke_hosted_mcp_grant' || command.kind==='revoke_hosted_mcp_seat' ||
        command.kind==='release_hosted_mcp_seat') return;
    const required=command.kind==='activate_hosted_mcp_grant' ? grant!.selected_workspace_ids : [route.workspaceId];
    const [fresh]=await tx<{ok:boolean}[]>`SELECT
      NOT EXISTS (SELECT 1 FROM unnest(${required}::uuid[]) r(workspace_id)
        LEFT JOIN swarm.workspaces w USING(workspace_id)
        LEFT JOIN swarm.memberships m ON m.workspace_id=r.workspace_id AND m.user_id=${auth.actor.user}::uuid
        WHERE w.workspace_id IS NULL OR w.archived_at IS NOT NULL OR m.user_id IS NULL OR m.revoked_at IS NOT NULL)
      AND EXISTS(SELECT 1 FROM swarm.hosted_mcp_grants g WHERE g.grant_id=${command.grant_id}::uuid
        AND g.owner_user_id=${auth.actor.user}::uuid AND g.state<>'revoked' AND g.revoked_at IS NULL
        AND g.connection_expired_at IS NULL
        AND (g.connection_expires_at IS NULL OR g.connection_expires_at>clock_timestamp()))
      AND (NOT ${command.kind==='consent_hosted_mcp_workspace' || command.kind==='activate_hosted_mcp_grant' || command.kind==='set_connection_expiry'}::boolean OR
        NOT EXISTS(SELECT 1 FROM unnest(${required}::uuid[]) r(workspace_id)
          WHERE NOT EXISTS(SELECT 1 FROM swarm.hosted_mcp_grant_workspaces c
            WHERE c.grant_id=${command.grant_id}::uuid AND c.workspace_id=r.workspace_id AND c.revoked_at IS NULL)))
      AND (NOT ${command.kind==='set_connection_expiry'}::boolean OR
        EXISTS(SELECT 1 FROM swarm.resolve_hosted_grant_authorization(
          ${command.grant_id}::uuid,${auth.actor.user}::uuid,${route.workspaceId}::uuid,'claim_hosted_seat')))
      AND (${grant?.connection_expires_at ?? null}::timestamptz IS NULL OR
        ${grant?.connection_expires_at ?? null}::timestamptz>clock_timestamp())
      AND (${command.kind==='set_connection_expiry' ? command.connection_expires_at : null}::timestamptz IS NULL OR
        ${command.kind==='set_connection_expiry' ? command.connection_expires_at : null}::timestamptz>clock_timestamp()) AS ok`;
    if (!fresh?.ok) throw new LocalCommandRefused(await policyRefusal());
  };
  const hash = await hostedRequestHash("user", auth.actor.user, body);
  const consentRows = grant === null || !['consent_hosted_mcp_workspace','activate_hosted_mcp_grant'].includes(command.kind) ? [] : await tx<{ workspace_id: string }[]>`
    SELECT workspace_id
    FROM swarm.hosted_mcp_grant_workspaces
    WHERE grant_id = ${grant.grant_id}::uuid AND revoked_at IS NULL
      AND workspace_id=ANY(${consentWorkspaceIds}::uuid[])
  `;
  const allRequired = grant === null || command.kind!=='activate_hosted_mcp_grant' ? [{ consents: false, memberships: false }] :
    await tx<{ consents: boolean; memberships: boolean }[]>`
      SELECT
        NOT EXISTS (
          SELECT required.workspace_id
          FROM unnest(${grant.selected_workspace_ids}::uuid[]) AS required(workspace_id)
          EXCEPT
          SELECT c.workspace_id
          FROM swarm.hosted_mcp_grant_workspaces AS c
          WHERE c.grant_id = ${grant.grant_id}::uuid AND c.revoked_at IS NULL
        ) AS consents,
        NOT EXISTS (
          SELECT required.workspace_id
          FROM unnest(${grant.selected_workspace_ids}::uuid[]) AS required(workspace_id)
          LEFT JOIN swarm.workspaces AS w ON w.workspace_id = required.workspace_id
          LEFT JOIN swarm.memberships AS m
            ON m.workspace_id = required.workspace_id
           AND m.user_id = ${grant.owner_user_id}::uuid
           AND m.revoked_at IS NULL
          WHERE w.workspace_id IS NULL OR w.archived_at IS NOT NULL OR m.user_id IS NULL
        ) AS memberships
    `;
  const existingConsent = grant === null ? false : consentRows.some(
    (row) => row.workspace_id === route.workspaceId,
  );
  const replayRows = await tx<{
    request_hash: string;
    workspace_id: string;
    stream_id: string;
    response: unknown;
  }[]>`
    SELECT request_hash, workspace_id, stream_id, response
    FROM swarm.idempotency_keys
    WHERE principal_kind = ${auth.ledgerCredentialKind}
      AND principal_id = ${auth.ledgerPrincipalId}
      AND command_id = ${body.command_id}
    LIMIT 1
  `;
  const replay = replayRows[0];
  if (replay) {
    const beginAuthorized = command.kind !== "begin_hosted_mcp_grant" ||
      (command.owner_user_id === auth.actor.user && grant !== null &&
       grant.grant_id === command.grant_id &&
       grant.owner_user_id === auth.actor.user && routeRow.live_member &&
       routeRow.archived_at === null);
    const consentAuthorized = command.kind !== "consent_hosted_mcp_workspace" ||
      (grant !== null && command.owner_user_id === auth.actor.user &&
       command.manifest_digest === bytesToHex(grant.manifest_digest) &&
       grant.selected_workspace_ids.includes(route.workspaceId) &&
       routeRow.live_member && routeRow.archived_at === null);
    const activationAuthorized = command.kind !== "activate_hosted_mcp_grant" ||
      (routeRow.live_member && routeRow.archived_at === null &&
       allRequired[0]?.consents === true && allRequired[0]?.memberships === true);
    if (!beginAuthorized || !consentAuthorized || !activationAuthorized) {
      return { status: 403, body: { error: "forbidden" } };
    }
    if (replay.request_hash !== hash || replay.workspace_id !== route.workspaceId ||
        replay.stream_id !== route.streamId) {
      return { status: 409, body: { error: "command_id_conflict" } };
    }
    await finalAuthorization();
    return replayResult(storedResponse(replay.response), command.kind);
  }
  if (command.kind === "release_hosted_mcp_seat") {
    // Same locks as revocation are held. Re-prove the seat's complete hosted
    // authority (grant, client, owner, provider family, connection expiry,
    // workspace) immediately before deciding and projecting its own release.
    const fresh = seatCapability === null ? null : await revalidateHostedSeatCommand(tx, seatCapability);
    if (fresh === null || fresh.seat_id !== command.seat_id || fresh.grant_id !== command.grant_id ||
        fresh.owner_user_id !== auth.actor.user || fresh.principal_id !== auth.agent?.principal_id ||
        fresh.workspace_id !== route.workspaceId) {
      return { status: 403, body: { error: "forbidden" } };
    }
  }
  let nextSeq = frame.headSeq;
  const decision: Decision = command.kind === "set_connection_expiry"
    // Policy has no workspace-core event type. Its typed before/after receipt
    // lives in the existing command ledger, with the verified actor and audit.
    ? { ok: true, events: [] }
    : decideHostedAuthority(command, {
    grant: grant === null ? null : hostedGrantFacts(
      grant,
      consentRows.map((row) => row.workspace_id),
    ),
    seat,
    owner_is_live_member: routeRow.live_member,
    workspace_archived: routeRow.archived_at !== null,
    workspace_consented: existingConsent,
    all_required_consents: allRequired[0]?.consents === true,
    all_required_memberships: allRequired[0]?.memberships === true,
    exact_name_principals: [],
    live_seat_count: 0,
  }, {
    now: frame.now,
    actor: auth.actor,
    credential_kind: auth.credentialKind === "hosted_seat" ? "hosted_seat" : "human",
    command_id: body.command_id,
    workspace_id: route.workspaceId,
    stream_id: route.streamId,
    nextSeq: () => ++nextSeq,
    nextEventId: () => crypto.randomUUID(),
  }) as Decision;
  if (!decision.ok) {
    return {
      status: decision.class === "authz" ? 403 : 409,
      body: { error: decision.reason, message: decision.detail },
    };
  }

  if (command.kind === "set_connection_expiry") {
    const changed = await tx<{ grant_id: string }[]>`UPDATE swarm.hosted_mcp_grants
      SET connection_expires_at = ${command.connection_expires_at}::timestamptz
      WHERE grant_id = ${command.grant_id}::uuid
        AND state = 'active' AND revoked_at IS NULL AND connection_expired_at IS NULL
        AND (connection_expires_at IS NULL OR connection_expires_at > clock_timestamp())
        AND (${command.connection_expires_at}::timestamptz IS NULL
          OR ${command.connection_expires_at}::timestamptz > clock_timestamp())
      RETURNING grant_id`;
    if (changed.length !== 1) {
      const [policy]=await tx<{expired:boolean}[]>`SELECT connection_expired_at IS NOT NULL OR
        (connection_expires_at IS NOT NULL AND connection_expires_at<=clock_timestamp()) AS expired
        FROM swarm.hosted_mcp_grants WHERE grant_id=${command.grant_id}::uuid`;
      if (policy?.expired) return {status:403,body:{error:'connection_expired'}};
      return { status: 403, body: { error: "connection_expiry_unavailable" } };
    }
  }
  const event = decision.events[0];
  if (event) {
    if (event.type === "HostedMcpGrantBegun") {
      const folded = reduceHostedAuthority(null, event).grants[command.grant_id];
      if (!folded) throw new Error("grant event did not fold");
      await tx`
        INSERT INTO swarm.hosted_mcp_grants (
          grant_id, provider_grant_id, owner_user_id, home_workspace_id,
          client_id, resource, selected_workspace_ids, manifest_digest,
          interaction_ref, state, created_at, activated_at, revoked_at
        ) VALUES (
          ${folded.grant_id}::uuid, ${folded.provider_grant_id},
          ${folded.owner_user_id}::uuid, ${folded.home_workspace_id}::uuid,
          ${folded.client_id}, ${folded.resource},
          ${folded.selected_workspace_ids}::uuid[],
          ${hexToBytes(folded.manifest_digest)}, ${folded.interaction_ref},
          ${folded.state}, ${new Date(folded.created_at)}, NULL, NULL
        )
      `;
    } else if (event.type === "HostedMcpWorkspaceConsented") {
      const folded = reduceHostedAuthority(null, event).consents[
        `${command.grant_id}:${route.workspaceId}`
      ];
      if (!folded) throw new Error("consent event did not fold");
      await tx`
        INSERT INTO swarm.hosted_mcp_grant_workspaces (
          grant_id, workspace_id, owner_user_id, manifest_digest,
          consent_receipt_id, consented_at, revoked_at
        ) VALUES (
          ${folded.grant_id}::uuid, ${folded.workspace_id}::uuid,
          ${folded.owner_user_id}::uuid, ${hexToBytes(folded.manifest_digest)},
          ${folded.consent_receipt_id}::uuid, ${new Date(folded.consented_at)}, NULL
        )
      `;
      const consentedSeats = await tx<{ workspace_id: string; principal_id: string }[]>`
        SELECT DISTINCT am.workspace_id, am.principal_id
        FROM swarm.hosted_mcp_grant_agents AS ga
        JOIN swarm.agent_workspace_memberships AS am
          ON am.principal_id = ga.principal_id
         AND am.owner_user_id = ga.owner_user_id
        WHERE ga.grant_id = ${folded.grant_id}::uuid
          AND ga.owner_user_id = ${folded.owner_user_id}::uuid
          AND ga.revoked_at IS NULL
          AND am.workspace_id = ${folded.workspace_id}::uuid
          AND am.revoked_at IS NULL
        ORDER BY am.workspace_id ASC, am.principal_id ASC
      `;
      for (const boundSeat of consentedSeats) {
        await tx`SELECT swarm.advance_seat_lifecycle_epoch(${boundSeat.principal_id}::uuid, ${boundSeat.workspace_id}::uuid)`;
      }
    } else if (event.type === "HostedMcpGrantActivated") {
      if (grant === null) throw new Error("activation event has no grant projection");
      const folded = reduceHostedAuthority(hostedProjectionBefore(grant), event)
        .grants[grant.grant_id];
      if (!folded || folded.activated_at === null) throw new Error("activation event did not fold");
      await tx`
        UPDATE swarm.hosted_mcp_grants
        SET state = ${folded.state}, activated_at = ${new Date(folded.activated_at)},
            revoked_at = NULL
        WHERE grant_id = ${command.grant_id}::uuid AND state = 'pending'
      `;
      // A reconnect from the same client restores agents stranded by a retired refresh family.
      await tx`SELECT swarm.inherit_stranded_hosted_agents(${command.grant_id}::uuid)`;
      const activatedWorkspaces = [...new Set([route.workspaceId, ...grant.selected_workspace_ids])];
      const activatedSeats = await tx<{ workspace_id: string; principal_id: string }[]>`
        SELECT DISTINCT am.workspace_id, am.principal_id
        FROM swarm.hosted_mcp_grant_agents AS ga
        JOIN swarm.agent_workspace_memberships AS am
          ON am.principal_id = ga.principal_id
         AND am.owner_user_id = ga.owner_user_id
        WHERE ga.grant_id = ${command.grant_id}::uuid
          AND ga.owner_user_id = ${grant.owner_user_id}::uuid
          AND ga.revoked_at IS NULL
          AND am.workspace_id = ANY(${activatedWorkspaces}::uuid[])
          AND am.revoked_at IS NULL
        ORDER BY am.workspace_id ASC, am.principal_id ASC
      `;
      for (const activatedSeat of activatedSeats) {
        await tx`SELECT swarm.advance_seat_lifecycle_epoch(${activatedSeat.principal_id}::uuid, ${activatedSeat.workspace_id}::uuid)`;
      }
    } else if (event.type === "HostedMcpGrantRevoked") {
      if (grant === null) throw new Error("revocation event has no grant projection");
      const folded = reduceHostedAuthority(hostedProjectionBefore(grant), event)
        .grants[grant.grant_id];
      if (!folded || folded.revoked_at === null) throw new Error("revocation event did not fold");
      await tx`
        UPDATE swarm.hosted_mcp_grants
        SET state = ${folded.state}, revoked_at = ${new Date(folded.revoked_at)}
        WHERE grant_id = ${command.grant_id}::uuid AND state <> 'revoked'
      `;
    } else if (event.type === "HostedMcpSeatReleased") {
      if (command.kind !== "release_hosted_mcp_seat" || seat === null || grant === null) {
        throw new Error("seat release event did not match its command facts");
      }
      const folded = reduceHostedAuthority(hostedProjectionBefore(grant, seat), event);
      const foldedSeat = folded.seats[command.seat_id];
      const foldedPrincipal = folded.principals[seat.principal_id];
      // Seat-only: the seat and handle end; the principal must still be live.
      if (!foldedSeat || foldedSeat.revoked_at === null || foldedSeat.handle_revoked_at === null ||
          !foldedPrincipal || foldedPrincipal.revoked_at !== null) {
        throw new Error("seat release event did not fold to a seat-only release");
      }
      await projectHostedSeatRevocation(tx, command.seat_id, new Date(foldedSeat.revoked_at), auth.actor.user);
    } else if (event.type === "HostedMcpSeatRevoked") {
      if (command.kind !== "revoke_hosted_mcp_seat" || seat === null) {
        throw new Error("seat revoke event did not match its command facts");
      }
      if (grant === null) throw new Error("seat revocation event has no grant projection");
      const foldedState = reduceHostedAuthority(hostedProjectionBefore(grant, seat), event);
      const foldedSeat = foldedState.seats[command.seat_id];
      const foldedPrincipal = foldedState.principals[seat.principal_id];
      if (!foldedSeat || !foldedPrincipal || foldedSeat.revoked_at === null ||
          foldedSeat.handle_revoked_at === null || foldedPrincipal.revoked_at === null) {
        throw new Error("seat revocation event did not fold complete revocations");
      }
      const workspaceProjection = reduceWorkspace(
        await loadWorkspaceState(tx, route),
        event,
      );
      if (workspaceProjection.principals[seat.principal_id]?.revoked_at !==
          foldedPrincipal.revoked_at) {
        throw new Error("hosted and workspace revocation folds disagree");
      }
      await projectHostedSeatRevocation(tx, command.seat_id, new Date(foldedSeat.revoked_at), auth.actor.user);
      await tx`SELECT swarm.revoke_hosted_seat_membership(${route.workspaceId}::uuid,${seat.principal_id}::uuid,${auth.actor.user}::uuid)`;
    }
    await appendRegistrationEvents(tx, route, frame, decision.events);
  }

  const response: StoredResponse = {
    ok: true,
    event_ids: decision.events.map((entry) => entry.event_id),
    grant_id: command.grant_id,
    workspace_id: route.workspaceId,
    ...(command.kind === "revoke_hosted_mcp_seat" || command.kind === "release_hosted_mcp_seat"
      ? { seat_id: command.seat_id } : {}),
    ...(command.kind === "set_connection_expiry" ? {
      previous_connection_expires_at: grant?.connection_expires_at?.toISOString() ?? null,
      connection_expires_at: command.connection_expires_at,
    } : {}),
  };
  const inserted = await tx<{ command_id: string }[]>`
    INSERT INTO swarm.idempotency_keys (
      principal_kind, principal_id, command_id, workspace_id, stream_id,
      request_hash, response
    ) VALUES (
      ${auth.ledgerCredentialKind}, ${auth.ledgerPrincipalId}, ${body.command_id},
      ${route.workspaceId}::uuid, ${route.streamId}::uuid, ${hash},
      ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
    )
    ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
    RETURNING command_id
  `;
  if (inserted.length !== 1) throw new Error("hosted management idempotency race");
  await insertAudit(tx, {
    auth,
    commandKind: command.kind,
    workspaceId: route.workspaceId,
    streamId: route.streamId,
    outcome: event || command.kind === "set_connection_expiry" ? "accepted" : "replayed",
    hash,
  });
  await finalAuthorization();
  return { status: 200, body: { status: "accepted", ...response, events: decision.events } };
}

async function claimHostedSeat(
  body: RequestBody,
  capability: HostedGrantCapability,
): Promise<HttpResult> {
  const input = hostedClaimInput(body);
  if (input === null || hostedCapabilityTool(capability) !== "claim_hosted_seat") {
    return { status: 400, body: { error: "invalid_request" } };
  }
  return await retryLocalAuthTransaction(() => db.begin(HOSTED_TRANSACTION_ISOLATION, async (tx) => {
    await setTransaction(tx);
    let resolved = await revalidateHostedGrantCommand(tx, capability);
    if (resolved === null || resolved.workspace_id !== input.workspace_id) {
      return { status: 403, body: { error: "forbidden" } };
    }
    const prefix = await planHostedClaimPrefix(tx, async () => {
      const current = await revalidateHostedGrantCommand(tx, capability);
      return current === null ? null : {owner:current.owner_user_id,
        workspaces:[current.workspace_id],binding:JSON.stringify(current)};
    });
    if (prefix === null) return {status:403,body:{error:'forbidden'}};
    await lockLocalAuthPlan(tx, prefix);
    resolved = await revalidateHostedGrantCommand(tx, capability);
    if (resolved === null || resolved.workspace_id !== input.workspace_id) return {status:403,body:{error:'forbidden'}};
    if (JSON.stringify(resolved) !== prefix.snapshot.hostedPrefix) throw new LocalAuthDiscoveryChanged();
    if (input.command.agent_id) {
      const [agent] = await tx<{name:string}[]>`SELECT p.name FROM swarm.agent_principals p
        JOIN swarm.hosted_mcp_grant_agents ga USING(principal_id,owner_user_id)
        WHERE ga.grant_id=${resolved.grant_id}::uuid AND ga.principal_id=${input.command.agent_id}::uuid
          AND ga.owner_user_id=${resolved.owner_user_id}::uuid AND ga.revoked_at IS NULL
          AND p.revoked_at IS NULL AND p.transport='hosted_mcp' AND p.turn_only
          AND NOT EXISTS(SELECT 1 FROM swarm.revocation_tombstones z WHERE z.kind='principal' AND z.target_id=p.principal_id)
          AND swarm.hosted_binding_eligible(ga.grant_id,${resolved.workspace_id}::uuid,p.principal_id)`;
      if (!agent) return {status:403,body:{error:'forbidden'}};
      // agent_id names the agent. A name sent beside it may predate a rename_agent, so the
      // agent's current name wins and comes back in the response and its context.
      input.command.name=agent.name;
    } else {
      // Legacy name claims can create identities only in the original consent.
      const [original] = await tx`SELECT g.grant_id FROM swarm.hosted_mcp_grants g
        JOIN swarm.hosted_mcp_grant_workspaces c USING(grant_id,owner_user_id,manifest_digest)
        WHERE g.grant_id=${resolved.grant_id}::uuid AND c.workspace_id=${resolved.workspace_id}::uuid
          AND c.workspace_id=ANY(g.selected_workspace_ids) AND c.revoked_at IS NULL`;
      if (!original) return {status:403,body:{error:'forbidden'}};
    }
    const route: Route = {
      workspaceId: resolved.workspace_id,
      streamId: resolved.stream_id,
      membershipRole: null,
      membershipRevokedAt: null,
    };
    const frame = await lockRegistrationStream(tx, route);
    const livePrincipals = await lockAndCountLivePrincipals(tx, route.workspaceId);
    await lockPrincipalName(tx, route, input.command);

    const lockedGrantRows = await tx<{
      grant_id: string;
      owner_user_id: string;
      home_workspace_id: string;
      provider_grant_id: string;
      client_id: string;
      resource: string;
      interaction_ref: string;
      owner_is_live_member: boolean;
      workspace_archived: boolean;
      workspace_consented: boolean;
      state: "pending" | "active" | "revoked";
      manifest_digest: Uint8Array;
      selected_workspace_ids: string[];
    }[]>`
      SELECT grant_id, owner_user_id, home_workspace_id, provider_grant_id,
             client_id, resource, interaction_ref,
             state, manifest_digest, selected_workspace_ids,
             EXISTS (
               SELECT 1 FROM swarm.memberships AS m
               WHERE m.workspace_id = ${route.workspaceId}::uuid
                 AND m.user_id = hosted_mcp_grants.owner_user_id
                 AND m.revoked_at IS NULL
             ) AS owner_is_live_member,
             EXISTS (
               SELECT 1 FROM swarm.workspaces AS w
               WHERE w.workspace_id = ${route.workspaceId}::uuid
                 AND w.archived_at IS NOT NULL
             ) AS workspace_archived,
             EXISTS (
               SELECT 1 FROM swarm.hosted_mcp_grant_workspaces AS c
               WHERE c.grant_id = hosted_mcp_grants.grant_id
                 AND c.workspace_id = ${route.workspaceId}::uuid
                 AND c.revoked_at IS NULL
             ) AS workspace_consented
      FROM swarm.hosted_mcp_grants
      WHERE grant_id = ${resolved.grant_id}::uuid
      FOR UPDATE
    `;
    const grant = lockedGrantRows[0];
    await tx`SELECT grant_id FROM swarm.hosted_mcp_grant_workspaces
      WHERE grant_id=${resolved.grant_id}::uuid AND workspace_id=${route.workspaceId}::uuid FOR UPDATE`;
    // Include later name-reclaim writes in the owned suffix before deciding.
    const closureGrant = resolved;
    const discoverClosure = () => tx<{seat_id:string;principal_id:string}[]>`
      SELECT hs.seat_id,hs.principal_id FROM swarm.hosted_mcp_seats hs
      JOIN swarm.agent_principals p ON p.principal_id=hs.principal_id
      WHERE hs.workspace_id=${route.workspaceId}::uuid
        AND (hs.grant_id=${closureGrant.grant_id}::uuid OR
          (lower(p.name)=lower(${input.command.name}) AND p.owner_user_id=${closureGrant.owner_user_id}::uuid))
      ORDER BY hs.seat_id`;
    const closure=await discoverClosure();
    for (const seat of closure) await tx`SELECT seat_id FROM swarm.hosted_mcp_seats WHERE seat_id=${seat.seat_id}::uuid FOR UPDATE`;
    await tx`SELECT handle FROM swarm.hosted_mcp_seat_handles
      WHERE seat_id=ANY(${closure.map(row=>row.seat_id)}::uuid[]) ORDER BY handle FOR UPDATE`;
    await tx`SELECT principal_id FROM swarm.agent_principals
      WHERE (workspace_id=${route.workspaceId}::uuid AND lower(name)=lower(${input.command.name}))
        OR principal_id=ANY(${[...closure.map(row=>row.principal_id),...(input.command.agent_id?[input.command.agent_id]:[])]}::uuid[])
      ORDER BY principal_id FOR UPDATE`;
    if (JSON.stringify(await discoverClosure())!==JSON.stringify(closure)) throw new LocalAuthDiscoveryChanged();
    resolved = await revalidateHostedGrantCommand(tx, capability);
    if (grant === undefined || resolved === null ||
        resolved.workspace_id !== route.workspaceId ||
        grant.provider_grant_id !== resolved.provider_grant_id) {
      return { status: 403, body: { error: "forbidden" } };
    }

    const [freshClock] = await tx<[{ now_ms: string | number }]>`
      SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS now_ms`;
    frame.now = Number(freshClock.now_ms);

    const hash = await hostedRequestHash("hosted_grant", grant.grant_id, input);
    const storedRows = await tx<{
      workspace_id: string;
      stream_id: string;
      request_hash: string;
      response: unknown;
    }[]>`
      SELECT workspace_id, stream_id, request_hash, response
      FROM swarm.idempotency_keys
      WHERE principal_kind = 'hosted_grant'
        AND principal_id = ${grant.grant_id}
        AND command_id = ${input.command_id}
      LIMIT 1
    `;
    const stored = storedRows[0];
    if (stored !== undefined) {
      if (stored.request_hash !== hash || stored.workspace_id !== route.workspaceId ||
          stored.stream_id !== route.streamId) {
        return { status: 409, body: { error: "command_id_conflict" } };
      }
      const response = record(stored.response);
      if (!response || typeof response.seat_id !== "string" ||
          typeof response.handle !== "string" || typeof response.principal_id !== "string") {
        throw new Error("invalid hosted-seat idempotency response");
      }
      const replayRows = await tx<{ seat_id: string; name: string }[]>`
        SELECT hs.seat_id, hs.name
        FROM swarm.hosted_mcp_seats AS hs
        JOIN swarm.hosted_mcp_seat_handles AS h
          ON h.seat_id = hs.seat_id
         AND h.grant_id = hs.grant_id
         AND h.workspace_id = hs.workspace_id
         AND h.principal_id = hs.principal_id
        JOIN swarm.agent_principals AS p
          ON p.principal_id = hs.principal_id
         AND swarm.hosted_binding_eligible(hs.grant_id,hs.workspace_id,p.principal_id)
         AND p.owner_user_id = hs.owner_user_id
        WHERE hs.seat_id = ${response.seat_id}::uuid
          AND hs.grant_id = ${grant.grant_id}::uuid
          AND hs.workspace_id = ${route.workspaceId}::uuid
          AND hs.principal_id = ${response.principal_id}::uuid
          AND h.handle = ${response.handle}
          AND hs.revoked_at IS NULL
          AND h.revoked_at IS NULL
          AND p.revoked_at IS NULL
          AND p.transport = 'hosted_mcp'
          AND p.turn_only = true
        FOR UPDATE OF hs, h, p
      `;
      if (replayRows.length !== 1) {
        return { status: 403, body: { error: "hosted_seat_revoked" } };
      }
      const current = await revalidateHostedGrantCommand(tx, capability);
      if (current === null) return {status:403,body:{error:'forbidden'}};
      if (JSON.stringify(current) !== prefix.snapshot.hostedPrefix) throw new LocalAuthDiscoveryChanged();
      const [clock] = await tx<[{now_ms:string|number}]>`SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS now_ms`;
      frame.now=Number(clock.now_ms);
      // The receipt keeps the name at claim time; a later rename_agent is answered with the current one.
      const currentName = replayRows[0]!.name;
      const context = await resolveHostedConnectionContext(tx, capability, resolved, {
        handle: response.handle, principal_id: response.principal_id, name: currentName,
      });
      if (context === null) return { status: 403, body: { error: "forbidden" } };
      return { status: 200, body: { ...response, name: currentName, status: "accepted", replayed: true, context } };
    }

    const existingRows = await tx<{
      seat_id: string;
      grant_id: string;
      workspace_id: string;
      owner_user_id: string;
      principal_id: string;
      name: string;
      handle: string;
      created_at: Date;
      revoked_at: Date | null;
      handle_revoked_at: Date | null;
      principal_revoked_at: Date | null;
      transport: "local" | "hosted_mcp";
      turn_only: boolean;
    }[]>`
      SELECT hs.seat_id, hs.grant_id, hs.workspace_id, hs.owner_user_id,
             hs.principal_id, hs.name, h.handle, hs.created_at, hs.revoked_at,
             h.revoked_at AS handle_revoked_at,
             p.revoked_at AS principal_revoked_at,
             p.transport, p.turn_only
      FROM swarm.hosted_mcp_seats AS hs
      JOIN swarm.hosted_mcp_seat_handles AS h ON h.seat_id = hs.seat_id
      JOIN swarm.agent_principals AS p ON p.principal_id = hs.principal_id
      WHERE hs.grant_id = ${grant.grant_id}::uuid
        AND hs.workspace_id = ${route.workspaceId}::uuid
        AND (${input.command.agent_id ?? null}::uuid IS NULL AND lower(hs.name) = lower(${input.command.name})
          OR hs.principal_id = ${input.command.agent_id ?? null}::uuid)
        AND swarm.hosted_binding_eligible(hs.grant_id,hs.workspace_id,hs.principal_id)
        AND hs.revoked_at IS NULL
        AND h.revoked_at IS NULL
        AND p.revoked_at IS NULL
        AND p.transport = 'hosted_mcp'
        AND p.turn_only = true
      ORDER BY hs.seat_id
      LIMIT 1
      FOR UPDATE OF hs, h, p
    `;
    const exactPrincipals = await tx<{
      principal_id: string;
      owner_user_id: string;
      revoked: boolean;
    }[]>`
      SELECT principal_id, owner_user_id, (revoked_at IS NOT NULL OR EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=agent_principals.principal_id AND am.workspace_id=${route.workspaceId}::uuid AND am.revoked_at IS NOT NULL)) AS revoked
      FROM swarm.agent_principals
      WHERE EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=agent_principals.principal_id AND am.workspace_id=${route.workspaceId}::uuid)
        AND lower(name) = lower(${input.command.name})
        AND principal_id IS DISTINCT FROM ${input.command.agent_id ?? null}::uuid
      ORDER BY principal_id
    `;
    const seatCountRows = await tx<{ live: string }[]>`
      SELECT count(*)::text AS live
      FROM swarm.hosted_mcp_seats
      WHERE grant_id = ${grant.grant_id}::uuid AND revoked_at IS NULL
    `;
    // Live seats of this grant left behind by the app's generic Remove for this exact name and
    // owner. A successful reclaim closes exactly these before its insert, so they do not count
    // against the limit for this claim. Read as rows, not a count: the one principal-ceiling
    // count stays in lockAndCountLivePrincipals (tests/p1-cli/agent-join-credential.test.ts).
    const reclaimableSeats = await tx<{ seat_id: string }[]>`
      SELECT hs.seat_id
      FROM swarm.hosted_mcp_seats AS hs
      JOIN swarm.agent_principals AS p
        ON p.principal_id = hs.principal_id AND p.workspace_id = hs.workspace_id
      WHERE hs.grant_id = ${grant.grant_id}::uuid
        AND hs.workspace_id = ${route.workspaceId}::uuid
        AND hs.revoked_at IS NULL
        AND p.revoked_at IS NOT NULL
        AND lower(p.name) = lower(${input.command.name})
        AND p.owner_user_id = ${grant.owner_user_id}::uuid
    `;
    const current = await revalidateHostedGrantCommand(tx, capability);
    if (current === null) return {status:403,body:{error:'forbidden'}};
    if (JSON.stringify(current) !== prefix.snapshot.hostedPrefix) throw new LocalAuthDiscoveryChanged();
    const [clock] = await tx<[{now_ms:string|number}]>`SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS now_ms`;
    frame.now=Number(clock.now_ms);
    // Current resolver authority replaces the pre-wait EXISTS snapshot.
    grant.owner_is_live_member=true;
    grant.workspace_archived=false;
    grant.workspace_consented=true;
    const liveSeatCount = Number(seatCountRows[0]?.live ?? "0") - reclaimableSeats.length;
    const seatId = crypto.randomUUID();
    const principalId = input.command.agent_id ?? crypto.randomUUID();
    const handle = `seat_${randomBase64Url(18)}`;
    let nextSeq = frame.headSeq;
    const decision = decideHostedAuthority({
      kind: "claim_hosted_seat",
      grant_id: grant.grant_id,
      seat_id: seatId,
      handle,
      principal_id: principalId,
      workspace_id: route.workspaceId,
      owner_user_id: grant.owner_user_id,
      name: input.command.name,
    }, {
      grant: {
        grant_id: grant.grant_id,
        provider_grant_id: grant.provider_grant_id,
        owner_user_id: grant.owner_user_id,
        home_workspace_id: grant.home_workspace_id,
        client_id: grant.client_id,
        resource: grant.resource,
        state: grant.state,
        manifest_digest: bytesToHex(grant.manifest_digest),
        interaction_ref: grant.interaction_ref,
        selected_workspace_ids: grant.selected_workspace_ids,
        consented_workspace_ids: [route.workspaceId],
      },
      seat: existingRows[0]
        ? {
          ...existingRows[0],
          created_at: existingRows[0].created_at.getTime(),
          revoked_at: existingRows[0].revoked_at?.getTime() ?? null,
          handle_revoked_at: existingRows[0].handle_revoked_at?.getTime() ?? null,
          principal_revoked_at: existingRows[0].principal_revoked_at?.getTime() ?? null,
          transport: existingRows[0].transport as "hosted_mcp",
          turn_only: existingRows[0].turn_only as true,
        }
        : null,
      owner_is_live_member: grant.owner_is_live_member,
      workspace_archived: grant.workspace_archived,
      workspace_consented: grant.workspace_consented,
      all_required_consents: true,
      all_required_memberships: true,
      exact_name_principals: exactPrincipals,
      live_seat_count: liveSeatCount,
      reconnect_agent_id: input.command.agent_id ?? null,
    }, {
      now: frame.now,
      actor: { user: grant.owner_user_id, agent_principal: null, run: null },
      credential_kind: "hosted_grant",
      command_id: input.command_id,
      workspace_id: route.workspaceId,
      stream_id: route.streamId,
      nextSeq: () => ++nextSeq,
      nextEventId: () => crypto.randomUUID(),
    }) as Decision & { reuse?: typeof existingRows[number]; reclaimed_principal_ids?: readonly string[] };

    const auditAuth: HostedGrantAuditContext = {
      credentialKind: "hosted_grant",
      credentialId: grant.grant_id,
      deviceId: null,
      actor: { user: grant.owner_user_id, agent_principal: null, run: null },
    };
    if (!decision.ok) {
      await insertAudit(tx, {
        auth: auditAuth,
        commandKind: "claim_hosted_seat",
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: decision.class,
        reason: decision.reason,
        detail: decision.detail,
        hash,
      });
      if (decision.reason === HOSTED_SEAT_NAME_TAKEN.code) {
        return { status: 409, body: { error: decision.reason, message: decision.detail,
          ...await hostedNameTakenHelp(tx, route.workspaceId, grant.grant_id, input.command.name) } };
      }
      return {
        status: 403,
        body: { error: decision.reason, message: decision.detail },
      };
    }

    // Resolve after the grant/stream/name/seat waits, before any seat effects.
    // Keep context out of the idempotency receipt so replay resolves live access.
    const context = await resolveHostedConnectionContext(tx, capability, resolved, decision.reuse);
    if (context === null) return { status: 403, body: { error: "forbidden" } };
    const reused = decision.reuse;
    let closedSeatIds: string[] = [];
    if (reused === undefined) {
      if (!input.command.agent_id && livePrincipals >= FREE_TIER_PRINCIPAL_LIMIT) {
        return { status: 403, body: { error: "principal_limit_reached", limit: FREE_TIER_PRINCIPAL_LIMIT } };
      }
      if (liveSeatCount >= HOSTED_MCP_SEAT_LIMIT) {
        return { status: 403, body: { error: "hosted_seat_limit_reached", limit: HOSTED_MCP_SEAT_LIMIT,
          message: HOSTED_SEAT_LIMIT_MESSAGE } };
      }
      const hostedProjection = reduceHostedAuthority(null, decision.events[0]);
      const foldedSeat = hostedProjection.seats[seatId];
      const foldedPrincipal = hostedProjection.principals[principalId];
      if (!foldedSeat || !foldedPrincipal) {
        throw new Error("hosted seat event did not fold to complete projections");
      }
      const workspaceProjection = reduceWorkspace(
        await loadWorkspaceState(tx, route),
        decision.events[0],
      );
      const workspacePrincipal = workspaceProjection.principals[principalId];
      if (!workspacePrincipal ||
          workspacePrincipal.name !== foldedPrincipal.name ||
          workspacePrincipal.transport !== foldedPrincipal.transport ||
          workspacePrincipal.turn_only !== foldedPrincipal.turn_only) {
        throw new Error("hosted and workspace principal folds disagree");
      }
      if (decision.reclaimed_principal_ids?.length) {
        // The app's generic principal removal can leave hosted rows live.
        // Close only seats of the reclaimed principals; their history stays intact.
        const closedSeats = await tx<{ seat_id: string }[]>`
          UPDATE swarm.hosted_mcp_seats
          SET revoked_at = ${new Date(frame.now)}
          WHERE workspace_id = ${route.workspaceId}::uuid
            AND principal_id = ANY(${decision.reclaimed_principal_ids}::uuid[])
            AND revoked_at IS NULL
          RETURNING seat_id
        `;
        closedSeatIds = closedSeats.map((seat) => seat.seat_id).sort();
        if (closedSeatIds.length) {
          await tx`
            UPDATE swarm.hosted_mcp_seat_handles
            SET revoked_at = ${new Date(frame.now)}
            WHERE workspace_id = ${route.workspaceId}::uuid
              AND seat_id = ANY(${closedSeatIds}::uuid[])
              AND revoked_at IS NULL
          `;
        }
      }
      if (!input.command.agent_id) await tx`
        INSERT INTO swarm.agent_principals (
          principal_id, workspace_id, owner_user_id, name, model,
          transport, turn_only, created_at, revoked_at
        ) VALUES (
          ${foldedPrincipal.principal_id}::uuid,
          ${foldedPrincipal.workspace_id}::uuid,
          ${foldedPrincipal.owner_user_id}::uuid,
          ${foldedPrincipal.name}, NULL,
          ${foldedPrincipal.transport}, ${foldedPrincipal.turn_only},
          ${new Date(foldedPrincipal.created_at)}, NULL
        )
      `;
      if (!input.command.agent_id) await tx`SELECT swarm.bind_hosted_agent(${grant.grant_id}::uuid,${principalId}::uuid)`;
      // Recheck after every name/seat/principal wait. Membership is never created by claim.
      if (input.command.agent_id) {
        const [live] = await tx<{ok:boolean}[]>`SELECT swarm.hosted_binding_eligible(${grant.grant_id}::uuid,${route.workspaceId}::uuid,${principalId}::uuid) AS ok`;
        if (!live?.ok) throw new LocalAuthDiscoveryChanged();
      }
      await tx`
        INSERT INTO swarm.hosted_mcp_seats (
          seat_id, grant_id, workspace_id, owner_user_id,
          principal_id, name, created_at, revoked_at
        ) VALUES (
          ${foldedSeat.seat_id}::uuid, ${foldedSeat.grant_id}::uuid,
          ${foldedSeat.workspace_id}::uuid, ${foldedSeat.owner_user_id}::uuid,
          ${foldedSeat.principal_id}::uuid, ${foldedSeat.name},
          ${new Date(foldedSeat.created_at)}, NULL
        )
      `;
      await tx`
        INSERT INTO swarm.hosted_mcp_seat_handles (
          handle, seat_id, grant_id, workspace_id, principal_id, created_at, revoked_at
        ) VALUES (
          ${foldedSeat.handle}, ${foldedSeat.seat_id}::uuid,
          ${foldedSeat.grant_id}::uuid, ${foldedSeat.workspace_id}::uuid,
          ${foldedSeat.principal_id}::uuid,
          ${new Date(foldedSeat.created_at)}, NULL
        )
      `;
      if (input.command.agent_id) {
        await tx`SELECT swarm.advance_seat_lifecycle_epoch(${principalId}::uuid, ${route.workspaceId}::uuid)`;
      }
      await appendRegistrationEvents(tx, route, frame, decision.events);
    }
    const response: StoredResponse = {
      ok: true,
      event_ids: decision.events.map((entry) => entry.event_id),
      grant_id: grant.grant_id,
      workspace_id: route.workspaceId,
      seat_id: reused?.seat_id ?? seatId,
      principal_id: reused?.principal_id ?? principalId,
      handle: reused?.handle ?? handle,
      name: input.command.name,
    };
    const inserted = await tx<{ command_id: string }[]>`
      INSERT INTO swarm.idempotency_keys (
        principal_kind, principal_id, command_id,
        workspace_id, stream_id, request_hash, response
      ) VALUES (
        'hosted_grant', ${grant.grant_id}, ${input.command_id},
        ${route.workspaceId}::uuid, ${route.streamId}::uuid, ${hash},
        ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
      )
      ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
      RETURNING command_id
    `;
    if (inserted.length !== 1) throw new Error("hosted seat claim lost its idempotency race");
    await insertAudit(tx, {
      auth: auditAuth,
      commandKind: "claim_hosted_seat",
      workspaceId: route.workspaceId,
      streamId: route.streamId,
      outcome: reused ? "replayed" : "accepted",
      ...(decision.reclaimed_principal_ids?.length ? {
        reason: "hosted_seat_name_reclaimed",
        detail: `reclaimed=${decision.reclaimed_principal_ids.length}; closed_seats=${closedSeatIds.length}; principal_ids=${decision.reclaimed_principal_ids.join(",")}; closed_seat_ids=${closedSeatIds.join(",")}`,
      } : {}),
      hash,
    });
    const seatContext=await resolveHostedConnectionContext(tx,capability,resolved,{
      handle:response.handle as string,principal_id:response.principal_id as string,name:input.command.name,
    });
    if (seatContext===null) throw new LocalAuthDiscoveryChanged();
    return { status: 200, body: { status: "accepted", ...response, context:seatContext } };
  }));
}

/** Failed business work rolls back its savepoint before a deliberate refusal
 * is audited; authenticated use/attempt counters belong to the outer unit. */
class LocalBusinessRefused<T> extends Error {
  constructor(readonly outcome:T) { super('Local business operation refused'); }
}
/** Authenticated validation or scope refusal survives only after its business savepoint
 * (including first-use and predecessor handover) has rolled back. */
/** What a seat admin reducer action is about, for the grantor's history: the removed member, or the workspace. */
function seatAdminTarget(kind: string, command: unknown, workspaceId: string): { kind: string; id: string } {
  const user = record(command)?.user_id, invitation = record(command)?.invitation_id;
  if (kind === "remove_member" && typeof user === "string") return { kind: "member", id: user };
  if (kind === "revoke_invitation" && typeof invitation === "string") return { kind: "invitation", id: invitation };
  return { kind: "workspace", id: workspaceId };
}
class LocalAuditedRefused extends Error {
  /** `after` writes what must survive with the audit row (a seat admin refusal's grantor history), on the outer
   * transaction, whose plan locks are still held. */
  constructor(readonly result: HttpResult, readonly audit: Audit, readonly after: ((tx: Sql) => Promise<void>) | null = null) {
    super('Local audited refusal');
  }
}
class LocalCommandRefused extends Error {
  constructor(readonly result: HttpResult, readonly audit: Audit | null = null) { super('Local credential operation refused'); }
}

async function handleTransaction(
  body: RequestBody,
  verifiedHuman: VerifiedHuman | null,
  agentTokenHash: Uint8Array | null,
  joinCredentialHash: Uint8Array | null,
  sessionProofParse: AgentSessionProofParse,
  acquireProofParse: AgentSessionAcquireParse,
  hostedSeatCapability: HostedSeatCapability | null = null,
  brainTransport: BrainTouchTransport = "cli",
): Promise<HttpResult> {
  const kind = commandKind(body);
  const commandId = String(body.command_id);
  let recoverSavedPending = false;
  let localCredentialDenied = false;
  let renewalSupersededAlert: { workspaceId: string; principalId: string } | null = null;
  let refusedAudit: Audit | null = null;
  let pendingBrainTouch: {
    tool: BrainTouchTool;
    outcome: BrainTouchOutcome;
    workspaceId: string;
    seatId: string;
    expectedResponse: HttpResult;
  } | null = null;
  const recordNonHostedAgentBrainTouch = (
    auth: AuthContext,
    workspaceId: string,
    tool: BrainTouchTool,
    outcome: BrainTouchOutcome,
    expectedResponse: HttpResult,
  ): void => {
    if (hostedSeatCapability === null && auth.credentialKind === "agent" && auth.agent !== null) {
      pendingBrainTouch = { tool, outcome, workspaceId, seatId: auth.agent.principal_id, expectedResponse };
    }
  };
  const timer = new CommandTimer();
  const response = await retryLocalAuthTransaction(() => db.begin("isolation level read committed", async (tx) => {
    timer.attempt();
    recoverSavedPending = false;
    localCredentialDenied = false;
    renewalSupersededAlert = null;
    refusedAudit = null;
    pendingBrainTouch = null;
    const captureRenewalSuperseded = (workspaceId: string, principalId: string) => {
      renewalSupersededAlert = { workspaceId, principalId };
    };
    pendingRenewalSupersededHooks.set(tx, captureRenewalSuperseded);
    // Only explicit, completed domain decisions may commit a refusal. Unknown
    // failures and credential/session denials still unwind the whole transaction.
    type LocalOutcome = {kind:'rollback'} | {kind:'decided';result:HttpResult};
    const outcome: {value:LocalOutcome} = {value:{kind:'rollback'}};
    const decided = (result:HttpResult):HttpResult => {
      outcome.value={kind:'decided',result}; return result;
    };
    const localState: {
      authenticatedAgent: AgentAuthRow | null;
      hostedAgent: { workspaceId: string; principalId: string } | null;
      localPlan: LocalAuthLockPlan | null;
      pendingAskWithdrawalRelease: PendingAskWithdrawalRelease | null;
    } = {
      authenticatedAgent: null, hostedAgent: null, localPlan: null, pendingAskWithdrawalRelease: null,
    };
    let acceptedPresenceRoute: PresenceRoute | null = null;
    const result = await (async (): Promise<HttpResult> => {
    await beforeStep(2);
    await setTransaction(tx);
    // A person's session is admitted before anything else this transaction locks or writes.
    if (verifiedHuman !== null && !(await admitHumanSession(tx, verifiedHuman))) {
      logCommandFailure("command_pre_auth_failure", kind, "authn", "human session ended");
      return { status: 401, body: { error: "unauthenticated" } };
    }
    if ((HOUSEHOLD_SURFACE_KINDS as readonly string[]).includes(kind) || kind === "household_legacy") {
      await assertHouseholdContentServiceReady(tx);
    }
    await afterStep(2);

    const hostedSeat = hostedSeatCapability === null
      ? null
      : kind === "household_tool" ? await revalidateHouseholdSeat(tx, hostedSeatCapability, setTransaction)
      : await revalidateHostedSeatCommand(tx, hostedSeatCapability);
    if (hostedSeatCapability !== null && hostedSeat === null) {
      return { status: 403, body: { error: "forbidden" } };
    }

    let localWorkspace = typeof body.workspace_id==='string' && UUID_RE.test(body.workspace_id) ? body.workspace_id : undefined;
    const invitationHint=verifiedHuman && kind==='accept_invitation' ? invitationTokenForRoute(body) : null;
    const invitationHintHash=invitationHint ? await sha256(invitationHint) : null;
    if(invitationHintHash) {
      const [hint]=await tx<{workspace_id:string}[]>`SELECT workspace_id FROM swarm.invitations WHERE token_hash=${invitationHintHash}`;
      localWorkspace=hint?.workspace_id;
    }
    const rawLocal = record(body.command);
    // Seat admin (switch on): the six workspace commands an agent may ask for under a grant. Switch off, or any other
    // human-only kind: refused exactly as before, before any grant is looked up.
    const seatAdminAgent = seatAdminEnabled && agentTokenHash !== null && SEAT_ADMIN_AGENT_KIND_SET.has(kind);
    if (agentTokenHash && HUMAN_ONLY_COMMANDS.has(kind as never)) {
      if (kind!=='change_role' && !seatAdminAgent) return {status:403,body:{error:'forbidden'}};
      // Transport discovery grants no authority. Only a known local bearer may
      // reach actor-only planning and verified authentication for the audit.
      const [localAgent]=await tx`SELECT t.token_id FROM swarm.agent_tokens t
        JOIN swarm.agent_principals p USING(principal_id)
        WHERE t.token_hash=${agentTokenHash} AND p.transport='local' AND NOT p.turn_only`;
      if (!localAgent) return {status:403,body:{error:'forbidden'}};
    }
    // Admission selects a lock suffix, never a domain reason. The reducer
    // remains the sole owner of authenticated business refusals.
    const humanLocalAdmission = async (): Promise<'allowed' | 'business-refusal' | 'forbidden'> => {
      // A grant owner can always withdraw their own hosted connection. Its
      // handler checks stored ownership even after membership loss or archive.
      if (!verifiedHuman || !localWorkspace || kind==='accept_invitation'
        || kind==='revoke_hosted_mcp_grant') return 'allowed';
      // This editor derives surviving selected tenancy from stored ownership in
      // its handler; the submitted home workspace need not retain membership.
      if (kind==='set_connection_expiry' && rawLocal?.connection_kind==='hosted'
          && parseHostedManagementCommand(body.command)?.kind==='set_connection_expiry') return 'allowed';
      const [admission]=await tx<{role:string}[]>`SELECT m.role FROM swarm.memberships m
        JOIN swarm.workspaces w USING(workspace_id)
        WHERE m.workspace_id=${localWorkspace}::uuid AND m.user_id=${verifiedHuman.userId}::uuid
          AND m.revoked_at IS NULL AND w.archived_at IS NULL`;
      if (!admission) return 'forbidden';
      if (['remove_member','change_role','archive_workspace','rename_workspace'].includes(kind)
        && !['owner','admin'].includes(admission.role))
        return 'business-refusal';
      const targetPrincipal=typeof rawLocal?.principal_id==='string' && UUID_RE.test(rawLocal.principal_id) ? rawLocal.principal_id:null;
      if (targetPrincipal && ['mint_agent_token','mint_agent_join_credential','revoke_agent_principal','set_agent_model','rename_agent','disable_agent_session','recover_agent_session'].includes(kind)) {
        const [target]=await tx<{owner_user_id:string;workspace_id:string}[]>`SELECT owner_user_id,workspace_id FROM swarm.agent_principals
          WHERE principal_id=${targetPrincipal}::uuid AND (workspace_id=${localWorkspace}::uuid OR EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=${targetPrincipal}::uuid AND am.workspace_id=${localWorkspace}::uuid))`;
        if (!target || (kind==='mint_agent_join_credential' && (target.workspace_id!==localWorkspace || target.owner_user_id!==verifiedHuman.userId))
          || (target.owner_user_id!==verifiedHuman.userId && !['owner','admin'].includes(admission.role)))
          return ['revoke_agent_principal','set_agent_model','rename_agent','mint_agent_join_credential'].includes(kind) ? 'business-refusal' : 'forbidden';
      }
      if (kind==='revoke_agent_token' && typeof rawLocal?.token_id==='string' && UUID_RE.test(rawLocal.token_id)) {
        const [target]=await tx<{owner_user_id:string;transport:string;workspace_id:string}[]>`SELECT p.owner_user_id,p.transport,p.workspace_id FROM swarm.agent_tokens t
          JOIN swarm.agent_principals p USING(principal_id)
          WHERE t.token_id=${rawLocal.token_id}::uuid AND (p.workspace_id=${localWorkspace}::uuid OR swarm.local_agent_workspace_live(p.principal_id,${localWorkspace}::uuid))`;
        if (!target || target.owner_user_id!==verifiedHuman.userId && !['owner','admin'].includes(admission.role))
          return 'business-refusal';
        if (target.transport==='local' && target.workspace_id!==localWorkspace && target.owner_user_id!==verifiedHuman.userId) return 'forbidden';
      }
      if (kind==='clear_retired_seat_asks') {
        if (!targetPrincipal) return 'business-refusal';
        const [target]=await tx<{owner_user_id:string}[]>`
          SELECT ap.owner_user_id
          FROM swarm.agent_workspace_memberships AS am
          JOIN swarm.agent_principals AS ap
            ON ap.principal_id = am.principal_id
           AND ap.owner_user_id = am.owner_user_id
          WHERE am.workspace_id = ${localWorkspace}::uuid
            AND am.principal_id = ${targetPrincipal}::uuid
            AND NOT EXISTS (
              SELECT 1
              FROM swarm.agent_join_credentials AS jc
              WHERE jc.registrar_principal_id = ap.principal_id
            )
        `;
        if (!target || (target.owner_user_id !== verifiedHuman.userId && !['owner','admin'].includes(admission.role))) {
          return 'business-refusal';
        }
      }
      return 'allowed';
    };
    const humanAdmission = await humanLocalAdmission();
    if (humanAdmission==='forbidden') return {status:403,body:{error:'forbidden'}};
    const humanBusinessRefusal = humanAdmission==='business-refusal';
    // Compare only with the presenting proof, never discover an agent's submitted
    // revocation target before the reducer's exact-token confinement decision.
    const agentTokenRevocationRefusal = agentTokenHash !== null && kind==='revoke_agent_token'
      && (await discoverLocalCredential(tx,agentTokenHash))?.token_id!==rawLocal?.token_id;
    // change_role is always agent-forbidden, including when named in scopes.
    // Authenticate and audit the refusal without locking its submitted target.
    const actorOnlyRefusal = humanBusinessRefusal || agentTokenRevocationRefusal
      || agentTokenHash !== null && kind==='change_role'
      // Seat admin kinds not executed in 2b refuse after authentication without locking their targets.
      || seatAdminAgent && !SEAT_ADMIN_EXECUTED_KIND_SET.has(kind);
    let clearSeatReplay = false;
    let clearSeatMemberTargets: string[] = [];
    if (verifiedHuman !== null && localWorkspace && kind === "clear_retired_seat_asks") {
      if (COMMAND_ID_RE.test(commandId)) {
        const [existingClear] = await tx<{ command_id: string }[]>`
          SELECT command_id
          FROM swarm.idempotency_keys
          WHERE principal_kind = 'user'
            AND principal_id = ${verifiedHuman.userId}
            AND command_id = ${commandId}
          LIMIT 1
        `;
        clearSeatReplay = existingClear !== undefined;
      }
      if (!clearSeatReplay && !actorOnlyRefusal && typeof rawLocal?.principal_id === "string" && UUID_RE.test(rawLocal.principal_id)) {
        const [clearTarget] = await tx<{ owner_user_id: string }[]>`
          SELECT ap.owner_user_id
          FROM swarm.agent_workspace_memberships AS am
          JOIN swarm.agent_principals AS ap
            ON ap.principal_id = am.principal_id
           AND ap.owner_user_id = am.owner_user_id
          WHERE am.workspace_id = ${localWorkspace}::uuid
            AND am.principal_id = ${rawLocal.principal_id}::uuid
            AND NOT EXISTS (
              SELECT 1
              FROM swarm.agent_join_credentials AS jc
              WHERE jc.registrar_principal_id = ap.principal_id
            )
        `;
        if (clearTarget && clearTarget.owner_user_id !== verifiedHuman.userId) {
          clearSeatMemberTargets = [clearTarget.owner_user_id];
        }
      }
    }
    if (kind===RESUME_RENEWAL_GRANT_KIND && (!rawLocal || !exactKeys(rawLocal,['kind','renewal_grant_id'])
      || typeof rawLocal.renewal_grant_id!=='string' || !UUID_RE.test(rawLocal.renewal_grant_id)))
      return {status:400,body:{error:'invalid_request'}};
    const resumeFamily=kind===RESUME_RENEWAL_GRANT_KIND && typeof rawLocal?.renewal_grant_id==='string'
      && UUID_RE.test(rawLocal.renewal_grant_id) ? rawLocal.renewal_grant_id : undefined;
    let resumeAdmissionRefusal: 'renewal_grant_not_found' | 'renewal_resume_forbidden' | null = null;
    if (resumeFamily && verifiedHuman && localWorkspace) {
      // Nonlocking route-scoped discovery chooses a plan, never authority.
      // Known refusals retain only the actor's plan until real authentication.
      const [admitted]=await tx<{owner_user_id:string;role:string}[]>`SELECT p.owner_user_id,m.role FROM swarm.renewal_grants g
        JOIN swarm.agent_principals p USING(principal_id)
        JOIN swarm.memberships m ON m.workspace_id=g.workspace_id AND m.user_id=${verifiedHuman.userId}::uuid
        JOIN swarm.workspaces w ON w.workspace_id=g.workspace_id
        WHERE g.renewal_grant_id=${resumeFamily}::uuid AND g.workspace_id=${localWorkspace}::uuid
          AND p.workspace_id=g.workspace_id AND m.revoked_at IS NULL AND w.archived_at IS NULL`;
      if (!admitted) resumeAdmissionRefusal='renewal_grant_not_found';
      else if (admitted.owner_user_id!==verifiedHuman.userId && !['owner','admin'].includes(admitted.role))
        resumeAdmissionRefusal='renewal_resume_forbidden';
    }
    const joinAttempt = kind===REGISTER_AGENT_SEAT_KIND && typeof rawLocal?.attempt_id==='string' && UUID_RE.test(rawLocal.attempt_id)
      ? rawLocal.attempt_id : null;
    let joinTargetPrincipal: string | null = null;
    if(joinCredentialHash && joinAttempt) {
      const [admitted]=await tx<{id:string;workspace_id:string;registrar_device_label:string}[]>`SELECT c.id,c.workspace_id,d.label AS registrar_device_label FROM swarm.agent_join_credentials c
        JOIN swarm.agent_principals p ON p.principal_id=c.registrar_principal_id
        JOIN swarm.agent_runs r ON r.run_id=c.registrar_run_id AND r.principal_id=p.principal_id
        JOIN swarm.devices d USING(device_id) JOIN swarm.workspaces w ON w.workspace_id=c.workspace_id
        JOIN swarm.memberships m ON m.workspace_id=c.workspace_id AND m.user_id=c.owner_user_id
        WHERE c.credential_hash=${joinCredentialHash} AND c.revoked_at IS NULL AND c.expires_at>clock_timestamp()
          AND p.revoked_at IS NULL AND p.owner_user_id=c.owner_user_id AND p.workspace_id=c.workspace_id
          AND r.ended_at IS NULL AND d.revoked_at IS NULL AND w.archived_at IS NULL AND m.revoked_at IS NULL
          AND NOT EXISTS(SELECT 1 FROM swarm.admin_grants a WHERE a.grant_id=p.parent_admin_grant_id
            AND (a.state<>'active' OR a.revoked_at IS NOT NULL OR a.expires_at<=clock_timestamp()
              OR a.refresh_deadline<=clock_timestamp() OR c.workspace_id=ANY(a.withdrawn_workspace_ids)))`;
      if(!admitted) return {status:403,body:{error:'forbidden'}};
      const boundTarget = parseBoundJoinTargetPrincipal(admitted.registrar_device_label);
      if (boundTarget) {
        const [targetExists] = await tx<{ principal_id: string }[]>`
          SELECT principal_id FROM swarm.agent_principals
          WHERE principal_id = ${boundTarget}::uuid
            AND workspace_id = ${admitted.workspace_id}::uuid
            AND transport = 'local'
        `;
        if (targetExists) joinTargetPrincipal = targetExists.principal_id;
      }
    }
    const localStreams = localWorkspace && (record(body.stream)?.kind==='workspace' || invitationHintHash!==null)
      ? await tx<{stream_id:string}[]>`SELECT stream_id FROM swarm.streams WHERE workspace_id=${localWorkspace}::uuid AND kind='workspace'`
      : localWorkspace && record(body.stream)?.kind==='repo' && typeof record(body.stream)?.repo_mapping_id==='string' && UUID_RE.test(String(record(body.stream)?.repo_mapping_id))
      ? await tx<{stream_id:string}[]>`SELECT stream_id FROM swarm.streams WHERE workspace_id=${localWorkspace}::uuid AND repo_mapping_id=${String(record(body.stream)?.repo_mapping_id)}::uuid AND kind='repo'` : [];
    const localExpiry=kind==='set_connection_expiry' && rawLocal?.connection_kind==='renewal';
    const expiryBinding=localExpiry && typeof rawLocal.grant_id==='string' && UUID_RE.test(rawLocal.grant_id)
      ? (await tx<{principal_id:string;workspace_id:string}[]>`SELECT principal_id,workspace_id FROM swarm.renewal_grants
          WHERE renewal_grant_id=${rawLocal.grant_id}::uuid`)[0] : null;
    const household=(HOUSEHOLD_SURFACE_KINDS as readonly string[]).includes(kind) || kind==='household_legacy';
    const args=record(rawLocal?.arguments) ?? rawLocal;
    const consent=record(rawLocal?.connection);
    const principalTargets=new Set<string>();
    if (kind !== "clear_retired_seat_asks") {
      for (const value of [rawLocal?.principal_id,args?.principal_id,consent?.principal_id,
        record(args?.assignee)?.kind==='agent' ? record(args?.assignee)?.id:null,
        record(args?.to)?.kind==='agent' ? record(args?.to)?.id:null,
        record(record(args?.assign)?.to)?.kind==='agent' ? record(record(args?.assign)?.to)?.id:null]) {
        if(!actorOnlyRefusal && typeof value==='string' && UUID_RE.test(value)) principalTargets.add(value);
      }
    }
    // Existing to-do assignment is DB-owned metadata, reselected after each wait.
    const todoId=!actorOnlyRefusal && typeof args?.todo_id==='string' && UUID_RE.test(args.todo_id) ? args.todo_id:null;
    if(expiryBinding) principalTargets.add(expiryBinding.principal_id);
    if(joinTargetPrincipal) principalTargets.add(joinTargetPrincipal);
    const tokenTargets=!actorOnlyRefusal && typeof rawLocal?.token_id==='string' && UUID_RE.test(rawLocal.token_id) ? [rawLocal.token_id]:[];
    // The Allow writer selects the exact connection, including retired tokens
    // absent from principal discovery. Reuse its nonlocking selector/refusal
    // boundary before adding that token's server-derived parent to the prefix.
    // Invalid/foreign bindings retain the existing command/writer refusal path.
    if (verifiedHuman && localWorkspace && consent?.kind==='local'
      && ['household_permissions','household_approve_connection'].includes(kind)
      && typeof consent.principal_id==='string' && UUID_RE.test(consent.principal_id)
      && typeof consent.connection_id==='string' && UUID_RE.test(consent.connection_id)
      && await planLocalConnection(tx,localWorkspace,verifiedHuman.userId,consent.principal_id,consent.connection_id)) {
      tokenTargets.push(consent.connection_id);
    }
    const removeUser=!actorOnlyRefusal && kind==='remove_member' && typeof rawLocal?.user_id==='string' && UUID_RE.test(rawLocal.user_id) ? rawLocal.user_id:null;
    const revocation=removeUser ? {user:removeUser}
      : kind==='revoke_agent_principal' && !verifiedHuman && principalTargets.size===1 ? {principal:[...principalTargets][0]!}
      : kind==='revoke_agent_token' && tokenTargets[0] ? {token:tokenTargets[0]} : undefined;
    const target=principalTargets.size || tokenTargets.length ? {principals:[...principalTargets],tokens:tokenTargets}:undefined;
    timer.mark("plan_start");
    // Operational workspace-routed commands never mutate swarm.workspaces or
    // swarm.streams (they emit no stream events). Keep workspaceMode='share'
    // (still fenced against workspace archive/removal FOR UPDATE) and omit the
    // workspace stream lock so concurrent sibling agents do not serialize.
    const isNonStreamWorkspaceKind = [
      CLAIM_AGENT_INBOX_KIND,
      ACK_AGENT_DELIVERY_KIND,
      TOUCH_PRESENCE_KIND,
      SIGNALS_SEEN_KIND,
      "claim_wake_lease",
      "renew_wake_lease",
      "release_wake_lease",
      "clear_retired_seat_asks",
    ].includes(kind);
    const isOperationalWorkspaceKind =
      isNonStreamWorkspaceKind || kind === RENEW_AGENT_TOKEN_KIND;
    let humanSkipUpsertIfUnchanged = false;
    let humanActorUserMode: "keyShare" | "noKeyUpdate" | "update" | undefined;
    if (verifiedHuman !== null) {
      if (kind === "invite_member" || kind === CREATE_WORKSPACE_KIND) {
        // Acquire FOR UPDATE on swarm.users upfront before workspace/stream
        // locks so later budget checks never upgrade NO KEY UPDATE -> UPDATE
        // while concurrent agents hold FOR KEY SHARE on swarm.users.
        humanActorUserMode = "update";
      } else if (kind === SIGNALS_SEEN_KIND) {
        const [existingUser] = await tx<{ display_name: string; email: string | null }[]>`
          SELECT display_name, email FROM swarm.users WHERE user_id = ${verifiedHuman.userId}::uuid
        `;
        if (
          existingUser !== undefined &&
          existingUser.display_name === verifiedHuman.displayName &&
          (verifiedHuman.email === null || existingUser.email === verifiedHuman.email)
        ) {
          humanActorUserMode = "keyShare";
          humanSkipUpsertIfUnchanged = true;
        }
      }
    }
    if (resumeFamily && hostedSeat===null) {
      if (verifiedHuman && !resumeAdmissionRefusal) {
        try {
          localState.localPlan=await tx.savepoint(async sp=>{
            const plan=await planLocalOperation(sp,{workspace:localWorkspace,actor:verifiedHuman.userId,
              resumeFamily,streamIds:localStreams.map(r=>r.stream_id),workspaceMode:'update'});
            if (plan) await lockLocalAuthPlan(sp,plan);
            return plan;
          });
        } catch (error) {
          const failure=record(error);
          if (failure?.code!=='22023' || failure.detail!=='LOCAL_DISCOVERY_BINDING') throw error;
          // No locks or closure from the failed family plan may survive. Rebuild
          // actor-only from scratch, in the same canonical order, after rollback.
          localState.localPlan=null;
          resumeAdmissionRefusal='renewal_resume_forbidden';
        }
      }
      if (!localState.localPlan) {
        localState.localPlan=await planLocalOperation(tx,{
          ...(agentTokenHash ? {hash:agentTokenHash}:{}),workspace:localWorkspace,actor:verifiedHuman?.userId,
          streamIds:localStreams.map(r=>r.stream_id),workspaceMode:verifiedHuman?'update':'share'});
        if (localState.localPlan) await lockLocalAuthPlan(tx,localState.localPlan);
      }
    } else {
      localState.localPlan = hostedSeat===null && (!HOSTED_MANAGEMENT_KINDS.has(kind) || localExpiry) ? await planLocalOperation(tx, {
        ...(agentTokenHash ? {hash:agentTokenHash}:{}), memberMutation:['add_agent_to_workspace','remove_agent_from_workspace','revoke_agent_principal','enable_agent_management','disable_agent_management'].includes(kind), connectionOnly:kind===RENEW_AGENT_TOKEN_KIND, workspace:localWorkspace,actor:verifiedHuman?.userId,
        ...(humanActorUserMode ? { actorUserMode: humanActorUserMode } : {}),
        household,householdQueue:rawLocal?.tool==='todo_queue',...(todoId ? {todo:todoId}:{}),
        streamIds: isNonStreamWorkspaceKind ? [] : localStreams.map(r=>r.stream_id),
        workspaceMode: household || revocation || localExpiry
          || (verifiedHuman && kind !== SIGNALS_SEEN_KIND && kind !== "post_signal" && kind !== "ask_choice" && kind !== "answer_choice" && kind !== "clear_retired_seat_asks") || seatAdminAgent
          || (WORKSPACE_COMMAND_KINDS as readonly string[]).includes(kind) && !isOperationalWorkspaceKind ? 'update':'share',
        ...(target && !revocation ? {target}:tokenTargets.length ? {target:{principals:[],tokens:tokenTargets}}:{}),
        ...(revocation ? {revocation}:{}),
        memberTargets:removeUser ? [removeUser]
          : !actorOnlyRefusal && kind==='change_role' && typeof rawLocal?.user_id==='string' && UUID_RE.test(rawLocal.user_id) ? [rawLocal.user_id]
          : clearSeatMemberTargets,
        // Seat admin: the grantor's admin account and the agent's grants lock right after users, and every principal
        // (the actor and any target) FOR UPDATE: the serialization point #353's grant and end use.
        ...(seatAdminAgent ? {seatAdmin:true}:{}),
        principalMode: kind===CLAIM_AGENT_INBOX_KIND?'noKeyUpdate'
          : seatAdminAgent || kind==='acquire_agent_session' || revocation || ['enable_agent_management','disable_agent_management','recover_agent_session','declare_agent_model','set_agent_model','rename_agent'].includes(kind) ? 'update':'share',
        sessionMode:agentTokenHash!==null || ['add_agent_to_workspace','remove_agent_from_workspace','revoke_agent_principal','acquire_agent_session','renew_agent_session','release_agent_session','enable_agent_management','disable_agent_management','recover_agent_session'].includes(kind)?'update':'share',
        hostedMode:revocation || ['add_agent_to_workspace','remove_agent_from_workspace','rename_agent'].includes(kind) ? 'update':'share',
        ...(joinCredentialHash && joinAttempt ? {join:{hash:joinCredentialHash,attempt:joinAttempt}}:{}),
      }) : null;
      if(localState.localPlan && verifiedHuman && (kind==='revoke_agent_token' || consent?.kind==='local')) {
        const selected=localState.localPlan.snapshot.bindings.find(b=>b.token_id===(kind==='revoke_agent_token'?rawLocal?.token_id:consent?.connection_id));
        const [member]=await tx<{role:string}[]>`SELECT role FROM swarm.memberships
          WHERE workspace_id=${localWorkspace ?? null}::uuid AND user_id=${verifiedHuman.userId}::uuid AND revoked_at IS NULL`;
        if(selected && selected.owner_user_id!==verifiedHuman.userId
          && (consent?.kind==='local' || !member || !['owner','admin'].includes(member.role)))
          return {status:403,body:{error:'forbidden'}};
      }
      if (localState.localPlan) await lockLocalAuthPlan(tx,localState.localPlan);
    }
    timer.mark("plan_end");
    timer.streamLocked = (localState.localPlan?.streamIds.length ?? 0) > 0;
    // A changed role/target binding needs a new complete plan, not a suffix
    // appended after the actor-only refusal plan has already been locked.
    if (await humanLocalAdmission()!==humanAdmission) throw new LocalAuthDiscoveryChanged();
    if(invitationHintHash) {
      const [hint]=await tx<{workspace_id:string}[]>`SELECT workspace_id FROM swarm.invitations WHERE token_hash=${invitationHintHash}`;
      if(hint?.workspace_id!==localWorkspace) throw new LocalAuthDiscoveryChanged();
    }

    if (kind === REGISTER_AGENT_SEAT_KIND) {
      if (joinCredentialHash === null || localState.localPlan===null) {
        return { status: 403, body: { error: "forbidden" } };
      }
      return await registerAgentSeat(tx, body, joinCredentialHash);
    }

    // The canonical discovery locks above survive validation rollback; use and
    // all later business effects belong to this savepoint.
    try {
    const executeAuthenticated = async (tx: Sql): Promise<HttpResult> => {
    pendingRenewalSupersededHooks.set(tx, captureRenewalSuperseded);
    await beforeStep(3);
    const auth = hostedSeat !== null
      ? hostedSeatAuth(hostedSeat)
      : agentTokenHash !== null
      ? localState.localPlan ? await authenticateAgent(tx, agentTokenHash, localState.localPlan, kind===RENEW_AGENT_TOKEN_KIND) : null
      : verifiedHuman !== null
      ? humanSkipUpsertIfUnchanged && localState.localPlan !== null
        ? await authenticateHumanUnchanged(tx, verifiedHuman)
        : await authenticateHuman(tx, verifiedHuman)
      : null;
    if (!auth) {
      logCommandFailure(
        "command_pre_auth_failure",
        kind,
        "authn",
        "unverified principal",
      );
      return { status: 401, body: { error: "unauthenticated" } };
    }
    if (kind === 'household_invitation') {
      if (typeof body.command_id !== 'string' || typeof body.client_version !== 'string' || body.workspace_id !== undefined || body.stream !== undefined) return { status: 400, body: { error: 'invalid_request' } };
      if (auth.credentialKind !== 'user' || auth.agent !== null || !auth.identityVerified) return { status: 403, body: { error: 'human_sign_in_required' } };
      const [configuration] = await tx`SELECT value FROM swarm.config WHERE key='min_client_version'`;
      const comparison = typeof configuration?.value === 'string' ? compareSemver(body.client_version, configuration.value) : null;
      if (comparison === null) return { status: 400, body: { error: 'invalid_request' } };
      if (comparison < 0) return { status: 426, body: { error: 'client_outdated' } };
      const bucket = await incrementRateBucket(tx, `human-invitation:${auth.actor.user}`, HOUSEHOLD_JOIN_RATE_PER_HOUR);
      if (bucket.count > HOUSEHOLD_JOIN_RATE_PER_HOUR) return { status: 429, body: { error: 'rate_limited', retry_after: bucket.resetsAt } };
      return await humanInvitationTransaction(tx, commandId, body.command,
        auth.credentialKind === 'user' && auth.agent === null && auth.actor.user !== null
          ? { user_id: auth.actor.user, email: auth.email, verified: auth.identityVerified } : null);
    }
    if (HOSTED_MANAGEMENT_KINDS.has(kind)) {
      return await handleHostedManagement(tx, body, auth, hostedSeatCapability);
    }
    // Hosted turns do not advertise listener presence or touch local delivery
    // state. Their durable authorization was reloaded above for this call.
    localState.authenticatedAgent = hostedSeat === null ? auth.agent : null;
    localState.hostedAgent = hostedSeat !== null && auth.agent !== null
      ? { workspaceId: auth.agent.principal_workspace_id, principalId: auth.agent.principal_id }
      : null;

    if (
      auth.agent?.transport === "hosted_mcp" &&
      LOCAL_TRANSPORT_ONLY_KINDS.has(kind)
    ) {
      return { status: 403, body: { error: "transport_unavailable" } };
    }

    if (
      hostedSeat === null && auth.credentialKind === "agent" &&
      !isAgentSessionProofExempt(kind)
    ) {
      const principalId = auth.actor.agent_principal;
      const agent = auth.agent;
      if (principalId === null || agent === undefined || agent === null) {
        return { status: 401, body: { error: "unauthenticated" } };
      }
      const sessionResult = await enforceAgentSessionProof(tx, {
        principalId,
        workspaceId: agent.principal_workspace_id,
        proofParse: sessionProofParse,
        managedAt: agent.managed_at ?? null,
        connectionOnly:kind===RENEW_AGENT_TOKEN_KIND,
      });
      if (!sessionResult.ok) {
        logCommandFailure(
          "command_pre_auth_failure",
          kind,
          "authn",
          sessionResult.error,
        );
        return {
          status: sessionResult.status,
          body: { error: sessionResult.error },
        };
      }
    }

    await afterStep(3);

    await beforeStep(4);
    const ignoredIdentity = forgedActorDetail(body);
    await afterStep(4);

    const routeClassification = presenceRoute(record(body.command));
    if (!routeClassification.ok) {
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        outcome: "validation",
        reason: "route_not_allowed",
        detail: ignoredIdentity,
      });
      return { status: 400, body: { error: "route_not_allowed" } };
    }
    acceptedPresenceRoute = routeClassification.route;

    const isDeliveryCommand =
      kind === CLAIM_AGENT_INBOX_KIND || kind === ACK_AGENT_DELIVERY_KIND;
    const isSeenCommand = kind === SIGNALS_SEEN_KIND;

    if (Object.hasOwn(body, "from")) {
      const audit: Audit = {
        auth,
        commandKind: kind,
        outcome: "validation",
        reason: "client-supplied from is forbidden",
      };
      const refusal: HttpResult = { status: 400, body: { error: "invalid_request" } };
      if (agentTokenHash !== null) throw new LocalAuditedRefused(refusal, audit);
      await insertAudit(tx, audit);
      return refusal;
    }

    if (kind === REGISTER_DEVICE_KIND) {
      return await registerLoginDevice(tx, body, auth, ignoredIdentity);
    }

    // Seat admin (switch on, agent credential): one covering grant, re-decided under the plan's locks before any
    // replay or dispatch. A refusal is audited with the grant when one was selected.
    let seatAdminContext: SeatAdminAuthorized | null = null;
    if (seatAdminAgent) {
      const agent = auth.agent, actingPrincipal = auth.actor.agent_principal;
      if (auth.credentialKind !== "agent" || !agent || !actingPrincipal || !localWorkspace || !localState.localPlan) {
        return { status: 403, body: { error: "forbidden" } };
      }
      // rename_organization: the organization row FOR UPDATE now, where authorizeSeatAdminAction would take it FOR SHARE
      // (after the plan's locks), so two renames never both hold SHARE and wait to upgrade.
      if (kind === "rename_organization") {
        await tx`SELECT swarm.lock_workspace_organization(${localWorkspace}::uuid)`;
      }
      const authorized = await authorizeSeatAdminAction(tx, { principal_id: actingPrincipal, grantor_user_id: agent.owner_user_id,
        kind: seatAdminCapability(kind), capabilities: seatAdminRequiredCapabilities(kind), workspace_id: localWorkspace });
      const seatRefuse = (reason: string, value: SeatAdminAuthorized | null): never => {
        throw new LocalAuditedRefused({ status: 403, body: { error: reason, message: (SEAT_ADMIN_REFUSAL_COPY as Record<string, string>)[reason] } },
          { auth, commandKind: kind, workspaceId: localWorkspace, outcome: "authz", reason,
            detail: value ? seatAdminAuditDetail(value, ignoredIdentity) : ignoredIdentity },
          value ? (outer: Sql) => recordSeatAdminAction(outer, { authorized: value, agent_principal_id: actingPrincipal, agent_run_id: auth.actor.run,
            command_id: commandId, kind, workspace_id: localWorkspace, target_kind: "workspace", target_id: null, outcome: "refused",
            reason_code: reason, request_digest: requestHash(auth.actor, (rawLocal ?? {}) as never) }) : null);
      };
      if (!authorized.ok) return seatRefuse(authorized.reason, null);
      // change_role has no member/guest transition (there is no guest role): it refuses before touching a target.
      if (!SEAT_ADMIN_EXECUTED_KIND_SET.has(kind)) {
        return seatRefuse(kind === "change_role" ? "seat_admin_target_protected" : "seat_admin_scope_missing", authorized.value);
      }
      if (kind === "set_workspace_lead" || kind === "add_agent_to_workspace" || kind === "remove_agent_from_workspace") {
        return await seatAdminAgentCommand(tx, body, auth, authorized.value, localState.localPlan, ignoredIdentity);
      }
      if (kind === "rename_organization") return await renameOrganization(tx, body, auth, ignoredIdentity, authorized.value);
      if (kind === "create_agent_seat") return await seatAdminCreateAgentSeat(tx, body, auth, authorized.value, ignoredIdentity);
      if (kind === "revoke_invitation") {
        // Only a member invitation the grantor created in this workspace (2c-1a): never one for an owner or an admin.
        // Creator and role never change; this runs before dispatch and before any replay, and the reducer then decides
        // liveness under the workspace stream lock, as for a person.
        const invitationId = typeof rawLocal?.invitation_id === "string" && UUID_RE.test(rawLocal.invitation_id) ? rawLocal.invitation_id : null;
        const [invitation] = invitationId === null ? [] : await tx<{ created_by: string; role: string }[]>`SELECT created_by, role
          FROM swarm.invitations WHERE invitation_id = ${invitationId}::uuid AND workspace_id = ${localWorkspace}::uuid`;
        if (invitation && (invitation.created_by !== authorized.value.grantor_user_id || invitation.role !== "member")) {
          return seatRefuse("seat_admin_target_protected", authorized.value);
        }
      }
      if (kind === "remove_member") {
        // Members only, read under the plan's membership lock: never an owner (the grantor included) or an admin.
        const targetUser = typeof rawLocal?.user_id === "string" && UUID_RE.test(rawLocal.user_id) ? rawLocal.user_id : null;
        const [target] = targetUser === null ? [] : await tx<{ role: string }[]>`SELECT role FROM swarm.memberships
          WHERE workspace_id = ${localWorkspace}::uuid AND user_id = ${targetUser}::uuid AND revoked_at IS NULL`;
        if (target && target.role !== "member") return seatRefuse("seat_admin_target_protected", authorized.value);
        // Collateral: the removal also withdraws every agent this person owns from the workspace. None may be an admin
        // agent (an active, unexpired grant anywhere), and each must be one the plan locked FOR UPDATE, the point
        // #353's grant creation serializes on. This runs before dispatch and before any replay.
        if (targetUser !== null) {
          const affected = await tx<{ principal_id: string; admin: boolean }[]>`SELECT p.principal_id,
              EXISTS(SELECT 1 FROM swarm.seat_admin_grants g WHERE g.principal_id = p.principal_id AND g.state = 'active'
                AND (g.expires_at IS NULL OR g.expires_at > clock_timestamp())) AS admin
            FROM swarm.agent_principals p
            JOIN swarm.agent_workspace_memberships am ON am.principal_id = p.principal_id AND am.workspace_id = ${localWorkspace}::uuid
              AND am.revoked_at IS NULL
            WHERE p.owner_user_id = ${targetUser}::uuid AND p.revoked_at IS NULL ORDER BY p.principal_id`;
          const locked = new Set(localState.localPlan.snapshot.bindings.map((b) => b.principal_id));
          if (affected.some((a) => a.admin || !locked.has(a.principal_id))) {
            return seatRefuse("seat_admin_target_protected", authorized.value);
          }
        }
      }
      seatAdminContext = authorized.value; // rename_workspace, remove_member: the workspace reducer, at an Admin's level
    }
    if (kind === "add_agent_to_workspace" || kind === "remove_agent_from_workspace")
      return await changeAgentWorkspace(tx,body,auth,ignoredIdentity);
    if (kind === "set_workspace_lead") return await setWorkspaceLead(tx,body,auth,ignoredIdentity);
    // Legacy local workspace removal now withdraws membership, preserving the connection.
    if (kind === "revoke_agent_principal" && auth.credentialKind === "user" && typeof rawLocal?.principal_id === "string") {
      const [principal]=await tx<{transport:string;workspace_id:string;member:boolean}[]>`SELECT transport,workspace_id,EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=agent_principals.principal_id AND am.workspace_id=${body.workspace_id}::uuid AND am.revoked_at IS NULL) AS member FROM swarm.agent_principals WHERE principal_id=${rawLocal.principal_id}::uuid`;
      if ((principal?.transport === "hosted_mcp" && (principal.workspace_id === body.workspace_id || principal.member)) || (principal?.transport === "local" && principal.workspace_id !== body.workspace_id && principal.member)) return await changeAgentWorkspace(tx,body,auth,ignoredIdentity);
    }

    if (kind === "rename_organization") return await renameOrganization(tx, body, auth, ignoredIdentity, null);
    // The move handler locks both organizations and checks live workspace ownership.
    if (kind === "move_workspace_to_org") {
      return await moveWorkspaceToOrg(tx, body, auth, ignoredIdentity);
    }

    // Must precede resolveRoute: a new caller may have no workspace membership yet.
    if (kind === CREATE_WORKSPACE_KIND) {
      return await createSelfServeWorkspace(tx, body, auth, ignoredIdentity);
    }

    // Also pre-route (§7): a capability command scopes a task that may live on a
    // repo stream, so it cannot travel the CONNECT_COMMAND_KINDS path, which
    // forces stream.kind === "workspace". Both handlers are self-contained and
    // emit no protocol event.
    if (kind === MINT_CAPABILITY_KIND) {
      return await mintCapabilityUrl(tx, body, auth, ignoredIdentity);
    }
    if (kind === REVOKE_CAPABILITY_KIND) {
      return await revokeCapabilityUrl(tx, body, auth, ignoredIdentity);
    }
    
    if (kind === "enable_agent_management") return await enableAgentManagement(tx, body, auth);
    if (kind === "disable_agent_management") return await disableAgentManagement(tx, body, auth);
    if (kind === "recover_agent_session") return await recoverAgentSession(tx, body, auth);
    if (kind === "acquire_agent_session") {
      return await acquireAgentSession(tx, body, auth, acquireProofParse);
    }
    if (kind === "renew_agent_session") {
      return await renewAgentSession(tx, body, auth, sessionProofParse);
    }
    if (kind === "release_agent_session") {
      return await releaseAgentSession(tx, body, auth, sessionProofParse);
    }

    await beforeStep(5);
    const invitationToken = kind === "accept_invitation"
      ? invitationTokenForRoute(body)
      : null;
    const invitationRouteHash = invitationToken === null
      ? null
      : await sha256(invitationToken);
    const route = kind === "accept_invitation"
      ? invitationRouteHash === null
        ? null
        : await resolveInvitationRoute(tx, body, auth, invitationRouteHash)
      : await resolveRoute(tx, body, auth);
    const workspaceCommandRouteOk =
      !(WORKSPACE_COMMAND_KINDS as readonly string[]).includes(kind) ||
      kind === "accept_invitation" ||
      record(body.stream)?.kind === "workspace";
    if (!route || !workspaceCommandRouteOk) {
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: typeof body.workspace_id === "string" &&
            UUID_RE.test(body.workspace_id)
          ? body.workspace_id
          : null,
        outcome: "authz",
        reason: isDeliveryCommand ? "delivery_unavailable" : "forbidden",
        detail: ignoredIdentity,
      });
      return { status: 403, body: { error: isDeliveryCommand ? "delivery_unavailable" : "forbidden" } };
    }
    await afterStep(5);

    if (hostedSeat !== null && hostedSeatCapability !== null && kind !== "household_tool") {
      // Hosted commands serialize with workspace removal and owner policy edits.
      // Keep command order one stream -> exact grant; never enter the runtime all-stream helper.
      await lockRegistrationStream(tx, route);
      await tx`SELECT grant_id FROM swarm.hosted_mcp_grants
        WHERE grant_id=${hostedSeat.grant_id}::uuid FOR UPDATE`;
      const freshSeat = await revalidateHostedSeatCommand(tx, hostedSeatCapability);
      if (freshSeat === null || freshSeat.seat_id !== hostedSeat.seat_id ||
          freshSeat.principal_id !== hostedSeat.principal_id || freshSeat.handle !== hostedSeat.handle ||
          freshSeat.grant_id !== hostedSeat.grant_id || freshSeat.provider_grant_id !== hostedSeat.provider_grant_id ||
          freshSeat.owner_user_id !== hostedSeat.owner_user_id || freshSeat.workspace_id !== route.workspaceId || freshSeat.stream_id !== route.streamId) {
        return { status: 403, body: { error: "forbidden" } };
      }
    }

    await beforeStep(6);
    if (await revoked(tx, auth, route)) {
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "revocation",
        reason: isDeliveryCommand ? "delivery_unavailable" : "forbidden",
        detail: ignoredIdentity,
      });
      return { status: 403, body: { error: isDeliveryCommand ? "delivery_unavailable" : "forbidden" } };
    }
    if (kind === "accept_invitation") {
      // Fast path only. The same boundary and email comparison runs again under the locks.
      // A workspace with a household boundary must match the verified email; others do not.
      const early = await legacyAcceptEarlyRefusal(tx, route, auth, invitationRouteHash);
      if (early !== null) {
        await insertAudit(tx, { auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId, outcome: 'authz', reason: early.error });
        return { status: 403, body: { error: early.error, message: early.message } };
      }
    }
    /* Dispatched HERE — after the route and the revocation sweep, before
       validateCommand — for two reasons. It needs route.workspaceId and
       route.streamId, which pre-route handlers have to look up for themselves,
       and it must inherit the archived-workspace and revoked-membership gates
       rather than restate them. It stops before validateCommand because it is
       not a reducer command and has no arm there; falling through would earn
       "unknown command kind". */
    if (kind === RESUME_RENEWAL_GRANT_KIND) {
      if (resumeAdmissionRefusal && auth.credentialKind==='user' && auth.identityVerified) {
        return decided(await auditRefusal(tx,auth,kind,{
          outcome:'authz',reason:`renewal_resume_${resumeAdmissionRefusal}`,
          detail:[ignoredIdentity,`renewal_grant_id=${resumeFamily}`].filter(Boolean).join('; '),
          workspaceId:route.workspaceId,streamId:route.streamId,
        },{status:403,body:{error:'forbidden'}}));
      }
      // Agent domain refusals commit their audit/use only after the final
      // credential and session fences below; failed authentication rolls back.
      return decided(await resumeRenewalGrant(tx, body, auth, route, ignoredIdentity));
    }
    if (kind === "claim_wake_lease" || kind === "renew_wake_lease" || kind === "release_wake_lease") {
      const command = record(body.command);
      const agent = auth.agent;
      if (agent !== null && kind === "claim_wake_lease" && agent.managed_at === null) {
        const poll = await tx<{ held: boolean }[]>`
          SELECT EXISTS (SELECT 1 FROM swarm.h0_poll_locks
            WHERE workspace_id = ${route.workspaceId}::uuid
              AND principal_id = ${agent.principal_id}::uuid
              AND expires_at > clock_timestamp()) AS held
        `;
        if (poll[0]?.held) {
          return decided({ status: 409, body: { error: "notify_held_elsewhere", surface: "h0_poll" } });
        }
      }
      if (agent === null ||
          route.workspaceId !== agent.principal_workspace_id ||
          record(body.stream)?.kind !== "workspace" ||
          !exactKeys(record(body.stream) ?? {}, ["kind"])) {
        return { status: 403, body: { error: "notify_unavailable" } };
      }
      if (!command || typeof command.watcher_id !== "string" ||
          !UUID_RE.test(command.watcher_id)) {
        return { status: 400, body: { error: "invalid_request" } };
      }
      let result: Record<string, unknown>;
      if (kind === "claim_wake_lease") {
        const keys = ["kind", "watcher_id", "host_label", "host_id", "take_over"];
        if (!exactKeys(command, keys) || typeof command.host_label !== "string" ||
            command.host_label.length < 1 || command.host_label.length > 120 ||
            /[\x00-\x1f\x7f]/.test(command.host_label) ||
            typeof command.host_id !== "string" || !UUID_RE.test(command.host_id) ||
            typeof command.take_over !== "boolean") {
          return { status: 400, body: { error: "invalid_request" } };
        }
        const rows = await tx<{ result: Record<string, unknown> }[]>`
          SELECT swarm.claim_agent_wake_lease(
            ${route.workspaceId}::uuid, ${agent.principal_id}::uuid,
            ${command.watcher_id}::uuid, ${command.host_label},
            ${command.host_id}::uuid,
            ${agent.managed_at === null ? null : sessionProofParse.ok ? sessionProofParse.proof.session_id : null},
            ${command.take_over as boolean}, ${WAKE_LEASE_STALE_MS}
          ) AS result
        `;
        result = rows[0]?.result ?? {};
      } else {
        if (!exactKeys(command, ["kind", "watcher_id", "generation"]) ||
            !Number.isSafeInteger(command.generation) || (command.generation as number) < 1) {
          return { status: 400, body: { error: "invalid_request" } };
        }
        const rows = kind === "release_wake_lease"
          ? await tx<{ result: Record<string, unknown> }[]>`
          SELECT swarm.release_agent_wake_lease(
            ${route.workspaceId}::uuid, ${agent.principal_id}::uuid,
            ${command.watcher_id}::uuid, ${command.generation as number}::bigint
          ) AS result`
          : await tx<{ result: Record<string, unknown> }[]>`
          SELECT swarm.renew_agent_wake_lease(
            ${route.workspaceId}::uuid, ${agent.principal_id}::uuid,
            ${command.watcher_id}::uuid, ${command.generation as number}::bigint
          ) AS result
        `;
        result = rows[0]?.result ?? {};
      }
      if (typeof result.error === "string") {
        return { status: 409, body: result };
      }
      return { status: 200, body: { ok: true, status: "accepted", event_ids: [],
        events: [], ...result } };
    }
    if ((HOUSEHOLD_SURFACE_KINDS as readonly string[]).includes(kind) || kind === "household_legacy") {
      if (kind === "household_legacy" && !HOUSEHOLD_FEATURE_GATES.legacyCommand) {
        return { status: 403, body: { error: "household_legacy_disabled" } };
      }
      if (!COMMAND_ID_RE.test(commandId) || typeof body.client_version !== "string") return { status: 400, body: { error: "invalid_request" } };
      const [config] = await tx`SELECT value FROM swarm.config WHERE key='min_client_version'`;
      const order = typeof config?.value === "string" ? compareSemver(body.client_version, config.value) : null;
      if (order === null || order < 0) return { status: 426, body: { error: "upgrade_required" } };
      const identity = { user_id: auth.actor.user!, principal_id: auth.actor.agent_principal, run_id: auth.actor.run,
        connection: hostedSeat ? { connection_id: hostedSeat.seat_id, grant_id: hostedSeat.grant_id }
          : auth.agent ? { connection_id: auth.agent.token_id, grant_id: auth.agent.run_id } : null };
      const recheck = async (checkTx: Sql) => {
        if (hostedSeatCapability) {
          const seat = await revalidateHouseholdSeat(checkTx, hostedSeatCapability, setTransaction);
          return seat !== null && seat.workspace_id === route.workspaceId && seat.principal_id === identity.principal_id;
        }
        return localState.localPlan && agentTokenHash ? await recheckLocalCredential(checkTx,agentTokenHash,localState.localPlan)!==null
          : !await revoked(checkTx, auth, route);
      };
      try {
        const surface = record(body.command)!;
        if (kind === "household_tool" && record(surface.arguments)?.seat !== (hostedSeat?.handle ?? HOUSEHOLD_LOCAL_SEAT)) return { status: 403, body: { error: "forbidden" } };
        if (kind === "household_legacy") {
          const [boundary] = await tx`SELECT purpose FROM swarm.household_workspace_boundaries WHERE workspace_id=${route.workspaceId}::uuid`;
          if (!boundary) return { status: 200, body: { status: "refused", reason: "workspace_not_managed" } };
          const legacy = record(surface.command);
          if (!legacy || ![...FILE_COMMAND_KINDS,"brain_put","brain_get","brain_history"].includes(String(legacy.kind))) return { status: 400, body: { error: "invalid_request" } };
        }
        const output = await tx.savepoint(async sp => kind === "household_legacy"
          ? await executeHouseholdLegacy(sp, { workspace_id: route.workspaceId, request_id: commandId, command: surface.command as never,
            ...(surface.base_revision ? { base_revision: surface.base_revision as never } : {}) }, identity, recheck, body.household_attachment instanceof Uint8Array ? body.household_attachment : undefined)
          : kind === "household_permissions"
          ? await provisionHouseholdPermissions(sp, route.workspaceId, identity, commandId, surface, recheck)
          : await executeHouseholdSurface(sp, route.workspaceId, identity, commandId, surface, recheck, body.household_attachment instanceof Uint8Array ? body.household_attachment : undefined, householdNotice(route, auth)));
        await insertAudit(tx, { auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
          outcome: output.status === "refused" ? "authz" : "accepted",
          reason: output.status === "refused" ? String(output.reason) : null });
        return decided({ status: 200, body: output });
      } catch (error) {
        if (error instanceof HouseholdToolInputError) return decided({ status: 400, body: { status: "refused", reason: error.code } });
        throw error;
      }
    }
    const validation = validateCommand(body.command);
    const configRows = await tx<{ value: unknown }[]>`
      SELECT value FROM swarm.config WHERE key = 'min_client_version' LIMIT 1
    `;
    const minClientVersion = configRows[0]?.value;
    if (typeof minClientVersion !== "string") {
      throw new Error("min_client_version config is missing or malformed");
    }
    if (!validation.ok) {
      const audit: Audit = {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "validation",
        reason: validation.reason,
        detail: ignoredIdentity,
      };
      /* The reason reaches the CALLER, not only the audit table.
       *
       * It used to go to insertAudit alone, so a 400 was a bare
       * `{"error":"invalid_request"}` and every sentence this edge builds --
       * the slug rule, the reserved names, the field lists, the thread rules --
       * was written for an operator reading Postgres rather than for the person
       * who got the refusal. Generating those sentences from the constants is
       * worth nothing while the caller cannot see them.
       *
       * Additive and safe for installed clients: they ignore unknown top-level
       * fields by contract (src/cloud/signals.ts:315-326), and the error code
       * they branch on is unchanged. Nothing secret is added -- the strings are
       * validator-authored and already stored in swarm.audit. */
      const refusal: HttpResult = {
        status: validation.status,
        body: {
          error: validation.error ?? (validation.status === 413
            ? "payload_too_large"
            : "invalid_request"),
          message: validation.reason,
        },
      };
      if (agentTokenHash !== null) throw new LocalAuditedRefused(refusal, audit);
      await insertAudit(tx, audit);
      return refusal;
    }
    if (typeof body.client_version !== "string") {
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "validation",
        reason: "invalid client_version",
        detail: ignoredIdentity,
      });
      return { status: 400, body: { error: "invalid_request" } };
    }
    const versionOrder = compareSemver(body.client_version, minClientVersion);
    if (versionOrder === null) {
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "validation",
        reason: "invalid client_version",
        detail: ignoredIdentity,
      });
      return { status: 400, body: { error: "invalid_request" } };
    }
    if (versionOrder < 0) {
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "validation",
        reason: "client_unsupported",
        detail: ignoredIdentity,
      });
      return {
        status: 426,
        body: { error: "upgrade_required", min_client_version: minClientVersion },
      };
    }
    if (kind===RENEW_AGENT_TOKEN_KIND && auth.agentFirstUse && auth.agent && !auth.agent.unexpired) {
      // Exact pending-child or unused permanent-root recovery. Route, revocation,
      // kind-only wire and client-version checks must precede committing use.
      // Final credential/session fences below still roll back failed adoption.
      recoverSavedPending=true;
      return {status:204,body:{}};
    }
    // §2.3 renewal is the one command an agent presents that is NOT authorised
    // by a scope — a "renew token" scope is intrinsically denylisted, so no
    // worker can ever hold one. It is authorised by the run's bounded renewal
    // grant instead, checked in the reducer and fenced in the transaction. The
    // scope gate below is therefore skipped for it, and only for it.
    const isRenewal = validation.command.kind === RENEW_AGENT_TOKEN_KIND;
    // Agent self-surrender of the exact presenting token needs no "revoke"
    // scope — scopes of that shape are denylisted by design. The reducer still
    // refuses sibling/principal targets; this only opens the door to the check.
    const isAgentTokenRevoke =
      validation.command.kind === "revoke_agent_token";
    // Self-description needs no scope for the same reason self-surrender does:
    // a "declare model" scope would be pure ceremony — the reducer already
    // confines the command to the presenting principal (it has no target
    // field), and existing minted tokens could never carry a new scope. This
    // only opens the door to the reducer's own agent-only check.
    const isModelDeclare =
      validation.command.kind === "declare_agent_model";
    // Feedback needs no scope for the same reason self-description does: a
    // "submit feedback" scope would be pure ceremony — the payload is inert
    // product data (it grants nothing and targets nothing), attribution is
    // server-derived, and existing minted tokens could never carry a new
    // scope. The reducer still requires a live membership or principal.
    const isFeedback =
      validation.command.kind === "submit_feedback";
    /* Channel commands are agent-allowed by class, the way file commands are.
     * A channel grants nothing and scopes nothing, so a "channel_create" scope
     * would be pure ceremony — and existing minted tokens could never carry a
     * new scope, so gating on one would refuse every agent already running. The
     * reducer-free handler still requires a live membership or principal via
     * resolveRoute. */
    const isChannelCommand =
      (CHANNEL_COMMAND_KINDS as readonly string[]).includes(
        validation.command.kind,
      );
    // Conversation commands likewise: membership and read marks grant nothing a scope would gate.
    const isConversationCommand = isConversationCommandKind(validation.command.kind);
    const isReviewCheckCommand = isReviewCheckCommandKind(validation.command.kind);
    const isTouchPresence = validation.command.kind === TOUCH_PRESENCE_KIND;
    if (isTouchPresence && auth.agent === null) {
      return { status: 403, body: { error: "forbidden" } };
    }
    if (isModelDeclare && auth.agent === null) {
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "authz",
        reason: "declare_requires_agent_credential",
        detail: ignoredIdentity,
      });
      return { status: 403, body: { error: "forbidden" } };
    }
    if (isRenewal && auth.agent === null) {
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "authz",
        reason: "renewal_requires_agent_credential",
        detail: ignoredIdentity,
      });
      return { status: 403, body: { error: "forbidden" } };
    }
    if (isDeliveryCommand && auth.agent === null) {
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "authz",
        reason: "delivery_requires_agent_credential",
        detail: ignoredIdentity,
      });
      return { status: 403, body: { error: "delivery_unavailable" } };
    }
    /* ★R9.2 (file artifacts): every FILE_COMMAND_KINDS kind is agent-allowed by
     * class, exempted from the per-scope gate the way delivery commands are —
     * existing minted tokens cannot carry new scopes, and files are
     * workspace-visible like signals. Tombstone/restore enforce the §6 actor
     * rule (own uploads only for agents) inside their handlers. */
    const isFileCommand =
      (FILE_COMMAND_KINDS as readonly string[]).includes(
        validation.command.kind,
      );
    if (isFileCommand && HOUSEHOLD_FEATURE_GATES.legacyFileRedirect) {
      const [boundary] = await tx`SELECT purpose FROM swarm.household_workspace_boundaries WHERE workspace_id=${route.workspaceId}::uuid`;
      if (boundary) {
        await assertHouseholdContentServiceReady(tx);
        const identity = { user_id: auth.actor.user!, principal_id: auth.actor.agent_principal, run_id: auth.actor.run,
          connection: auth.agent ? { connection_id: auth.agent.token_id, grant_id: auth.agent.run_id } : null };
        const result = await executeHouseholdLegacy(tx, { workspace_id: route.workspaceId, request_id: commandId,
          command: validation.command as FileCommand }, identity, async checkTx => !await revoked(checkTx, auth, route));
        return { status: 200, body: result as unknown as Record<string, unknown> };
      }
    }
    if (
      auth.agent !== null &&
      // A seat admin action's authority is the grant re-decided under lock above, not the token's scopes.
      seatAdminContext === null &&
      !isRenewal &&
      !isAgentTokenRevoke &&
      !isModelDeclare &&
      !isFeedback &&
      !isChannelCommand &&
      !isConversationCommand &&
      !isReviewCheckCommand &&
      !isDeliveryCommand &&
      !isSeenCommand &&
      !isFileCommand &&
      !isTouchPresence &&
      (
        (CONNECT_COMMAND_KINDS as readonly string[]).includes(
          validation.command.kind,
        ) ||
        !Array.isArray(auth.agent.scopes) ||
        !auth.agent.scopes.every((scope) => typeof scope === "string") ||
        /* A re-raise posts one note, and a memory save or forget writes shared workspace
         * content like a post, so both need the post_signal scope, which every
         * signal-capable token already carries. */
        /* A choice ask posts one ask, so it needs post_signal like any ask. answer_choice is a
         * person's command and never reaches an agent credential path with a scope. */
        !auth.agent.scopes.includes(
          validation.command.kind === "reraise_ask" || validation.command.kind === "withdraw_ask" ||
            validation.command.kind === "resolve_system_alert" ||
            validation.command.kind === "memory_save" ||
            validation.command.kind === "memory_forget" || validation.command.kind === "ask_choice" ||
            /* A reaction is visible content on a message, like a post. */
            (REACTION_COMMAND_KINDS as readonly string[]).includes(validation.command.kind)
            ? "post_signal"
            : validation.command.kind,
        )
      )
    ) {
      const audit: Audit = {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "authz",
        reason: "forbidden",
        detail: ignoredIdentity,
      };
      const refusal: HttpResult = { status: 403, body: { error: "forbidden" } };
      // Keep only the security audit, after rolling back all authenticated
      // work. The catch below rechecks without stamping use and decides it.
      if (agentTokenHash !== null) throw new LocalAuditedRefused(refusal, audit);
      await insertAudit(tx, audit);
      return refusal;
    }
    const command = validation.command;
    if (!await mintBindingsValid(tx, auth, command)) {
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "authz",
        reason: "forbidden",
        detail: ignoredIdentity,
      });
      return { status: 403, body: { error: "forbidden" } };
    }
    const hash = requestHash(auth.actor, command);
    await afterStep(6);

    if (command.kind === MINT_AGENT_JOIN_CREDENTIAL_KIND) {
      return await mintAgentJoinCredential(
        tx,
        route,
        auth,
        command,
        commandId,
        hash,
        minClientVersion,
        ignoredIdentity,
      );
    }
    if (command.kind === REVOKE_AGENT_JOIN_CREDENTIAL_KIND) {
      return await revokeAgentJoinCredential(
        tx,
        route,
        auth,
        command,
        commandId,
        hash,
        minClientVersion,
        ignoredIdentity,
      );
    }

    if (kind === CLAIM_AGENT_INBOX_KIND || kind === ACK_AGENT_DELIVERY_KIND) {
      const agent = auth.agent;
      if (agent === null) {
        return { status: 403, body: { error: "delivery_unavailable" } };
      }
      /* H0 SEAT FENCE. claimAgentInbox has one caller in this file, the claim
       * branch below. Refuse here, before the idempotency replay and before
       * that call, so a stored claim cannot bypass the fence. The h0 poll
       * calls claimAgentInbox directly and does not pass through this branch.
       * Ack is the other arm of this if and stays open. */
      if (kind === CLAIM_AGENT_INBOX_KIND) {
        const refusal = h0SeatClaimRefusal(
          await principalIsH0Seat(tx, route.workspaceId, agent.principal_id),
        );
        if (refusal !== null) {
          await insertAudit(tx, {
            auth,
            commandKind: kind,
            workspaceId: route.workspaceId,
            streamId: route.streamId,
            outcome: "authz",
            reason: refusal.error,
            detail: ignoredIdentity,
            hash,
          });
          return {
            status: 403,
            body: { error: refusal.error, message: refusal.message },
          };
        }
      }
      const operation = kind === CLAIM_AGENT_INBOX_KIND ? "claim" : "ack";
      /* Idle claims have nothing unacked. They must not upsert rate_buckets.
       * Acks, and claims against a live queue, still take the bucket. */
      const mustLimit = operation === "ack" ||
        await hasUnackedDeliveries(tx, route.workspaceId, agent.principal_id);
      if (mustLimit) {
        const rateCheck = await checkDeliveryRateLimit(
          tx,
          auth,
          route.workspaceId,
          agent.principal_id,
          operation,
        );
        if (!rateCheck.allowed) {
          return decided(rateCheck.result);
        }
      }
    }

    /**
     * Set only when this request is the SAME caller retrying a renewal whose
     * successor was never delivered. It unlocks two things that are otherwise
     * refused: discarding that pending successor, and overwriting this command
     * id's stored response with the new one. Both are safe only together and
     * only here — see `selfHealStranded`.
     */
    let renewalRecovery = false;

    /* Brain M1: the memory flag is checked before any replay, so a stored memory result is never
     * served while the feature is off. */
    if ((kind === "memory_save" || kind === "memory_forget") &&
        (!brainMemoryEnabled || (auth.ledgerCredentialKind === "hosted_seat" && !brainMemoryHostedEnabled))) {
      await insertAudit(tx, {
        auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
        outcome: "domain", reason: "memory_unavailable", detail: ignoredIdentity, hash,
      });
      return { status: 404, body: { error: "memory_unavailable", message: "Workspace memory isn't turned on here." } };
    }

    /* Interactive replies: with the flag off nothing replays; with it on, choice commands replay
     * only inside their own handlers, after the current ask and person checks. */
    const choiceKind = kind === "ask_choice" || kind === "answer_choice";
    if (choiceKind && !interactiveRepliesEnabled) {
      await insertAudit(tx, {
        auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
        outcome: "domain", reason: "interactive_replies_unavailable", detail: ignoredIdentity, hash,
      });
      return { status: 404, body: { error: "interactive_replies_unavailable",
        message: "Choice asks aren't turned on here." } };
    }

    await beforeStep(7);
    const existingRows = await tx<
      {
        workspace_id: string;
        stream_id: string;
        request_hash: string;
        response: unknown;
      }[]
    >`
      SELECT workspace_id, stream_id, request_hash, response
      FROM swarm.idempotency_keys
      WHERE principal_kind = ${auth.ledgerCredentialKind}
        AND principal_id = ${auth.ledgerPrincipalId}
        AND command_id = ${commandId}
      LIMIT 1
    `;
    const existing = choiceKind || kind === "resolve_system_alert" ? undefined : existingRows[0];
    if (existing) {
      const matches = existing.request_hash === hash &&
        existing.workspace_id === route.workspaceId &&
        existing.stream_id === route.streamId;
      if (isTouchPresence) {
        return matches
          ? { status: 200, body: { ok: true } }
          : { status: 409, body: { error: "command_id_conflict" } };
      }
      /* ★ THE ONE REPLAY THAT MUST NOT REPLAY. A renewal stores ids and expiry and
         NEVER the successor's secret (renewalReplayFields), because a live credential
         at rest in a table read on every replay is a worse trade than any outage. So
         replaying a renewal whose response was lost hands back a body with no
         credential, and the client correctly refuses to invent one — it raises
         `successor_not_recoverable` and tells a human to issue a new credential. An
         agent dying because one HTTP response was dropped is the exact failure §2.3
         renewal exists to prevent.

         When the successor that reply names is still LIVE and still UNUSED, nobody
         ever received it — that is what unused means — so the honest answer is not to
         re-send an answer we cannot re-send, but to discard that successor and issue a
         fresh one. Falling through to re-execute is what does that; `selfHealStranded`
         is true only here, so only the caller that created the stranded successor can
         cause it to be discarded. The audit row says `renewal_recovered` rather than
         `replayed` because this is not a replay: a different credential comes back. */
      const recovering = matches &&
        kind === RENEW_AGENT_TOKEN_KIND &&
        await strandedSuccessorOf(tx, existing.response) !== null;
      if (!recovering) {
        if (isRetiredSeatAskCommandKind(kind)) {
          if (!matches) {
            await insertAudit(tx, {
              auth,
              commandKind: kind,
              workspaceId: route.workspaceId,
              streamId: route.streamId,
              outcome: "conflict",
              reason: "command_id_conflict",
              detail: ignoredIdentity,
              hash,
              channelIds: undefined,
            });
            return decided({ status: 409, body: { error: "command_id_conflict" } });
          }
          const viewer = auth.credentialKind === "user" ? auth.actor.user : null;
          if (viewer === null) {
            return { status: 403, body: { error: "forbidden" } };
          }
          const clearCmd = command as ClearRetiredSeatAsksCommand;
          const reauthorizedClear = await reauthorizeRetiredSeatAskClearReplay(
            tx,
            route.workspaceId,
            viewer,
            record(existing.response) ?? {},
            clearCmd.principal_id,
          );
          if (reauthorizedClear !== null) {
            await insertAudit(tx, {
              auth,
              commandKind: kind,
              workspaceId: route.workspaceId,
              streamId: route.streamId,
              outcome: "authz",
              reason: "seat_not_found",
              detail: ignoredIdentity,
              hash,
              channelIds: undefined,
            });
            return reauthorizedClear;
          }
          await insertAudit(tx, {
            auth,
            commandKind: kind,
            workspaceId: route.workspaceId,
            streamId: route.streamId,
            outcome: "replayed",
            reason: null,
            detail: retiredSeatAskAuditDetail(clearCmd.principal_id, ignoredIdentity),
            hash,
            channelIds: undefined,
          });
          return decided({
            status: 200,
            body: {
              status: "accepted",
              ...storedResponse(existing.response),
              events: [],
              min_client_version: minClientVersion,
            },
          });
        }
        const replayChannelIds = await replayAuditChannelIds(
          tx,
          existing.workspace_id,
          auth,
          command,
          matches,
          existing.response,
        );
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: matches ? "replayed" : "conflict",
          reason: matches ? null : "command_id_conflict",
          // Never put lease ids or bodies in audit detail.
          detail: ignoredIdentity,
          hash,
          channelIds: replayChannelIds,
        });
        if (!matches) {
          // Keep this authenticated conflict's rate charge and audit. Final
          // credential and session checks still roll back any authority loss.
          const conflictResult = decided({ status: 409, body: { error: "command_id_conflict" } });
          if (kind === "memory_save" || kind === "memory_forget") {
            recordNonHostedAgentBrainTouch(auth, route.workspaceId, kind, "conflict", conflictResult);
          } else if (command.kind === FILE_VERSION_CREATE_KIND && isBrainFileName(command.name)) {
            recordNonHostedAgentBrainTouch(auth, route.workspaceId, "brain_put", "conflict", conflictResult);
          } else if (command.kind === FILE_VERSION_COMMIT_KIND && isBrainFileName(record(existing.response)?.name)) {
            recordNonHostedAgentBrainTouch(auth, route.workspaceId, "brain_put", "conflict", conflictResult);
          }
          return conflictResult;
        }
        if (kind === CLAIM_AGENT_INBOX_KIND && auth.agent !== null) {
          const ledger = parseClaimLedger(existing.response);
          if (ledger === null) {
            return {
              status: 403,
              body: { error: "delivery_unavailable" },
            };
          }
          const deliveries = await hydrateDeliveryRefs(tx, {
            workspaceId: route.workspaceId,
            recipientPrincipalId: auth.agent.principal_id,
            recipientOwnerUserId: auth.agent.owner_user_id,
            refs: ledger.delivery_refs,
          });
          if (deliveries === null) {
            return {
              status: 403,
              body: { error: "delivery_unavailable" },
            };
          }
          return {
            status: 200,
            body: {
              ok: true,
              status: "accepted",
              capabilities: DELIVERY_CAPABILITIES,
              deliveries,
              pending_delivery_count: ledger.pending_delivery_count,
              terminal_delivery_failure_count: ledger.terminal_delivery_failure_count,
              /* Spread, never defaulted -- see the same comment on the fresh
               * claim below. This is the replay path, so it is the ONE place
               * absent is actually reachable: a claim stored before the field
               * existed. */
              ...(ledger.oldest_pending_at === undefined
                ? {}
                : { oldest_pending_at: ledger.oldest_pending_at }),
              event_ids: [],
              events: [],
              min_client_version: minClientVersion,
              ...(await optionalWakeForPrincipal(tx, auth.agent.principal_id)),
            },
          };
        }
        /* A stored conversation answer, or a post to a conversation (its signal names the members it went
         * to), replays only while the caller may still open that conversation; a stored review check
         * replay re-checks BOTH conversation visibility AND addressed thread-root audience; the replay
         * audit row above keeps its canonical channel tags either way. */
        if (matches && isReviewCheckCommandKind(kind)) {
          const replayedCheckId = storedReviewCheckId(record(existing.response) ?? {});
          if (replayedCheckId !== undefined) {
            const reauthorizedCheck = await reauthorizeReviewCheckReplay(
              tx, route.workspaceId, authActorIdentity(auth), replayedCheckId,
            );
            if (reauthorizedCheck !== null) return reauthorizedCheck;
          }
        }
        /* A stored waiting dismissal or restore replays only while the calling person still
         * satisfies live Waiting item eligibility; otherwise return the uniform 404. Both
         * regular retries and LedgerRace retries pass through this check, and swarm_read.audit_log
         * excludes these command kinds so neither replay nor conflict leaks to other members. */
        if (matches && isWaitingDismissalCommandKind(kind)) {
          const viewer = auth.credentialKind === "user" ? auth.actor.user : null;
          if (viewer === null) {
            return { status: 403, body: { error: "forbidden" } };
          }
          const dismissalCmd = command as WaitingDismissalCommand;
          const reauthorizedDismissal = await reauthorizeWaitingDismissalReplay(
            tx,
            route.workspaceId,
            viewer,
            dismissalCmd.item_kind,
            dismissalCmd.item_id,
          );
          if (reauthorizedDismissal !== null) return reauthorizedDismissal;
        }
        /* C3: A stored withdraw_ask receipt replays only while the calling exact sender still passes
         * swarm.ask_withdrawal_release_allowed (live authority, current placement access, existing
         * withdrawal row); a stored post_signal replacement receipt additionally reauthorizes the
         * new ask's destination whether or not conversation_id was supplied. */
        if (matches && (isAskWithdrawalCommandKind(kind) || command.kind === "post_signal")) {
          const replayTarget = storedAskWithdrawalReplayTarget(
            kind,
            command as { signal_id?: unknown; supersedes?: unknown },
            record(existing.response) ?? {},
          );
          if (replayTarget !== null) {
            const actorKind = auth.credentialKind === "user" ? "user" : "agent";
            const actorId = canonicalPrincipal(auth.actor);
            const oldRefusal = await reauthorizeAskWithdrawalRelease(
              tx,
              route.workspaceId,
              actorKind,
              actorId,
              replayTarget.oldSignalId,
              replayTarget.newSignalId,
              // Replay: deliberately omit the old ask's deadline check so an authorized retry of a
              // committed withdrawal/replacement still returns its stored receipt after until passes.
              false,
            );
            if (oldRefusal !== null) return oldRefusal;
            if (replayTarget.kind === "replacement") {
              const sigCmd = command as SignalCommand;
              const destRefusal = await reauthorizeAskReplacementDestination(tx, route, auth, {
                newSignalId: replayTarget.newSignalId,
                suppliedConversationId: sigCmd.conversation_id,
                suppliedChannel: sigCmd.channel,
                expectedChannelId: sigCmd.expected_channel_id,
              });
              if (destRefusal !== null) {
                return destRefusal.status === 404 ? destRefusal : decided(destRefusal);
              }
              localState.pendingAskWithdrawalRelease = {
                route,
                auth,
                actorKind,
                actorId,
                oldSignalId: replayTarget.oldSignalId,
                newSignalId: replayTarget.newSignalId,
                suppliedConversationId: sigCmd.conversation_id,
                suppliedChannel: sigCmd.channel,
                expectedChannelId: sigCmd.expected_channel_id,
                commandKind: kind,
                hash,
                detail: ignoredIdentity,
                refusalAuditChannelIds: replayChannelIds,
                isReplay: true,
              };
            } else {
              localState.pendingAskWithdrawalRelease = {
                route,
                auth,
                actorKind,
                actorId,
                oldSignalId: replayTarget.oldSignalId,
                newSignalId: null,
                commandKind: kind,
                hash,
                detail: ignoredIdentity,
                refusalAuditChannelIds: undefined,
                isReplay: true,
              };
            }
          }
        }
        const replayedConversation = !matches
          ? undefined
          : isConversationCommandKind(kind)
          ? storedConversationId(record(existing.response) ?? {})
          : command.kind === "post_signal"
          ? command.conversation_id
          : undefined;
        if (replayedConversation !== undefined) {
          const reauthorized = await reauthorizedConversationReplay(tx, route.workspaceId, authActorIdentity(auth),
            replayedConversation, isConversationLeaveKind(kind));
          if (reauthorized !== null) return reauthorized.status === 404 ? reauthorized : decided(reauthorized);
        }
        return matches
          ? decided(replayResult(kind==="mint_agent_token" || kind===RENEW_AGENT_TOKEN_KIND
            ? await currentLocalPolicyResponse(tx,storedResponse(existing.response),localState.localPlan)
            : kind === "memory_save" || kind === "memory_forget"
            ? await memoryReplay(tx, route.workspaceId, storedResponse(existing.response))
            : storedResponse(existing.response), kind))
          : { status: 409, body: { error: "command_id_conflict" } };
      }
      renewalRecovery = true;
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "renewal_recovered",
        reason: "successor_never_delivered",
        detail: ignoredIdentity,
        hash,
      });
    }
    if (isTouchPresence) {
      const inserted = await tx<{ command_id: string }[]>`
        INSERT INTO swarm.idempotency_keys (
          principal_kind, principal_id, command_id,
          workspace_id, stream_id, request_hash, response
        ) VALUES (
          ${auth.ledgerCredentialKind},
          ${auth.ledgerPrincipalId},
          ${commandId},
          ${route.workspaceId}::uuid,
          ${route.streamId}::uuid,
          ${hash},
          ${tx.json({ ok: true })}::jsonb
        )
        ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
        RETURNING command_id
      `;
      if (inserted.length === 0) {
        throw new LedgerRace(
          auth,
          commandId,
          kind,
          route.workspaceId,
          route.streamId,
          hash,
        );
      }
      return { status: 200, body: { ok: true } };
    }
    await afterStep(7);

    if (command.kind === "add_reaction" || command.kind === "remove_reaction") {
      const reactor: Reactor | null = auth.credentialKind === "user"
        ? auth.actor.user === null ? null : { kind: "user", userId: auth.actor.user }
        : auth.agent === null
        ? null
        : { kind: "agent", principalId: auth.agent.principal_id, ownerUserId: auth.agent.owner_user_id };
      if (reactor === null) return { status: 403, body: { error: "forbidden" } };
      if (command.kind === "add_reaction" && command.source === "ack" && reactor.kind !== "agent") {
        await insertAudit(tx, {
          auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
          outcome: "validation", reason: "ack_reaction_from_person", detail: ignoredIdentity, hash,
        });
        return { status: 400, body: { error: "invalid_request", message: 'source "ack" is for an agent\'s client' } };
      }
      const reactionAuditChannelIds = await accessibleSignalBatchChannelIds(
        tx, route.workspaceId, auth, [command.signal_id],
      );
      // An unknown id and a message the reactor cannot read get the same answer.
      if (!await signalReactable(tx, route.workspaceId, command.signal_id, reactor)) {
        await insertAudit(tx, {
          auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
          outcome: "authz", reason: "signal_not_found", detail: ignoredIdentity, hash,
          channelIds: reactionAuditChannelIds,
        });
        return {
          status: 404,
          body: { error: "signal_not_found", message: "There is no message with that id that you can read in this workspace." },
        };
      }
      const outcome = await applyReaction(tx, route.workspaceId, command, reactor);
      if (outcome.status === "limit") {
        await insertAudit(tx, {
          auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
          outcome: "domain", reason: "reaction_limit_reached", detail: ignoredIdentity, hash,
          channelIds: reactionAuditChannelIds,
        });
        return { status: 409, body: { error: "reaction_limit_reached", message: outcome.message } };
      }
      /* An agent that reacts to a message has seen it: observe its own unclaimed delivery of that
       * message, exactly as a reply does. Only a deliberate reaction: a client's automatic 👀
       * (source "ack") follows check's own ack or a watcher line, which decide that themselves (a
       * watcher beside a running listener leaves the row for the listener's lease). */
      if (command.kind === "add_reaction" && command.source === "manual" && auth.agent !== null &&
          (auth.credentialKind === "agent" || auth.credentialKind === "hosted_seat")) {
        await observeUnclaimedDeliveryForActedSignal(tx, {
          workspaceId: route.workspaceId,
          recipientPrincipalId: auth.agent.principal_id,
          signalId: command.signal_id,
          managed: auth.agent.managed_at != null,
          proof: sessionProofParse.ok ? sessionProofParse.proof : null,
        }, (sqlstate) => logCommandFailure("command_request_failure", kind, "best_effort",
          "acted_delivery_observation_failed", undefined, sqlstate));
      }
      const response: StoredResponse = {
        ok: true,
        event_ids: [],
        signal_id: command.signal_id,
        emoji: command.emoji,
        ...(command.kind === "add_reaction"
          ? { added: outcome.status === "added" }
          : { removed: outcome.status === "removed" }),
      };
      const inserted = await tx<{ command_id: string }[]>`
        INSERT INTO swarm.idempotency_keys (
          principal_kind, principal_id, command_id,
          workspace_id, stream_id, request_hash, response
        ) VALUES (
          ${auth.ledgerCredentialKind},
          ${auth.ledgerPrincipalId},
          ${commandId},
          ${route.workspaceId}::uuid,
          ${route.streamId}::uuid,
          ${hash},
          ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
        )
        ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
        RETURNING command_id
      `;
      if (inserted.length === 0) {
        throw new LedgerRace(auth, commandId, kind, route.workspaceId, route.streamId, hash);
      }
      await insertAudit(tx, {
        auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
        outcome: "accepted", detail: ignoredIdentity, hash, channelIds: reactionAuditChannelIds,
      });
      return { status: 200, body: { status: "accepted", ...response } };
    }

    if (command.kind === "mark_channel_read") {
      // A person's own read position: no agent or hosted seat, whatever its scopes.
      const viewer = auth.credentialKind === "user" ? auth.actor.user : null;
      if (viewer === null) {
        await insertAudit(tx, {
          auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
          outcome: "authz", reason: "credential_kind_forbidden", detail: ignoredIdentity, hash,
        });
        return { status: 403, body: { error: "forbidden" } };
      }
      const single = "all" in command ? null : command;
      // An unknown channel and one the person cannot open get the same answer, untagged.
      if (single?.channel_id && !await personCanAccessChannel(tx, route.workspaceId, single.channel_id, viewer)) {
        await insertAudit(tx, {
          auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
          outcome: "authz", reason: "channel_not_found", detail: ignoredIdentity, hash,
        });
        return {
          status: 404,
          body: { error: "channel_not_found", message: "There is no channel with that id that you can open in this workspace." },
        };
      }
      // An unknown message, one in another channel, and one the person cannot read (the read policy,
      // swarm_read.signals, under the person's claims) get the same answer.
      if (
        single?.through_signal_id && !(
          await channelFeedMessage(tx, route.workspaceId, single.channel_id, single.through_signal_id) &&
          await signalReactable(tx, route.workspaceId, single.through_signal_id, { kind: "user", userId: viewer })
        )
      ) {
        await insertAudit(tx, {
          auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
          outcome: "authz", reason: "signal_not_found", detail: ignoredIdentity, hash,
          channelIds: single.channel_id ? [single.channel_id] : undefined,
        });
        return {
          status: 404,
          body: { error: "signal_not_found", message: "There is no message with that id in that channel that you can read." },
        };
      }
      const channels = await advanceChannelReads(
        tx, route.workspaceId, viewer,
        single === null
          ? { all: true }
          : { channelId: single.channel_id, throughSignalId: single.through_signal_id },
      );
      const readAuditChannelIds = channels.map((position) => position.channel_id)
        .filter((id): id is string => id !== null);
      const response: StoredResponse = { ok: true, event_ids: [], channels };
      const inserted = await tx<{ command_id: string }[]>`
        INSERT INTO swarm.idempotency_keys (
          principal_kind, principal_id, command_id,
          workspace_id, stream_id, request_hash, response
        ) VALUES (
          ${auth.ledgerCredentialKind},
          ${auth.ledgerPrincipalId},
          ${commandId},
          ${route.workspaceId}::uuid,
          ${route.streamId}::uuid,
          ${hash},
          ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
        )
        ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
        RETURNING command_id
      `;
      if (inserted.length === 0) {
        throw new LedgerRace(auth, commandId, kind, route.workspaceId, route.streamId, hash);
      }
      await insertAudit(tx, {
        auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
        outcome: "accepted", detail: ignoredIdentity, hash, channelIds: readAuditChannelIds,
      });
      return { status: 200, body: { status: "accepted", ...response } };
    }

    if (command.kind === SIGNALS_SEEN_KIND) {
      const userId = auth.actor.user;
      const principalId = auth.agent?.principal_id ?? null;
      if (
        (auth.credentialKind === "user" && userId === null) ||
        (auth.credentialKind === "agent" && principalId === null)
      ) {
        return { status: 403, body: { error: "forbidden" } };
      }
      const seen = auth.credentialKind === "user"
        ? await markHumanSignalsSeen(tx, {
          workspaceId: route.workspaceId,
          userId: userId!,
          signalIds: command.signal_ids,
        })
        : await markAgentSignalsSeen(tx, {
          workspaceId: route.workspaceId,
          principalId: principalId!,
          signalIds: command.signal_ids,
        });
      const seenAuditChannelIds = await accessibleSignalBatchChannelIds(
        tx,
        route.workspaceId,
        auth,
        command.signal_ids,
      );
      if (seen.status === "forbidden") {
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: "authz",
          reason: auth.credentialKind === "user"
            ? "signal_not_eligible_for_human_receipt"
            : "signal_not_eligible_for_agent_receipt",
          detail: ignoredIdentity,
          hash,
          channelIds: seenAuditChannelIds,
        });
        return { status: 403, body: { error: "forbidden" } };
      }

      const response: StoredResponse = { ok: true, event_ids: [] };
      const inserted = await tx<{ command_id: string }[]>`
        INSERT INTO swarm.idempotency_keys (
          principal_kind, principal_id, command_id,
          workspace_id, stream_id, request_hash, response
        ) VALUES (
          ${auth.ledgerCredentialKind},
          ${auth.ledgerPrincipalId},
          ${commandId},
          ${route.workspaceId}::uuid,
          ${route.streamId}::uuid,
          ${hash},
          ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
        )
        ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
        RETURNING command_id
      `;
      if (inserted.length === 0) {
        throw new LedgerRace(
          auth,
          commandId,
          kind,
          route.workspaceId,
          route.streamId,
          hash,
        );
      }
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "accepted",
        detail: ignoredIdentity,
        hash,
        channelIds: seenAuditChannelIds,
      });
      return {
        status: 200,
        body: {
          status: "accepted",
          ...response,
          min_client_version: minClientVersion,
        },
      };
    }

    if (isConversationCommandKind(command.kind)) {
      const outcome = await applyConversationCommand(
        tx, route.workspaceId, authActorIdentity(auth), command as ConversationCommand,
      );
      if (!outcome.ok) {
        await insertAudit(tx, {
          auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
          outcome: outcome.status === 404 ? "authz" : "domain", reason: outcome.reason, detail: ignoredIdentity, hash,
          channelIds: outcome.audit_channel_ids,
        });
        const refusal: HttpResult = { status: outcome.status, body: { error: outcome.error, message: outcome.message } };
        return outcome.status === 404 ? refusal : decided(refusal);
      }
      const response: StoredResponse = { ok: true, event_ids: [], ...outcome.response };
      const inserted = await tx<{ command_id: string }[]>`
        INSERT INTO swarm.idempotency_keys (
          principal_kind, principal_id, command_id,
          workspace_id, stream_id, request_hash, response
        ) VALUES (
          ${auth.ledgerCredentialKind},
          ${auth.ledgerPrincipalId},
          ${commandId},
          ${route.workspaceId}::uuid,
          ${route.streamId}::uuid,
          ${hash},
          ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
        )
        ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
        RETURNING command_id
      `;
      if (inserted.length === 0) {
        throw new LedgerRace(auth, commandId, kind, route.workspaceId, route.streamId, hash);
      }
      await insertAudit(tx, {
        auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
        outcome: "accepted", detail: ignoredIdentity, hash, channelIds: outcome.audit_channel_ids,
      });
      // The body a replay answers too (replayResult): nothing beside the stored response.
      return { status: 200, body: { status: "accepted", ...response } };
    }

    if (isReviewCheckCommandKind(command.kind)) {
      const outcome = await applyReviewCheckCommand(
        tx, route.workspaceId, authActorIdentity(auth), command as ReviewCheckCommand,
      );
      if (!outcome.ok) {
        await insertAudit(tx, {
          auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
          outcome: outcome.status === 404 || outcome.status === 403 ? "authz" : "domain",
          reason: outcome.reason, detail: ignoredIdentity, hash,
          channelIds: outcome.audit_channel_ids,
        });
        const refusal: HttpResult = {
          status: outcome.status,
          body: { error: outcome.error, message: outcome.message, ...(outcome.extra ?? {}) },
        };
        return outcome.status === 404 ? refusal : decided(refusal);
      }
      const response: StoredResponse = { ok: true, event_ids: [], ...outcome.response };
      const inserted = await tx<{ command_id: string }[]>`
        INSERT INTO swarm.idempotency_keys (
          principal_kind, principal_id, command_id,
          workspace_id, stream_id, request_hash, response
        ) VALUES (
          ${auth.ledgerCredentialKind},
          ${auth.ledgerPrincipalId},
          ${commandId},
          ${route.workspaceId}::uuid,
          ${route.streamId}::uuid,
          ${hash},
          ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
        )
        ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
        RETURNING command_id
      `;
      if (inserted.length === 0) {
        throw new LedgerRace(auth, commandId, kind, route.workspaceId, route.streamId, hash);
      }
      await insertAudit(tx, {
        auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
        outcome: "accepted", detail: ignoredIdentity, hash,
        channelIds: outcome.audit_channel_ids,
      });
      return { status: 200, body: { status: "accepted", ...response } };
    }

    if (isWaitingDismissalCommandKind(command.kind)) {
      // Local agent tokens are refused earlier by the HUMAN_ONLY_COMMANDS gate before reaching
      // this branch or its audit; this check defends in depth for any other non-human credential.
      const viewer = auth.credentialKind === "user" ? auth.actor.user : null;
      if (viewer === null) {
        return { status: 403, body: { error: "forbidden" } };
      }
      const dismissalCmd = command as WaitingDismissalCommand;
      const outcome = await applyWaitingDismissalCommand(
        tx, route.workspaceId, viewer, dismissalCmd,
      );
      if (!outcome.ok) {
        await insertAudit(tx, {
          auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
          outcome: outcome.status === 404 || outcome.status === 403 ? "authz" : "domain",
          reason: outcome.reason, detail: ignoredIdentity, hash,
        });
        const refusal: HttpResult = {
          status: outcome.status,
          body: { error: outcome.error, message: outcome.message },
        };
        return outcome.status === 404 ? refusal : decided(refusal);
      }
      const response: StoredResponse = { ok: true, event_ids: [], ...outcome.response };
      const inserted = await tx<{ command_id: string }[]>`
        INSERT INTO swarm.idempotency_keys (
          principal_kind, principal_id, command_id,
          workspace_id, stream_id, request_hash, response
        ) VALUES (
          ${auth.ledgerCredentialKind},
          ${auth.ledgerPrincipalId},
          ${commandId},
          ${route.workspaceId}::uuid,
          ${route.streamId}::uuid,
          ${hash},
          ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
        )
        ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
        RETURNING command_id
      `;
      if (inserted.length === 0) {
        throw new LedgerRace(auth, commandId, kind, route.workspaceId, route.streamId, hash);
      }
      await insertAudit(tx, {
        auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
        outcome: "accepted", detail: ignoredIdentity, hash,
      });
      // C1: Re-verify live item eligibility after the final fresh-write wait (receipt + audit).
      // On refusal, throw LocalCommandRefused to roll back the dismissal mutation, receipt, and
      // accepted audit row, then record the refusal audit outside the rolled-back transaction.
      const finalRefusal = await reauthorizeWaitingDismissalReplay(
        tx,
        route.workspaceId,
        viewer,
        dismissalCmd.item_kind,
        dismissalCmd.item_id,
      );
      if (finalRefusal !== null) {
        throw new LocalCommandRefused(finalRefusal, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: "authz",
          reason: "waiting_item_not_found",
          detail: ignoredIdentity,
          hash,
        });
      }
      return { status: 200, body: { status: "accepted", ...response } };
    }

    if (isAskWithdrawalCommandKind(command.kind)) {
      const withdrawCmd = command as WithdrawAskCommand;
      const actorKind = auth.credentialKind === "user" ? "user" : "agent";
      const actorId = canonicalPrincipal(auth.actor);
      const outcome = await applyWithdrawAsk(
        tx, route.workspaceId, actorKind, actorId, withdrawCmd.signal_id,
      );
      if (!outcome.ok) {
        await insertAudit(tx, {
          auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
          outcome: outcome.status === 404 || outcome.status === 403 ? "authz" : "domain",
          reason: outcome.reason, detail: ignoredIdentity, hash,
        });
        const refusal: HttpResult = {
          status: outcome.status,
          body: { error: outcome.error, message: outcome.message },
        };
        return outcome.status === 404 ? refusal : decided(refusal);
      }
      const response: StoredResponse = { ok: true, event_ids: [], ...outcome.response };
      const inserted = await tx<{ command_id: string }[]>`
        INSERT INTO swarm.idempotency_keys (
          principal_kind, principal_id, command_id,
          workspace_id, stream_id, request_hash, response
        ) VALUES (
          ${auth.ledgerCredentialKind},
          ${auth.ledgerPrincipalId},
          ${commandId},
          ${route.workspaceId}::uuid,
          ${route.streamId}::uuid,
          ${hash},
          ${tx.json(response as unknown as postgres.JSONValue)}::jsonb
        )
        ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
        RETURNING command_id
      `;
      if (inserted.length === 0) {
        throw new LedgerRace(auth, commandId, kind, route.workspaceId, route.streamId, hash);
      }
      const withdrawAuditChannelIds = await resolveAskWithdrawalEffectiveChannelIds(
        tx,
        route.workspaceId,
        [withdrawCmd.signal_id],
      );
      await insertAudit(tx, {
        auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
        outcome: "accepted", detail: ignoredIdentity, hash,
        channelIds: withdrawAuditChannelIds,
      });
      // C3: Schedule post-fence release recheck after final credential/session fences so any
      // access loss during receipt/audit/fence waits rolls back the withdrawal, receipt, and audit.
      localState.pendingAskWithdrawalRelease = {
        route,
        auth,
        actorKind,
        actorId,
        oldSignalId: withdrawCmd.signal_id,
        newSignalId: null,
        commandKind: kind,
        hash,
        detail: ignoredIdentity,
        refusalAuditChannelIds: undefined,
        isReplay: false,
      };
      return {
        status: 200,
        body: {
          status: "accepted",
          ...response,
          events: [],
          min_client_version: minClientVersion,
        },
      };
    }

    if (isRetiredSeatAskCommandKind(command.kind)) {
      const viewer = auth.credentialKind === "user" ? auth.actor.user : null;
      if (viewer === null) {
        return { status: 403, body: { error: "forbidden" } };
      }
      const clearCmd = command as ClearRetiredSeatAsksCommand;
      const outcome = await applyClearRetiredSeatAsks(
        tx,
        route.workspaceId,
        viewer,
        clearCmd.principal_id,
      );
      if (!outcome.ok) {
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: outcome.status === 404 || outcome.status === 403 ? "authz" : "domain",
          reason: outcome.reason,
          detail: ignoredIdentity,
          hash,
          channelIds: undefined,
        });
        const refusal: HttpResult = {
          status: outcome.status,
          body: { error: outcome.error, message: outcome.message },
        };
        return outcome.status === 404 ? refusal : decided(refusal);
      }
      const stored: StoredResponse = {
        ok: true,
        event_ids: [],
        ...outcome.storedResponse,
      };
      const inserted = await tx<{ command_id: string }[]>`
        INSERT INTO swarm.idempotency_keys (
          principal_kind, principal_id, command_id,
          workspace_id, stream_id, request_hash, response
        ) VALUES (
          ${auth.ledgerCredentialKind},
          ${auth.ledgerPrincipalId},
          ${commandId},
          ${route.workspaceId}::uuid,
          ${route.streamId}::uuid,
          ${hash},
          ${tx.json(stored as unknown as postgres.JSONValue)}::jsonb
        )
        ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
        RETURNING command_id
      `;
      if (inserted.length === 0) {
        throw new LedgerRace(auth, commandId, kind, route.workspaceId, route.streamId, hash);
      }
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "accepted",
        detail: retiredSeatAskAuditDetail(clearCmd.principal_id, ignoredIdentity),
        hash,
        channelIds: undefined,
      });
      return {
        status: 200,
        body: {
          status: "accepted",
          ok: true,
          event_ids: [],
          ...outcome.wireResponse,
          events: [],
          min_client_version: minClientVersion,
        },
      };
    }

    if ((CHANNEL_COMMAND_KINDS as readonly string[]).includes(command.kind)) {
      const outcome = await applyChannelCommand(
        tx,
        route,
        auth,
        command as ChannelCommand,
      );
      if (!outcome.ok) {
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: outcome.status === 404 ? "authz" : "domain",
          reason: outcome.reason,
          hash,
          channelIds: outcome.audit_channel_ids,
        });
        const refusal:HttpResult = {
          status: outcome.status,
          body: { error: outcome.error, message: outcome.message },
        };
        return outcome.status===404 ? refusal : decided(refusal);
      }
      const channelResponse: StoredResponse = {
        ok: true,
        event_ids: [],
        ...(outcome.channel !== undefined ? { channel: outcome.channel } : {}),
        ...(outcome.members !== undefined ? { members: outcome.members } : {}),
        ...(outcome.channel_id !== undefined
          ? { channel_id: outcome.channel_id }
          : {}),
        ...(outcome.left !== undefined ? { left: outcome.left } : {}),
        ...(outcome.preference !== undefined
          ? { preference: outcome.preference }
          : {}),
        ...(outcome.preferences !== undefined
          ? { preferences: outcome.preferences }
          : {}),
        ...(outcome.ordered_channel_ids !== undefined
          ? { ordered_channel_ids: outcome.ordered_channel_ids }
          : {}),
        ...(outcome.channel_creation_policy !== undefined
          ? { channel_creation_policy: outcome.channel_creation_policy }
          : {}),
      };
      const inserted = await tx<{ command_id: string }[]>`
        INSERT INTO swarm.idempotency_keys (
          principal_kind, principal_id, command_id,
          workspace_id, stream_id, request_hash, response
        ) VALUES (
          ${auth.credentialKind},
          ${canonicalPrincipal(auth.actor)},
          ${commandId},
          ${route.workspaceId}::uuid,
          ${route.streamId}::uuid,
          ${hash},
          ${tx.json(channelResponse as unknown as postgres.JSONValue)}::jsonb
        )
        ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
        RETURNING command_id
      `;
      if (inserted.length === 0) {
        throw new LedgerRace(
          auth,
          commandId,
          kind,
          route.workspaceId,
          route.streamId,
          hash,
        );
      }
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "accepted",
        detail: ignoredIdentity,
        hash,
        channelIds: outcome.audit_channel_ids,
      });
      return {
        status: 200,
        body: {
          status: "accepted",
          ...channelResponse,
          events: [],
          min_client_version: minClientVersion,
        },
      };
    }

    if (command.kind === "reraise_ask") {
      return await reraiseAsk(tx, route, auth, command, {
        commandId, hash, kind, minClientVersion, ignoredIdentity, decided,
      }, hostedSeatCapability);
    }

    if (command.kind === "resolve_system_alert") {
      return await resolveSystemAlert(tx, route, auth, command, {
        commandId, hash, kind, minClientVersion, ignoredIdentity, decided,
      });
    }

    if (command.kind === "memory_save" || command.kind === "memory_forget") {
      const memoryResult = await memoryCommand(tx, route, auth, command, {
        commandId, hash, kind, minClientVersion, ignoredIdentity, decided,
      });
      const isMemorySaveNoOp = command.kind === "memory_save" &&
        memoryResult.status >= 200 &&
        memoryResult.status < 300 &&
        memoryResult.body.memory_outcome !== "created" &&
        memoryResult.body.memory_outcome !== "updated";
      if (memoryResult.replayed !== true && !isMemorySaveNoOp) {
        const errCode = typeof memoryResult.body.error === "string" ? memoryResult.body.error : null;
        const memOutcome: BrainTouchOutcome = memoryResult.status >= 200 && memoryResult.status < 300
          ? "ok"
          : memoryResult.status === 409 &&
              (errCode === "command_id_conflict" ||
                (command.kind === "memory_save" &&
                  (errCode === "memory_exists" || errCode === "memory_revision_conflict")))
          ? "conflict"
          : "refused";
        recordNonHostedAgentBrainTouch(auth, route.workspaceId, command.kind, memOutcome, memoryResult);
      }
      return memoryResult;
    }

    if (command.kind === "ask_choice") {
      return await askChoice(tx, route, auth, command, {
        commandId,
        hash,
        kind,
        minClientVersion,
        ignoredIdentity,
        decided,
        onAskWithdrawalRelease: (check) => {
          localState.pendingAskWithdrawalRelease = check;
        },
      }, hostedSeatCapability);
    }

    if (command.kind === "answer_choice") {
      return await answerChoice(tx, route, auth, command, {
        commandId, hash, kind, minClientVersion, ignoredIdentity, decided,
      });
    }

    if (command.kind === "post_signal") {
      // Preserve the caller's original destination selectors before conversation routing mutates them,
      // so the C3 post-fence release check reauthorizes the exact destination the request targeted.
      const suppliedConversationId = command.conversation_id;
      const suppliedChannel = command.channel;
      const suppliedExpectedChannelId = command.expected_channel_id;
      /* Conversations (step 2a). conversation_id becomes today's fields here, before anything else reads
       * the command (the request hash above is of the request as sent): #general posts as an unfiled
       * message, a channel by its slug pinned to its id, and a 1:1 or group with the address set of the
       * route rule (swarm.conversation_post_route), filed in that conversation after its recipients
       * (placement.conversationId). The database checks the same rule again at commit. */
      let conversationPrefile: string | null = null;
      let expectedConversationChannel: { check: boolean; channelId: string | null } | null = null;
      if (command.conversation_id !== undefined) {
        const conversationId = command.conversation_id;
        const routed = await routeConversationPost(tx, route.workspaceId, authActorIdentity(auth), conversationId,
          (command.to ?? []) as ConversationMember[]);
        const direct = routed.ok && (routed.kind === "dm" || routed.kind === "group_dm");
        const problem = !routed.ok
          ? routed
          : direct && (command.mentions?.length ?? 0) > 0
          ? { status: 400, error: "conversation_mentions", reason: "conversation_mentions",
            message: "A message in a direct message or group is for its members, so it takes no mentions." }
          : direct && command.signal_kind === "working-on"
          ? { status: 400, error: "conversation_working_on", reason: "conversation_working_on",
            message: "A working-on update is for everyone. Post it in a channel or #general." }
          : !direct && command.to !== undefined
          ? { status: 400, error: "conversation_address", reason: "conversation_address",
            message: "to names the agents a group message wakes. In a channel or #general, mention them instead." }
          : null;
        if (problem !== null) {
          await insertAudit(tx, {
            auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
            outcome: problem.status === 404 ? "authz" : "domain", reason: problem.reason, hash,
            ...(routed.ok && "channel_id" in routed ? { channelIds: [routed.channel_id] } : {}),
          });
          const refusal: HttpResult = { status: problem.status, body: { error: problem.error, message: problem.message } };
          return problem.status === 404 ? refusal : decided(refusal);
        }
        delete command.conversation_id;
        if (routed.ok && (routed.kind === "public_channel" || routed.kind === "private_channel")) {
          if (command.thread_root_id == null) {
            command.channel = normalizeChannelSlug(routed.slug);
            command.expected_channel_id = routed.channel_id;
          } else {
            expectedConversationChannel = { check: true, channelId: routed.channel_id };
          }
        } else if (routed.ok && routed.kind === "general") {
          if (command.thread_root_id != null) {
            expectedConversationChannel = { check: true, channelId: null };
          }
        } else if (routed.ok && (routed.kind === "dm" || routed.kind === "group_dm")) {
          command.to = routed.to;
          conversationPrefile = conversationId;
        }
      } else if (
        command.channel === undefined && command.thread_root_id == null && (command.in_reply_to ?? null) === null
      ) {
        /* Today's addressed post outside any channel files in the 1:1 or group of its set. If that set's
         * group has someone who left, the database refuses it at commit; say why now, without a name: the
         * composer can change recipients, and has no new-group action. */
        const recipients: ConversationMember[] = command.to ?? [
          ...(command.to_user_id ? [{ kind: "user" as const, id: command.to_user_id }] : []),
          ...(command.to_agent_principal_id ? [{ kind: "agent" as const, id: command.to_agent_principal_id }] : []),
        ];
        const departed = recipients.length >= 2
          ? await departedGroupMember(tx, route.workspaceId, authActorIdentity(auth), recipients)
          : null;
        if (departed !== null) {
          await insertAudit(tx, {
            auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
            outcome: "domain", reason: "conversation_member_left", hash,
          });
          return decided({ status: 409, body: { error: "conversation_member_left",
            message: "Someone left this group. Choose different recipients to send this message." } });
        }
      }
      /* Any reply or ask replacement takes the same per-ask lock answer_choice and withdraw_ask
       * hold before the reference lookup and rate-bucket writes, so a reply cannot race with a
       * choice click or sender withdrawal (and supersede takes it in the same lock order). */
      const askLockId = typeof command.in_reply_to === "string"
        ? command.in_reply_to.toLowerCase()
        : typeof command.supersedes === "string"
        ? command.supersedes.toLowerCase()
        : null;
      if (askLockId !== null) {
        await tx`SELECT pg_advisory_xact_lock(hashtextextended(${`answer_choice:${route.workspaceId}:${askLockId}`}, 0))`;
      }
      const namedTarget = await resolveSignalWriteTarget(
        tx,
        route,
        auth,
        command,
      );
      /* Workspace Lead: an untagged top-level note or ask from a person wakes the lead agent of
       * the channel it is posted in (swarm.channel_effective_live_lead: the channel's own agent,
       * the workspace lead, or nobody; general always takes the workspace lead), exactly as if
       * the person had named it. Tags, replies, threads, agent posts and status kinds are
       * untouched, so agents never route to each other this way. A lead that is no longer live
       * leaves the post an ordinary broadcast instead of refusing it. */
      let signalTarget = namedTarget;
      let leadMention: string | null = null;
      let leadAgentApplied: string | null = null;
      if (
        namedTarget !== null && auth.credentialKind === "user" &&
        (command.signal_kind === "note" || command.signal_kind === "ask") &&
        command.to === undefined && command.thread_root_id == null &&
        namedTarget.toUserId === null && namedTarget.toAgentPrincipalId === null &&
        namedTarget.inReplyTo === null
      ) {
        /* The channel is resolved here only to choose the lead; the post's own channel checks
         * (and their refusals) run below, in their usual order. A name that does not resolve
         * wakes nobody, and the post is refused there anyway. */
        const leadChannel = await resolveSignalChannel(tx, route, auth, command);
        const [lead] = leadChannel.ok
          ? await tx<{ principal_id: string | null }[]>`
            SELECT swarm.channel_effective_live_lead(
              ${route.workspaceId}::uuid, ${leadChannel.channelId}::uuid
            ) AS principal_id`
          : [];
        if (lead?.principal_id && await signalAgentTargetIsLive(tx, route, lead.principal_id)) {
          /* With mentions on, the post stays public and the lead is mentioned,
           * unless the person named someone themselves.
           *
           * AN EMPTY LIST NAMES NOBODY, so the lead is mentioned there too. A client that
           * always sends the key on a public post (so that a deployment with mentions off
           * refuses the post instead of quietly re-addressing it to the lead) must not lose
           * the lead by doing so. */
          if (!chatMentionsEnabled) {
            signalTarget = { ...namedTarget, toAgentPrincipalId: lead.principal_id };
            leadAgentApplied = lead.principal_id;
          } else if ((command.mentions ?? []).length === 0) {
            leadMention = lead.principal_id;
            leadAgentApplied = lead.principal_id;
          }
        }
      }
      /* Every named mention has to be reachable, as every recipient does: a
       * dead one refuses the post with the same bare 403. */
      const signalMentions: SignalMentionRow[] = [];
      if (signalTarget !== null) {
        for (const mention of command.mentions ?? []) {
          const live = mention.kind === "user"
            ? await signalUserTargetIsLive(tx, route, mention.id)
            : await signalAgentTargetIsLive(tx, route, mention.id);
          if (!live) { signalTarget = null; break; }
          signalMentions.push({ ...mention, source: "author" });
        }
        if (leadMention !== null) signalMentions.push({ kind: "agent", id: leadMention, source: "lead" });
      }
      if (signalTarget === null) {
        const earlyChannelIds = await accessiblePostSignalEarlyRefusalChannelIds(
          tx,
          route,
          auth,
          command,
          namedTarget,
        );
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: "authz",
          reason: "signal target or reply is not eligible",
          hash,
          channelIds: earlyChannelIds,
        });
        return { status: 403, body: { error: "forbidden" } };
      }
      const channelResolution = await resolveSignalChannel(
        tx,
        route,
        auth,
        command,
      );
      if (!channelResolution.ok) {
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: channelResolution.status === 404 ? "authz" : "domain",
          reason: channelResolution.reason!,
          hash,
          ...(channelResolution.auditChannelId
            ? { channelIds: [channelResolution.auditChannelId] }
            : {}),
        });
        const refusal: HttpResult = {
          status: channelResolution.status!,
          body: {
            error: channelResolution.error!,
            message: channelResolution.message!,
          },
        };
        return channelResolution.status === 404 ? refusal : decided(refusal);
      }
      const threadResolution = await resolveThreadRoot(
        tx,
        route,
        auth,
        command,
        conversationPrefile,
        expectedConversationChannel,
      );
      if (!threadResolution.ok) {
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: threadResolution.status === 404 ? "authz" : "domain",
          reason: threadResolution.reason!,
          hash,
          ...(threadResolution.status !== 404 && threadResolution.rootChannelId !== null
            ? { channelIds: [threadResolution.rootChannelId] }
            : {}),
        });
        const refusal: HttpResult = {
          status: threadResolution.status!,
          body: {
            error: threadResolution.error!,
            message: threadResolution.message!,
          },
        };
        return threadResolution.status === 404 ? refusal : decided(refusal);
      }
      if (
        signalTarget.referenceChannelVisibility === "private" &&
        signalTarget.referenceChannelId !== undefined &&
        signalTarget.referenceChannelId !== null
      ) {
        if (
          channelResolution.channelId !== null &&
          channelResolution.channelId !== signalTarget.referenceChannelId
        ) {
          await insertAudit(tx, {
            auth,
            commandKind: kind,
            workspaceId: route.workspaceId,
            streamId: route.streamId,
            outcome: "domain",
            reason: PRIVATE_REPLY_CHANNEL_MISMATCH_ERROR,
            hash,
            channelIds: [signalTarget.referenceChannelId, channelResolution.channelId],
          });
          return decided({
            status: 409,
            body: {
              error: PRIVATE_REPLY_CHANNEL_MISMATCH_ERROR,
              reason: PRIVATE_REPLY_CHANNEL_MISMATCH_ERROR,
              message: PRIVATE_REPLY_CHANNEL_MISMATCH_TEXT,
            },
          });
        }
        if (signalTarget.referenceChannelArchivedAt !== null) {
          await insertAudit(tx, {
            auth,
            commandKind: kind,
            workspaceId: route.workspaceId,
            streamId: route.streamId,
            outcome: "domain",
            reason: "channel_archived",
            hash,
            channelIds: [signalTarget.referenceChannelId],
          });
          return decided({
            status: 409,
            body: {
              error: "channel_archived",
              message:
                "That channel is archived, so it takes no new messages. Its history still reads and its links still resolve.",
            },
          });
        }
      }
      const placementChannelId = threadResolution.threadRootId !== null
        ? threadResolution.rootChannelId
        : (channelResolution.channelId ??
          (signalTarget.referenceChannelVisibility === "private"
            ? (signalTarget.referenceChannelId ?? null)
            : null));
      const postAuditChannelIds = placementChannelId !== null
        ? [placementChannelId]
        : undefined;
      if (
        (command.attachments?.length ?? 0) > 0 &&
        placementChannelId !== null
      ) {
        const [placementCh] = await tx<{ visibility: ChannelVisibility }[]>`
          SELECT visibility
          FROM swarm.channels
          WHERE workspace_id = ${route.workspaceId}::uuid
            AND channel_id = ${placementChannelId}::uuid
          LIMIT 1
        `;
        if (placementCh?.visibility === "private") {
          await insertAudit(tx, {
            auth,
            commandKind: kind,
            workspaceId: route.workspaceId,
            streamId: route.streamId,
            outcome: "domain",
            reason: "workspace_files_are_workspace_wide",
            hash,
            channelIds: postAuditChannelIds,
          });
          return decided({
            status: 409,
            body: {
              error: PRIVATE_CHANNEL_ATTACHMENTS_UNSUPPORTED_ERROR,
              reason: "workspace_files_are_workspace_wide",
              message: PRIVATE_CHANNEL_ATTACHMENTS_UNSUPPORTED_TEXT,
            },
          });
        }
      }
      const attachmentResolution = await resolveSignalAttachments(
        tx,
        route,
        command.attachments ?? [],
      );
      if (!attachmentResolution.ok) {
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: attachmentResolution.status === 404 ? "authz" : "domain",
          reason: attachmentResolution.reason,
          hash,
          channelIds: postAuditChannelIds,
        });
        const refusal:HttpResult = {
          status: attachmentResolution.status,
          body: {
            error: attachmentResolution.error,
            message: attachmentResolution.message,
            ...(attachmentResolution.error === "signal_attachment_limit"
              ? { limit: SIGNAL_ATTACHMENT_MAX }
              : {}),
          },
        };
        return attachmentResolution.status===404 ? refusal : decided(refusal);
      }
      const rateLimit = await enforceSignalRate(
        tx,
        auth,
        route.workspaceId,
        command,
        signalTarget,
      );
      if (rateLimit !== null) {
        const detail =
          `${rateLimit.bucket} limit ${rateLimit.description}; resets at ${rateLimit.resetsAt}`;
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: "rate_limit",
          reason: "rate_limited",
          detail,
          hash,
          channelIds: postAuditChannelIds,
        });
        await tx`
          INSERT INTO swarm.security_alerts (kind, subject, detail)
          VALUES (
            'signal_rate_limit',
            ${rateLimit.bucket},
            ${tx.json({
              workspace_id: route.workspaceId,
              credential_kind: auth.credentialKind,
              credential_id: auth.credentialId,
              limit: rateLimit.limit,
              resets_at: rateLimit.resetsAt,
            })}::jsonb
          )
        `;
        return decided({
          status: 429,
          body: {
            error: "rate_limited",
            message: `Signal refused: ${detail}.`,
            limit: rateLimit.limit,
            resets_at: rateLimit.resetsAt,
          },
        });
      }
      if (placementChannelId !== null) {
        /* A lead that is not admitted to a private channel must neither receive nor
         * be mentioned on an untagged post inside it: the post stays inside #lock as
         * an ordinary channel broadcast. channel_effective_live_lead already refuses
         * such a lead; this re-check is kept as the edge's own guard. */
        if (
          leadAgentApplied !== null &&
          !(await actorCanAccessChannel(
            tx,
            route.workspaceId,
            placementChannelId,
            "agent",
            leadAgentApplied,
          ))
        ) {
          signalTarget = namedTarget!;
          for (let i = signalMentions.length - 1; i >= 0; i--) {
            if (signalMentions[i]!.source === "lead") {
              signalMentions.splice(i, 1);
            }
          }
        }
        /* Explicit recipients (`to`, scalar `to_user_id`/`to_agent_principal_id`,
         * or an `in_reply_to` filed inside this channel) and explicit `@mentions`
         * must be admitted to the channel, or the post would either wake someone
         * outside #lock or create a directed message its addressee cannot read. */
        const explicitRecipients = signalRecipientSet(command.to ?? null, {
          to_user_id: signalTarget.toUserId,
          to_agent_principal_id: signalTarget.toAgentPrincipalId,
        });
        let channelTargetEligible = true;
        for (const recipient of explicitRecipients) {
          if (
            !(await actorCanAccessChannel(
              tx,
              route.workspaceId,
              placementChannelId,
              recipient.kind,
              recipient.id,
            ))
          ) {
            channelTargetEligible = false;
            break;
          }
        }
        if (channelTargetEligible) {
          for (const mention of signalMentions) {
            if (mention.source !== "author") continue;
            if (
              !(await actorCanAccessChannel(
                tx,
                route.workspaceId,
                placementChannelId,
                mention.kind,
                mention.id,
              ))
            ) {
              channelTargetEligible = false;
              break;
            }
          }
        }
        if (!channelTargetEligible) {
          await insertAudit(tx, {
            auth,
            commandKind: kind,
            workspaceId: route.workspaceId,
            streamId: route.streamId,
            outcome: "authz",
            reason: "signal target or reply is not eligible",
            hash,
            channelIds: postAuditChannelIds,
          });
          return { status: 403, body: { error: "forbidden" } };
        }
      }
      /* Reply expiry: the server CLAMPS a defaulted horizon and REFUSES an
       * explicit one it cannot honour. Silently shortening a horizon the caller
       * typed is the dishonest branch, and it is the one case where a refusal
       * tells the truth. The per-kind defaults are longer than a short-lived
       * root for almost every combination, so refusing them all would refuse
       * almost every thread reply. */
      const requestedUntilMs = command.until_ms ??
        SIGNAL_DEFAULT_UNTIL_MS[command.signal_kind];
      const rootUntil = threadResolution.rootUntil;
      const rootRemainingMs = threadResolution.rootRemainingMs;
      if (
        rootUntil !== null && rootRemainingMs !== null &&
        command.until_ms !== undefined
      ) {
        /* An EARLY, friendly refusal. Both sides come from Postgres, so no
         * clock skew decides it -- but it is measured one statement before the
         * insert, so it cannot be the guarantee. The guarantee is the WHERE in
         * postSignal, which tests the same thing in the writing statement. This
         * check exists to give the caller the root's expiry in the message
         * rather than a bare conflict. */
        if (command.until_ms > rootRemainingMs) {
          await insertAudit(tx, {
            auth,
            commandKind: kind,
            workspaceId: route.workspaceId,
            streamId: route.streamId,
            outcome: "domain",
            reason: "thread_reply_until_exceeds_root",
            hash,
            channelIds: postAuditChannelIds,
          });
          return decided({
            status: 409,
            body: {
              error: "thread_reply_until_exceeds_root",
              message:
                `A reply cannot outlive the message its thread starts from. That thread ends at ${rootUntil.toISOString()}. Ask for a shorter horizon, or leave it out and it is set for you.`,
              root_until: rootUntil.toISOString(),
            },
          });
        }
      }
      /* A threaded reply inherits its root's channel. The client does not get
       * to file a reply somewhere its thread is not, and a reply whose root is
       * unfiled stays unfiled. An explicit channel alongside thread_root_id is
       * REFUSED by the validator (chatSignalShapeProblem), not silently
       * ignored here, so this line only ever chooses between an inherited
       * value and a top-level post's own channel. */
      let agentThreadHopCapped = false;
      if (threadResolution.threadRootId !== null && auth.credentialKind !== "user") {
        const recent = await tx<{ from_kind: string }[]>`
          SELECT s.from_kind::text AS from_kind
          FROM swarm.signals AS s
          WHERE s.workspace_id = ${route.workspaceId}::uuid
            AND (s.id = ${threadResolution.threadRootId}::uuid
              OR s.thread_root_id = ${threadResolution.threadRootId}::uuid)
          ORDER BY s.created_at DESC, s.id DESC
          LIMIT ${MENTION_AGENT_HOP_MAX}
        `;
        agentThreadHopCapped = recent.length >= MENTION_AGENT_HOP_MAX && recent.every((row) => row.from_kind === "agent");
        if (agentThreadHopCapped && signalMentions.some((m) => m.kind === "agent")) {
          await insertAudit(tx, {
            auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId,
            outcome: "domain", reason: "agent mention hop limit reached in this thread", hash,
            channelIds: postAuditChannelIds,
          });
          return decided({ status: 409, body: {
            error: "mention_hop_limit",
            message: `Agents have exchanged ${MENTION_AGENT_HOP_MAX} messages in a row in this thread. Reply without a mention, or wait for a person to post.`,
          } });
        }
      }
      const hasExplicitRecipient = (command.to?.length ?? 0) > 0 ||
        signalTarget.toUserId !== null ||
        signalTarget.toAgentPrincipalId !== null;
      if (
        chatMentionsEnabled &&
        conversationPrefile === null &&
        !hasExplicitRecipient &&
        threadResolution.threadRootId !== null &&
        !agentThreadHopCapped
      ) {
        /* A reply in a thread (by a person or an agent) reaches the other agents
         * already in it: the root's author when that is an agent, the agents the
         * root mentioned, and prior agent authors in the thread. The author itself
         * is excluded, gone/unauthorized agents are skipped, and consecutive agent
         * exchanges stop auto-waking once MENTION_AGENT_HOP_MAX is reached. */
        const authorPrincipalId = auth.credentialKind === "user" ? null : canonicalPrincipal(auth.actor);
        const inThread = await tx<{ principal_id: string }[]>`
          SELECT t.principal_id FROM (
            SELECT s.from_principal AS principal_id, -1 AS ord, s.created_at AS sort_at, s.id AS sort_id
            FROM swarm.signals AS s
            WHERE s.id = ${threadResolution.threadRootId}::uuid
              AND s.workspace_id = ${route.workspaceId}::uuid AND s.from_kind = 'agent'
            UNION ALL
            SELECT m.mentioned_agent_principal_id AS principal_id, m.position AS ord, NULL::timestamptz AS sort_at, NULL::uuid AS sort_id
            FROM swarm.signal_mentions AS m
            WHERE m.signal_id = ${threadResolution.threadRootId}::uuid
              AND m.workspace_id = ${route.workspaceId}::uuid
              AND m.mentioned_agent_principal_id IS NOT NULL
            UNION ALL
            SELECT r.from_principal AS principal_id, 100000 AS ord, r.created_at AS sort_at, r.id AS sort_id
            FROM swarm.signals AS r
            WHERE r.thread_root_id = ${threadResolution.threadRootId}::uuid
              AND r.workspace_id = ${route.workspaceId}::uuid AND r.from_kind = 'agent'
          ) AS t ORDER BY t.ord, t.sort_at NULLS FIRST, t.sort_id NULLS FIRST
        `;
        for (const row of inThread) {
          if (signalMentions.length >= SIGNAL_MENTION_MAX) break;
          if (authorPrincipalId !== null && row.principal_id.toLowerCase() === authorPrincipalId) continue;
          if (signalMentions.some((m) => m.kind === "agent" && m.id === row.principal_id)) continue;
          if (!await signalAgentTargetIsLive(tx, route, row.principal_id)) continue;
          if (
            placementChannelId !== null &&
            !(await actorCanAccessChannel(
              tx,
              route.workspaceId,
              placementChannelId,
              "agent",
              row.principal_id,
            ))
          ) {
            continue;
          }
          signalMentions.push({ kind: "agent", id: row.principal_id, source: "thread" });
        }
      }
      const postOutcome = await postSignal(
        tx,
        route,
        auth,
        command,
        signalTarget,
        attachmentResolution.attachments,
        {
          ...(signalMentions.length === 0 ? {} : { mentions: signalMentions }),
          channelId: placementChannelId,
          threadRootId: threadResolution.threadRootId,
          broadcastToChannel: command.broadcast_to_channel ?? false,
          untilMs: requestedUntilMs,
          untilCeiling: rootUntil === null ? null : rootUntil.toISOString(),
          untilExplicit: command.until_ms !== undefined,
          ...(conversationPrefile === null ? {} : { conversationId: conversationPrefile }),
        },
        hostedSeatCapability,
      );
      if (postOutcome.status === "hosted_refused") {
        return { status: 403, body: { error: "forbidden" } };
      }
      if (postOutcome.status === "chain_refused") {
        const messages: Record<AskChainRefusal, string> = {
          chain_parent_invalid:
            "That parent ask is not available for this follow-up, so this ask was not sent. You can still reply to the ask you received.",
          chain_loop:
            "This ask would go back to an agent that is already part of this request chain, so it was not sent. You can still reply to the ask you received.",
          chain_too_long:
            `This request chain already has ${CHAIN_MAX_HOPS} hops, so this ask was not sent. You can still reply to the ask you received.`,
          chain_too_wide:
            `This ask already has ${CHAIN_MAX_CHILDREN} follow-up asks, so this one was not sent. You can still reply to the ask you received.`,
        };
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: "domain",
          reason: postOutcome.error,
          hash,
          channelIds: postAuditChannelIds,
        });
        return {
          status: 409,
          body: {
            error: postOutcome.error,
            message: messages[postOutcome.error],
          },
        };
      }
      if (postOutcome.status === "thread_horizon") {
        /* The atomic arm fired: the horizon fit when it was checked and no
         * longer fit when the row was written. Refusing is the honest answer;
         * storing a shorter horizon than the caller named is the branch this
         * design rules out. */
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: "domain",
          reason: "thread_reply_until_exceeds_root",
          hash,
          channelIds: postAuditChannelIds,
        });
        return {
          status: 409,
          body: {
            error: "thread_reply_until_exceeds_root",
            /* This fires when the horizon the caller NAMED no longer fits the
             * time the thread has left, measured in the writing statement. The
             * thread itself is usually still very much alive -- an earlier
             * version of this sentence said it had ended, which was false for
             * every case but one and is the kind of confident wrong sentence
             * this codebase keeps producing. Say what is true: the horizon does
             * not fit, and here is what the thread runs to. */
            message: command.until_ms !== undefined
              ? "A reply cannot outlive the message its thread starts from, and the horizon you asked for no longer fits the time that thread has left. Ask for a shorter one, or leave it out and it is set for you."
              /* The defaulted path reaches this arm too, because the floor can
               * raise a defaulted value past the ceiling. Telling that caller
               * to "leave it out" is telling them to do what they already did. */
              : "That thread has too little time left to take a reply. Start a new message instead.",
            ...(rootUntil === null ? {} : { root_until: rootUntil.toISOString() }),
          },
        };
      }
      const signal = postOutcome.signal;
      let finalPostAuditChannelIds: readonly string[] | undefined = postAuditChannelIds;
      if (command.supersedes !== undefined) {
        const actorKind = auth.credentialKind === "user" ? "user" : "agent";
        const supersedeOutcome = await applyWithdrawAsk(
          tx,
          route.workspaceId,
          actorKind,
          canonicalPrincipal(auth.actor),
          command.supersedes,
          signal.id,
        );
        if (!supersedeOutcome.ok) {
          throw new LocalCommandRefused(
            {
              status: supersedeOutcome.status,
              body: { error: supersedeOutcome.error, message: supersedeOutcome.message },
            },
            {
              auth,
              commandKind: kind,
              workspaceId: route.workspaceId,
              streamId: route.streamId,
              outcome: supersedeOutcome.status === 404 || supersedeOutcome.status === 403
                ? "authz"
                : "domain",
              reason: supersedeOutcome.reason,
              detail: ignoredIdentity,
              hash,
              channelIds: postAuditChannelIds,
            },
          );
        }
        const effectiveWithdrawalChannelIds = await resolveAskWithdrawalEffectiveChannelIds(
          tx,
          route.workspaceId,
          [command.supersedes, signal.id],
        );
        finalPostAuditChannelIds = unionChannelIds(
          postAuditChannelIds,
          effectiveWithdrawalChannelIds,
        );
      }
      /* An agent that answers a message has seen it: observe its own unclaimed delivery of the
       * message it replied to, in this transaction. Best effort and outside the stored response,
       * so the reply's result, its request hash and its replay are unchanged; a replay returns the
       * stored reply before reaching here and observes nothing twice. */
      if ((auth.credentialKind === "agent" || auth.credentialKind === "hosted_seat") && auth.agent !== null &&
          typeof command.in_reply_to === "string") {
        await observeUnclaimedDeliveryForActedSignal(tx, {
          workspaceId: route.workspaceId,
          recipientPrincipalId: auth.agent.principal_id,
          signalId: command.in_reply_to,
          managed: auth.agent.managed_at != null,
          proof: sessionProofParse.ok ? sessionProofParse.proof : null,
        }, (sqlstate) => logCommandFailure("command_request_failure", kind, "best_effort",
          "acted_delivery_observation_failed", undefined, sqlstate));
      }
      const signalResponse: StoredResponse = {
        ok: true,
        event_ids: [],
        signal,
        ...(command.supersedes !== undefined ? { superseded_signal_id: command.supersedes } : {}),
      };
      const inserted = await tx<{ command_id: string }[]>`
        INSERT INTO swarm.idempotency_keys (
          principal_kind, principal_id, command_id,
          workspace_id, stream_id, request_hash, response
        ) VALUES (
          ${auth.ledgerCredentialKind},
          ${auth.ledgerPrincipalId},
          ${commandId},
          ${route.workspaceId}::uuid,
          ${route.streamId}::uuid,
          ${hash},
          ${tx.json(signalResponse as unknown as postgres.JSONValue)}::jsonb
        )
        ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
        RETURNING command_id
      `;
      if (inserted.length === 0) {
        throw new LedgerRace(
          auth,
          commandId,
          kind,
          route.workspaceId,
          route.streamId,
          hash,
        );
      }
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "accepted",
        detail: ignoredIdentity,
        hash,
        channelIds: finalPostAuditChannelIds,
      });
      await chargeSpend(tx, "signal_post");
      if (command.supersedes !== undefined) {
        const actorKind = auth.credentialKind === "user" ? "user" : "agent";
        localState.pendingAskWithdrawalRelease = {
          route,
          auth,
          actorKind,
          actorId: canonicalPrincipal(auth.actor),
          oldSignalId: command.supersedes,
          newSignalId: signal.id,
          suppliedConversationId,
          suppliedChannel,
          expectedChannelId: suppliedExpectedChannelId,
          commandKind: kind,
          hash,
          detail: ignoredIdentity,
          refusalAuditChannelIds: finalPostAuditChannelIds,
          isReplay: false,
        };
      }
      return {
        status: 200,
        body: {
          status: "accepted",
          ...signalResponse,
          events: [],
          min_client_version: minClientVersion,
        },
      };
    }

    if ((FILE_COMMAND_KINDS as readonly string[]).includes(command.kind)) {
      const fileCommand = command as FileCommand;
      // A hosted seat acts as its own agent principal, never as the owner who
      // connected it: created_by/uploaded_by and tombstone rights follow the seat.
      const fileActor = auth.credentialKind === "agent" || auth.credentialKind === "hosted_seat"
        ? { kind: "agent" as const, id: auth.agent!.principal_id }
        : { kind: "user" as const, id: auth.actor.user! };
      /* Called by handlers AFTER their row locks: a same-command-id request
       * that lost the lock race finds the winner's ledgered response here
       * instead of re-executing against changed state. The stored row must
       * match THIS request's hash and route — a same-id request with different
       * content must conflict, never wear the winner's response. */
      const ledgerRecheck = async (): Promise<
        | { hit: "stored"; stored: Record<string, unknown> }
        | { hit: "conflict"; storedName?: unknown }
        | null
      > => {
        const rows = await tx<
          {
            response: unknown;
            request_hash: string;
            workspace_id: string;
            stream_id: string;
          }[]
        >`
          SELECT response, request_hash, workspace_id, stream_id
          FROM swarm.idempotency_keys
          WHERE principal_kind = ${auth.credentialKind}
            AND principal_id = ${canonicalPrincipal(auth.actor)}
            AND command_id = ${commandId}
          LIMIT 1
        `;
        const row = rows[0];
        if (row === undefined) return null;
        const stored = record(row.response);
        if (stored === null) return { hit: "conflict", storedName: null };
        const matches = row.request_hash === hash &&
          row.workspace_id === route.workspaceId &&
          row.stream_id === route.streamId;
        return matches ? { hit: "stored", stored } : { hit: "conflict", storedName: stored.name };
      };
      /* Pre-charge recheck: a retry of a settled command id must replay before
       * it can be rate-limited (429-then-200 divergence) or refused by a
       * pre-lock 404. Concurrency is still the post-lock recheck's job. */
      const preDispatch = await ledgerRecheck();
      if (preDispatch?.hit === "conflict") {
        const conflictResult = decided({ status: 409, body: { error: "command_id_conflict" } });
        let isBrainConflict = false;
        if (fileCommand.kind === FILE_VERSION_CREATE_KIND) {
          isBrainConflict = isBrainFileName(fileCommand.name) || isBrainFileName(preDispatch.storedName);
        } else if (fileCommand.kind === FILE_VERSION_COMMIT_KIND) {
          isBrainConflict = isBrainFileName(preDispatch.storedName);
          if (!isBrainConflict) {
            const fileRows = await tx<{ name: string }[]>`
              SELECT name FROM swarm.files
              WHERE workspace_id = ${route.workspaceId}::uuid
                AND file_id = ${fileCommand.file_id}::uuid
              LIMIT 1
            `;
            isBrainConflict = isBrainFileName(fileRows[0]?.name);
          }
        }
        if (isBrainConflict) {
          recordNonHostedAgentBrainTouch(auth, route.workspaceId, "brain_put", "conflict", conflictResult);
        }
        return conflictResult;
      }
      if (preDispatch !== null) {
        return { status: 200, body: preDispatch.stored, replayed: true };
      }
      /* The pre-charge recheck above settles the SEQUENTIAL replay: a command id that already
       * has a stored response never reaches the meter. It does not settle the CONCURRENT one.
       * Two in-flight requests sharing a new command id both see null there, both charge, and
       * at the cap boundary one would be told "Upload refused" while its twin is succeeding — a
       * false sentence about the caller's own request, and a duplicate burning a slot.
       *
       * So re-read the ledger before refusing and replay a settled twin instead.
       *
       * Twins cannot actually pass this point together. incrementRateBucket is an
       * INSERT ... ON CONFLICT DO UPDATE on one row, and DO UPDATE holds a row lock to end of
       * transaction. Same-command twins share a principal, so they share the IDENTITY bucket
       * row charged first below: the second blocks there until the first commits, and its fresh
       * recheck then sees the winner's ledger row under READ COMMITTED and replays it.
       *
       * Two DIFFERENT principals that happen to pick the same command id are not twins at all.
       * swarm.idempotency_keys is PRIMARY KEY (principal_kind, principal_id, command_id) and
       * ledgerRecheck filters on all three, so neither can see the other's row: they are two
       * real commands that share a client-chosen string. If the workspace ceiling then refuses
       * the second, that refusal is TRUE — the workspace is at its ceiling — and there is
       * nothing for this guard to replay.
       *
       * An earlier version of this comment called the guard "a narrowing, not a cure" and a gate
       * pinned that wording. A Codex arm showed the claim was false: the upsert serialises them.
       * The wording was over-cautious, and a control that pins an over-cautious claim defends a
       * false statement exactly as firmly as a confident one.
       *
       * The identity bucket has carried this shape since the 600/hour cap shipped, so the guard
       * is applied to both branches. */
      const settledAnswer = async (): Promise<HttpResult | null> => {
        const settled = await ledgerRecheck();
        if (settled?.hit === "conflict") {
          return decided({ status: 409, body: { error: "command_id_conflict" } });
        }
        if (settled !== null) return { status: 200, body: settled.stored, replayed: true };
        return null;
      };

      // §4 rate limit, charged only for the verb that consumes quota (★R9.6) —
      // and only AFTER the pre-charge recheck above, so replaying a settled
      // command id never burns budget or returns 429 (round-3 finding).
      if (fileCommand.kind === FILE_VERSION_CREATE_KIND) {
        // Humans key by user id — credentialId is null for every human, which
        // was one shared global bucket; agents key by PRINCIPAL, because a
        // token id rotates and each rotation would reset the meter.
        const rateIdentity = auth.credentialKind === "agent" || auth.credentialKind === "hosted_seat"
          ? auth.agent!.principal_id
          : auth.actor.user;
        if (rateIdentity === null) {
          throw new Error("file rate limit has no stable identity");
        }
        const bucket = await incrementRateBucket(
          tx,
          `file:create:${auth.credentialKind}:${rateIdentity.toLowerCase()}`,
          FILE_CREATE_RATE_LIMIT_PER_HOUR,
        );
        if (bucket.count > FILE_CREATE_RATE_LIMIT_PER_HOUR) {
          const detail =
            `file identity limit ${FILE_CREATE_RATE_LIMIT_PER_HOUR} uploads/hour; resets at ${bucket.resetsAt}`;
          /* Decide BEFORE auditing. swarm.audit_log is append-only, so writing
           * outcome: "rate_limit" and then returning a 200 replay leaves a permanent row
           * saying this command was refused when it was not. */
          const settled = await settledAnswer();
          if (settled !== null) {
            if (settled.status === 409 && isBrainFileName(fileCommand.name)) {
              recordNonHostedAgentBrainTouch(auth, route.workspaceId, "brain_put", "conflict", settled);
            }
            return settled;
          }
          await insertAudit(tx, {
            auth,
            commandKind: kind,
            workspaceId: route.workspaceId,
            streamId: route.streamId,
            outcome: "rate_limit",
            reason: "rate_limited",
            detail,
            hash,
          });
          const rateRefusal = decided({
            status: 429,
            body: {
              error: "rate_limited",
              message: `Upload refused: ${detail}.`,
              limit: FILE_CREATE_RATE_LIMIT_PER_HOUR,
              resets_at: bucket.resetsAt,
              scope: "identity",
            },
          });
          if (isBrainFileName(fileCommand.name)) {
            recordNonHostedAgentBrainTouch(auth, route.workspaceId, "brain_put", "refused", rateRefusal);
          }
          return rateRefusal;
        }
        const wsBucket = await incrementRateBucket(
          tx,
          `file:create:ws:${route.workspaceId.toLowerCase()}`,
          FILE_CREATE_RATE_LIMIT_PER_WORKSPACE_PER_HOUR,
        );
        if (wsBucket.count > FILE_CREATE_RATE_LIMIT_PER_WORKSPACE_PER_HOUR) {
          const detail =
            `file workspace limit ${FILE_CREATE_RATE_LIMIT_PER_WORKSPACE_PER_HOUR} uploads/hour; resets at ${wsBucket.resetsAt}`;
          /* Decide BEFORE auditing. swarm.audit_log is append-only, so writing
           * outcome: "rate_limit" and then returning a 200 replay leaves a permanent row
           * saying this command was refused when it was not. */
          const settled = await settledAnswer();
          if (settled !== null) {
            if (settled.status === 409 && isBrainFileName(fileCommand.name)) {
              recordNonHostedAgentBrainTouch(auth, route.workspaceId, "brain_put", "conflict", settled);
            }
            return settled;
          }
          await insertAudit(tx, {
            auth,
            commandKind: kind,
            workspaceId: route.workspaceId,
            streamId: route.streamId,
            outcome: "rate_limit",
            reason: "rate_limited",
            detail,
            hash,
          });
          const wsRateRefusal = decided({
            status: 429,
            body: {
              error: "rate_limited",
              message: `Upload refused: ${detail}.`,
              limit: FILE_CREATE_RATE_LIMIT_PER_WORKSPACE_PER_HOUR,
              resets_at: wsBucket.resetsAt,
              scope: "workspace",
            },
          });
          if (isBrainFileName(fileCommand.name)) {
            recordNonHostedAgentBrainTouch(auth, route.workspaceId, "brain_put", "refused", wsRateRefusal);
          }
          return wsRateRefusal;
        }
      }
      const storage = fileStorage();
      const applyFile = async (sp:Sql) => fileCommand.kind === FILE_VERSION_CREATE_KIND
        ? await fileVersionCreate(
          sp,
          route.workspaceId,
          fileActor,
          fileCommand,
          storage,
          ledgerRecheck,
        )
        : fileCommand.kind === FILE_VERSION_COMMIT_KIND
        ? await fileVersionCommit(
          sp,
          route.workspaceId,
          fileActor,
          fileCommand,
          storage,
          ledgerRecheck,
        )
        : fileCommand.kind === FILE_DOWNLOAD_URL_KIND
        ? await fileDownloadUrl(sp, route.workspaceId, fileCommand, storage)
        : fileCommand.kind === FILE_TOMBSTONE_KIND
        ? await fileTombstone(
          sp,
          route.workspaceId,
          fileActor,
          fileCommand,
          ledgerRecheck,
        )
        : await fileRestore(
          sp,
          route.workspaceId,
          fileActor,
          fileCommand,
          ledgerRecheck,
        );
      let outcome:Awaited<ReturnType<typeof applyFile>>;
      try {
        outcome=await tx.savepoint(async sp=>{
          const applied=await applyFile(sp);
          // A losing commit deliberately retires its pending slot and queues
          // its bytes. Keep that cleanup, subject to the final credential and
          // session fences. Other refusals still roll back their business work.
          const retiredLosingCommit = !applied.ok
            && fileCommand.kind === FILE_VERSION_COMMIT_KIND
            && applied.refusal.error === FILE_VERSION_PRECONDITION_FAILED;
          if (!applied.ok && !retiredLosingCommit) throw new LocalBusinessRefused(applied);
          return applied;
        });
      } catch(error) {
        if (!(error instanceof LocalBusinessRefused)) throw error;
        outcome=error.outcome as Awaited<ReturnType<typeof applyFile>>;
      }
      if (outcome.ok === "replay") {
        // The ledger holds accepted results only (see the refusal comment
        // below), so a recheck hit is always the winner's 200. Replays never
        // double-count telemetry.
        return { status: 200, body: outcome.stored, replayed: true };
      }
      if (!outcome.ok) {
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: outcome.refusal.status === 403 ? "authz" : "domain",
          reason: outcome.refusal.reason,
          detail: ignoredIdentity,
          hash,
        });
        /* FILE REFUSALS ARE DELIBERATELY NOT LEDGERED — do not "fix" this by
         * ledgering them again. An earlier round did, to stop a replayed id
         * returning a different result; the inversion arm then found the trap
         * that kills that rule: a ledgered 409 file_bytes_missing FREEZES the
         * honest idempotent retry — PUT the bytes, retry the SAME command id —
         * on a stale refusal forever (same for file_not_tombstoned after a
         * tombstone). State-dependent refusals are honest reports about NOW
         * and must re-evaluate on retry; re-running them has no side effect,
         * because the ledger only ever stores ACCEPTED results (effects) and
         * the post-lock recheck above prevents double-execution of those.
         * Same-id-different-content is command_id_conflict via the hash
         * comparison, never a replay. */
        const refusal: HttpResult = {
          status: outcome.refusal.status,
          body: {
            error: outcome.refusal.error,
            message: outcome.refusal.message,
          },
        };
        const refusalResult = outcome.refusal.status === 403 ? refusal : decided(refusal);
        if (fileCommand.kind === FILE_VERSION_CREATE_KIND && isBrainFileName(fileCommand.name)) {
          const fileOutcome: BrainTouchOutcome = outcome.refusal.status === 409 &&
              (outcome.refusal.error === FILE_VERSION_PRECONDITION_FAILED ||
                outcome.refusal.error === "command_id_conflict")
            ? "conflict"
            : "refused";
          recordNonHostedAgentBrainTouch(auth, route.workspaceId, "brain_put", fileOutcome, refusalResult);
        } else if (
          fileCommand.kind === FILE_VERSION_COMMIT_KIND &&
          isBrainFileName(outcome.refusal.fileName)
        ) {
          const fileOutcome: BrainTouchOutcome = outcome.refusal.status === 409 &&
              (outcome.refusal.error === FILE_VERSION_PRECONDITION_FAILED ||
                outcome.refusal.error === "command_id_conflict" ||
                outcome.refusal.error === "file_commit_conflict")
            ? "conflict"
            : "refused";
          recordNonHostedAgentBrainTouch(auth, route.workspaceId, "brain_put", fileOutcome, refusalResult);
        }
        return refusalResult;
      }
      const fileResponse = {
        ok: true,
        status: "accepted",
        ...outcome.body,
        event_ids: [],
        events: [],
        min_client_version: minClientVersion,
      };
      // ★R16: the stored response makes create idempotent — a retry with the
      // same command id replays the SAME pending slot and upload URL.
      const inserted = await tx<{ command_id: string }[]>`
        INSERT INTO swarm.idempotency_keys (
          principal_kind, principal_id, command_id,
          workspace_id, stream_id, request_hash, response
        ) VALUES (
          ${auth.credentialKind},
          ${canonicalPrincipal(auth.actor)},
          ${commandId},
          ${route.workspaceId}::uuid,
          ${route.streamId}::uuid,
          ${hash},
          ${tx.json(fileResponse as unknown as postgres.JSONValue)}::jsonb
        )
        ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
        RETURNING command_id
      `;
      if (inserted.length === 0) {
        throw new LedgerRace(
          auth,
          commandId,
          kind,
          route.workspaceId,
          route.streamId,
          hash,
        );
      }
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "accepted",
        detail: ignoredIdentity,
        hash,
      });
      const fileResult: HttpResult = { status: 200, body: fileResponse };
      // Emit brain_put: ok only when file_version_commit durably commits the
      // uploaded version, never on the uncommitted file_version_create upload
      // grant. Local file_download_url grants occur before any bytes are read
      // and never emit brain_get.
      if (fileCommand.kind === FILE_VERSION_COMMIT_KIND && isBrainFileName(outcome.body.name)) {
        recordNonHostedAgentBrainTouch(auth, route.workspaceId, "brain_put", "ok", fileResult);
      }
      return fileResult;
    }

    if (command.kind === CLAIM_AGENT_INBOX_KIND) {
      // Auth already loaded the exact agent principal; request fields cannot
      // select another recipient. Step 1 of the claim order is complete.
      const agent = auth.agent;
      if (agent === null) {
        return { status: 403, body: { error: "delivery_unavailable" } };
      }
      const ledger = await claimAgentInbox(tx, {
        workspaceId: route.workspaceId,
        recipientPrincipalId: agent.principal_id,
        receiverOwnerUserId: agent.owner_user_id,
        listenerInstanceId: command.listener_instance_id,
        limit: command.limit,
        managed: agent.managed_at != null,
        session: sessionProofParse.ok ? sessionProofParse.proof : null,
        reclaimOwnLeases: command.route === "channel",
      });
      if (ledger === null) {
        return { status: 403, body: { error: "delivery_unavailable" } };
      }
      /* Idle polls write no idempotency key, no audit row, and no rate_buckets
       * row. Replay of a missing key re-executes (the 403 at the replay
       * branch is only when a stored ledger is unreadable). That is the
       * intended semantics: an empty claim has no side effect to replay, and
       * a retry that now finds work should get it. A claim that leases a row,
       * or that terminalizes poison, still writes the ledger. Historical
       * audit_log.outcome cannot tell empty from leased (both were
       * "accepted"); those rows stay. */
      const persistLedger = claimAgentInboxPersistsLedger(ledger);
      if (persistLedger) {
        const inserted = await tx<{ command_id: string }[]>`
          INSERT INTO swarm.idempotency_keys (
            principal_kind, principal_id, command_id,
            workspace_id, stream_id, request_hash, response
          ) VALUES (
            ${auth.credentialKind},
            ${canonicalPrincipal(auth.actor)},
            ${commandId},
            ${route.workspaceId}::uuid,
            ${route.streamId}::uuid,
            ${hash},
            ${tx.json(ledger as unknown as postgres.JSONValue)}::jsonb
          )
          ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
          RETURNING command_id
        `;
        if (inserted.length === 0) {
          throw new LedgerRace(
            auth,
            commandId,
            kind,
            route.workspaceId,
            route.streamId,
            hash,
          );
        }
      }
      const claimAuditChannelIds = ledger.delivery_refs.length > 0
        ? await signalBatchChannelIdsForAuthorizedRefs(
          tx,
          route.workspaceId,
          ledger.delivery_refs.map((ref) => ref.signal_id),
        )
        : undefined;
      const deliveries = await hydrateDeliveryRefs(tx, {
        workspaceId: route.workspaceId,
        recipientPrincipalId: agent.principal_id,
        recipientOwnerUserId: agent.owner_user_id,
        refs: ledger.delivery_refs,
      });
      if (deliveries === null) {
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: "domain",
          reason: "delivery_hydration_integrity",
          detail: ignoredIdentity,
          hash,
          channelIds: claimAuditChannelIds,
        });
        return { status: 403, body: { error: "delivery_unavailable" } };
      }
      if (ledger.terminal_delivery_failure_count > 0) {
        await tx`
          INSERT INTO swarm.security_alerts (kind, subject, detail)
          VALUES (
            'delivery_attempts_exhausted',
            'agent',
            ${tx.json({
              workspace_id: route.workspaceId,
              recipient_principal_id: agent.principal_id,
              terminal_delivery_failure_count: ledger.terminal_delivery_failure_count,
            })}::jsonb
          )
        `;
      }
      if (persistLedger) {
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: "accepted",
          detail: `terminal_delivery_failure_count=${ledger.terminal_delivery_failure_count}`,
          hash,
          channelIds: claimAuditChannelIds,
        });
      }
      return {
        status: 200,
        body: {
          ok: true,
          status: "accepted",
          capabilities: DELIVERY_CAPABILITIES,
          deliveries,
          pending_delivery_count: ledger.pending_delivery_count,
          terminal_delivery_failure_count: ledger.terminal_delivery_failure_count,
          /* Spread, never defaulted: an ABSENT oldest_pending_at (a replay of a
           * claim stored before the field existed) must stay absent rather than
           * become null, which would say the queue is empty beside a count that
           * says it is not. */
          ...(ledger.oldest_pending_at === undefined
            ? {}
            : { oldest_pending_at: ledger.oldest_pending_at }),
          event_ids: [],
          events: [],
          min_client_version: minClientVersion,
          ...(await optionalWakeForPrincipal(tx, agent.principal_id)),
        },
      };
    }

    if (command.kind === ACK_AGENT_DELIVERY_KIND && "signal_ids" in command) {
      /* check's unclaimed observation for a page of surfaced messages in one request. Each id
       * takes exactly the single-id path (ackAgentDelivery, unclaimed), in id order so two
       * batches lock rows in the same order, and answers on its own: one leased, unknown or
       * refused id never costs the others their observation. One rate charge, one ledger row and
       * one audit row per request, tagged with every acked message's channel. */
      const agent = auth.agent;
      if (agent === null) {
        return { status: 403, body: { error: "delivery_unavailable" } };
      }
      const refusedBy = new Map<string, string>();
      for (const signalId of [...command.signal_ids].sort()) {
        const refusal = ackDeliveryRefusal(await ackAgentDelivery(tx, {
          workspaceId: route.workspaceId,
          recipientPrincipalId: agent.principal_id,
          signalId,
          leaseId: null,
          listenerInstanceId: null,
          outcome: "observed",
          lastErrorCode: null,
          surfaced: true,
          unclaimed: true,
          managed: agent.managed_at != null,
          proof: sessionProofParse.ok ? sessionProofParse.proof : null,
        }));
        if (refusal) refusedBy.set(signalId, String(record(refusal.http.body)?.error ?? "delivery_unavailable"));
      }
      const batchResponse: StoredResponse = {
        ok: true,
        event_ids: [],
        outcome: "observed",
        signal_ids: command.signal_ids,
        observed_signal_ids: command.signal_ids.filter((id) => !refusedBy.has(id)),
        refused: command.signal_ids.filter((id) => refusedBy.has(id))
          .map((id) => ({ signal_id: id, error: refusedBy.get(id)! })),
      };
      const batchChannelIds = await ackAuditChannelIdsFor(
        tx,
        route.workspaceId,
        agent.principal_id,
        command.signal_ids,
      );
      const inserted = await tx<{ command_id: string }[]>`
        INSERT INTO swarm.idempotency_keys (
          principal_kind, principal_id, command_id,
          workspace_id, stream_id, request_hash, response
        ) VALUES (
          ${auth.credentialKind},
          ${canonicalPrincipal(auth.actor)},
          ${commandId},
          ${route.workspaceId}::uuid,
          ${route.streamId}::uuid,
          ${hash},
          ${tx.json(batchResponse as unknown as postgres.JSONValue)}::jsonb
        )
        ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
        RETURNING command_id
      `;
      if (inserted.length === 0) {
        throw new LedgerRace(auth, commandId, kind, route.workspaceId, route.streamId, hash);
      }
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "accepted",
        detail: ignoredIdentity,
        hash,
        channelIds: batchChannelIds,
      });
      return { status: 200, body: { status: "accepted", ...batchResponse } };
    }

    if (command.kind === ACK_AGENT_DELIVERY_KIND) {
      const agent = auth.agent;
      if (agent === null) {
        return { status: 403, body: { error: "delivery_unavailable" } };
      }
      const result = await ackAgentDelivery(tx, {
        workspaceId: route.workspaceId,
        recipientPrincipalId: agent.principal_id,
        signalId: command.signal_id,
        leaseId: command.lease_id,
        listenerInstanceId: command.listener_instance_id,
        outcome: command.outcome,
        lastErrorCode: command.last_error_code,
        surfaced: command.surfaced,
        unclaimed: command.unclaimed,
        managed: agent.managed_at != null,
        proof: sessionProofParse.ok ? sessionProofParse.proof : null,
      });
      const ackChannelIds = await ackAuditChannelIds(
        tx,
        route.workspaceId,
        agent.principal_id,
        command.signal_id,
      );
      const ackRefused = ackDeliveryRefusal(result);
      /* Map ACK refusals to typed HTTP. Pad keeps mintedHorizon at 9107.
       *
       * Do not shrink this comment.
       */
      if (ackRefused) {
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: ackRefused.auditOutcome,
          reason: ackRefused.auditReason,
          detail: ignoredIdentity,
          hash,
          channelIds: ackChannelIds,
        });
        return ackRefused.auditOutcome==='domain' ? decided(ackRefused.http) : ackRefused.http;
      }
      const ackResponse = "response" in result ? result.response : undefined;
      if (ackResponse === undefined) {
        return { status: 500, body: { error: "internal_error" } };
      }
      const inserted = await tx<{ command_id: string }[]>`
        INSERT INTO swarm.idempotency_keys (
          principal_kind, principal_id, command_id,
          workspace_id, stream_id, request_hash, response
        ) VALUES (
          ${auth.credentialKind},
          ${canonicalPrincipal(auth.actor)},
          ${commandId},
          ${route.workspaceId}::uuid,
          ${route.streamId}::uuid,
          ${hash},
          ${tx.json(ackResponse as unknown as postgres.JSONValue)}::jsonb
        )
        ON CONFLICT (principal_kind, principal_id, command_id) DO NOTHING
        RETURNING command_id
      `;
      if (inserted.length === 0) {
        throw new LedgerRace(
          auth,
          commandId,
          kind,
          route.workspaceId,
          route.streamId,
          hash,
        );
      }
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: result.status === "idempotent" ? "replayed" : "accepted",
        detail: ignoredIdentity,
        hash,
        channelIds: ackChannelIds,
      });
      return {
        status: 200,
        body: {
          status: "accepted",
          ok: true,
          event_ids: [],
          signal_id: ackResponse.signal_id,
          outcome: ackResponse.outcome,
        },
      };
    }

    await beforeStep(8); if (kind === "accept_invitation" || kind === "remove_member") { const lockedWorkspace = await tx<{ workspace_id: string }[]>`SELECT workspace_id FROM swarm.workspaces WHERE workspace_id = ${route.workspaceId}::uuid FOR NO KEY UPDATE`; if (!lockedWorkspace[0]) throw new Error("validated workspace disappeared"); } // Lock order: lockPrincipalName.
    const streamRows = await tx<{ head_seq: string | number }[]>`
      SELECT head_seq
      FROM swarm.streams
      WHERE stream_id = ${route.streamId}::uuid
        AND workspace_id = ${route.workspaceId}::uuid
      FOR UPDATE
    `;
    if (!streamRows[0]) throw new Error("validated stream disappeared");
    const headSeq = Number(streamRows[0].head_seq);
    await afterStep(8);

    await beforeStep(9);
    const timeRows = await tx<{ now_ms: string | number }[]>`
      SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS now_ms
    `;
    let now = Number(timeRows[0]?.now_ms);
    const workspaceWire =
      (WORKSPACE_COMMAND_KINDS as readonly string[]).includes(command.kind)
        ? command as ConnectCommand
        : null;
    let prepared: PreparedWorkspace | null = null;
    let priorRow: Record<string, unknown> | undefined;
    let prior: TaskState | null = null;
    let ctx: DecideCtx | null = null;
    if (workspaceWire !== null) {
      prepared = await prepareWorkspaceCommand(
        tx,
        route,
        auth,
        workspaceWire,
        commandId,
        headSeq,
        now,
        renewalRecovery,
      );
      // Seat admin rename: the reducer admits it for this agent at an Admin's level, under the selected grant.
      if (seatAdminContext !== null) {
        prepared = { ...prepared, ctx: { ...prepared.ctx, seat_admin: { grant_id: seatAdminContext.grant.grant_id,
          grantor_user_id: seatAdminContext.grantor_user_id } } };
      }
    } else {
      const taskCommand = command as Command;
      const taskRows = await tx<Record<string, unknown>[]>`
        SELECT
          task_id, slug, lifecycle, version, epoch, owner,
          lease_expiry, submission, closed_disposition, updated_at
        FROM swarm.tasks
        WHERE stream_id = ${route.streamId}::uuid
          AND task_id = ${taskCommand.task_id}::uuid
        LIMIT 1
      `;
      priorRow = taskRows[0];
      prior = stateFromRow(priorRow);
      ctx = await buildContext(
        tx,
        route,
        auth,
        taskCommand,
        commandId,
        prior,
        headSeq,
        now,
      );
    }
    await afterStep(9);

    await beforeStep(10);
    let outcome: FreshOutcome;
    if (prepared !== null && prepared.command.kind === "set_agent_model") {
      /* The human mirror of declare's two guards below: unchanged sets are
       * accepted no-ops (no event/audit/ledger/charge), and changed values
       * ride the same hourly bucket — keyed by the HUMAN user id, since that
       * is the acting identity here. The reducer still owns authorization;
       * these guards only stop append/charge churn. Compound-keyed read, the
       * ★R1 shape: the row must belong to the routed workspace. */
      const targetPrincipal = prepared.command.principal_id;
      /* Both review arms, same finding: this fast path used to return before the
       * reducer's ownership gate, so an unchanged-value submit ACCEPTED for a
       * principal the caller may not manage — an authorization probe. The fast
       * path now fires only when the caller would pass the reducer's exact gate
       * (owner/admin any; member self-only); anything else falls through and the
       * reducer refuses in its own words, so the refusal shape cannot desync. */
      const currentRows = await tx<
        { model: string | null; owner_user_id: string }[]
      >`
        SELECT model, owner_user_id FROM swarm.agent_principals
        WHERE principal_id = ${targetPrincipal}::uuid
          AND workspace_id = ${route.workspaceId}::uuid
          AND revoked_at IS NULL
      `;
      const currentRow = currentRows[0];
      /* The caller's role and identity are already resolved in scope: the route
       * carries the live membership role, and the auth actor carries the human
       * user id (HUMAN_ONLY refused agent credentials before this point). */
      const callerUserId = auth.actor.user;
      const callerMayManage = currentRow !== undefined && callerUserId !== null && (
        route.membershipRole === "owner" ||
        route.membershipRole === "admin" ||
        currentRow.owner_user_id === callerUserId
      );
      if (
        callerMayManage &&
        (currentRow.model ?? null) === prepared.command.model
      ) {
        return {
          status: 200,
          body: {
            status: "accepted",
            ok: true,
            event_ids: [],
            events: [],
            unchanged: true,
            workspace_id: route.workspaceId,
            min_client_version: minClientVersion,
          },
        };
      }
      const setBucket = await incrementRateBucket(
        tx,
        `model:set:user:${auth.actor.user}`,
        MODEL_DECLARE_RATE_LIMIT_PER_HOUR,
      );
      if (setBucket.count > MODEL_DECLARE_RATE_LIMIT_PER_HOUR) {
        const detail =
          `model set limit ${MODEL_DECLARE_RATE_LIMIT_PER_HOUR} changes/hour; resets at ${setBucket.resetsAt}`;
        await insertAudit(tx, {
          auth,
          commandKind: kind,
          workspaceId: route.workspaceId,
          streamId: route.streamId,
          outcome: "rate_limit",
          reason: "rate_limited",
          detail,
        });
        return decided({
          status: 429,
          body: {
            error: "rate_limited",
            message: `Model change refused: ${detail}.`,
            limit: MODEL_DECLARE_RATE_LIMIT_PER_HOUR,
            resets_at: setBucket.resetsAt,
          },
        });
      }
    }
    if (prepared !== null && prepared.command.kind === "submit_feedback") {
      /* Two guards BEFORE the reducer, the declare/set pattern:
       *
       * An EXACT duplicate body from the same reporter within the hour is an
       * accepted no-op — retry storms (a client re-running a script, a stuck
       * loop) would otherwise fill the table with identical rows. Feedback
       * that legitimately repeats across hours or with different wording is
       * NOT suppressed; repetition is itself signal. Compared against the
       * projection-target table, not folded stream state (the backfill
       * lesson). Changed submissions ride the shared hourly bucket, keyed by
       * principal for agents (token ids rotate) and user id for humans. */
      const reporterKey = auth.agent !== null
        ? `agent:${auth.agent.principal_id}`
        : `user:${auth.actor.user}`;
      const reporterUuid = auth.agent !== null
        ? auth.agent.principal_id
        : auth.actor.user;
      if (reporterUuid !== null) {
        const duplicateRows = await tx<{ feedback_id: string }[]>`
          SELECT feedback_id FROM swarm.feedback
          WHERE workspace_id = ${route.workspaceId}::uuid
            AND reporter_id = ${reporterUuid}::uuid
            AND body = ${prepared.command.body}
            AND created_at > statement_timestamp() - interval '1 hour'
          LIMIT 1
        `;
        if (duplicateRows.length > 0) {
          return {
            status: 200,
            body: {
              status: "accepted",
              ok: true,
              event_ids: [],
              events: [],
              duplicate: true,
              message:
                "This feedback matches one you sent within the hour, so it was not recorded twice. It is already with the operators of this deployment.",
              workspace_id: route.workspaceId,
              min_client_version: minClientVersion,
            },
          };
        }
        const feedbackBucket = await incrementRateBucket(
          tx,
          `feedback:${reporterKey}`,
          FEEDBACK_RATE_LIMIT_PER_HOUR,
        );
        if (feedbackBucket.count > FEEDBACK_RATE_LIMIT_PER_HOUR) {
          const detail =
            `feedback limit ${FEEDBACK_RATE_LIMIT_PER_HOUR}/hour; resets at ${feedbackBucket.resetsAt}`;
          await insertAudit(tx, {
            auth,
            commandKind: kind,
            workspaceId: route.workspaceId,
            streamId: route.streamId,
            outcome: "rate_limit",
            reason: "rate_limited",
            detail,
          });
          return decided({
            status: 429,
            body: {
              error: "rate_limited",
              message: `Feedback refused: ${detail}.`,
              limit: FEEDBACK_RATE_LIMIT_PER_HOUR,
              resets_at: feedbackBucket.resetsAt,
            },
          });
        }
      }
    }
    if (prepared !== null && prepared.command.kind === "declare_agent_model") {
      /* Two abuse guards (landing-round finding 4), both BEFORE the reducer:
       *
       * Unchanged declarations are accepted no-ops with NO event, audit,
       * ledger, or charge — every listener redeclares at every start, and the
       * steady state is "same label again". Compared against the TABLE the
       * projection targets, not folded stream state: out-of-band backfills
       * exist, and suppressing against a stream value the table does not hold
       * would strand the table. Changed values ride the file lane's
       * per-principal hourly bucket, keyed by PRINCIPAL because token ids
       * rotate (★R9.6's lesson). */
      const declaringPrincipal = auth.agent?.principal_id ?? null;
      if (declaringPrincipal !== null) {
        const currentRows = await tx<{ model: string | null }[]>`
          SELECT model FROM swarm.agent_principals
          WHERE principal_id = ${declaringPrincipal}::uuid
            AND workspace_id = ${route.workspaceId}::uuid
            AND revoked_at IS NULL
        `;
        const currentRow = currentRows[0];
        if (
          currentRow !== undefined &&
          (currentRow.model ?? null) === prepared.command.model
        ) {
          return {
            status: 200,
            body: {
              status: "accepted",
              ok: true,
              event_ids: [],
              events: [],
              unchanged: true,
              workspace_id: route.workspaceId,
              min_client_version: minClientVersion,
            },
          };
        }
        const declareBucket = await incrementRateBucket(
          tx,
          `model:declare:agent:${declaringPrincipal}`,
          MODEL_DECLARE_RATE_LIMIT_PER_HOUR,
        );
        if (declareBucket.count > MODEL_DECLARE_RATE_LIMIT_PER_HOUR) {
          const detail =
            `model declaration limit ${MODEL_DECLARE_RATE_LIMIT_PER_HOUR} changes/hour; resets at ${declareBucket.resetsAt}`;
          await insertAudit(tx, {
            auth,
            commandKind: kind,
            workspaceId: route.workspaceId,
            streamId: route.streamId,
            outcome: "rate_limit",
            reason: "rate_limited",
            detail,
          });
          return decided({
            status: 429,
            body: {
              error: "rate_limited",
              message: `Declaration refused: ${detail}.`,
              limit: MODEL_DECLARE_RATE_LIMIT_PER_HOUR,
              resets_at: declareBucket.resetsAt,
            },
          });
        }
      }
    }
    if (prepared !== null) {
      let decision = decideWorkspace(
        prepared.state,
        prepared.command,
        prepared.ctx,
      ) as Decision; const lockedRefusal = decision.ok && prepared.command.kind === "accept_invitation" ? await legacyAcceptLockedFence(tx, route, auth, prepared.invitationHash) : null; if (lockedRefusal !== null) { await insertAudit(tx, { auth, commandKind: kind, workspaceId: route.workspaceId, streamId: route.streamId, outcome: "authz", reason: lockedRefusal.error, hash }); return { status: 403, body: { error: lockedRefusal.error, message: lockedRefusal.message } }; }
      if (
        decision.ok &&
        prepared.command.kind === "accept_invitation" &&
        !await consumeInvitation(tx, prepared, auth, now)
      ) {
        const retryTime = await tx<{ now_ms: string | number }[]>`
          SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS now_ms
        `;
        now = Number(retryTime[0]?.now_ms);
        prepared = await prepareWorkspaceCommand(
          tx,
          route,
          auth,
          workspaceWire!,
          commandId,
          headSeq,
          now,
        );
        decision = decideWorkspace(
          prepared.state,
          prepared.command,
          prepared.ctx,
        ) as Decision;
        if (decision.ok) {
          throw new Error("invitation atomic consumption lost without a domain state change");
        }
      }
      // Same shape as the invitation consumption above: the fence is the
      // authority on who won, so a loser re-reads state and re-decides, which
      // turns the race into a named domain refusal instead of a 500.
      if (
        decision.ok &&
        prepared.command.kind === RENEW_AGENT_TOKEN_KIND &&
        !await fenceRenewal(tx, prepared, auth, decision.events, now)
      ) {
        const retryTime = await tx<{ now_ms: string | number }[]>`
          SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint AS now_ms
        `;
        now = Number(retryTime[0]?.now_ms);
        prepared = await prepareWorkspaceCommand(
          tx,
          route,
          auth,
          workspaceWire!,
          commandId,
          headSeq,
          now,
          false,
          false,
        );
        decision = decideWorkspace(
          prepared.state,
          prepared.command,
          prepared.ctx,
        ) as Decision;
        if (decision.ok) {
          throw new Error("renewal fence lost without a domain state change");
        }
      }
      const response: StoredResponse = decision.ok
        ? {
          ok: true,
          event_ids: decision.events.map((event) => event.event_id),
          ...(prepared.command.kind === "invite_member"
            ? { invitation_id: prepared.command.invitation_id }
            : prepared.command.kind === "create_agent_principal"
            ? { principal_id: prepared.command.principal_id }
            : prepared.command.kind === "mint_agent_token"
            ? {
              token_id: prepared.command.token_id,
              principal_id: prepared.command.principal_id,
              run_id: prepared.command.run_id,
              /* ★ expires_at IS WHAT MAKES THE CREDENTIAL RENEWABLE, AND IT WAS MISSING.
               *
               * Without it, the whole of §2.3 is unreachable through the documented way of
               * giving an agent a credential. src/cloud/renewal.ts `due()` returns false the
               * moment `expiresAt === null` — deliberately, because renewing on an unknown
               * deadline would supersede a predecessor that might have had fifty-nine good
               * minutes left. So a minted credential never renewed proactively, ran to its
               * TTL, and the agent stopped. That is the exact failure renewal exists to
               * prevent, reached through the front door.
               *
               * FOUND BY DOGFOODING, not by a test: a 120s credential was minted, used at
               * 105s, and no successor was ever written to the agent credential store. The
               * suites never caught it because they drive renewal by constructing the
               * artifact themselves rather than by taking what mint actually returns.
               *
               * `renewal.ts`'s own comment asserted the opposite — "cswarm token mint and the
               * connect page both state the expiry now" — which is how it stayed invisible.
               * A comment claiming a field exists is not the field existing.
               *
               * Read off the EVENT payload, the same source renewalReplayFields uses, rather
               * than recomputed from ttl_ms here: two derivations of one instant drift, and
               * the event is what the database actually stored. The client's artifact parser
               * already accepts this shape — it has exactly two, with and without this key. */
              ...(typeof record(decision.events[0]?.payload)?.expires_at === "number"
                ? {
                  expires_at: new Date(
                    record(decision.events[0]?.payload)!.expires_at as number,
                  ).toISOString(),
                }
                : {}),
              connection_expires_at: null,
              connection_expired_at: null,
              grant_kind: prepared.command.renewal_kind,
              horizon_expires_at: prepared.command.renewal_horizon_ms === null
                ? null
                : new Date(
                  now + prepared.command.renewal_horizon_ms,
                ).toISOString(),
              successors_remaining:
                prepared.command.renewal_kind === "standing"
                  ? null
                  : RENEWAL_MAX_SUCCESSORS_DEFAULT,
            }
            : prepared.command.kind === RENEW_AGENT_TOKEN_KIND
            ? renewalReplayFields(prepared, decision.events)
            : { workspace_id: route.workspaceId }),
        }
        : {
          ok: false,
          reason: decision.reason,
          detail: decision.detail,
          class: decision.class,
          event_ids: decision.events.map((event) => event.event_id),
        };
      outcome = {
        status: "fresh",
        decision,
        response,
        events: decision.events,
      };
    } else {
      outcome = applyCommand(
        new Map(),
        prior,
        command as Command,
        ctx!,
      ) as FreshOutcome;
      if (outcome.status !== "fresh") {
        throw new Error("empty in-memory ledger unexpectedly replayed/conflicted");
      }
    }
    await afterStep(10);

    if (!outcome.decision.ok && outcome.decision.class === "authz") {
      if (seatAdminContext) {
        // Committed only after the business savepoint rolls back, with the grantor's history.
        const value = seatAdminContext, reason = outcome.decision.reason;
        throw new LocalAuditedRefused({ status: 403, body: { error: "forbidden" } }, { auth, commandKind: kind, workspaceId: route.workspaceId,
          streamId: route.streamId, outcome: "authz", reason, hash,
          detail: seatAdminAuditDetail(value, [ignoredIdentity, outcome.decision.detail].filter(Boolean).join("; ")) },
          (outer: Sql) => recordSeatAdminAction(outer, { authorized: value, agent_principal_id: auth.actor.agent_principal!, agent_run_id: auth.actor.run,
            command_id: commandId, kind, workspace_id: route.workspaceId, target_kind: seatAdminTarget(kind, command, route.workspaceId).kind, target_id: seatAdminTarget(kind, command, route.workspaceId).id,
            outcome: "refused", reason_code: reason, request_digest: hash }));
      }
      await insertAudit(tx, {
        auth,
        commandKind: kind,
        workspaceId: route.workspaceId,
        streamId: route.streamId,
        outcome: "authz",
        reason: outcome.decision.reason,
        detail: [ignoredIdentity, outcome.decision.detail].filter(Boolean).join("; "),
        hash,
      });
      return { status: 403, body: { error: "forbidden" } };
    }

    // Free-tier ceilings are charged only against a command that would
    // otherwise be accepted: a caller who is not entitled to invite is refused
    // above and never learns anything about the workspace's remaining budget.
    // Nothing is appended or ledgered when a ceiling refuses, so a retry after
    // the window rolls over is the same fresh command.
    if (outcome.decision.ok) {
      const budget = await enforceFreeTierBudget(tx, auth, route, command, hash);
      if (budget !== null) return decided(budget);
    }

    await beforeStep(11);
    await appendEvents(tx, outcome.events);
    if (outcome.events.length > 0) {
      await tx`
        UPDATE swarm.streams
        SET head_seq = ${headSeq + outcome.events.length}
        WHERE stream_id = ${route.streamId}::uuid
      `;
    }
    await afterStep(11);

    await beforeStep(12);
    if (prepared !== null) {
      await updateWorkspaceProjection(tx, route, prepared, outcome.events, hash, localState.localPlan);
    } else {
      await updateProjection(
        tx,
        route,
        prior,
        priorRow?.updated_at instanceof Date ? priorRow.updated_at : null,
        outcome.events,
        now,
      );
    }
    await afterStep(12);

    await beforeStep(13);
    if (prepared === null) {
      await applyEventSideEffects(tx, outcome.events);
    }
    if (
      outcome.decision.ok &&
      auth.agent !== null &&
      prepared?.command.kind !== RENEW_AGENT_TOKEN_KIND
    ) {
      timer.mark("grant_start");
      await tx`
        SELECT swarm.record_renewal_grant_use(
          ${auth.agent.token_id}::uuid,
          ${auth.agent.device_id}::uuid,
          NULL
        )
      `;
      timer.mark("grant_end");
    }
    await afterStep(13);

    await beforeStep(14);
    const inserted = await tx<{ command_id: string }[]>`
      INSERT INTO swarm.idempotency_keys (
        principal_kind, principal_id, command_id,
        workspace_id, stream_id, request_hash, response
      ) VALUES (
        ${auth.credentialKind},
        ${canonicalPrincipal(auth.actor)},
        ${commandId},
        ${route.workspaceId}::uuid,
        ${route.streamId}::uuid,
        ${hash},
        ${tx.json(outcome.response as unknown as postgres.JSONValue)}::jsonb
      )
      -- The conflict target already exists in exactly one legitimate case: a
      -- renewal recovery, where this command id's stored response named a
      -- successor that was never delivered and has just been replaced. Its
      -- response must be overwritten or the NEXT retry would replay the dead
      -- successor's ids for ever. Every other conflict is a concurrent writer
      -- and must still lose: with the flag false the WHERE excludes the row,
      -- nothing is returned, and LedgerRace is raised exactly as before.
      ON CONFLICT (principal_kind, principal_id, command_id) DO UPDATE
        SET response = EXCLUDED.response
        WHERE ${renewalRecovery}
      RETURNING command_id
    `;
    if (inserted.length === 0) {
      throw new LedgerRace(
        auth,
        commandId,
        kind,
        route.workspaceId,
        route.streamId,
        hash,
      );
    }
    await insertAudit(tx, {
      auth,
      commandKind: kind,
      workspaceId: route.workspaceId,
      streamId: route.streamId,
      outcome: outcome.decision.ok ? "accepted" : "domain",
      reason: outcome.decision.ok ? null : outcome.decision.reason,
      detail: seatAdminContext
        ? seatAdminAuditDetail(seatAdminContext, [ignoredIdentity, outcome.decision.ok ? null : outcome.decision.detail].filter(Boolean).join("; "))
        : [
          ignoredIdentity,
          outcome.decision.ok ? null : outcome.decision.detail,
        ].filter(Boolean).join("; "),
      hash,
    });
    // The grantor's history, in this same transaction as the action and its ledger row.
    if (seatAdminContext) await recordSeatAdminAction(tx, { authorized: seatAdminContext, agent_principal_id: auth.actor.agent_principal!,
      agent_run_id: auth.actor.run, command_id: commandId, kind, workspace_id: route.workspaceId,
      target_kind: seatAdminTarget(kind, command, route.workspaceId).kind, target_id: seatAdminTarget(kind, command, route.workspaceId).id,
      outcome: outcome.decision.ok ? "accepted" : "refused",
      reason_code: outcome.decision.ok ? null : outcome.decision.reason, request_digest: hash });

    // §8 spend proxies, charged on the accepted path only. A command the
    // reducer refused created no cost, and metering refusals would let a caller
    // with no entitlement at all drive the platform into signup-paused.
    const spendProxy = SPEND_PROXY_BY_COMMAND[command.kind];
    if (outcome.decision.ok && spendProxy !== undefined) {
      await chargeSpend(tx, spendProxy);
    }
    await afterStep(14);

    await beforeStep(15);
    const freshOnly: Record<string, unknown> = {};
    if (prepared?.command.kind === "invite_member") {
      freshOnly.invitation_token = prepared.invitationToken;
      const inviters = await tx<{ display_name: string }[]>`
        SELECT display_name
        FROM swarm.users
        WHERE user_id = ${auth.actor.user}::uuid
        LIMIT 1
      `;
      freshOnly.workspace_id = route.workspaceId;
      freshOnly.workspace_name = displayLabel(
        prepared.state.workspace.name,
        "this swarm",
      );
      freshOnly.inviter_display_name = displayLabel(
        inviters[0]?.display_name,
        "the inviter",
      );
      freshOnly.inviter_user_id = auth.actor.user;
    } else if (
      prepared?.command.kind === "mint_agent_token" ||
      prepared?.command.kind === RENEW_AGENT_TOKEN_KIND
    ) {
      freshOnly.agent_token = prepared.agentToken;
      const wakePrincipalId = prepared.command.kind === "mint_agent_token"
        ? prepared.command.principal_id
        : auth.agent?.principal_id;
      if (typeof wakePrincipalId === "string") {
        Object.assign(
          freshOnly,
          await optionalWakeForPrincipal(tx, wakePrincipalId),
        );
      }
    }
    const result: HttpResult =
      prepared?.command.kind === "accept_invitation" && !outcome.decision.ok
        ? { status: 403, body: { error: "forbidden" } }
        : outcome.decision.ok
      ? {
        status: 200,
        body: {
          status: "accepted",
          ...outcome.response,
          events: outcome.events,
          min_client_version: minClientVersion,
          ...freshOnly,
        },
      }
      : {
        status: 200,
        body: {
          status: "rejected",
          ...outcome.response,
          min_client_version: minClientVersion,
        },
      };
    await afterStep(15);
    timer.mark("body_end");
    return !outcome.decision.ok ? decided(result) : result;
    };
    return agentTokenHash === null ? await executeAuthenticated(tx) : await tx.savepoint(executeAuthenticated);
    } catch (error) {
      if (!(error instanceof LocalAuditedRefused)) throw error;
      if (!agentTokenHash || !localState.localPlan || !localState.authenticatedAgent) throw error;
      // No credential stamping on this recheck. The final session fence below
      // also runs before this outer transaction can retain its one audit row.
      if (!await recheckLocalCredential(tx, agentTokenHash, localState.localPlan)) throw new LocalCredentialDenied(true);
      await insertAudit(tx, error.audit);
      if (error.after) await error.after(tx);
      return decided(error.result);
    }
    })();
    const localBody=record(result.body);
    const successfulRenewal = recoverSavedPending || (result.status >= 200 && result.status < 300
      && localBody?.status === 'accepted' && localBody?.ok === true);
    if (agentTokenHash!==null && (result.status>=400 || localBody?.ok===false || localBody?.status==='rejected'
      || localBody?.status==='refused' || record(localBody?.result)?.status==='refused')
      && (outcome.value.kind!=='decided' || outcome.value.result!==result)) throw new LocalCommandRefused(result);
    if (
      !recoverSavedPending && result.status >= 200 && result.status < 300 && localState.authenticatedAgent !== null
      && (kind !== RENEW_AGENT_TOKEN_KIND || successfulRenewal)
    ) {
      const suppressPrivatePresence = await isPrivateChannelAgentCommand(
        tx,
        String(body.workspace_id ?? ""),
        kind,
        localBody,
      );
      if (!suppressPrivatePresence) {
        await recordAgentPresence(
          tx,
          localState.authenticatedAgent,
          body.client_build,
          acceptedPresenceRoute,
        );
      }
    } else if (
      !recoverSavedPending && result.status >= 200 && result.status < 300 && localState.hostedAgent !== null
      && localBody?.ok !== false && localBody?.status !== "rejected" && localBody?.status !== "refused"
      && record(localBody?.result)?.status !== "refused"
    ) {
      const suppressPrivatePresence = await isHostedNonPublicCommand(
        tx,
        String(body.workspace_id ?? ""),
        kind,
        localBody,
      );
      if (!suppressPrivatePresence) {
        await recordHostedCoarsePresence(
          tx,
          localState.hostedAgent.workspaceId,
          localState.hostedAgent.principalId,
        );
      }
    }
    if (
      hostedSeatCapability !== null &&
      localState.hostedAgent !== null &&
      (kind === "post_signal" || kind === "ask_choice") &&
      result.status >= 200 &&
      result.status < 300
    ) {
      const finalHostedSeat = await revalidateHostedSeatCommand(tx, hostedSeatCapability);
      if (finalHostedSeat === null) {
        throw new LocalCommandRefused({ status: 403, body: { error: "forbidden" } });
      }
    }
    if (agentTokenHash!==null && localState.localPlan && localState.authenticatedAgent && !['renew_agent_token','revoke_agent_token','revoke_agent_principal','acquire_agent_session','release_agent_session'].includes(kind)) {
      const finalAgent=await recheckLocalCredential(tx,agentTokenHash,localState.localPlan);
      if (!finalAgent) throw new LocalCredentialDenied(true);
    }
    if (agentTokenHash!==null && localState.authenticatedAgent && kind===RENEW_AGENT_TOKEN_KIND) {
      if (recoverSavedPending && localState.localPlan && !await loadAgentCredential(tx,agentTokenHash,localState.localPlan,true))
        throw new LocalCredentialDenied(true);
      if (!successfulRenewal && (!localState.localPlan
        || !await recheckLocalCredential(tx, agentTokenHash, localState.localPlan, true)))
        throw new LocalCredentialDenied(true);
      if (successfulRenewal) {
      // Issuance intentionally adds one owned token to discovery. Recheck the
      // original proof and family after INSERT/ledger/presence waits without
      // adopting a newly discovered external row or stamping the successor.
      const current=await tx`SELECT t.token_id FROM swarm.agent_tokens t
        JOIN swarm.agent_principals p USING(principal_id)
        JOIN swarm.agent_runs r ON r.run_id=t.run_id AND r.principal_id=t.principal_id
        JOIN swarm.devices d USING(device_id) JOIN swarm.renewal_grants g USING(renewal_grant_id)
        WHERE t.token_hash=${agentTokenHash} AND t.token_id=${localState.authenticatedAgent.token_id}::uuid
          AND p.revoked_at IS NULL AND r.ended_at IS NULL AND d.revoked_at IS NULL
          AND t.revoked_at IS NULL AND NOT t.surrender_only
          AND p.transport='local' AND NOT p.turn_only AND d.user_id=p.owner_user_id
          AND ROW(g.principal_id,g.run_id,g.workspace_id,g.created_by)=ROW(t.principal_id,t.run_id,p.workspace_id,p.owner_user_id)
          AND (g.bound_device_id IS NULL OR g.bound_device_id=d.device_id)
          AND g.revoked_at IS NULL AND NOT g.suspension_active AND g.connection_expired_at IS NULL
          AND (g.connection_expires_at IS NULL OR g.connection_expires_at>clock_timestamp())
          AND (g.kind='standing' OR g.horizon_expires_at>clock_timestamp())
          AND (t.expires_at>clock_timestamp() OR (g.kind='standing' AND (g.connection_expires_at IS NULL OR g.connection_expires_at>clock_timestamp()) AND t.first_used_at IS NOT NULL))
          AND swarm.local_parent_connection_live(t.parent_admin_grant_id)
          AND swarm.local_parent_connection_live(p.parent_admin_grant_id)
          AND swarm.admin_child_scopes_live(t.parent_admin_grant_id,t.scopes)
          AND swarm.admin_child_scopes_live(p.parent_admin_grant_id,t.scopes)
          AND NOT EXISTS(SELECT 1 FROM swarm.revocation_tombstones z WHERE (z.kind,z.target_id) IN
            (('token',t.token_id),('principal',p.principal_id),('run',r.run_id),('device',d.device_id),
             ('renewal_grant',g.renewal_grant_id),('membership',p.owner_user_id),('lineage',t.lineage_id),('family',t.lineage_id)))`;
      if(!current.length) {
        const known=await tx<{credential_invalid:boolean}[]>`SELECT
          (t.revoked_at IS NOT NULL OR t.surrender_only OR g.revoked_at IS NOT NULL OR g.suspension_active
            OR g.connection_expired_at IS NOT NULL OR g.connection_expires_at<=clock_timestamp()) IS TRUE AS credential_invalid
          FROM swarm.agent_tokens t LEFT JOIN swarm.renewal_grants g ON g.renewal_grant_id=t.renewal_grant_id
          WHERE t.token_hash=${agentTokenHash}`;
        throw new LocalCredentialDenied(known[0]?.credential_invalid===true);
      }
      }
    }
    if(localState.authenticatedAgent && agentTokenHash && !isAgentSessionProofExempt(kind)
      && !['release_agent_session','revoke_agent_token','revoke_agent_principal'].includes(kind)) {
      const currentSession=await enforceAgentSessionProof(tx,{
        principalId:localState.authenticatedAgent.principal_id,workspaceId:localState.authenticatedAgent.principal_workspace_id,
        proofParse:sessionProofParse,managedAt:localState.authenticatedAgent.managed_at,connectionOnly:kind===RENEW_AGENT_TOKEN_KIND,recheckOnly:true,
      });
      if(!currentSession.ok) throw new LocalCommandRefused({
        status:currentSession.status,body:{error:currentSession.error},
      });
    }
    if (kind===REGISTER_AGENT_SEAT_KIND && joinCredentialHash && localState.localPlan && localBody?.status==='accepted') {
      const original=localState.localPlan.snapshot.joins?.[0];
      const current=await tx`SELECT c.id FROM swarm.agent_join_credentials c
        JOIN swarm.agent_principals p ON p.principal_id=c.registrar_principal_id
        JOIN swarm.agent_runs r ON r.run_id=c.registrar_run_id AND r.principal_id=p.principal_id
        JOIN swarm.devices d USING(device_id) JOIN swarm.workspaces w ON w.workspace_id=c.workspace_id
        JOIN swarm.memberships m ON m.workspace_id=c.workspace_id AND m.user_id=c.owner_user_id
        WHERE c.credential_hash=${joinCredentialHash} AND c.id=${original?.credential ?? null}::uuid
          AND c.revoked_at IS NULL AND c.expires_at>clock_timestamp() AND p.revoked_at IS NULL
          AND p.owner_user_id=c.owner_user_id AND p.workspace_id=c.workspace_id
          AND r.ended_at IS NULL AND d.revoked_at IS NULL AND m.revoked_at IS NULL AND w.archived_at IS NULL
          AND swarm.admin_child_live(p.parent_admin_grant_id,p.workspace_id)
          AND EXISTS(SELECT 1 FROM swarm.agent_tokens issued JOIN swarm.renewal_grants g USING(renewal_grant_id)
            WHERE issued.token_id=${typeof localBody.token_id==='string'?localBody.token_id:null}::uuid
              AND issued.principal_id=${typeof localBody.principal_id==='string'?localBody.principal_id:null}::uuid
              AND issued.run_id=${typeof localBody.run_id==='string'?localBody.run_id:null}::uuid
              AND issued.revoked_at IS NULL AND issued.expires_at>clock_timestamp() AND g.revoked_at IS NULL AND NOT g.suspension_active
              AND g.connection_expired_at IS NULL AND (g.connection_expires_at IS NULL OR g.connection_expires_at>clock_timestamp()))`;
      if(!current.length) throw new LocalCommandRefused({status:403,body:{error:'forbidden'}});
    }
    if (localState.authenticatedAgent && !isAgentSessionProofExempt(kind) && !['acquire_agent_session','release_agent_session'].includes(kind)) {
      const finalSession=await enforceAgentSessionProof(tx,{principalId:localState.authenticatedAgent.principal_id,
        workspaceId:localState.authenticatedAgent.principal_workspace_id,proofParse:sessionProofParse,connectionOnly:kind===RENEW_AGENT_TOKEN_KIND,recheckOnly:true});
      if(!finalSession.ok) throw new LocalCommandRefused({status:finalSession.status,body:{error:finalSession.error}});
    }
    if (localState.pendingAskWithdrawalRelease !== null && result.status >= 200 && result.status < 300) {
      const check = localState.pendingAskWithdrawalRelease;
      // Fresh paths (standalone withdraw_ask and both replacement forms) require the old ask's
      // deadline (`until`) to still be in the future on the database clock (`clock_timestamp()`)
      // right here after the last receipt, audit, spend write and final credential fence; replay
      // paths deliberately omit the deadline check.
      const oldRefusal = await reauthorizeAskWithdrawalRelease(
        tx,
        check.route.workspaceId,
        check.actorKind,
        check.actorId,
        check.oldSignalId,
        check.newSignalId,
        !check.isReplay,
      );
      if (oldRefusal !== null) {
        throw new LocalCommandRefused(
          oldRefusal,
          check.isReplay ? null : {
            auth: check.auth,
            commandKind: check.commandKind,
            workspaceId: check.route.workspaceId,
            streamId: check.route.streamId,
            outcome: "authz",
            reason: "ask_not_found",
            detail: check.detail,
            hash: check.hash,
            channelIds: check.refusalAuditChannelIds,
          },
        );
      }
      if (check.newSignalId !== null) {
        const destRefusal = await reauthorizeAskReplacementDestination(tx, check.route, check.auth, {
          newSignalId: check.newSignalId,
          suppliedConversationId: check.suppliedConversationId,
          suppliedChannel: check.suppliedChannel,
          expectedChannelId: check.expectedChannelId,
        });
        if (destRefusal !== null) {
          throw new LocalCommandRefused(
            destRefusal,
            check.isReplay ? null : {
              auth: check.auth,
              commandKind: check.commandKind,
              workspaceId: check.route.workspaceId,
              streamId: check.route.streamId,
              outcome: destRefusal.status === 404 || destRefusal.status === 403 ? "authz" : "domain",
              reason: String(destRefusal.body.error ?? "forbidden"),
              detail: check.detail,
              hash: check.hash,
              channelIds: check.refusalAuditChannelIds,
            },
          );
        }
      }
    }
    return result;
  }).catch((error: unknown): HttpResult => {
    // postgres.js rejects begin only after rollback: no authority/content,
    // idempotency, presence, audit or notice effects survive this refusal.
    renewalSupersededAlert = null;
    pendingBrainTouch = null;
    // Discovery rejects malformed target/family bindings before authorization.
    // Only this owned code/detail pair is a refusal; never expose which binding
    // failed, retry it, or turn unrelated invalid-parameter errors into denials.
    const failure = record(error);
    if (failure?.code === '22023' && failure.detail === 'LOCAL_DISCOVERY_BINDING') {
      logLocalDiscoveryBindingRefusal();
      return {status:403,body:{error:'forbidden'}};
    }
    if (error instanceof LocalCredentialDenied) localCredentialDenied = true;
    if (error instanceof LocalCredentialDenied
      && (kind===CLAIM_AGENT_INBOX_KIND || kind===ACK_AGENT_DELIVERY_KIND))
      return {status:403,body:{error:'delivery_unavailable'}};
    if (error instanceof LocalCredentialDenied) return error.credentialInvalid
      ? {status:401,body:{error:'unauthenticated'}}
      : {status:403,body:{error:'forbidden'}};
    if (error instanceof LocalCommandRefused) {
      refusedAudit = error.audit;
      return error.result;
    }
    if (error instanceof HouseholdContentServiceUpdating) {
      return { status: 503, headers: { "retry-after": "1" }, body: HouseholdContentServiceUpdating.body };
    }
    throw error;
  }));
  timer.mark("end");
  const slow = slowCommandLine({ commandKind: kind, knownKinds: SLOW_LOG_COMMAND_KINDS, timer, status: response.status,
    requestId: commandRequestIds.get(body) ?? crypto.randomUUID() });
  if (slow !== null) console.log(slow);
  if (refusedAudit !== null) {
    const auditToRecord = refusedAudit;
    try {
      await withBestEffortAlertTransaction((auditTx) => insertAudit(auditTx, auditToRecord));
    } catch (auditError) {
      console.error("rolled_back_refusal_audit_failed", safeError(auditError));
    }
  }
  if (localCredentialDenied && agentTokenHash !== null) {
    // Failure path only: discovery's RAISE aborted the refused transaction.
    await reportRevokedLocalCredential(withBestEffortAlertTransaction, agentTokenHash);
  }
  if (renewalSupersededAlert !== null) {
    const alertTarget = renewalSupersededAlert as { workspaceId: string; principalId: string };
    await recordBestEffortSystemAlert(
      withBestEffortAlertTransaction,
      alertTarget.workspaceId,
      "local_renewal_superseded",
      alertTarget.principalId,
    );
  }
  const settledBrainTouch = pendingBrainTouch as {
    tool: BrainTouchTool;
    outcome: BrainTouchOutcome;
    workspaceId: string;
    seatId: string;
    expectedResponse: HttpResult;
  } | null;
  if (
    settledBrainTouch !== null &&
    !(recoverSavedPending && response.status === 204) &&
    response === settledBrainTouch.expectedResponse &&
    response.replayed !== true
  ) {
    scheduleBrainTouch({
      tool: settledBrainTouch.tool,
      transport: brainTransport,
      outcome: settledBrainTouch.outcome,
      workspaceId: settledBrainTouch.workspaceId,
      seatId: settledBrainTouch.seatId,
      // command and read run in separate edge isolates; cross-worker ordered log
      // aggregation resolves read_before_write instead of guessing false here.
      readBeforeWrite: null,
    });
  }
  return recoverSavedPending && response.status===204
    ? await handleTransaction(body,verifiedHuman,agentTokenHash,joinCredentialHash,sessionProofParse,acquireProofParse,hostedSeatCapability,brainTransport)
    : response;
}

/** Persist one allowlisted failure row after the command transaction is gone. */
async function insertCommandFailure(
  failure: DurableCommandFailure,
): Promise<void> {
  /* handleTransaction's db.begin promise rejects only after postgres.js has
   * rolled that transaction back. Using the pool here therefore obtains a
   * usable connection outside it. This is one autocommit INSERT: no BEGIN,
   * role setup, retry, or second diagnostic round trip can amplify an outage. */
  await db`
    INSERT INTO swarm.command_failures (
      command_kind, reason, db_code, detail, request_id
    ) VALUES (
      ${failure.command_kind},
      ${failure.reason},
      ${failure.db_code},
      ${failure.detail},
      ${failure.request_id}::uuid
    )
  `;
}

import { presentsAdminCredential } from "../_shared/admin-credential-boundary.ts";
import { createAdminHttpHandler } from '../_shared/admin-http.ts';
import { adminAccessState, adminDbRole, adminSecurityFailure, type AdminAuditKind } from '../_shared/admin-oauth-db.ts';
import { admitAdminRequest } from './admin-admission.ts';
import { createAdminWorkerChannel } from './admin-worker-delivery.ts';
import type { AdminAdmission } from '../_shared/admin-oauth-auth.ts';

const adminHttpDependencies = {
  verifier: { verify: admitAdminRequest },
  transact: runAdminOAuthCommand,
  securityFailure: async (reason: Parameters<typeof adminSecurityFailure>[1]) => {
    await db.begin(async tx => { await setTransaction(tx); await adminSecurityFailure(tx, reason); });
  },
};
const handleAdminCommandRequest = createAdminHttpHandler(adminHttpDependencies, 'admin_command');
const handleAdminMcpPost = createAdminHttpHandler(adminHttpDependencies, 'admin_mcp');
export async function handleAdminMcpRequest(request: Request): Promise<Response> {
  if (request.method === 'OPTIONS') return commandPreflight(request, allowedCommandOrigins, commandEnvironment);
  return withCommandCors(request, await handleAdminMcpPost(request), allowedCommandOrigins, commandEnvironment);
}

async function runAdminOAuthCommand(input: AdminInput, admission: AdminAdmission, kind: AdminAuditKind, signal: AbortSignal): Promise<HttpResult> {
  const authentication: AdminAuthentication = { kind: 'oauth', admission };
  try {
    const outcome = await retryLocalAuthTransaction(() => db.begin('isolation level read committed', async tx => {
      await adminDbRole(tx, 'swarm_command');
      const remaining = Math.min(10_000, admission.token.expires_at - Date.now());
      if (remaining <= 0 || signal.aborted) throw new Error('admin_request_expired');
      await tx`SELECT set_config('statement_timeout', ${String(remaining)}, true)`;
      const result = await adminTransaction(tx, input, authentication, kind);
      if (signal.aborted || Date.now() >= admission.token.expires_at) throw new Error('admin_request_expired');
      return result;
    }));
    return outcome.result;
  } catch (error) {
    console.error('admin_command_failed', 'transaction_failed');
    // Replay admission has already committed; rollback cannot make it reusable. A 40P01 caches no result: retryable.
    try { await db.begin(async tx => { await setTransaction(tx); await recordAdminFailure(tx, input, authentication, kind, adminFailureRetryable(error)); }); }
    catch { return adminOAuthFailureResult(error, 'admin_failure_audit_unavailable'); }
    return adminOAuthFailureResult(error, 'admin_command_failed');
  }
}

/** The server's request id for a command, keyed by its parsed body, for the slow-command log line. */
const commandRequestIds = new WeakMap<object, string>();

async function handlePostRequest(request: Request): Promise<Response> {
  const credential = bearer(request);
  if (presentsAdminCredential(request)) {
    return await handleAdminCommandRequest(request);
  }
  if (request.method !== 'POST') return json(405, { error: 'method_not_allowed' });
  const parsed = await readBody(request);
  // Authenticate before validating the body: with no bearer, a body this function can't read is
  // refused as unauthenticated, like any other anonymous command.
  if (!parsed.ok) return credential === null && parsed.response.status === 400 ? json(401, { error: "unauthenticated" }) : parsed.response;
  const body = parsed.body;

  // Ordinary DPoP remains on ordinary authentication. An explicit admin-resource
  // request may enter the verifier even when its token is malformed or foreign.
  // Fresh human account commands also name this resource and keep their own path.
  if (/^DPoP(?:\s|$)/iu.test(request.headers.get('authorization') ?? '') &&
      body.resource === ADMIN_RESOURCE) {
    return await handleAdminCommandRequest(new Request(request, { body: JSON.stringify(body) }));
  }

  const kind = commandKind(body);
  const publicHostedClaim = publicHostedCommandForbidden(kind);
  const bodyClaimsHostedContext = [
    "hosted_capability",
    "hosted_grant_id",
    "hosted_seat_handle",
    "seat_handle",
  ].some((key) => Object.hasOwn(body, key) ||
    Object.hasOwn(record(body.command) ?? {}, key));
  const headerClaimsHostedContext =
    request.headers.has("x-cswarm-hosted-capability") ||
    request.headers.has("x-commonswarm-hosted-capability");
  // This check deliberately precedes bearer classification and GoTrue. Public
  // HTTP input cannot opt into an internal hosted capability by naming one.
  if (publicHostedClaim || bodyClaimsHostedContext || headerClaimsHostedContext) {
    return json(403, { error: "forbidden" });
  }
  const sessionProofParse = parseAgentSessionProofHeaders(request.headers);
  const acquireProofParse = parseAgentSessionAcquireHeaders(request.headers);

let verifiedHuman: VerifiedHuman | null = null;
  let adminSessionBinding: string | null = null;
  let agentTokenHash: Uint8Array | null = null;
  let joinCredentialHash: Uint8Array | null = null;
  if (kind === REGISTER_AGENT_SEAT_KIND) {
    if (credential === null || !AGENT_JOIN_CREDENTIAL_RE.test(credential)) {
      logCommandFailure(
        "command_pre_auth_failure",
        kind,
        "authn",
        "join credential refused",
      );
      return json(403, { error: "forbidden" });
    }
    joinCredentialHash = await sha256(credential);
  } else if (credential === null) {
    logCommandFailure(
      "command_pre_auth_failure",
      kind,
      "authn",
      "missing bearer",
    );
    return json(401, { error: "unauthenticated" });
  } else if (credential.startsWith("swm_join_")) {
    // Exact-kind gate: a join credential authorizes registration and no other
    // command, even when the other command body is malformed or unknown.
    logCommandFailure(
      "command_pre_auth_failure",
      kind,
      "authz",
      "join credential kind forbidden",
    );
    return json(403, { error: "forbidden" });
  } else if (credential.startsWith("swm_agt_")) {
    if (!AGENT_TOKEN_RE.test(credential)) {
      logCommandFailure(
        "command_pre_auth_failure",
        kind,
        "authn",
        "invalid agent token",
      );
      return json(401, { error: "unauthenticated" });
    }
    agentTokenHash = await sha256(credential);
  } else {
    const [
      { data, error },
      { data: claimsData, error: claimsError },
    ] = await Promise.all([
      authClient.auth.getUser(credential),
      authClient.auth.getClaims(credential),
    ]);
    if (error || claimsError || !data.user || !claimsData?.claims) {
      logCommandFailure(
        "command_pre_auth_failure",
        kind,
        "authn",
        "unverified user token",
      );
      return json(401, { error: "unauthenticated" });
    }
    const metadata = record(data.user.user_metadata);
    const email = normalizedEmail(data.user.email);
    const displayNameCandidate = [
      metadata?.full_name,
      metadata?.name,
      metadata?.user_name,
      email?.split("@")[0],
    ].find((value) => typeof value === "string" && value.length > 0);
    const strippedDisplayName = stripControls(
      typeof displayNameCandidate === "string"
        ? displayNameCandidate.replace(ANSI_ESCAPE_GLOBAL_RE, "")
        : null,
    )?.trim().slice(0, 120);
    verifiedHuman = {
      userId: data.user.id,
      email,
      displayName: strippedDisplayName || "Coswarm User",
      identityVerified: data.user.email_confirmed_at !== undefined &&
        data.user.email_confirmed_at !== null,
      interactiveAuthAtSeconds: newestInteractiveAmrSeconds(claimsData.claims),
      sessionId: typeof claimsData.claims.session_id === "string" && UUID_RE.test(claimsData.claims.session_id)
        ? claimsData.claims.session_id.toLowerCase() : null,
    };
    if (typeof claimsData.claims.session_id === "string") {
      adminSessionBinding = await adminDigest({ user_id: data.user.id, session_id: claimsData.claims.session_id });
    }
  }

  // The bearer is classified (and a person's session verified) before the envelope is validated.
  if (
    typeof body.command_id !== "string" ||
    !COMMAND_ID_RE.test(body.command_id)
  ) {
    logCommandFailure(
      "command_pre_auth_failure",
      kind,
      "validation",
      "invalid command_id",
    );
    return json(400, { error: "invalid_request" });
  }

  if (record(body.stream)?.kind === "account") {
    if (verifiedHuman === null || adminSessionBinding === null) return json(403, { error: "credential_kind_forbidden" });
    const identity = verifiedHuman;
    if ((SEAT_ADMIN_COMMAND_KINDS as readonly string[]).includes(String(record(body.command)?.kind))) {
      // With the switch off nothing new can be granted, but a person can always end a grant they hold: turning the
      // switch off pauses agents' authority and must never trap a live grant. Every other end check still applies.
      if (!seatAdminEnabled && record(body.command)?.kind !== "end_seat_admin") {
        return json(404, { error: "seat_admin_unavailable", message: "Agent admin access isn't turned on here." });
      }
      const result = await runSeatAdminCommand(body, {
        user_id: identity.userId, session_binding: adminSessionBinding,
        interactive_at_seconds: identity.interactiveAuthAtSeconds,
        csrf_verified: allowedCommandOrigins.has(request.headers.get("origin") ?? ""),
      }, identity);
      return json(result.status, result.body);
    }
    const result = await runAdminAccountCommand(body, { kind: "human", identity: {
      user_id: identity.userId, session_binding: adminSessionBinding,
      interactive_at_seconds: identity.interactiveAuthAtSeconds,
      csrf_verified: allowedCommandOrigins.has(request.headers.get("origin") ?? ""),
    } }, identity);
    return json(result.status, result.body);
  }

  const requestId = crypto.randomUUID();
  const brainTransport = resolveNonHostedTransport(request.headers);
  if (body !== null && typeof body === "object") commandRequestIds.set(body, requestId);
  try {
    const result = await handleTransaction(
      body,
      verifiedHuman,
      agentTokenHash,
      joinCredentialHash,
      sessionProofParse,
      acquireProofParse,
      null,
      brainTransport,
    );
    /* S4: opportunistic purge-queue drain, AFTER the command's transaction and
     * in its own — a storage outage must never fail the command that happened
     * to trigger the drain. The queue is durable, so a swallowed failure only
     * defers work to the next file command. Bounded to keep latency flat. */
    if ((FILE_COMMAND_KINDS as readonly string[]).includes(kind)) {
      const drain = (async () => {
        try {
          await db.begin(async (drainTx) => {
            await drainTx`
              SELECT
                set_config('role', 'swarm_command', true),
                set_config('search_path', 'swarm, pg_catalog', true)
            `;
            await drainFilePurgeQueue(drainTx, fileStorage(), 10);
          });
        } catch (error) {
          console.error("file purge queue drain failed", safeError(error));
        }
      })();
      /* S4 review item 1: the drain must not delay an already-committed
       * command's response. waitUntil detaches it where the runtime offers
       * that; the fallback await is bounded by the storage fetch's 3s abort,
       * so even a runtime without waitUntil caps the added latency. */
      const runtime = (globalThis as {
        EdgeRuntime?: { waitUntil?: (p: Promise<unknown>) => void };
      }).EdgeRuntime;
      if (typeof runtime?.waitUntil === "function") {
        runtime.waitUntil(drain);
      } else {
        await drain;
      }
    }
    return json(result.status, result.body, result.headers);
  } catch (error) {
    if (error instanceof LedgerRace) {
      try {
        const result = await handleTransaction(body, verifiedHuman, agentTokenHash, joinCredentialHash,
          sessionProofParse, acquireProofParse, null, brainTransport);
        return json(result.status, result.body, result.headers);
      } catch (raceError) {
        console.error("command race resolution failed", safeError(raceError));
      }
    }
    const code = dbCode(error);
    const reason = classifyCommandFailure(error instanceof TestRollback, code);
    logCommandFailure(
      "command_request_failure",
      kind,
      "error",
      reason,
      safeError(error),
      code,
    );
    // 40P01 (deadlock) returns the 503 of 55P03 (maintainer ruling 27); its row keeps
    // db_code 40P01. 40001 (serialization failure) deliberately still falls
    // through to the existing 500 until a retryable-503 change in its own lane.
    const failure = durableCommandFailure({
      commandKind: kind,
      reason,
      code,
      error,
      requestId,
    });
    const result = await finishCommandFailure(
      failure,
      insertCommandFailure,
      (insertError) => {
        console.error("command failure persistence failed", safeError(insertError));
      },
    );
    return json(result.status, result.body);
  }
}

export async function handleRequest(request: Request): Promise<Response> {
  // Browser command calls carry Authorization, apikey and JSON headers, so they
  // are preflighted. OPTIONS must terminate before parsing, auth or database work.
  if (request.method === "OPTIONS") {
    return commandPreflight(request, allowedCommandOrigins, commandEnvironment);
  }
  return withCommandCors(
    request,
    await handlePostRequest(request),
    allowedCommandOrigins,
    commandEnvironment,
  );
}

async function runSeatAdminCommand(input: RequestBody, human: SeatAdminHuman, verified: VerifiedHuman): Promise<HttpResult> {
  try {
    return await retryLocalAuthTransaction(() => db.begin("isolation level read committed", async tx => {
      await setTransaction(tx);
      if (!(await admitHumanSession(tx, verified))) throw new HumanSessionEnded();
      await authenticateHuman(tx, verified);
      return await seatAdminTransaction(tx, input, human);
    }));
  } catch (error) {
    if (error instanceof HumanSessionEnded) return { status: 401, body: { error: "unauthenticated" } };
    console.error("seat_admin_command_failed", safeAdminError(error));
    return { status: 500, body: { error: "seat_admin_command_failed" } };
  }
}

async function runAdminAccountCommand(
  input: AdminInput,
  authentication: AdminAuthentication,
  human: VerifiedHuman | null = null,
): Promise<HttpResult> {
  try {
    const outcome = await retryLocalAuthTransaction(() => db.begin("isolation level read committed", async tx => {
      await setTransaction(tx);
      if (human !== null) {
        if (!(await admitHumanSession(tx, human))) throw new HumanSessionEnded();
        await authenticateHuman(tx, human);
      }
      return await adminTransaction(tx, input, authentication);
    }));
    return outcome.result;
  } catch (error) {
    if (error instanceof HumanSessionEnded) return { status: 401, body: { error: "unauthenticated" } };
    console.error("admin_command_failed", safeAdminError(error));
    // Account failure auditing follows in a fresh transaction after rollback.
    try { await db.begin(async tx => { await setTransaction(tx); await recordAdminFailure(tx, input, authentication); }); }
    catch { return { status: 500, body: { error: "admin_failure_audit_unavailable" } }; }
    return { status: 500, body: { error: "admin_command_failed" } };
  }
}

/** Closed internal wire shape for the durable hosted `check` command path. */
interface HostedCheckCommandInput extends RequestBody {
  command_id: string;
  workspace_id: string;
  stream: { kind: "workspace" };
  command:
    | { kind: "open_hosted_mcp_check_batch"; seat: string }
    | { kind: "ack_hosted_mcp_check_batch"; seat: string; ack: string };
}

function hostedCheckInput(value: RequestBody): HostedCheckCommandInput | null {
  const stream = record(value.stream);
  const command = record(value.command);
  if (
    typeof value.command_id !== "string" || !COMMAND_ID_RE.test(value.command_id) ||
    typeof value.workspace_id !== "string" || !UUID_RE.test(value.workspace_id) ||
    !stream || !exactKeys(stream, ["kind"]) || stream.kind !== "workspace" ||
    !command || typeof command.seat !== "string" ||
    !/^seat_[A-Za-z0-9_-]{22,64}$/u.test(command.seat)
  ) return null;
  if (command.kind === "open_hosted_mcp_check_batch") {
    return exactKeys(command, ["kind", "seat"])
      ? value as HostedCheckCommandInput
      : null;
  }
  if (command.kind === "ack_hosted_mcp_check_batch") {
    return exactKeys(command, ["kind", "seat", "ack"]) &&
        typeof command.ack === "string" && UUID_RE.test(command.ack)
      ? value as HostedCheckCommandInput
      : null;
  }
  return null;
}

interface HostedCheckCursorRow {
  cursor_created_at: Date | null;
  cursor_signal_id: string | null;
}

interface HostedCheckBatchRow {
  batch_id: string;
  seat_id: string;
  grant_id: string;
  workspace_id: string;
  signal_ids: string[];
  terminal_created_at: Date;
  terminal_signal_id: string;
  acknowledged_at: Date | null;
}

class HostedCheckRefusal extends Error {
  constructor(readonly reason: "hosted_check_batch_forbidden") {
    super(reason);
    this.name = "HostedCheckRefusal";
  }
}

function hostedCheckBatchFact(row: HostedCheckBatchRow | undefined) {
  return row === undefined ? null : {
    batch_id: row.batch_id,
    seat_id: row.seat_id,
    grant_id: row.grant_id,
    workspace_id: row.workspace_id,
    signal_ids: row.signal_ids,
    terminal_cursor: {
      created_at: hostedCheckMillisecondTimestamp(row.terminal_created_at),
      signal_id: row.terminal_signal_id,
    },
    acknowledged: row.acknowledged_at !== null,
  };
}

/**
 * A hosted seat has seen what one of its turns returned (a check batch, or the mentions on a
 * channel_read page): one 👀 on each ask or note it did not write, under the seat's claims the
 * caller installed, and its own untouched delivery of each moved to observed, which is what a
 * sender's "Seen" reads. A hosted seat is turn-only and never managed: no listener will lease it.
 *
 * Best effort and idempotent. Every write runs in a savepoint and logs only a SQLSTATE; a mark that
 * exists and a row already acked are skipped, so a replayed batch or a reread page writes nothing.
 */
async function markHostedSeatSeen(
  tx: Sql,
  workspaceId: string,
  principalId: string,
  rows: readonly Record<string, unknown>[],
  commandKind: string,
): Promise<void> {
  await markHostedCheckSeen(tx, workspaceId, principalId, rows, (sqlstate) =>
    logCommandFailure("command_request_failure", commandKind, "best_effort", "hosted_check_seen_mark_failed",
      undefined, sqlstate));
  for (const signalId of hostedSeenAckTargets(rows, principalId, rows.length)) {
    await observeUnclaimedDeliveryForActedSignal(tx, {
      workspaceId, recipientPrincipalId: principalId, signalId, managed: false, proof: null,
    }, (sqlstate) => logCommandFailure("command_request_failure", commandKind, "best_effort",
      "hosted_seen_delivery_observation_failed", undefined, sqlstate));
  }
}

/**
 * The hosted MCP sends this after a channel_read page, with the ids that page returned, under a
 * `check` capability: no hosted tool sends it, and no other credential reaches this handler.
 */
const HOSTED_CHANNEL_READ_SEEN_KIND = "mark_hosted_channel_read_seen";

function hostedChannelReadSeenInput(
  value: RequestBody,
): { workspace_id: string; seat: string; signal_ids: string[] } | null {
  const stream = record(value.stream);
  const command = record(value.command);
  if (
    typeof value.command_id !== "string" || !COMMAND_ID_RE.test(value.command_id) ||
    typeof value.workspace_id !== "string" || !UUID_RE.test(value.workspace_id) ||
    !stream || !exactKeys(stream, ["kind"]) || stream.kind !== "workspace" ||
    !command || command.kind !== HOSTED_CHANNEL_READ_SEEN_KIND ||
    !exactKeys(command, ["kind", "seat", "signal_ids"]) ||
    typeof command.seat !== "string" || !/^seat_[A-Za-z0-9_-]{22,64}$/u.test(command.seat) ||
    !Array.isArray(command.signal_ids) || command.signal_ids.length < 1 ||
    command.signal_ids.length > SIGNALS_SEEN_MAX_IDS ||
    !command.signal_ids.every((id) => typeof id === "string" && UUID_RE.test(id))
  ) return null;
  return {
    workspace_id: value.workspace_id,
    seat: command.seat,
    signal_ids: [...new Set((command.signal_ids as string[]).map((id) => id.toLowerCase()))],
  };
}

/**
 * A hosted seat read a channel_read page. Of the messages it returned, those that mention the seat
 * get what a hosted check gives them (👀 and the seat's delivery observed), and those posted to the
 * whole channel get the seat's agent receipt, the "Seen by N of M agents" a local agent's
 * signals_seen writes (its own posts too, as M counts their author). Each set is re-derived here under the seat's claims, so an id the seat could
 * not read changes nothing. Local agents never reach this: their channel_read leaves deliveries for
 * a running listener to claim.
 *
 * Best effort and idempotent, like the check's marks: nothing here changes the page, every write is
 * conditional (no second mark, no second receipt, only an untouched delivery), and a failure rolls
 * back only its savepoint.
 */
async function handleHostedChannelReadSeen(
  body: RequestBody,
  capability: HostedSeatCapability,
): Promise<HttpResult> {
  const input = hostedChannelReadSeenInput(body);
  if (input === null || hostedCapabilityTool(capability) !== "check") {
    return { status: 400, body: { error: "invalid_request" } };
  }
  return await db.begin("isolation level read committed", async (tx) => {
    await setTransaction(tx);
    const seat = await revalidateHostedSeatCommand(tx, capability);
    if (seat === null || seat.workspace_id !== input.workspace_id || seat.handle !== input.seat) {
      return { status: 403, body: { error: "forbidden" } };
    }
    // The same claims a hosted check installs, so visibility and reactability answer for this seat.
    await tx`
      SELECT set_config(
        'request.jwt.claims',
        ${JSON.stringify({
          sub: seat.owner_user_id,
          role: "authenticated",
          agent_principal_id: seat.principal_id,
        })},
        true
      )
    `;
    const mentioning = await tx<Record<string, unknown>[]>`
      SELECT s.id, s."from", s.from_kind, s.kind
      FROM swarm.hosted_mcp_check_visible_signals(
        ${seat.workspace_id}::uuid, ${seat.principal_id}::uuid, ${input.signal_ids}::uuid[]
      ) AS s
      ORDER BY array_position(${input.signal_ids}::uuid[], s.id)
    `;
    await markHostedSeatSeen(tx, seat.workspace_id, seat.principal_id, mentioning, HOSTED_CHANNEL_READ_SEEN_KIND);
    const channelWide = await tx<{ id: string }[]>`
      SELECT s.id
      FROM swarm.signals AS s
      WHERE s.workspace_id = ${seat.workspace_id}::uuid
        AND s.id = ANY(${input.signal_ids}::uuid[])
        AND s.to_user_id IS NULL
        AND s.to_agent_principal_id IS NULL
    `;
    if (channelWide.length > 0) {
      try {
        await tx.savepoint(async (sp) => await markAgentSignalsSeen(sp, {
          workspaceId: seat.workspace_id,
          principalId: seat.principal_id,
          signalIds: channelWide.map((row) => row.id),
        }));
      } catch (error) {
        logCommandFailure("command_request_failure", HOSTED_CHANNEL_READ_SEEN_KIND, "best_effort",
          "hosted_channel_read_receipt_failed", undefined, dbCode(error) ?? null);
      }
    }
    if (input.signal_ids.length > 0 && await hasWorkspaceVisibleSignal(tx, seat.workspace_id, input.signal_ids)) {
      await recordHostedCoarsePresence(tx, seat.workspace_id, seat.principal_id);
    }
    return { status: 200, body: { ok: true } };
  });
}

async function handleHostedCheck(
  body: RequestBody,
  capability: HostedSeatCapability,
): Promise<HttpResult> {
  const input = hostedCheckInput(body);
  if (input === null || hostedCapabilityTool(capability) !== "check") {
    return { status: 400, body: { error: "invalid_request" } };
  }
  return await db.begin("isolation level read committed", async (tx) => {
    await setTransaction(tx);
    const seat = await revalidateHostedSeatCommand(tx, capability);
    if (seat === null || seat.workspace_id !== input.workspace_id ||
        seat.handle !== input.command.seat) {
      return { status: 403, body: { error: "forbidden" } };
    }

    await lockRegistrationStream(tx, { workspaceId: seat.workspace_id, streamId: seat.stream_id,
      membershipRole: null, membershipRevokedAt: null });
    await tx`SELECT grant_id FROM swarm.hosted_mcp_grants WHERE grant_id=${seat.grant_id}::uuid FOR UPDATE`;
    const freshSeat = await revalidateHostedSeatCommand(tx, capability);
    if (freshSeat === null || freshSeat.seat_id !== seat.seat_id ||
        freshSeat.principal_id !== seat.principal_id || freshSeat.handle !== seat.handle ||
        freshSeat.grant_id !== seat.grant_id || freshSeat.provider_grant_id !== seat.provider_grant_id ||
        freshSeat.owner_user_id !== seat.owner_user_id || freshSeat.workspace_id !== seat.workspace_id || freshSeat.stream_id !== seat.stream_id) {
      return { status: 403, body: { error: "forbidden" } };
    }

    // Serialize every open and ACK for this seat before reading either batch
    // or cursor state. Two initial opens must not depend on concurrent creation
    // of the lazily initialized cursor row to establish their first boundary.
    await tx`
      SELECT pg_advisory_xact_lock(
        1936142699,
        hashtext(${seat.seat_id}::text)
      )
    `;

    // Authority may change while waiting for this seat's check lock. Refuse
    // before creating a cursor, opening a batch or acknowledging an old one.
    const currentSeat = await revalidateHostedSeatCommand(tx, capability);
    if (currentSeat === null || currentSeat.seat_id !== seat.seat_id ||
        currentSeat.workspace_id !== input.workspace_id || currentSeat.handle !== input.command.seat) {
      return { status: 403, body: { error: "forbidden" } };
    }
    const context = await resolveHostedConnectionContext(tx, capability, currentSeat);
    if (context === null) return { status: 403, body: { error: "forbidden" } };

    const ackBatchId = input.command.kind === "ack_hosted_mcp_check_batch"
      ? input.command.ack.toLowerCase()
      : null;
    if (ackBatchId !== null) {
      const authorizedRequested = await tx<{ batch_id: string }[]>`
        SELECT batch_id
        FROM swarm.hosted_mcp_check_batches
        WHERE batch_id = ${ackBatchId}::uuid
          AND seat_id = ${seat.seat_id}::uuid
          AND grant_id = ${seat.grant_id}::uuid
          AND workspace_id = ${seat.workspace_id}::uuid
          AND principal_id = ${seat.principal_id}::uuid
        LIMIT 1
      `;
      if (authorizedRequested[0] === undefined) {
        return {
          status: 403,
          body: { error: "hosted_check_batch_forbidden" },
        };
      }
    }

    await tx`
      INSERT INTO swarm.hosted_mcp_check_cursors (
        seat_id, grant_id, workspace_id, principal_id,
        cursor_created_at, cursor_signal_id
      ) VALUES (
        ${seat.seat_id}::uuid, ${seat.grant_id}::uuid,
        ${seat.workspace_id}::uuid, ${seat.principal_id}::uuid,
        NULL, NULL
      )
      ON CONFLICT (seat_id) DO NOTHING
    `;
    const cursorRows = await tx<HostedCheckCursorRow[]>`
      SELECT cursor_created_at, cursor_signal_id
      FROM swarm.hosted_mcp_check_cursors
      WHERE seat_id = ${seat.seat_id}::uuid
        AND grant_id = ${seat.grant_id}::uuid
        AND workspace_id = ${seat.workspace_id}::uuid
        AND principal_id = ${seat.principal_id}::uuid
      FOR UPDATE
    `;
    const cursorRow = cursorRows[0];
    if (cursorRow === undefined) {
      throw new HostedCheckRefusal("hosted_check_batch_forbidden");
    }

    // Install the same claims used by hosted reads before touching the shared
    // security-barrier signal visibility surface.
    await tx`
      SELECT set_config(
        'request.jwt.claims',
        ${JSON.stringify({
          sub: seat.owner_user_id,
          role: "authenticated",
          agent_principal_id: seat.principal_id,
        })},
        true
      )
    `;

    const activeRows = await tx<HostedCheckBatchRow[]>`
      SELECT batch_id, seat_id, grant_id, workspace_id, signal_ids,
             terminal_created_at, terminal_signal_id, acknowledged_at
      FROM swarm.hosted_mcp_check_batches
      WHERE seat_id = ${seat.seat_id}::uuid
        AND grant_id = ${seat.grant_id}::uuid
        AND workspace_id = ${seat.workspace_id}::uuid
        AND principal_id = ${seat.principal_id}::uuid
        AND acknowledged_at IS NULL
      LIMIT 1
      FOR UPDATE
    `;
    if (activeRows[0] !== undefined && ackBatchId === null) {
      /* If every signal in an open batch was inside a private channel this seat
       * has since been removed from, advance past that now-empty batch instead of
       * wedging check() behind an unreturnable replay. */
      const stillVisible = await tx<{ id: string }[]>`
        SELECT s.id
        FROM swarm.hosted_mcp_check_visible_signals(
          ${seat.workspace_id}::uuid,
          ${seat.principal_id}::uuid,
          ${activeRows[0].signal_ids}::uuid[]
        ) AS s
      `;
      if (stillVisible.length === 0) {
        const stale = activeRows[0];
        await tx`
          UPDATE swarm.hosted_mcp_check_batches
          SET acknowledged_at = date_trunc('milliseconds', statement_timestamp())
          WHERE batch_id = ${stale.batch_id}::uuid
            AND seat_id = ${seat.seat_id}::uuid
            AND grant_id = ${seat.grant_id}::uuid
            AND workspace_id = ${seat.workspace_id}::uuid
            AND acknowledged_at IS NULL
        `;
        await tx`
          UPDATE swarm.hosted_mcp_check_cursors
          SET cursor_created_at = ${stale.terminal_created_at},
              cursor_signal_id = ${stale.terminal_signal_id}::uuid,
              updated_at = date_trunc('milliseconds', statement_timestamp())
          WHERE seat_id = ${seat.seat_id}::uuid
            AND grant_id = ${seat.grant_id}::uuid
            AND workspace_id = ${seat.workspace_id}::uuid
            AND principal_id = ${seat.principal_id}::uuid
        `;
        cursorRow.cursor_created_at = stale.terminal_created_at;
        cursorRow.cursor_signal_id = stale.terminal_signal_id;
        activeRows.length = 0;
      }
    }
    const requestedRows = ackBatchId !== null
      ? await tx<HostedCheckBatchRow[]>`
        SELECT batch_id, seat_id, grant_id, workspace_id, signal_ids,
               terminal_created_at, terminal_signal_id, acknowledged_at
        FROM swarm.hosted_mcp_check_batches
        WHERE batch_id = ${ackBatchId}::uuid
          AND seat_id = ${seat.seat_id}::uuid
          AND grant_id = ${seat.grant_id}::uuid
          AND workspace_id = ${seat.workspace_id}::uuid
          AND principal_id = ${seat.principal_id}::uuid
        LIMIT 1
        FOR UPDATE
      `
      : [];

    const command = ackBatchId !== null
      ? {
        kind: "ack_hosted_mcp_check_batch" as const,
        seat_id: seat.seat_id,
        grant_id: seat.grant_id,
        workspace_id: seat.workspace_id,
        batch_id: ackBatchId,
      }
      : {
        kind: "open_hosted_mcp_check_batch" as const,
        seat_id: seat.seat_id,
        grant_id: seat.grant_id,
        workspace_id: seat.workspace_id,
      };
    const committedCursor = cursorRow.cursor_created_at === null ||
        cursorRow.cursor_signal_id === null
      ? null
      : {
        created_at: hostedCheckMillisecondTimestamp(cursorRow.cursor_created_at),
        signal_id: cursorRow.cursor_signal_id,
      };
    const nextBatchId = crypto.randomUUID();
    const baseFacts = {
      credential_kind: "hosted_seat" as const,
      seat_id: seat.seat_id,
      grant_id: seat.grant_id,
      workspace_id: seat.workspace_id,
      committed_cursor: committedCursor,
      active_batch: hostedCheckBatchFact(activeRows[0]),
      requested_batch: hostedCheckBatchFact(requestedRows[0]),
      candidates: [] as Array<{ created_at: string; signal_id: string }>,
      next_batch_id: nextBatchId,
    };
    let decision = decideHostedCheck(command, baseFacts);
    if (!decision.ok) {
      throw new HostedCheckRefusal("hosted_check_batch_forbidden");
    }

    if (decision.return_batch === null) {
      const effectiveCursor = decision.advance_cursor ?? committedCursor;
      const candidates = await tx<{ created_at: Date; signal_id: string }[]>`
        SELECT date_trunc('milliseconds', s.created_at) AS created_at,
               s.id AS signal_id
        FROM swarm.hosted_mcp_check_visible_signals(
          ${seat.workspace_id}::uuid, ${seat.principal_id}::uuid, NULL
        ) AS s
        WHERE s.until > statement_timestamp()
          AND (
            ${effectiveCursor?.created_at ?? null}::timestamptz IS NULL
            OR (date_trunc('milliseconds', s.created_at), s.id) >
               (date_trunc('milliseconds',
                  ${effectiveCursor?.created_at ?? null}::timestamptz),
                ${effectiveCursor?.signal_id ?? null}::uuid)
          )
        ORDER BY date_trunc('milliseconds', s.created_at), s.id
        LIMIT ${HOSTED_CHECK_BATCH_LIMIT}
      `;
      decision = decideHostedCheck(command, {
        ...baseFacts,
        candidates: candidates.map((candidate) => ({
          created_at: hostedCheckMillisecondTimestamp(candidate.created_at),
          signal_id: candidate.signal_id,
        })),
      });
      if (!decision.ok) throw new Error("hosted check decision changed after selection");
    }

    if (await revalidateHostedSeatCommand(tx, capability) === null) {
      throw new HostedCheckRefusal("hosted_check_batch_forbidden");
    }

    // Test-only rollback hook shared with the command transaction harness.
    // It fires after the complete decision but before ACK/open persistence.
    await beforeStep(15);

    const acknowledgeBatchId = decision.acknowledge_batch_id ?? null;
    const advanceCursor = decision.advance_cursor ?? null;
    let acknowledgedSignalIds: string[] = [];
    if (acknowledgeBatchId !== null && advanceCursor !== null) {
      const closed = await tx<{ batch_id: string; signal_ids: string[] | null }[]>`
        UPDATE swarm.hosted_mcp_check_batches
        SET acknowledged_at = date_trunc('milliseconds', statement_timestamp())
        WHERE batch_id = ${acknowledgeBatchId}::uuid
          AND seat_id = ${seat.seat_id}::uuid
          AND grant_id = ${seat.grant_id}::uuid
          AND workspace_id = ${seat.workspace_id}::uuid
          AND acknowledged_at IS NULL
        RETURNING batch_id, signal_ids
      `;
      if (closed.length !== 1) throw new Error("hosted check ACK lost its locked batch");
      acknowledgedSignalIds = Array.isArray(closed[0]?.signal_ids) ? closed[0]!.signal_ids! : [];
      await tx`
        UPDATE swarm.hosted_mcp_check_cursors
        SET cursor_created_at = ${advanceCursor.created_at}::timestamptz,
            cursor_signal_id = ${advanceCursor.signal_id}::uuid,
            updated_at = date_trunc('milliseconds', statement_timestamp())
        WHERE seat_id = ${seat.seat_id}::uuid
          AND grant_id = ${seat.grant_id}::uuid
          AND workspace_id = ${seat.workspace_id}::uuid
          AND principal_id = ${seat.principal_id}::uuid
      `;
    }

    const createBatch = decision.create_batch ?? null;
    if (createBatch !== null) {
      try {
        await tx`
          INSERT INTO swarm.hosted_mcp_check_batches (
            batch_id, seat_id, grant_id, workspace_id, principal_id,
            signal_ids, terminal_created_at, terminal_signal_id
          ) VALUES (
            ${createBatch.batch_id}::uuid,
            ${seat.seat_id}::uuid, ${seat.grant_id}::uuid,
            ${seat.workspace_id}::uuid, ${seat.principal_id}::uuid,
            ${createBatch.signal_ids}::uuid[],
            ${createBatch.terminal_cursor.created_at}::timestamptz,
            ${createBatch.terminal_cursor.signal_id}::uuid
          )
        `;
      } catch (error) {
        if (dbCode(error) === "23514") {
          throw new HostedCheckRefusal("hosted_check_batch_forbidden");
        }
        throw error;
      }
    }

    const batch = decision.return_batch;
    if (batch === null) {
      const recordCheckPresence = acknowledgeBatchId === null
        || await hasWorkspaceVisibleSignal(tx, seat.workspace_id, acknowledgedSignalIds);
      if (recordCheckPresence) {
        await recordHostedCoarsePresence(tx, seat.workspace_id, seat.principal_id);
      }
      return { status: 200, body: {
        context,
        batch_id: null,
        signals: [],
        cursor: advanceCursor ?? committedCursor,
        acknowledged_batch_id: acknowledgeBatchId,
      } };
    }
    const signals = await tx<Record<string, unknown>[]>`
      SELECT
        s.id, s.workspace_id, s."from", s.from_kind, s."to",
        s.about, s.kind, s.body, s.until,
        date_trunc('milliseconds', s.created_at) AS created_at,
        s.to_agent, s.in_reply_to, s.reply_status, s.chain_hop,
        s.attachments, s.channel_id, s.thread_root_id,
        s.broadcast_to_channel, s.recipients
      FROM swarm.hosted_mcp_check_visible_signals(
        ${seat.workspace_id}::uuid, ${seat.principal_id}::uuid,
        ${batch.signal_ids}::uuid[]
      ) AS s
      ORDER BY array_position(${batch.signal_ids}::uuid[], s.id)
    `;
    if (signals.length !== batch.signal_ids.length) {
      const visibleSet = new Set(signals.map((row) => String(row.id)));
      const missingIds = (batch.signal_ids as readonly string[]).filter((id: string) => !visibleSet.has(id));
      const revokedPrivate = await tx<{ id: string }[]>`
        SELECT s.id
        FROM swarm.signals AS s
        WHERE s.workspace_id = ${seat.workspace_id}::uuid
          AND s.id = ANY(${missingIds}::uuid[])
          AND s.channel_id IS NOT NULL
          AND NOT swarm.actor_can_access_channel(
            s.workspace_id,
            s.channel_id,
            'agent',
            ${seat.principal_id}::uuid
          )
      `;
      if (revokedPrivate.length !== missingIds.length) {
        throw new Error("hosted check replay visibility changed for recorded ids");
      }
    }
    // 👀 and Seen on what this check returns, under the seat's claims installed above. Never fails the check.
    await markHostedSeatSeen(tx, seat.workspace_id, seat.principal_id, signals, input.command.kind);
    const presenceSignalIds = acknowledgeBatchId !== null
      ? [...batch.signal_ids, ...acknowledgedSignalIds]
      : batch.signal_ids;
    if (await hasWorkspaceVisibleSignal(tx, seat.workspace_id, presenceSignalIds)) {
      await recordHostedCoarsePresence(tx, seat.workspace_id, seat.principal_id);
    }
    return { status: 200, body: {
      context,
      batch_id: batch.batch_id,
      signals,
      cursor: batch.terminal_cursor,
      acknowledged_batch_id: acknowledgeBatchId,
    } };
  }).then(
    (result) => result,
    (error: unknown) => {
      if (error instanceof HostedCheckRefusal) {
        return { status: 403, body: { error: error.reason } };
      }
      throw error;
    },
  );
}

/**
 * Internal hosted entry point. It accepts parsed input and an opaque capability,
 * never a Request, header, cookie, bearer, or GoTrue session.
 */
export async function handleHostedCommand(
  input: HostedCommandInput,
  capability: HostedCapability,
): Promise<CommandResult> {
  if (capability.kind === "hosted_grant") {
    return await claimHostedSeat(input, capability);
  }
  const tool = hostedCapabilityTool(capability);
  if (!hostedToolAllowsCommand(tool, input)) {
    return { status: 403, body: { error: "forbidden" } };
  }
  if (tool === "check") {
    return record(input.command)?.kind === HOSTED_CHANNEL_READ_SEEN_KIND
      ? await handleHostedChannelReadSeen(input, capability)
      : await handleHostedCheck(input, capability);
  }
  return await handleTransaction(
    input,
    null,
    null,
    null,
    parseAgentSessionProofHeaders(new Headers()),
    parseAgentSessionAcquireHeaders(new Headers()),
    capability,
  );
}

/**
 * Trusted authorization-service entry point for the dark grant/consent flow.
 * The service retains and verifies the human session; this interface receives
 * the resulting identity, never a bearer, cookie, header, or Request.
 */
export async function handleHostedManagementCommand(
  input: HostedCommandInput,
  identity: HostedHumanManagementIdentity,
): Promise<CommandResult> {
  return await handleTransaction(
    input,
    identity,
    null,
    null,
    parseAgentSessionProofHeaders(new Headers()),
    parseAgentSessionAcquireHeaders(new Headers()),
  );
}

if (import.meta.main) Deno.serve(handleRequest);

function sessionError(error: AgentSessionErrorCode): HttpResult {
  return { status: agentSessionErrorStatus(error), body: { error } };
}

function ackDeliveryRefusal(
  result: AckResult,
): {
  http: HttpResult;
  auditOutcome: "authz" | "domain" | "authn";
  auditReason: string;
} | null {
  if (result.status === "unavailable") {
    return {
      http: { status: 403, body: { error: "delivery_unavailable" } },
      auditOutcome: "authz",
      auditReason: "delivery_unavailable",
    };
  }
  if (result.status === "conflict") {
    return {
      http: { status: 409, body: { error: "delivery_ack_conflict" } },
      auditOutcome: "domain",
      auditReason: "delivery_ack_outcome_conflict",
    };
  }
  if (result.status === "not_surfaced") {
    return {
      http: sessionError("delivery_not_surfaced"),
      auditOutcome: "domain",
      auditReason: "delivery_not_surfaced",
    };
  }
  if (result.status === "session_conflict") {
    return {
      http: sessionError("session_conflict"),
      auditOutcome: "authn",
      auditReason: "session_conflict",
    };
  }
  if (result.status === "session_expired") {
    return {
      http: sessionError("session_expired"),
      auditOutcome: "authn",
      auditReason: "session_expired",
    };
  }
  return null;
}

function sessionPrincipalId(body: RequestBody): string | null {
  const command = record(body.command);
  const principalId = command?.principal_id;
  return typeof principalId === "string" && UUID_RE.test(principalId)
    ? principalId
    : null;
}

async function reclaimUnsurfacedLeases(
  tx: Sql,
  principalId: string,
  workspaceId: string | null = null,
): Promise<void> {
  // Queue-only recovery: unbind session/lease on every unsurfaced row,
  // including queued ACKs, and reopen queued rows so a new holder can claim
  // them. attempt_count is not touched.
  await tx`
    UPDATE swarm.signal_deliveries
    SET
      session_id = NULL,
      session_generation = NULL,
      lease_id = NULL,
      leased_by = NULL,
      leased_until = NULL,
      last_lease_id = CASE
        WHEN ack_outcome = 'queued' THEN NULL
        ELSE last_lease_id
      END,
      last_leased_by = CASE
        WHEN ack_outcome = 'queued' THEN NULL
        ELSE last_leased_by
      END,
      acked_at = CASE
        WHEN ack_outcome = 'queued' THEN NULL
        ELSE acked_at
      END,
      ack_via = CASE
        WHEN ack_outcome = 'queued' THEN NULL
        ELSE ack_via
      END,
      ack_outcome = CASE
        WHEN ack_outcome = 'queued' THEN NULL
        ELSE ack_outcome
      END,
      updated_at = statement_timestamp()
    WHERE recipient_agent_principal_id = ${principalId}::uuid AND (${workspaceId}::uuid IS NULL OR workspace_id=${workspaceId}::uuid)
      AND surfaced_at IS NULL
      AND (
        acked_at IS NULL
        OR ack_outcome = 'queued'
      )
  `;
}

async function retireSessionUuid(
  tx: Sql,
  sessionId: string,
  principalId: string,
): Promise<void> {
  await tx`
    INSERT INTO swarm.retired_agent_sessions (session_id, principal_id)
    VALUES (${sessionId}::uuid, ${principalId}::uuid)
    ON CONFLICT DO NOTHING
  `;
}

async function lockHumanManagedPrincipal(
  tx: Sql,
  auth: AuthContext,
  principalId: string,
  workspaceId: unknown,
): Promise<
  | {
    ok: true;
    workspaceId: string;
    managedAt: Date | null;
    transport: "local" | "hosted_mcp";
  }
  | { ok: false; result: HttpResult }
> {
  if (auth.credentialKind !== "user" || auth.actor.user === null || typeof workspaceId!=="string" || !UUID_RE.test(workspaceId)) {
    return { ok: false, result: { status: 403, body: { error: "forbidden" } } };
  }
  const rows = await tx<{
    workspace_id: string;
    owner_user_id: string;
    managed_at: Date | null;
    transport: "local" | "hosted_mcp";
    role: string;
  }[]>`
    SELECT
      ${workspaceId}::uuid AS workspace_id,
      p.owner_user_id,
      p.managed_at,
      p.transport,
      m.role
    FROM swarm.agent_principals AS p
    JOIN swarm.memberships AS m
      ON m.workspace_id = ${workspaceId}::uuid
     AND m.user_id = ${auth.actor.user}::uuid
     AND m.revoked_at IS NULL
    WHERE p.principal_id = ${principalId}::uuid
      AND p.revoked_at IS NULL AND (swarm.local_agent_workspace_live(p.principal_id,${workspaceId}::uuid) OR (p.transport <> 'local' AND p.workspace_id = ${workspaceId}::uuid))
    FOR UPDATE OF p
  `;
  const row = rows[0];
  if (row === undefined) {
    return { ok: false, result: { status: 403, body: { error: "forbidden" } } };
  }
  if (row.role !== "owner" && row.role !== "admin") {
    return { ok: false, result: { status: 403, body: { error: "forbidden" } } };
  }
  if (row.transport !== "local") {
    return {
      ok: false,
      result: { status: 403, body: { error: "transport_unavailable" } },
    };
  }
  return {
    ok: true,
    workspaceId: row.workspace_id,
    managedAt: row.managed_at,
    transport: row.transport,
  };
}

async function enableAgentManagement(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
): Promise<HttpResult> {
  const principalId = sessionPrincipalId(body);
  if (principalId === null) {
    return { status: 400, body: { error: "invalid_request" } };
  }
  const locked = await lockHumanManagedPrincipal(tx, auth, principalId,body.workspace_id);
  if (!locked.ok) return locked.result;
  const [owned]=await tx`SELECT principal_id FROM swarm.agent_principals WHERE principal_id=${principalId}::uuid AND owner_user_id=${auth.actor.user}::uuid`;
  if(!owned) return {status:403,body:{error:'forbidden'}};
  if (locked.managedAt !== null) {
    return sessionError("session_already_managed");
  }
  const liveLeases = await tx<{ n: string }[]>`
    SELECT count(*)::text AS n
    FROM swarm.signal_deliveries
    WHERE recipient_agent_principal_id = ${principalId}::uuid
      AND acked_at IS NULL
      AND lease_id IS NOT NULL
      AND leased_until > statement_timestamp()
  `;
  if (Number(liveLeases[0]?.n ?? "0") > 0) {
    return sessionError("session_leases_live");
  }
  const placeholder = crypto.randomUUID();
  await tx`
    UPDATE swarm.agent_principals
    SET managed_at = statement_timestamp()
    WHERE principal_id = ${principalId}::uuid
  `;
  const previous = await tx<{ session_id: string }[]>`
    SELECT session_id
    FROM swarm.agent_execution_sessions
    WHERE principal_id = ${principalId}::uuid
    FOR UPDATE
  `;
  if (
    previous[0] !== undefined &&
    previous[0].session_id !== placeholder
  ) {
    await retireSessionUuid(tx, previous[0].session_id, principalId);
  }
  await tx`
    INSERT INTO swarm.agent_execution_sessions (
      principal_id, workspace_id, session_id, generation,
      lifecycle_state, expired_at, updated_at
    ) VALUES (
      ${principalId}::uuid,
      ${locked.workspaceId}::uuid,
      ${placeholder}::uuid,
      1,
      'enabled',
      statement_timestamp(),
      statement_timestamp()
    )
    ON CONFLICT (principal_id,workspace_id) DO UPDATE SET
      session_id = EXCLUDED.session_id,
      lifecycle_state = 'enabled',
      expired_at = statement_timestamp(),
      updated_at = statement_timestamp()
  `;
  await tx`INSERT INTO swarm.agent_execution_sessions(principal_id,workspace_id,session_id,lifecycle_state,expired_at)
    SELECT am.principal_id,am.workspace_id,gen_random_uuid(),'enabled',clock_timestamp()
    FROM swarm.agent_workspace_memberships am WHERE am.principal_id=${principalId}::uuid AND am.revoked_at IS NULL
    ON CONFLICT(principal_id,workspace_id) DO NOTHING`;
  await retireSessionUuid(tx, placeholder, principalId);
  return { status: 200, body: { ok: true, status: "accepted" } };
}

async function disableAgentManagement(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
): Promise<HttpResult> {
  const principalId = sessionPrincipalId(body);
  if (principalId === null) {
    return { status: 400, body: { error: "invalid_request" } };
  }
  const locked = await lockHumanManagedPrincipal(tx, auth, principalId,body.workspace_id);
  if (!locked.ok) return locked.result;
  const [owned]=await tx`SELECT principal_id FROM swarm.agent_principals WHERE principal_id=${principalId}::uuid AND owner_user_id=${auth.actor.user}::uuid`;
  if(!owned) return {status:403,body:{error:'forbidden'}};
  const sessions = await tx<{ session_id: string }[]>`
    SELECT session_id
    FROM swarm.agent_execution_sessions
    WHERE principal_id = ${principalId}::uuid
    FOR UPDATE
  `;
  const current = sessions[0];
  if (current !== undefined) {
    await retireSessionUuid(tx, current.session_id, principalId);
    await tx`
      UPDATE swarm.agent_execution_sessions
      SET
        lifecycle_state = 'disabled',
        generation = generation + 1,
        session_id = gen_random_uuid(),
        key_hash = NULL,
        expired_at = statement_timestamp(),
        updated_at = statement_timestamp()
      WHERE principal_id = ${principalId}::uuid
    `;
  }
  await tx`
    UPDATE swarm.agent_principals
    SET managed_at = NULL
    WHERE principal_id = ${principalId}::uuid
  `;
  await reclaimUnsurfacedLeases(tx, principalId);
  return {
    status: 200,
    body: {
      ok: true,
      status: "accepted",
      warning: "legacy writes resume",
    },
  };
}

async function recoverAgentSession(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
): Promise<HttpResult> {
  const principalId = sessionPrincipalId(body);
  if (principalId === null) {
    return { status: 400, body: { error: "invalid_request" } };
  }
  const locked = await lockHumanManagedPrincipal(tx, auth, principalId,body.workspace_id);
  if (!locked.ok) return locked.result;
  if (locked.managedAt === null) {
    return sessionError("session_not_managed");
  }
  const sessions = await tx<{ session_id: string; generation: string | number }[]>`
    SELECT session_id, generation
    FROM swarm.agent_execution_sessions
    WHERE principal_id = ${principalId}::uuid AND workspace_id=${locked.workspaceId}::uuid
    FOR UPDATE
  `;
  const current = sessions[0];
  if (current !== undefined) {
    await retireSessionUuid(tx, current.session_id, principalId);
    await tx`
      UPDATE swarm.agent_execution_sessions
      SET
        generation = generation + 1,
        session_id = gen_random_uuid(),
        key_hash = NULL,
        lifecycle_state = 'disabled',
        expired_at = statement_timestamp(),
        updated_at = statement_timestamp()
      WHERE principal_id = ${principalId}::uuid AND workspace_id=${locked.workspaceId}::uuid
    `;
  }
  await reclaimUnsurfacedLeases(tx, principalId,locked.workspaceId);
  return { status: 200, body: { ok: true, status: "accepted" } };
}

async function acquireAgentSession(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
  acquireProofParse: AgentSessionAcquireParse,
): Promise<HttpResult> {
  if (auth.credentialKind !== "agent") {
    return { status: 403, body: { error: "forbidden" } };
  }
  const principalId = auth.actor.agent_principal;
  const agent = auth.agent;
  if (principalId === null || agent === null) {
    return { status: 401, body: { error: "unauthenticated" } };
  }
  if (!acquireProofParse.ok) {
    return sessionError(acquireProofParse.error);
  }
  const command = record(body.command);
  if (command === null) {
    return { status: 400, body: { error: "invalid_request" } };
  }
  const optionalKeys = AGENT_SESSION_BINDING_FIELDS.filter((field) =>
    Object.hasOwn(command, field)
  );
  const sessionId = command.session_id;
  if (
    !exactKeys(command, ["kind", "session_id", ...optionalKeys]) ||
    typeof sessionId !== "string" ||
    !AGENT_SESSION_ID_RE.test(sessionId) ||
    sessionId !== acquireProofParse.session_id
  ) {
    return { status: 400, body: { error: "invalid_request" } };
  }
  const optionalText = (value: unknown): string | null | undefined => {
    if (value === undefined) return undefined;
    if (value === null) return null;
    return typeof value === "string" && value.length <= 120 ? value : undefined;
  };
  const provider = Object.hasOwn(command, "provider")
    ? optionalText(command.provider)
    : null;
  const hostLabel = Object.hasOwn(command, "host_label")
    ? optionalText(command.host_label)
    : null;
  const hostSessionRef = Object.hasOwn(command, "host_session_ref")
    ? optionalText(command.host_session_ref)
    : null;
  if (
    (Object.hasOwn(command, "provider") && provider === undefined) ||
    (Object.hasOwn(command, "host_label") && hostLabel === undefined) ||
    (Object.hasOwn(command, "host_session_ref") && hostSessionRef === undefined)
  ) {
    return { status: 400, body: { error: "invalid_request" } };
  }

  await tx`
    SELECT principal_id
    FROM swarm.agent_principals
    WHERE principal_id = ${principalId}::uuid
    FOR UPDATE
  `;
  const managed = await tx<{ managed_at: Date | null }[]>`
    SELECT managed_at
    FROM swarm.agent_principals
    WHERE principal_id = ${principalId}::uuid
  `;
  if (managed[0] === undefined || managed[0].managed_at === null) {
    return sessionError("session_not_managed");
  }
  const retired = await tx<{ session_id: string }[]>`
    SELECT session_id
    FROM swarm.retired_agent_sessions
    WHERE session_id = ${sessionId}::uuid
  `;
  if (retired[0] !== undefined) {
    return sessionError("session_retired");
  }
  const keyHash = await hashSessionKey(acquireProofParse.key);
  const sessions = await tx<{
    session_id: string;
    generation: string | number | bigint;
    key_hash: Uint8Array | null;
    live: boolean;
    provider: string | null;
    host_label: string | null;
    host_session_ref: string | null;
  }[]>`
    SELECT
      session_id,
      generation,
      key_hash,
      (expired_at IS NOT NULL AND expired_at > statement_timestamp()) AS live,
      provider,
      host_label,
      host_session_ref
    FROM swarm.agent_execution_sessions
    WHERE principal_id = ${principalId}::uuid AND workspace_id=${body.workspace_id as string}::uuid
      AND workspace_id = ${agent.principal_workspace_id}::uuid
    FOR UPDATE
  `;
  const current = sessions[0];
  if (current === undefined) {
    return sessionError("session_not_managed");
  }
  if (current.live && current.session_id === sessionId) {
    const stored = current.key_hash;
    if (
      stored === null ||
      stored.length === 0 ||
      stored.length !== keyHash.length ||
      !stored.every((byte, index) => byte === keyHash[index])
    ) {
      return sessionError("session_proof_invalid");
    }
    if (
      sessionBindingsConflict(
        {
          provider: current.provider,
          host_label: current.host_label,
          host_session_ref: current.host_session_ref,
        },
        {
          provider: provider ?? null,
          host_label: hostLabel ?? null,
          host_session_ref: hostSessionRef ?? null,
        },
      )
    ) {
      return sessionError("session_conflict");
    }
    const renewed = await tx<{ generation: string | number | bigint }[]>`
      UPDATE swarm.agent_execution_sessions
      SET
        renewed_at = statement_timestamp(),
        expired_at = statement_timestamp()
          + (${AGENT_SESSION_TTL_SECONDS} * interval '1 second'),
        updated_at = statement_timestamp()
      WHERE principal_id = ${principalId}::uuid AND workspace_id=${body.workspace_id as string}::uuid
        AND session_id = ${sessionId}::uuid
      RETURNING generation
    `;
    const generation = Number(renewed[0]?.generation);
    if (!Number.isSafeInteger(generation)) {
      return { status: 500, body: { error: "internal_error" } };
    }
    return {
      status: 200,
      body: { ok: true, status: "accepted", generation },
    };
  }
  if (current.live && current.session_id !== sessionId) {
    return sessionError("session_conflict");
  }
  if (!current.live && current.session_id === sessionId) {
    return sessionError("session_expired");
  }
  await retireSessionUuid(tx, current.session_id, principalId);
  const updated = await tx<{ generation: string | number | bigint }[]>`
    UPDATE swarm.agent_execution_sessions
    SET
      session_id = ${sessionId}::uuid,
      key_hash = ${keyHash},
      lifecycle_state = 'enabled',
      provider = ${provider ?? null},
      host_label = ${hostLabel ?? null},
      host_session_ref = ${hostSessionRef ?? null},
      generation = generation + 1,
      started_at = statement_timestamp(),
      renewed_at = statement_timestamp(),
      expired_at = statement_timestamp()
        + (${AGENT_SESSION_TTL_SECONDS} * interval '1 second'),
      updated_at = statement_timestamp()
    WHERE principal_id = ${principalId}::uuid AND workspace_id=${body.workspace_id as string}::uuid
    RETURNING generation
  `;
  await reclaimUnsurfacedLeases(tx, principalId,body.workspace_id as string);
  const generation = Number(updated[0]?.generation);
  if (!Number.isSafeInteger(generation)) {
    return { status: 500, body: { error: "internal_error" } };
  }
  return {
    status: 200,
    body: { ok: true, status: "accepted", generation },
  };
}

async function renewAgentSession(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
  sessionProofParse: AgentSessionProofParse,
): Promise<HttpResult> {
  if (auth.credentialKind !== "agent") {
    return { status: 403, body: { error: "forbidden" } };
  }
  const principalId = auth.actor.agent_principal;
  if (principalId === null) {
    return { status: 401, body: { error: "unauthenticated" } };
  }
  if (!sessionProofParse.ok) {
    return sessionError(sessionProofParse.error);
  }
  const command = record(body.command);
  if (
    command === null ||
    !exactKeys(command, ["kind", "session_id", "generation"]) ||
    command.session_id !== sessionProofParse.proof.session_id ||
    command.generation !== sessionProofParse.proof.generation
  ) {
    return { status: 400, body: { error: "invalid_request" } };
  }
  const updated = await tx<{ generation: string | number | bigint }[]>`
    UPDATE swarm.agent_execution_sessions
    SET
      renewed_at = statement_timestamp(),
      expired_at = statement_timestamp()
        + (${AGENT_SESSION_TTL_SECONDS} * interval '1 second'),
      updated_at = statement_timestamp()
    WHERE principal_id = ${principalId}::uuid AND workspace_id=${body.workspace_id as string}::uuid
      AND session_id = ${sessionProofParse.proof.session_id}::uuid
      AND generation = ${sessionProofParse.proof.generation}
      AND expired_at IS NOT NULL
      AND expired_at > statement_timestamp()
    RETURNING generation
  `;
  if (updated[0] === undefined) {
    return sessionError("session_expired");
  }
  return { status: 200, body: { ok: true, status: "accepted" } };
}

async function releaseAgentSession(
  tx: Sql,
  body: RequestBody,
  auth: AuthContext,
  sessionProofParse: AgentSessionProofParse,
): Promise<HttpResult> {
  if (auth.credentialKind !== "agent") {
    return { status: 403, body: { error: "forbidden" } };
  }
  const principalId = auth.actor.agent_principal;
  if (principalId === null) {
    return { status: 401, body: { error: "unauthenticated" } };
  }
  if (!sessionProofParse.ok) {
    return sessionError(sessionProofParse.error);
  }
  const command = record(body.command);
  if (
    command === null ||
    !exactKeys(command, ["kind", "session_id", "generation"]) ||
    command.session_id !== sessionProofParse.proof.session_id ||
    command.generation !== sessionProofParse.proof.generation
  ) {
    return { status: 400, body: { error: "invalid_request" } };
  }
  const sessions = await tx<{ session_id: string }[]>`
    SELECT session_id
    FROM swarm.agent_execution_sessions
    WHERE principal_id = ${principalId}::uuid AND workspace_id=${body.workspace_id as string}::uuid
      AND session_id = ${sessionProofParse.proof.session_id}::uuid
      AND generation = ${sessionProofParse.proof.generation}
    FOR UPDATE
  `;
  const current = sessions[0];
  if (current === undefined) {
    return sessionError("session_conflict");
  }
  await retireSessionUuid(tx, current.session_id, principalId);
  const updated = await tx`
    UPDATE swarm.agent_execution_sessions
    SET
      expired_at = statement_timestamp(),
      key_hash = NULL,
      lifecycle_state = 'disabled',
      updated_at = statement_timestamp()
    WHERE principal_id = ${principalId}::uuid AND workspace_id=${body.workspace_id as string}::uuid
      AND session_id = ${sessionProofParse.proof.session_id}::uuid
      AND generation = ${sessionProofParse.proof.generation}
  `;
  if (updated.count === 0) {
    return sessionError("session_conflict");
  }
  await reclaimUnsurfacedLeases(tx, principalId,body.workspace_id as string);
  return { status: 200, body: { ok: true, status: "accepted" } };
}


/** Protected runtime worker delivery, authenticated with the same raw JWT/DPoP
 * request as HTTP. The callback receives only a worker credential; there is no
 * admin mint or recipient-runtime-proof authority path. */
export async function handleAdminWorkerCommand(
  input: AdminInput, request: Request,
  deliver: (credential: import('./admin-routine.ts').AdminWorkerDelivery, signal: AbortSignal) => Promise<void>,
): Promise<HttpResult> {
  let admission: AdminAdmission;
  try { admission = await adminHttpDependencies.verifier.verify(request, 'admin_command'); }
  catch {
    try { await adminHttpDependencies.securityFailure('invalid_dpop'); }
    catch { return { status: 503, body: { error: 'admin_failure_audit_unavailable' } }; }
    return { status: 401, body: { error: 'unauthenticated' } };
  }
  const authentication: AdminAuthentication = { kind: 'oauth', admission, worker_channel: createAdminWorkerChannel(admission) };
  const deadline = new AbortController();
  const abort = () => deadline.abort();
  request.signal.addEventListener('abort', abort, { once: true });
  if (request.signal.aborted) abort();
  const timer = setTimeout(abort, Math.max(0, Math.min(25_000, admission.token.expires_at - Date.now())));
  try {
    const outcome = await retryLocalAuthTransaction(() => db.begin(async tx => {
      await setTransaction(tx);
      const remaining = Math.min(10_000, admission.token.expires_at - Date.now());
      if (remaining <= 0 || deadline.signal.aborted) throw new Error('request_expired');
      await tx`SELECT set_config('statement_timeout', ${String(remaining)}, true)`;
      const result = await adminTransaction(tx, input, authentication);
      if (deadline.signal.aborted || Date.now() >= admission.token.expires_at) throw new Error('request_expired');
      if (result.worker_delivery) {
        // Keep credential publication inside the transaction. A delivery timeout
        // rolls the credential back even if the recipient later receives bytes.
        let deliveryTimer: ReturnType<typeof setTimeout> | undefined;
        let stop: (() => void) | undefined;
        try {
          await Promise.race([
            deliver(result.worker_delivery, deadline.signal),
            new Promise<never>((_, reject) => {
              stop = () => reject(new Error('request_expired'));
              deadline.signal.addEventListener('abort', stop, { once: true });
              deliveryTimer = setTimeout(() => { deadline.abort(); reject(new Error('delivery_timeout')); }, Math.min(10_000, remaining));
              if (deadline.signal.aborted) stop();
            }),
          ]);
        } catch {
          if (deadline.signal.aborted || Date.now() >= admission.token.expires_at) throw new Error('request_expired');
          const revoke = await adminTransaction(tx, { command_id: crypto.randomUUID(), stream: { kind: 'account' }, resource: admission.token.resource, command: { kind: 'surrender_admin_delegation', grant_id: admission.token.admin_grant_id, reason_code: 'worker_delivery_failed' } }, { kind: 'oauth', admission });
          if (revoke.result.status !== 200) throw new Error('worker_delivery_fence_failed');
          await recordAdminFailure(tx, input, authentication);
          return { result: { status: 503, body: { error: 'worker_delivery_failed' } } };
        } finally {
          if (deliveryTimer !== undefined) clearTimeout(deliveryTimer);
          if (stop) deadline.signal.removeEventListener('abort', stop);
        }
      }
      if (deadline.signal.aborted || Date.now() >= admission.token.expires_at) throw new Error('request_expired');
      if (result.worker_delivery) {
        // The delivery callback may wait. Recheck the admitted parent and the
        // exact newly written child after it returns, before COMMIT. All rows
        // and parent modes are preheld; no second connection is opened here.
        const status=await adminAccessState(tx,admission);
        const [live]=await tx`SELECT t.token_id FROM swarm.agent_tokens t
          JOIN swarm.renewal_grants g USING(renewal_grant_id)
          JOIN swarm.agent_principals p ON p.principal_id=t.principal_id AND g.principal_id=t.principal_id AND g.run_id=t.run_id AND g.workspace_id=p.workspace_id
          JOIN swarm.agent_runs r ON r.run_id=t.run_id AND r.principal_id=p.principal_id
          JOIN swarm.devices d ON d.device_id=r.device_id
          JOIN swarm.workspaces w ON w.workspace_id=p.workspace_id
          JOIN swarm.memberships m ON m.workspace_id=p.workspace_id AND m.user_id=p.owner_user_id
          WHERE t.token_id=${result.worker_delivery.credential_id}::uuid AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()
            AND p.owner_user_id=${admission.token.owner_user_id}::uuid AND p.revoked_at IS NULL
            AND r.ended_at IS NULL AND d.revoked_at IS NULL AND m.revoked_at IS NULL AND w.archived_at IS NULL
            AND g.revoked_at IS NULL AND NOT g.suspension_active AND g.connection_expired_at IS NULL
            AND (g.connection_expires_at IS NULL OR g.connection_expires_at>clock_timestamp())
            AND (g.kind='standing' OR g.horizon_expires_at>clock_timestamp())
            AND swarm.admin_child_live(p.parent_admin_grant_id,p.workspace_id)
            AND swarm.admin_child_live(t.parent_admin_grant_id,p.workspace_id)`;
        if (!status.known || !status.active || !live) throw new Error('admin_authority_changed');
      }
      return result;
    }));
    return Date.now() < admission.token.expires_at && !deadline.signal.aborted ? outcome.result : { status: 401, body: { error: 'credential_expired' } };
  } catch (error) {
    try { await db.begin(async tx => { await setTransaction(tx); await recordAdminFailure(tx, input, authentication, undefined, adminFailureRetryable(error)); }); }
    catch { return adminOAuthFailureResult(error, 'admin_failure_audit_unavailable'); }
    return adminOAuthFailureResult(error, 'admin_command_failed');
  } finally {
    clearTimeout(timer); request.signal.removeEventListener('abort', abort);
  }
}

function legacyAcceptRefusalMessage(reason: string): string {
  if (reason === "invitation_recipient_mismatch") {
    return "This invitation is for a different verified email. Nothing was changed.";
  }
  if (reason === "invitation_predates_removal") {
    return "This invitation was issued before the member was removed. Nothing was changed.";
  }
  return "Open the invitation in /invite and review it as yourself.";
}

function stampMillis(value: Date | string | null | undefined): number {
  if (value instanceof Date) return value.getTime();
  if (typeof value === "string") return new Date(value).getTime();
  return Number.NaN;
}

/** Repeats the household boundary check after both rows are locked. */
export async function legacyAcceptLockedFence(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  invitationHash: Uint8Array | null,
): Promise<{ error: string; message: string } | null> {
  const [boundary] = await tx<{ purpose: string }[]>`
    SELECT purpose FROM swarm.household_workspace_boundaries
    WHERE workspace_id = ${route.workspaceId}::uuid
    FOR SHARE
  `;
  const invited = invitationHash === null ? [] : await tx<{
    email: string | null;
    created_at: Date | string | null;
  }[]>`
    SELECT i.email, i.created_at
    FROM swarm.invitations AS i
    WHERE i.token_hash = ${invitationHash}
      AND i.workspace_id = ${route.workspaceId}::uuid
    FOR SHARE
  `;
  const members = auth.actor.user === null ? [] : await tx<{ revoked_at: Date | string | null }[]>`
    SELECT m.revoked_at
    FROM swarm.memberships AS m
    WHERE m.workspace_id = ${route.workspaceId}::uuid
      AND m.user_id = ${auth.actor.user}::uuid
    FOR SHARE
  `;
  const boundaryRefusal = legacyHouseholdAcceptRefusal(
    boundary !== undefined,
    normalizedEmail(auth.email),
    normalizedEmail(invited[0]?.email ?? null),
  );
  if (boundaryRefusal !== null) {
    return { error: boundaryRefusal, message: legacyAcceptRefusalMessage(boundaryRefusal) };
  }
  const member = members[0];
  const revokedAt = member === undefined || member.revoked_at === null
    ? null
    : stampMillis(member.revoked_at);
  const removalRefusal = legacyRemovalRejoinRefusal(
    revokedAt,
    stampMillis(invited[0]?.created_at),
  );
  if (removalRefusal !== null) {
    return { error: removalRefusal, message: legacyAcceptRefusalMessage(removalRefusal) };
  }
  return null;
}

export async function legacyAcceptEarlyRefusal(
  tx: Sql,
  route: Route,
  auth: AuthContext,
  invitationHash: Uint8Array | null,
): Promise<{ error: string; message: string } | null> {
  const [boundary] = await tx`SELECT purpose FROM swarm.household_workspace_boundaries WHERE workspace_id=${route.workspaceId}::uuid`;
  if (!boundary) return null;
  const invited = invitationHash === null ? [] : await tx<{ email: string | null }[]>`
    SELECT i.email, i.created_at
    FROM swarm.invitations AS i
    WHERE i.token_hash = ${invitationHash}
      AND i.workspace_id = ${route.workspaceId}::uuid
  `;
  const refusal = legacyHouseholdAcceptRefusal(
    true,
    normalizedEmail(auth.email),
    normalizedEmail(invited[0]?.email ?? null),
  );
  return refusal === null ? null : { error: refusal, message: legacyAcceptRefusalMessage(refusal) };
}

interface WorkspaceDecideCtx {
  pendingInvitationIds?(user_id: string): readonly string[];
}
