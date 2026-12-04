import { HumanSessionError } from "./auth.js";
import { randomBytes } from "node:crypto";
import {
  reduceTask,
  upcastEnvelope,
  type Command,
  type EventEnvelope,
  type StoredResponse,
  type TaskState,
} from "../protocol/index.js";
import {
  CLIENT_PROTOCOL_VERSION,
  commandEndpoint,
  type CloudTarget,
} from "./config.js";
import {
  CHANNEL_UNSUPPORTED_MESSAGE,
  type ChannelRow,
} from "./channels.js";
import { withClientBuild } from "./client-build.js";

const AGENT_TOKEN_RE = /^swm_agt_[A-Za-z0-9_-]{43}$/;
export const INVITATION_TOKEN_RE = /^swm_inv_[A-Za-z0-9_-]{43}$/;
export const CAPABILITY_TOKEN_RE = /^swm_cap_[A-Za-z0-9_-]{43}$/;
const CONTROL_RE =
  /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/;

/** Mirrors the bound the command function enforces, so a typo fails before the round trip. */
export const WORKSPACE_NAME_MAX_LENGTH = 80;

export type StreamRoute =
  | { kind: "workspace" }
  | { kind: "repo"; repo_mapping_id: string };

export interface CommandRequest {
  workspaceId: string;
  stream: StreamRoute;
  command: Command;
  credential: string;
  commandId?: string;
}

export interface CommandHttpResponse extends StoredResponse {
  status: "accepted" | "rejected";
  events?: EventEnvelope[];
  min_client_version?: string;
  invitation_id?: string;
  invitation_token?: string;
  workspace_name?: string;
  inviter_display_name?: string;
  inviter_user_id?: string;
  principal_id?: string;
  token_id?: string;
  run_id?: string;
  agent_token?: string;
  join_credential?: string;
  workspace_id?: string;
  stream_id?: string;
  signal?: SignalRecord;
  capability_id?: string;
  /**
   * Fresh-response-only. A replayed mint deliberately omits it: the raw credential is
   * never persisted in the server's idempotency ledger, so there is nothing to replay.
   */
  capability_token?: string;
  expires_at?: string;
  grant_kind?: "timeboxed" | "standing";
  horizon_expires_at?: string | null;
  connection_expires_at?: string | null;
  connection_expired_at?: string | null;
  successors_remaining?: number | null;
  revoked_at?: string;
  renewal_grant_id?: string;
  resumed_at?: string;
  channel?: ChannelRow;
  generation?: number;
  signal_id?: string;
  withdrawn?: boolean;
  created?: boolean;
  withdrawn_at?: string;
  superseded_signal_id?: string;
}

export interface CommandResult {
  httpStatus: number;
  response: CommandHttpResponse;
  projection: TaskState | null;
}

export type ConnectCommand =
  | { kind: "mint_agent_join_credential"; seat_cap: number; ttl_hours: number; principal_id?: string }
  | { kind: "invite_member"; email: string; ttl_ms?: number }
  | { kind: "revoke_invitation"; invitation_id: string }
  | { kind: "accept_invitation"; token: string }
  | { kind: "create_workspace"; workspace_id: string; name: string; org_id?: string }
  | { kind: "move_workspace_to_org"; org_id: string }
  | { kind: "archive_workspace" }
  | { kind: "remove_member"; user_id: string }
  | {
    kind: "create_agent_principal";
    name: string;
    model?: string;
    allow_duplicate_name?: true;
  }
  | { kind: "enable_agent_management"; principal_id: string }
  | { kind: "disable_agent_management"; principal_id: string }
  | { kind: "recover_agent_session"; principal_id: string }
  | { kind: "revoke_agent_principal"; principal_id: string }
  | { kind: "rename_agent"; principal_id: string; name: string }
  | {
    kind: "mint_agent_token";
    principal_id: string;
    run_id: string;
    task_id: string;
    epoch: number;
    device_id: string;
    ttl_ms?: number;
    renewal_kind?: "timeboxed" | "standing";
    renewal_horizon_ms?: number;
  }
  | { kind: "revoke_agent_token"; token_id: string }
  /**
   * The one exit from an idle suspension on a standing grant. It grants nothing
   * and names no new authority — it clears a lapse flag on a grant the caller
   * could already revoke — so the command function handles it beside the
   * capability commands rather than in the reducer, and it emits no event.
   * Human-interactive credentials only: an agent may not lift a pause imposed
   * on itself.
   */
  | { kind: "resume_renewal_grant"; renewal_grant_id: string };

export function createAgentPrincipalCommand(
  name: string,
  allowDuplicateName = false,
): Extract<ConnectCommand, { kind: "create_agent_principal" }> {
  return allowDuplicateName
    ? { kind: "create_agent_principal", name, allow_duplicate_name: true }
    : { kind: "create_agent_principal", name };
}

export interface ConnectCommandRequest {
  /** Omitted for accept_invitation; the capability derives tenancy server-side. */
  workspaceId?: string;
  command: ConnectCommand;
  credential: string;
  commandId?: string;
}

export interface ConnectCommandResult {
  httpStatus: number;
  response: CommandHttpResponse;
}

/**
 * Capability-URL commands are human-interactive-credential operations (SWARM-CLOUD.md
 * §7, "Human-mint-only") and are deliberately NOT ConnectCommands: the command function
 * reads them ahead of route resolution and refuses a request that pins a stream, because
 * the stream is derived server-side from (workspace_id, task_id) and is not selectable.
 */
export type CapabilityCommand =
  | { kind: "mint_capability_url"; task_id: string; ttl_ms?: number }
  | { kind: "revoke_capability_url"; capability_id: string };

export interface CapabilityCommandRequest {
  workspaceId: string;
  command: CapabilityCommand;
  credential: string;
  commandId?: string;
}

export interface CapabilityCommandResult {
  httpStatus: number;
  response: CommandHttpResponse;
}

/**
 * Channel authority. A channel is the ADDRESS of a signal, not a scope on who
 * may read it, so none of these commands grants or withdraws anything; they
 * name a room, rename it, or close it to new messages.
 *
 * `channel_rename` and `channel_archive` take the channel's id rather than its
 * slug, because the slug is the thing being changed and an id cannot go stale
 * between reading the list and sending the command.
 */
export type ChannelCommand =
  | { kind: "channel_create"; slug: string; purpose?: string }
  | { kind: "channel_rename"; channel_id: string; slug: string }
  /** At least one of slug and purpose. purpose null clears it. Works on an archived channel too. */
  | { kind: "channel_update"; channel_id: string; slug?: string; purpose?: string | null }
  | { kind: "channel_archive"; channel_id: string }
  | { kind: "channel_unarchive"; channel_id: string }
  /** A person's command: who an untagged top-level person post in the channel wakes. principal_id only with "agent". */
  | { kind: "set_channel_lead"; channel_id: string; lead_mode: "workspace" | "none" }
  | { kind: "set_channel_lead"; channel_id: string; lead_mode: "agent"; principal_id: string };

export interface ChannelCommandRequest {
  workspaceId: string;
  command: ChannelCommand;
  credential: string;
  commandId?: string;
}

export interface ChannelCommandResult {
  httpStatus: number;
  response: CommandHttpResponse;
  channel: ChannelRow;
}

/** The seven workspace commands a local agent may send under its own admin grant (seat admin). */
export type SeatAdminCommand =
  | { kind: "rename_workspace"; name: string }
  | { kind: "set_workspace_lead"; principal_id: string | null }
  | { kind: "add_agent_to_workspace"; principal_id: string }
  | { kind: "remove_agent_from_workspace"; principal_id: string }
  | { kind: "remove_member"; user_id: string }
  | { kind: "revoke_invitation"; invitation_id: string }
  | { kind: "rename_organization"; display_name: string };
/**
 * Workspace-scoped admin commands derived strictly from `#893`'s shipped
 * `WORKSPACE_LEAD_ADMIN_COMMANDS` allowlist (excluding global cross-workspace
 * principal mutations, workspace archiving, credential recovery, and human
 * Lists & docs consent commands).
 */
export type WorkspaceLeadAdminCommand =
  | Exclude<SeatAdminCommand, { kind: "rename_organization" }>
  | { kind: "invite_member"; email: string; ttl_ms?: number }
  | { kind: "change_role"; user_id: string; role: "member" | "admin" }
  | { kind: "workspace_channel_policy_set"; channel_creation_policy: "members" | "admins" }
  | { kind: "channel_reorder"; channel_ids: string[] }
  | { kind: "channel_create"; slug: string; purpose?: string; visibility?: "open" | "private" }
  | { kind: "channel_update"; channel_id: string; slug?: string; purpose?: string | null }
  | { kind: "channel_archive"; channel_id: string }
  | { kind: "channel_unarchive"; channel_id: string }
  | { kind: "set_channel_lead"; channel_id: string; lead_mode: "workspace" | "none" }
  | { kind: "set_channel_lead"; channel_id: string; lead_mode: "agent"; principal_id: string }
  | { kind: "channel_member_add"; channel_id: string; members: Array<{ kind: "user" | "agent"; id: string }> }
  | { kind: "channel_member_remove"; channel_id: string; member: { kind: "user" | "agent"; id: string } };
/** Creates a seat its grantor owns; the answer carries that seat's first credential once. Not an MCP tool. */
export type SeatAdminCreateSeatCommand = { kind: "create_agent_seat"; name: string };

export interface SeatAdminCommandRequest {
  workspaceId: string;
  command: SeatAdminCommand | SeatAdminCreateSeatCommand | WorkspaceLeadAdminCommand;
  credential: string;
  commandId: string;
  signal?: AbortSignal;
}

/**
 * One emoji on a message, added or removed. `source` is sent only on an agent client's automatic
 * seen mark ("ack"); the edge refuses a key it does not expect, so a manual reaction leaves it out.
 */
export type ReactionCommand =
  | { kind: "add_reaction"; signal_id: string; emoji: string; source?: "ack" }
  | { kind: "remove_reaction"; signal_id: string; emoji: string };

export interface ReactionCommandRequest {
  workspaceId: string;
  command: ReactionCommand;
  credential: string;
  commandId: string;
  signal?: AbortSignal;
}

/** What the edge answers for a reaction: `added` on add, `removed` on remove; false means nothing changed. */
export interface ReactionOutcome {
  signal_id: string;
  emoji: string;
  added?: boolean;
  removed?: boolean;
}

export class ChannelCommandError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "ChannelCommandError";
  }
}

export function channelCommandError(
  status: number,
  body: unknown,
): ChannelCommandError {
  const record = body && typeof body === "object" && !Array.isArray(body)
    ? body as Record<string, unknown>
    : {};
  const code = typeof record.error === "string" ? record.error : "unknown";
  const served = typeof record.message === "string" && record.message.length > 0
    ? record.message.slice(0, 600)
    : null;
  if (served !== null) return new ChannelCommandError(status, code, served);
  if (status === 426) {
    const minimum = typeof record.min_client_version === "string"
      ? record.min_client_version
      : null;
    return new ChannelCommandError(
      status,
      "upgrade_required",
      `This copy of cswarm is older than the deployment accepts${
        minimum === null ? "" : ` (minimum ${minimum})`
      }. Update cswarm, then run the same command again. Nothing changed.`,
    );
  }
  if (status === 403) {
    return new ChannelCommandError(
      status,
      code === "unknown" ? "forbidden" : code,
      "This credential may not do that in this workspace. Nothing changed.",
    );
  }
  if (status === 401) {
    return new ChannelCommandError(
      status,
      code === "unknown" ? "unauthenticated" : code,
      "Your sign-in is no longer valid for this deployment. Run cswarm login, then run the same command again. Nothing changed.",
    );
  }
  if (status === 400) {
    return new ChannelCommandError(
      status,
      code === "unknown" ? "invalid_request" : code,
      CHANNEL_UNSUPPORTED_MESSAGE,
    );
  }
  return new ChannelCommandError(
    status,
    code,
    `CommonSwarm could not tell whether the change was made (HTTP ${status}). Run cswarm channel ls to see the current channels before trying again.`,
  );
}

export const CAPABILITY_MIN_TTL_MS = 60_000;
export const CAPABILITY_MAX_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export type SignalKind = "working-on" | "note" | "ask";

export interface PostSignalCommand {
  kind: "post_signal";
  signal_kind: SignalKind;
  body: string;
  to_user_id: string | null;
  to_agent_principal_id: string | null;
  in_reply_to: string | null;
  parent_signal_id?: string;
  supersedes?: string;
  reply_status?: import("./reply-status.js").ReplyStatus;
  about: string | null;
  attachments?: Array<{ file_id: string; version_n: number }>;
  staged_attachments?: Array<{ upload_id: string; sha256: string }>;
  until_ms?: number;
  /**
   * The three chat fields, each INDEPENDENTLY optional. A body may carry any
   * subset, including none, and every installed client carries none.
   *
   * They must never be sent as an explicit `undefined` or as a null placeholder
   * the way `to_user_id` is: the command edge groups each of them by
   * `Object.hasOwn` (`chatSignalKeys` in supabase/functions/_shared/channels.ts)
   * and its `exactKeys` check refuses a key it was not expecting. `sendSignal`
   * below therefore spreads each one only when the caller set it.
   */
  channel?: string;
  thread_root_id?: string;
  broadcast_to_channel?: boolean;
  /**
   * Who a public message mentions (src/protocol/mention-address.ts). Its own Object.hasOwn group on
   * the edge, sent only when it names someone: a deployment with mentions off refuses the key, so
   * a post that mentions nobody must not carry it.
   */
  mentions?: Array<{ kind: "user" | "agent"; id: string }>;
}

export type SenderOwnerRelation = "same_owner" | "cross_owner" | "unknown";

export interface SignalRecord {
  id: string;
  workspace_id: string;
  from: string;
  from_kind: "user" | "agent";
  to: string | null;
  to_agent: string | null;
  in_reply_to: string | null;
  reply_status?: import("./reply-status.js").ReplyStatus | null;
  about: string | null;
  kind: SignalKind;
  body: string;
  attachments?: import("./attachments.js").SignalAttachment[];
  until: string;
  created_at: string;
  chain_hop?: number;
  /**
   * Present on agent-authenticated reads from a capable edge. Absent from older
   * edges and human REST rows; clients normalize absence to "unknown".
   */
  sender_owner_relation?: SenderOwnerRelation;
  /**
   * Where the signal is filed. `null` means the server said it is in no
   * channel. ABSENT means nobody asked: an edge that predates channels never
   * returns it, and the human REST read names the column only when a channel
   * filter is set. `parseSignalRecord` keeps that difference rather than
   * flattening absence to null, because a null this client invented would be a
   * false statement about a signal that IS in a channel.
   */
  channel_id?: string | null;
  /** Visibility of the channel when hydrated on a delivery ("open" | "private"). Absent on feed reads or older edges. */
  channel_visibility?: "open" | "private" | null;
  /** The signal this one replies to inside a thread, null when it is not a thread reply. Absent on the same terms as channel_id. */
  thread_root_id?: string | null;
  /** True when a thread reply was also sent to its channel. Absent on the same terms as channel_id. */
  broadcast_to_channel?: boolean;
  /**
   * Everyone the sender addressed, in the order they named them.
   *
   * ABSENT MEANS NOBODY ASKED, the same rule channel_id carries. An edge from
   * before multi-recipient signals never returns it, and the human REST read
   * does not name the column. A capable edge always returns it for an
   * agent-authenticated read, including a one-entry list for a signal that only
   * has the scalar recipient, so an EMPTY array means the signal is addressed
   * to nobody and is not the same as absent.
   *
   * `to` and `to_agent` hold position 0. A reader that knows only those two is
   * incomplete rather than wrong, which is why this field exists: it is the only
   * way a client can see that it is named further down the list.
   */
  recipients?: SignalRecipientRef[];
  /**
   * Who can read the message: "workspace" when it has no recipient (an agent it reaches was
   * mentioned), "private" when it was addressed. A delivery and an agent's signal read carry it; an
   * edge that predates it leaves it absent, and absent is answered privately.
   */
  audience?: "workspace" | "private";
  /**
   * Who the message mentions, in order: the sender's @tags ("author"), the workspace lead on a
   * person's untagged post ("lead"), and the agents already in a thread a person replied in
   * ("thread"). Present only on an agent read that asked for it (include_mentions); absent is
   * not "nobody", the same rule recipients carries.
   */
  mentions?: SignalMentionRef[];
  /**
   * The message's reactions, one entry per emoji in the order each first appeared. Present only on
   * an agent read that asked for it (include_reactions); absent is not "none", as with mentions.
   */
  reactions?: SignalReactionSummary[];
  /**
   * Set only on an inbox row that is a person's reaction to this agent's message: `id` is then the
   * reaction's, not a message's, so it cannot be replied or reacted to.
   */
  reaction?: { emoji: string; signal_id: string };
  /**
   * Set only on an inbox row that is a routed seat-health system alert: `id` is the alert_id, not
   * a signal, so it has no delivery to acknowledge, gets no 👀 ack reaction, and resolves with
   * `cswarm alert resolve`.
   */
  system_alert?: { alert_id: string; kind: string; affected_principal_id: string };
}

export interface SignalReactionSummary {
  emoji: string;
  count: number;
  actors: Array<{ kind: "user" | "agent"; id: string }>;
}

export interface SignalMentionRef {
  position: number;
  kind: "user" | "agent";
  id: string;
  /** "author", "lead" or "thread" today; a value this client does not know is kept as sent. */
  source: string;
}

export interface SignalRecipientRef {
  kind: "user" | "agent";
  id: string;
  position: number;
}

/**
 * Production deadline for one signal post, covering fetch, response headers,
 * AND response-body settlement. The listener runtime budgets this exact value
 * for reply posting, so it must stay the single exported source of truth and
 * must not drift from the delivery constant or a second hard-coded literal.
 */
export const SIGNAL_REQUEST_TIMEOUT_MS = 30_000;

export const SIGNAL_WRITE_MAX_ATTEMPTS = 3;

export const SIGNAL_WRITE_RETRY_BASE_MS = 500;

/** Roster R1b: the ask's sender re-raises it. The server derives the note and its audience. */
export interface ReraiseAskCommand {
  kind: "reraise_ask";
  signal_id: string;
}

/** Sender withdraws an open ask it sent. No reason text is accepted. */
export interface WithdrawAskCommand {
  kind: "withdraw_ask";
  signal_id: string;
}

export interface ResolveSystemAlertCommand {
  kind: "resolve_system_alert";
  alert_id: string;
  note: string;
}

/**
 * Interactive replies: an ask with fixed choices (server flag SWARM_INTERACTIVE_REPLIES), to one
 * person (to_user_id) or to anyone who can read it (null). multi and channel are sent only when used.
 */
export interface AskChoiceCommand {
  kind: "ask_choice";
  body: string;
  to_user_id: string | null;
  about: string | null;
  options: import("./choices.js").ChoiceOption[];
  multi?: boolean;
  channel?: string;
  supersedes?: string;
}

/** Every command sendSignal sends. */
export type SignalWriteCommand = PostSignalCommand | ReraiseAskCommand | WithdrawAskCommand | AskChoiceCommand;

export interface PostSignalRequest {
  workspaceId: string;
  command: SignalWriteCommand;
  credential: string;
  commandId?: string;
  /**
   * Caller cancellation, distinct from the internal request deadline. A caller
   * abort surfaces as a genuine AbortError; the internal deadline surfaces as
   * CommandTransportError("signal request timed out"). Never serialized.
   */
  signal?: AbortSignal;
}

export interface PostSignalResult {
  httpStatus: number;
  response: CommandHttpResponse;
  attempts: number;
  retried: boolean;
}

export interface ThinCommandClientOptions {
  signalRetryRandom?: () => number;
  signalRetryBaseMs?: number;
  signalRequestTimeoutMs?: number;
}

export class CommandTransportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CommandTransportError";
  }
}

export class CommandHttpError extends Error {
  constructor(
    readonly status: number,
    message = `command failed (HTTP ${status})`,
    readonly code?: string,
    readonly response?: unknown,
  ) {
    super(message);
    this.name = "CommandHttpError";
  }
}

/**
 * `401 fresh_auth_required` — the server wants a recent interactive sign-in before it will
 * consider removing a member.
 *
 * D-072. The old wording was *"Sign in again with cswarm login, then repeat the member remove
 * command"*, which promises the retry will work. It does not for a non-owner: the fresh-auth gate
 * runs in `handleTransaction` at step 7, **before** the reducer evaluates authority, and the
 * reducer then refuses with `role_forbidden` because "removing members requires Owner/Admin". So
 * a member following this advice pays for a browser OAuth round trip and arrives at a second wall
 * with no new information.
 *
 * That cost is not hypothetical. On a machine whose browser automation is broken — which is where
 * this was found — signing out to sign back in can strand the seat entirely. **The message was
 * recommending the exact action its reader had refused to take the day before, for that reason.**
 *
 * The fix is not to report `role_forbidden` here: the server genuinely returned an authentication
 * refusal and has not evaluated authority yet, so claiming otherwise would be a different false
 * cause. It is to stop implying that this step is the only one.
 */
export class ReauthenticationRequired extends CommandHttpError {
  constructor() {
    super(
      401,
      "Removing a member needs a recent sign-in. Run cswarm login, then repeat the command. No membership change was recorded. This is a separate check from permission — removing a member also requires Owner or Admin, and that is only checked once the sign-in is fresh.",
    );
    this.name = "ReauthenticationRequired";
  }
}

export class CreateWorkspaceError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "CreateWorkspaceError";
  }
}

export function createWorkspaceError(
  status: number,
  body: unknown,
): CreateWorkspaceError {
  const record = body && typeof body === "object" && !Array.isArray(body)
    ? body as Record<string, unknown>
    : {};
  const code = typeof record.error === "string" ? record.error : "unknown";
  if (status === 403 && code === "workspace_limit_reached") {
    const limit = typeof record.limit === "number" ? record.limit : null;
    return new CreateWorkspaceError(
      status,
      code,
      `${
        limit === null
          ? "You have already created as many workspaces as this account allows."
          : `You have already created ${limit} workspaces, which is the limit for one account.`
      } Close one with cswarm workspace close <full-id|exact-name> --confirm <same-selector>, then try again. Workspaces you were invited to do not count against it.`,
    );
  }
  if (status === 403) {
    return new CreateWorkspaceError(
      status,
      "forbidden",
      "CommonSwarm did not create the workspace. Creating your own workspace is not open on this deployment yet, and it also needs a confirmed email address on your account. If someone has already invited you, cswarm accept --link-stdin joins their workspace.",
    );
  }
  if (status === 426) {
    const minimum = typeof record.min_client_version === "string"
      ? record.min_client_version
      : null;
    return new CreateWorkspaceError(
      status,
      "upgrade_required",
      `This copy of cswarm is older than the deployment accepts${
        minimum === null ? "" : ` (minimum ${minimum})`
      }. Update cswarm, then run the same command again.`,
    );
  }
  if (status === 400) {
    return new CreateWorkspaceError(
      status,
      code === "unknown" ? "invalid_request" : code,
      "The deployment did not accept the request. Nothing was created. Check cswarm --version against the deployment before trying again.",
    );
  }
  if (status === 401) {
    return new CreateWorkspaceError(
      status,
      "unauthenticated",
      "Your sign-in is no longer valid for this deployment. Run cswarm login, then run the same command again.",
    );
  }
  return new CreateWorkspaceError(
    status,
    code,
    `CommonSwarm could not tell whether the workspace was created (HTTP ${status}). Run cswarm workspaces to see whether it exists before trying again.`,
  );
}

/**
 * A refused capability-link command. Separate from CommandHttpError because two of its
 * refusals are recoverable by the person who typed the command (the live-link ceiling and
 * the hourly rate limit) and deserve a sentence rather than a status code.
 */
export class CapabilityCommandError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "CapabilityCommandError";
  }
}

/**
 * Turns a refused capability command into something actionable. It never carries a
 * credential: the raw swm_cap_ token exists only in a fresh 200 body, so no failure path
 * has one to leak into a message.
 */
export function capabilityCommandError(
  status: number,
  body: unknown,
  verb: "mint" | "revoke",
): CapabilityCommandError {
  const record = body && typeof body === "object" && !Array.isArray(body)
    ? body as Record<string, unknown>
    : {};
  const code = typeof record.error === "string" ? record.error : "unknown";
  if (status === 403 && code === "capability_limit_reached") {
    const limit = typeof record.limit === "number" ? record.limit : null;
    return new CapabilityCommandError(
      status,
      code,
      `This workspace already has ${
        limit === null ? "as many live links as it allows" : `${limit} live links`
      }. Revoke one you no longer need with cswarm link revoke --capability-id <uuid>, or wait for some to expire.`,
    );
  }
  if (status === 403) {
    return new CapabilityCommandError(
      status,
      "forbidden",
      verb === "mint"
        ? "CommonSwarm did not create the link. Links are minted by a workspace owner or admin signed in with a confirmed email, for a work item that exists in this workspace — and never by an agent credential. Nothing was created."
        : "CommonSwarm did not revoke that link. Either it is not a live link in this workspace, or your account may not revoke links here — and an agent credential may never revoke one. Nothing changed.",
    );
  }
  if (status === 429) {
    const message = typeof record.message === "string"
      ? record.message.slice(0, 400)
      : "Too many link requests in the last hour. Try again shortly.";
    return new CapabilityCommandError(status, "rate_limited", message);
  }
  if (status === 426) {
    const minimum = typeof record.min_client_version === "string"
      ? record.min_client_version
      : null;
    return new CapabilityCommandError(
      status,
      "upgrade_required",
      `This copy of cswarm is older than the deployment accepts${
        minimum === null ? "" : ` (minimum ${minimum})`
      }. Update cswarm, then run the same command again.`,
    );
  }
  if (status === 409) {
    return new CapabilityCommandError(
      status,
      "command_id_conflict",
      "A different command already used this request id. Run the command again to issue a fresh one.",
    );
  }
  if (status === 400) {
    return new CapabilityCommandError(
      status,
      code === "unknown" ? "invalid_request" : code,
      "The deployment did not accept the request. Nothing changed. Check cswarm --version against the deployment before trying again.",
    );
  }
  if (status === 401) {
    return new CapabilityCommandError(
      status,
      "unauthenticated",
      "Your sign-in is no longer valid for this deployment. Run cswarm login, then run the same command again.",
    );
  }
  return new CapabilityCommandError(
    status,
    code,
    `CommonSwarm could not tell whether the link ${
      verb === "mint" ? "was created" : "was revoked"
    } (HTTP ${status}). Run the same command again to resolve its outcome.`,
  );
}

export function assertWorkspaceName(value: string): void {
  if (value.length === 0) {
    throw new Error("a workspace name is required");
  }
  if (value.length > WORKSPACE_NAME_MAX_LENGTH) {
    throw new Error(
      `a workspace name may be at most ${WORKSPACE_NAME_MAX_LENGTH} characters; this one is ${value.length}`,
    );
  }
  if (CONTROL_RE.test(value)) {
    throw new Error("a workspace name may not contain control characters");
  }
}

export function newCommandId(): string {
  return `cmd_${randomBytes(18).toString("base64url")}`;
}

export function assertAgentToken(value: string): void {
  if (!AGENT_TOKEN_RE.test(value)) {
    throw new Error(
      "agent credential must be swm_agt_ followed by 32 base64url-encoded random bytes",
    );
  }
}

export function assertInvitationToken(value: string): void {
  if (!INVITATION_TOKEN_RE.test(value)) {
    throw new Error(
      "invitation capability must be swm_inv_ followed by 32 base64url-encoded random bytes",
    );
  }
}

/**
 * Why it exists separately from the message it guards: a capability credential must be
 * proven well-formed without ever being quoted, so this reports the shape and never the
 * value. Nothing else in the CLI may put a swm_cap_ string into an Error.
 */
export function assertCapabilityToken(value: string): void {
  if (!CAPABILITY_TOKEN_RE.test(value)) {
    throw new Error(
      "capability link credential must be swm_cap_ followed by 32 base64url-encoded random bytes",
    );
  }
}

// A human login is a GoTrue access token: three base64url segments separated by dots.
// Checked positively rather than by denying swm_ prefixes, so a credential kind invented
// tomorrow is refused here by default instead of being waved through.
const HUMAN_ACCESS_TOKEN_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

/**
 * Why it exists although the server already refuses: §7 is human-mint-only, and the
 * server's 403 is deliberately uniform, so a caller holding an agent credential learns
 * only that something was forbidden. This says which rule was hit, before the round trip.
 * It reports the credential's kind and never its value, like the assertions above.
 */
export function assertHumanCapabilityCredential(
  credential: string,
  verb: "create" | "revoke",
): void {
  if (HUMAN_ACCESS_TOKEN_RE.test(credential)) return;
  const agent = AGENT_TOKEN_RE.test(credential);
  throw new Error(
    `only a signed-in person can ${verb} a capability link, and this command was given ${
      agent ? "an agent credential" : "a credential that is not a human login"
    }. The link is minted by a workspace owner or admin whose email is confirmed; an agent credential can never mint or revoke one, so a compromised worker cannot hand out board state. Run cswarm login as that person, or ask an owner or admin to run this command.`,
  );
}

function semver(value: string): [number, number, number] | null {
  const match = /^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$/.exec(value);
  return match
    ? [Number(match[1]), Number(match[2]), Number(match[3])]
    : null;
}

function compareVersion(left: string, right: string): number | null {
  const a = semver(left);
  const b = semver(right);
  if (!a || !b) return null;
  for (let index = 0; index < 3; index += 1) {
    const difference = a[index]! - b[index]!;
    if (difference !== 0) return difference;
  }
  return 0;
}

function responseBody(value: unknown): CommandHttpResponse {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("command endpoint returned a non-object response");
  }
  const body = value as Record<string, unknown>;
  if (body.status !== "accepted" && body.status !== "rejected") {
    throw new Error("command endpoint response is missing a valid status");
  }
  if (typeof body.ok !== "boolean" || !Array.isArray(body.event_ids)) {
    throw new Error("command endpoint response is missing StoredResponse fields");
  }
  if (
    body.status === "accepted" && body.ok !== true ||
    body.status === "rejected" && body.ok !== false
  ) {
    throw new Error("command endpoint response status and ok fields disagree");
  }
  return body as unknown as CommandHttpResponse;
}

async function parsedJson(response: Response): Promise<unknown> {
  let text: string;
  try {
    text = await response.text();
  } catch {
    throw new CommandTransportError(
      "command response was interrupted before its outcome could be read",
    );
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`command endpoint returned non-JSON (HTTP ${response.status})`);
  }
}

function signalAbortError(): Error {
  const error = new Error("signal request aborted by the caller");
  error.name = "AbortError";
  return error;
}

type SignalRaceArm<T> =
  | { kind: "value"; value: T }
  | { kind: "error"; error: unknown }
  | { kind: "deadline" }
  | { kind: "callerAbort" };

/**
 * Bounded race for one signal-post phase (fetch or body read). Three arms: the
 * phase's own settlement, the internal deadline, and caller cancellation. The
 * internal deadline stays live through response-body consumption, so a provider
 * or fake that ignores the abort signal still settles at the deadline; caller
 * cancellation settles the currently pending phase promptly even when the phase
 * ignores the effective signal. The winning arm is returned as an explicit tag
 * rather than thrown, so once a winner is chosen it is final: no later mutable
 * signal or timer state may reclassify the outcome at catch time. Every arm is
 * handled so no arm can become an unhandled rejection after the race settles.
 */
async function raceSignalDeadline<T>(
  work: Promise<T>,
  deadline: Promise<void>,
  callerAbort: Promise<void> | undefined,
): Promise<SignalRaceArm<T>> {
  const arms: Array<Promise<SignalRaceArm<T>>> = [
    work.then(
      (value) => ({ kind: "value", value }),
      (error) => ({ kind: "error", error }),
    ),
    deadline.then(() => ({ kind: "deadline" })),
  ];
  if (callerAbort !== undefined) {
    arms.push(callerAbort.then(() => ({ kind: "callerAbort" })));
  }
  return await Promise.race(arms);
}

function signalRetryDelayMs(
  retry: number,
  baseMs: number,
  random: () => number,
): number {
  const exponential = baseMs * 2 ** (retry - 1);
  const jitter = 0.5 + Math.min(1, Math.max(0, random()));
  return Math.round(exponential * jitter);
}

async function waitForSignalRetry(
  delayMs: number,
  deadline: Promise<void>,
  callerAbort: Promise<void> | undefined,
): Promise<"elapsed" | "deadline" | "callerAbort"> {
  // A zero base is a test-only seam. It keeps exhaustive controls synchronous
  // without weakening the production delay, whose exported base is positive.
  if (delayMs === 0) return "elapsed";
  let timer: ReturnType<typeof setTimeout> | undefined;
  const elapsed = new Promise<"elapsed">((resolve) => {
    timer = setTimeout(() => resolve("elapsed"), delayMs);
  });
  try {
    const outcome = await raceSignalDeadline(elapsed, deadline, callerAbort);
    if (outcome.kind === "value") return outcome.value;
    if (outcome.kind === "callerAbort") return "callerAbort";
    if (outcome.kind === "deadline") return "deadline";
    throw outcome.error;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * Agent self-description (design specification): the
 * listener reports what it factually is — the provider its operator chose —
 * over its own credential. Self-only by construction: the command carries no
 * target field, so the server can only ever describe the presenting principal.
 * Best-effort at the call site; this function just reports the outcome.
 */
export async function declareAgentModel(
  target: CloudTarget,
  request: {
    workspaceId: string;
    model: string | null;
    credential: string;
    commandId?: string;
    signal?: AbortSignal;
  },
  fetcher: typeof fetch = fetch,
): Promise<{ httpStatus: number }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30_000);
  const onCallerAbort = () => controller.abort();
  request.signal?.addEventListener("abort", onCallerAbort, { once: true });
  if (request.signal?.aborted) controller.abort();
  let response: Response;
  try {
    response = await fetcher(commandEndpoint(target), {
      method: "POST",
      headers: {
        authorization: `Bearer ${request.credential}`,
        apikey: target.anonKey,
        "content-type": "application/json",
      },
      body: JSON.stringify(withClientBuild({
        command_id: request.commandId ?? newCommandId(),
        client_version: CLIENT_PROTOCOL_VERSION,
        workspace_id: request.workspaceId,
        stream: { kind: "workspace" },
        command: { kind: "declare_agent_model", model: request.model },
      })),
      signal: controller.signal,
    });
  } catch (error) {
    if (error instanceof HumanSessionError) throw error;
    if ((error as Error).name === "AbortError") {
      throw new CommandTransportError("model declaration timed out");
    }
    throw new CommandTransportError("model declaration failed before a response");
  } finally {
    clearTimeout(timer);
    request.signal?.removeEventListener("abort", onCallerAbort);
  }
  return { httpStatus: response.status };
}

export class ThinCommandClient {
  private readonly projections = new Map<string, TaskState>();

  constructor(
    private readonly target: CloudTarget,
    private readonly fetcher: typeof fetch = fetch,
    private readonly options: ThinCommandClientOptions = {},
  ) {}

  projection(taskId: string): TaskState | null {
    return this.projections.get(taskId) ?? null;
  }

  async send(
    request: CommandRequest,
    recoverAgentCredential?: (rejectedBearer: string) => Promise<string | null>,
  ): Promise<CommandResult> {
    // Only the real agent-session caller supplies recovery. The inner sends have
    // no callback: a second refusal cannot renew or replay ordinary work again.
    if (recoverAgentCredential && AGENT_TOKEN_RE.test(request.credential)) {
      const original = { ...request, commandId: request.commandId ?? newCommandId() };
      try {
        return await this.send(original);
      } catch (error) {
        if (!(error instanceof CommandHttpError) || error.status !== 401 ||
            error.code !== "unauthenticated") throw error;
        const credential = await recoverAgentCredential(original.credential);
        if (credential === null) throw error;
        return await this.send({ ...original, credential });
      }
    }
    const commandId = request.commandId ?? newCommandId();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30_000);
    let response: Response;
    try {
      response = await this.fetcher(commandEndpoint(this.target), {
        method: "POST",
        headers: {
          authorization: `Bearer ${request.credential}`,
          apikey: this.target.anonKey,
          "content-type": "application/json",
        },
        body: JSON.stringify(withClientBuild({
          command_id: commandId,
          client_version: CLIENT_PROTOCOL_VERSION,
          workspace_id: request.workspaceId,
          stream: request.stream,
          command: request.command,
        })),
        signal: controller.signal,
      });
    } catch (error) {
    if (error instanceof HumanSessionError) throw error;
      if ((error as Error).name === "AbortError") {
        throw new CommandTransportError("command request timed out");
      }
      throw new CommandTransportError("command request failed before a response");
    } finally {
      clearTimeout(timer);
    }

    if (response.status === 403) {
      throw new CommandHttpError(403, `command failed (HTTP 403)`, "forbidden");
    }
    const raw = await parsedJson(response);
    if (!response.ok) {
      const error = raw && typeof raw === "object" && !Array.isArray(raw)
        ? (raw as Record<string, unknown>).error
        : null;
      if (response.status === 401 && error === "fresh_auth_required") {
        throw new ReauthenticationRequired();
      }
      const slug = typeof error === "string" ? error : undefined;
      throw new CommandHttpError(
        response.status,
        `command failed (HTTP ${response.status}): ${slug ?? "unknown_error"}`,
        slug,
      );
    }
    const body = responseBody(raw);
    if (body.min_client_version !== undefined) {
      const order = compareVersion(CLIENT_PROTOCOL_VERSION, body.min_client_version);
      if (order === null) {
        throw new Error("server returned a malformed min_client_version");
      }
      if (order < 0) {
        throw new Error(
          `client upgrade required (minimum ${body.min_client_version})`,
        );
      }
    }

    let projection = this.projection(request.command.task_id);
    if (body.status === "accepted" && Array.isArray(body.events)) {
      for (const rawEvent of body.events) {
        const event = upcastEnvelope(rawEvent);
        if (projection === null && event.type !== "TaskCreated") {
          // A one-shot thin command has no prior stream history. The server
          // outcome is still printed; in-memory folding becomes available when
          // commands are driven in one process (the dogfood sequence).
          continue;
        }
        projection = reduceTask(projection, event);
      }
      if (projection !== null) {
        this.projections.set(request.command.task_id, projection);
      }
    }
    return { httpStatus: response.status, response: body, projection };
  }

  async sendConnect(request: ConnectCommandRequest): Promise<ConnectCommandResult> {
    const command = request.command;
    const creating = command.kind === "create_workspace";
    // Both of these run before the caller has a tenancy to route to, so neither
    // may carry workspace_id or stream: the command function reads them ahead of
    // route resolution and rejects a request that pins a route it cannot check.
    const untenanted = command.kind === "accept_invitation" || creating;
    if (command.kind === "accept_invitation") {
      if (request.workspaceId !== undefined) {
        throw new Error("accept_invitation tenancy is derived from its capability");
      }
      assertInvitationToken(command.token);
    } else if (creating) {
      if (request.workspaceId !== undefined) {
        throw new Error(
          "create_workspace carries its own client-generated workspace_id and cannot be routed to an existing one",
        );
      }
      assertWorkspaceName(command.name);
    } else if (!request.workspaceId) {
      throw new Error("workspaceId is required for this command");
    }
    const commandId = request.commandId ?? newCommandId();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30_000);
    let response: Response;
    try {
      response = await this.fetcher(commandEndpoint(this.target), {
        method: "POST",
        headers: {
          authorization: `Bearer ${request.credential}`,
          apikey: this.target.anonKey,
          "content-type": "application/json",
        },
        body: JSON.stringify(withClientBuild({
          command_id: commandId,
          client_version: CLIENT_PROTOCOL_VERSION,
          ...(untenanted
            ? {}
            : {
              workspace_id: request.workspaceId,
              stream: { kind: "workspace" },
            }),
          command,
        })),
        signal: controller.signal,
      });
    } catch (error) {
    if (error instanceof HumanSessionError) throw error;
      if ((error as Error).name === "AbortError") {
        throw new CommandTransportError("command request timed out");
      }
      throw new CommandTransportError("command request failed before a response");
    } finally {
      clearTimeout(timer);
    }

    if (creating && !response.ok) {
      let body: unknown = null;
      try {
        body = await parsedJson(response);
      } catch (error) {
        if (error instanceof CommandTransportError) throw error;
      }
      throw createWorkspaceError(response.status, body);
    }
    const isJoinCredentialMint = command.kind === "mint_agent_join_credential";
    if (response.status === 403 && !isJoinCredentialMint) {
      // Invitation failures are deliberately byte-identical. Do not decode or
      // branch on their body; recovery is membership-side.
      throw new CommandHttpError(403, `command failed (HTTP 403)`, "forbidden");
    }
    const raw = await parsedJson(response);
    if (!response.ok) {
      const error = raw && typeof raw === "object" && !Array.isArray(raw)
        ? (raw as Record<string, unknown>).error
        : null;
      if (response.status === 401 && error === "fresh_auth_required") {
        throw new ReauthenticationRequired();
      }
      const slug = typeof error === "string" ? error : undefined;
      const serverMessage = raw && typeof raw === "object" && !Array.isArray(raw)
        ? (raw as Record<string, unknown>).message
        : undefined;
      throw new CommandHttpError(
        response.status,
        isJoinCredentialMint && typeof serverMessage === "string" && serverMessage.length > 0
          ? serverMessage
          : `command failed (HTTP ${response.status}): ${slug ?? "unknown_error"}`,
        slug,
        isJoinCredentialMint ? raw : undefined,
      );
    }
    const body = responseBody(raw);
    if (body.min_client_version !== undefined) {
      const order = compareVersion(CLIENT_PROTOCOL_VERSION, body.min_client_version);
      if (order === null) {
        throw new Error("server returned a malformed min_client_version");
      }
      if (order < 0) {
        throw new Error(
          `client upgrade required (minimum ${body.min_client_version})`,
        );
      }
    }
    return { httpStatus: response.status, response: body };
  }

  /**
   * Capability-link mint/revoke. The body carries no `stream` key at all — the command
   * function refuses one, because the only thing a caller may name about the target is
   * the task id; its stream and tenant are resolved server-side and FK-pinned.
   */
  async sendCapability(
    request: CapabilityCommandRequest,
  ): Promise<CapabilityCommandResult> {
    const command = request.command;
    if (!request.workspaceId) {
      throw new Error("workspaceId is required for a capability link command");
    }
    if (
      command.kind === "mint_capability_url" &&
      command.ttl_ms !== undefined &&
      (!Number.isSafeInteger(command.ttl_ms) ||
        command.ttl_ms < CAPABILITY_MIN_TTL_MS ||
        command.ttl_ms > CAPABILITY_MAX_TTL_MS)
    ) {
      throw new Error(
        `a capability link lifetime must be between ${CAPABILITY_MIN_TTL_MS} and ${CAPABILITY_MAX_TTL_MS} milliseconds (7 days)`,
      );
    }
    const commandId = request.commandId ?? newCommandId();
    const verb = command.kind === "mint_capability_url" ? "mint" : "revoke";
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30_000);
    let response: Response;
    try {
      response = await this.fetcher(commandEndpoint(this.target), {
        method: "POST",
        headers: {
          authorization: `Bearer ${request.credential}`,
          apikey: this.target.anonKey,
          "content-type": "application/json",
        },
        body: JSON.stringify(withClientBuild({
          command_id: commandId,
          client_version: CLIENT_PROTOCOL_VERSION,
          workspace_id: request.workspaceId,
          command,
        })),
        signal: controller.signal,
      });
    } catch (error) {
    if (error instanceof HumanSessionError) throw error;
      if ((error as Error).name === "AbortError") {
        throw new CommandTransportError("capability link request timed out");
      }
      throw new CommandTransportError(
        "capability link request failed before a response",
      );
    } finally {
      clearTimeout(timer);
    }

    if (!response.ok) {
      let body: unknown = null;
      try {
        body = await parsedJson(response);
      } catch (error) {
        if (error instanceof CommandTransportError) throw error;
      }
      throw capabilityCommandError(response.status, body, verb);
    }
    const body = responseBody(await parsedJson(response));
    if (body.min_client_version !== undefined) {
      const order = compareVersion(
        CLIENT_PROTOCOL_VERSION,
        body.min_client_version,
      );
      if (order === null) {
        throw new Error("server returned a malformed min_client_version");
      }
      if (order < 0) {
        throw new Error(
          `client upgrade required (minimum ${body.min_client_version})`,
        );
      }
    }
    return { httpStatus: response.status, response: body };
  }

  /**
   * Create, rename, or archive a channel.
   *
   * Deliberately not folded into `sendConnect`. That path throws a bare
   * `CommandHttpError(403)` and, on any other refusal, reads only the `error`
   * code — so every generated sentence the chat validator returns would be
   * thrown away at the one moment the caller needs it. This method reads the
   * body once and hands it to `channelCommandError`.
   */
  async sendChannel(
    request: ChannelCommandRequest,
  ): Promise<ChannelCommandResult> {
    if (!request.workspaceId) {
      throw new Error("workspaceId is required for a channel command");
    }
    const commandId = request.commandId ?? newCommandId();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30_000);
    let response: Response;
    try {
      response = await this.fetcher(commandEndpoint(this.target), {
        method: "POST",
        headers: {
          authorization: `Bearer ${request.credential}`,
          apikey: this.target.anonKey,
          "content-type": "application/json",
        },
        body: JSON.stringify(withClientBuild({
          command_id: commandId,
          client_version: CLIENT_PROTOCOL_VERSION,
          workspace_id: request.workspaceId,
          stream: { kind: "workspace" },
          command: request.command,
        })),
        signal: controller.signal,
      });
    } catch (error) {
    if (error instanceof HumanSessionError) throw error;
      if ((error as Error).name === "AbortError") {
        throw new CommandTransportError("channel request timed out");
      }
      throw new CommandTransportError(
        "channel request failed before a response",
      );
    } finally {
      clearTimeout(timer);
    }
    let raw: unknown = null;
    try {
      raw = await parsedJson(response);
    } catch (error) {
      if (response.ok || error instanceof CommandTransportError) throw error;
    }
    if (!response.ok) throw channelCommandError(response.status, raw);
    const body = responseBody(raw);
    if (body.min_client_version !== undefined) {
      const order = compareVersion(
        CLIENT_PROTOCOL_VERSION,
        body.min_client_version,
      );
      if (order === null) {
        throw new Error("server returned a malformed min_client_version");
      }
      if (order < 0) {
        throw new Error(
          `client upgrade required (minimum ${body.min_client_version})`,
        );
      }
    }
    const channel = (raw && typeof raw === "object" && !Array.isArray(raw)
      ? (raw as Record<string, unknown>).channel
      : null) as ChannelRow | null | undefined;
    if (
      channel === null || channel === undefined ||
      typeof channel.channel_id !== "string" || typeof channel.slug !== "string"
    ) {
      throw new Error(
        "the deployment accepted the change without saying which channel it applies to",
      );
    }
    return { httpStatus: response.status, response: body, channel };
  }

  async sendSignal(request: PostSignalRequest): Promise<PostSignalResult> {
    const commandId = request.commandId ?? newCommandId();
    const command: SignalWriteCommand = request.command.kind === "reraise_ask"
      ? { kind: "reraise_ask", signal_id: request.command.signal_id }
      : request.command.kind === "withdraw_ask"
      ? { kind: "withdraw_ask", signal_id: request.command.signal_id }
      : request.command.kind === "ask_choice"
      ? { kind: "ask_choice", body: request.command.body, to_user_id: request.command.to_user_id,
        about: request.command.about,
        options: request.command.options.map(({ id, label, description, recommended }) => ({ id, label,
          ...(description === undefined ? {} : { description }), ...(recommended === true ? { recommended } : {}) })),
        ...(request.command.multi === true ? { multi: true } : {}),
        ...(request.command.channel === undefined ? {} : { channel: request.command.channel }),
        ...(request.command.supersedes === undefined ? {} : { supersedes: request.command.supersedes }) }
      : {
      kind: "post_signal",
      signal_kind: request.command.signal_kind,
      body: request.command.body,
      to_user_id: request.command.to_user_id,
      to_agent_principal_id: request.command.to_agent_principal_id,
      in_reply_to: request.command.in_reply_to,
      ...(request.command.parent_signal_id === undefined
        ? {}
        : { parent_signal_id: request.command.parent_signal_id }),
      ...(request.command.supersedes === undefined
        ? {}
        : { supersedes: request.command.supersedes }),
      ...(request.command.reply_status === undefined
        ? {}
        : { reply_status: request.command.reply_status }),
      about: request.command.about,
      ...(request.command.attachments === undefined
        ? {}
        : { attachments: request.command.attachments }),
      ...(request.command.staged_attachments === undefined
        ? {}
        : { staged_attachments: request.command.staged_attachments }),
      ...(request.command.until_ms === undefined
        ? {}
        : { until_ms: request.command.until_ms }),
      /* One spread per chat key, never a shared group. The edge reads each with
       * its own Object.hasOwn and refuses any key it did not expect, so sending
       * `channel: undefined` here would still put the key on the wire through
       * JSON.stringify's own omission rules only by accident — and sending a
       * null placeholder, the way to_user_id is sent, would make every post
       * demand a channel. This rebuild is also the reason the fields have to be
       * listed here at all: it drops anything it does not name. */
      ...(request.command.channel === undefined
        ? {}
        : { channel: request.command.channel }),
      ...(request.command.thread_root_id === undefined
        ? {}
        : { thread_root_id: request.command.thread_root_id }),
      ...(request.command.broadcast_to_channel === undefined
        ? {}
        : { broadcast_to_channel: request.command.broadcast_to_channel }),
      ...(request.command.mentions === undefined || request.command.mentions.length === 0
        ? {}
        : { mentions: request.command.mentions.map(({ kind, id }) => ({ kind, id })) }),
    };
    const callerSignal = request.signal;
    if (callerSignal?.aborted) {
      throw signalAbortError();
    }
    const controller = new AbortController();
    let releaseDeadline: (() => void) | undefined;
    const deadline = new Promise<void>((resolve) => {
      releaseDeadline = resolve;
    });
    let releaseCallerAbort: (() => void) | undefined;
    const callerAbort = new Promise<void>((resolve) => {
      releaseCallerAbort = resolve;
    });
    // The terminal arm settles BEFORE the effective controller is aborted, so
    // an abort-aware fetch/body rejection cannot win the race merely because
    // controller.abort() dispatches synchronously: the internal deadline still
    // wins as the exact timeout and caller cancellation still wins as AbortError.
    let deadlineReached = false;
    const timer = setTimeout(() => {
      deadlineReached = true;
      releaseDeadline?.();
      controller.abort();
    }, this.options.signalRequestTimeoutMs ?? SIGNAL_REQUEST_TIMEOUT_MS);
    // One caller listener for the whole request: it settles the pending phase
    // AND aborts the effective controller, even when the fetch or body ignores
    // the effective signal. Removed in the single outer finally.
    const onCallerAbort = () => {
      releaseCallerAbort?.();
      controller.abort();
    };
    callerSignal?.addEventListener("abort", onCallerAbort);
    // Cover the window where the caller signal aborts between the entry check
    // and the listener attachment; an abort event never fires after the fact.
    if (callerSignal?.aborted) {
      releaseCallerAbort?.();
      controller.abort();
    }
    try {
      for (let attempt = 1; attempt <= SIGNAL_WRITE_MAX_ATTEMPTS; attempt += 1) {
        // Close the narrow race between a completed backoff and the next fetch.
        // Once either terminal signal fires, no later attempt may start.
        if (callerSignal?.aborted) throw signalAbortError();
        if (deadlineReached) {
          throw new CommandTransportError("signal request timed out");
        }
        try {
          // Each phase handles its tagged winner directly. Mutable signal/timer
          // state is never reread after the race, so a later caller abort or timer
          // tick cannot replace a work outcome that won first.
          // Invoke the fetcher immediately inside a narrow try. A custom fetch that
          // throws synchronously must become a rejected work promise so the tagged
          // race classifies it as the generic pre-response transport failure.
          let fetchWork: Promise<Response>;
          try {
            fetchWork = Promise.resolve(
              this.fetcher(commandEndpoint(this.target), {
                method: "POST",
                headers: {
                  authorization: `Bearer ${request.credential}`,
                  apikey: this.target.anonKey,
                  "content-type": "application/json",
                },
                body: JSON.stringify(withClientBuild({
                  // One id is minted outside the loop. Every retry is a replay.
                  command_id: commandId,
                  client_version: CLIENT_PROTOCOL_VERSION,
                  workspace_id: request.workspaceId,
                  stream: { kind: "workspace" },
                  command,
                })),
                signal: controller.signal,
              }),
            );
          } catch (error) {
            if (error instanceof HumanSessionError) throw error;
            fetchWork = Promise.reject(error);
          }
          const fetchOutcome = await raceSignalDeadline(
            fetchWork,
            deadline,
            callerSignal === undefined ? undefined : callerAbort,
          );
          if (fetchOutcome.kind === "callerAbort") throw signalAbortError();
          if (fetchOutcome.kind === "deadline") {
            throw new CommandTransportError("signal request timed out");
          }
          if (fetchOutcome.kind === "error") {
            throw new CommandTransportError(
              "signal request failed before a response",
            );
          }
          const response = fetchOutcome.value;

          const bodyOutcome = await raceSignalDeadline(
            parsedJson(response),
            deadline,
            callerSignal === undefined ? undefined : callerAbort,
          );
          if (bodyOutcome.kind === "callerAbort") throw signalAbortError();
          if (bodyOutcome.kind === "deadline") {
            throw new CommandTransportError("signal request timed out");
          }
          if (bodyOutcome.kind === "error") {
            if (response.status >= 400) {
              throw new CommandHttpError(
                response.status,
                `signal failed (HTTP ${response.status})`,
              );
            }
            throw bodyOutcome.error;
          }
          const raw = bodyOutcome.value;
          if (!response.ok) {
            const error = raw && typeof raw === "object" && !Array.isArray(raw)
              ? raw as Record<string, unknown>
              : {};
            const slug = typeof error.error === "string" ? error.error : undefined;
            throw new CommandHttpError(
              response.status,
              typeof error.message === "string"
                ? error.message
                : `signal failed (HTTP ${response.status}): ${
                  slug ?? "unknown_error"
                }`,
              slug,
            );
          }
          const body = responseBody(raw);
          if (command.kind === "withdraw_ask") {
            if (body.status !== "accepted" || body.withdrawn !== true || typeof body.signal_id !== "string") {
              throw new Error("withdraw_ask endpoint accepted without a withdrawal receipt");
            }
          } else if (body.status !== "accepted" || body.signal === undefined) {
            throw new Error("signal endpoint accepted without a signal receipt");
          }
          if (body.min_client_version !== undefined) {
            const order = compareVersion(CLIENT_PROTOCOL_VERSION, body.min_client_version);
            if (order === null) {
              throw new Error("server returned a malformed min_client_version");
            }
            if (order < 0) {
              throw new Error(
                `client upgrade required (minimum ${body.min_client_version})`,
              );
            }
          }
          return {
            httpStatus: response.status,
            response: body,
            attempts: attempt,
            retried: attempt > 1,
          };
        } catch (error) {
          if (error instanceof HumanSessionError) throw error;
          const transient = error instanceof CommandTransportError ||
            error instanceof CommandHttpError && error.status >= 500;
          if (!transient || attempt === SIGNAL_WRITE_MAX_ATTEMPTS) throw error;
          const waitOutcome = await waitForSignalRetry(
            signalRetryDelayMs(
              attempt,
              this.options.signalRetryBaseMs ?? SIGNAL_WRITE_RETRY_BASE_MS,
              this.options.signalRetryRandom ?? Math.random,
            ),
            deadline,
            callerSignal === undefined ? undefined : callerAbort,
          );
          if (waitOutcome === "callerAbort") throw signalAbortError();
          if (waitOutcome === "deadline") {
            throw new CommandTransportError("signal request timed out");
          }
        }
      }
      throw new Error("signal retry loop ended without an outcome");
    } finally {
      clearTimeout(timer);
      callerSignal?.removeEventListener("abort", onCallerAbort);
    }
  }

  /**
   * Seat-admin refusals are 403s whose body names the reason ({error, message}); unlike send() and
   * sendConnect(), this reads that body so the agent sees why. The caller owns commandId, so an
   * uncertain attempt is retried with the same id and payload.
   */
  async sendSeatAdmin(request: SeatAdminCommandRequest): Promise<{ httpStatus: number; response: CommandHttpResponse }> {
    return await this.sendWithReason(request);
  }

  /** A reaction, with the same refusal handling as seat admin: a 404 or 409 names its reason. */
  async sendReaction(request: ReactionCommandRequest): Promise<{ httpStatus: number; response: CommandHttpResponse & ReactionOutcome }> {
    const sent = await this.sendWithReason(request);
    const body = sent.response as CommandHttpResponse & Partial<ReactionOutcome>;
    const flag = request.command.kind === "add_reaction" ? body.added : body.removed;
    if (body.status !== "accepted" || typeof body.signal_id !== "string" || typeof body.emoji !== "string" || typeof flag !== "boolean") {
      throw new Error("command endpoint returned a malformed reaction outcome");
    }
    return { httpStatus: sent.httpStatus, response: body as CommandHttpResponse & ReactionOutcome };
  }

  async sendResolveSystemAlert(request: {
    workspaceId: string;
    command: ResolveSystemAlertCommand;
    credential: string;
    commandId?: string;
    signal?: AbortSignal;
  }): Promise<{ httpStatus: number; response: CommandHttpResponse & { alert: Record<string, unknown> } }> {
    const sent = await this.sendWithReason({
      ...request,
      commandId: request.commandId ?? newCommandId(),
    });
    const body = sent.response as CommandHttpResponse & { alert?: Record<string, unknown> };
    if (body.status !== "accepted" || !body.alert || typeof body.alert !== "object" || Array.isArray(body.alert)) {
      throw new Error("command endpoint returned a malformed system alert resolution");
    }
    return { httpStatus: sent.httpStatus, response: body as CommandHttpResponse & { alert: Record<string, unknown> } };
  }

  private async sendWithReason(request: {
    workspaceId: string; command: SeatAdminCommand | SeatAdminCreateSeatCommand | WorkspaceLeadAdminCommand | ReactionCommand | ResolveSystemAlertCommand; credential: string; commandId: string; signal?: AbortSignal;
  }): Promise<{ httpStatus: number; response: CommandHttpResponse }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30_000);
    const onCallerAbort = () => controller.abort();
    request.signal?.addEventListener("abort", onCallerAbort, { once: true });
    let response: Response;
    try {
      response = await this.fetcher(commandEndpoint(this.target), {
        method: "POST",
        headers: {
          authorization: `Bearer ${request.credential}`,
          apikey: this.target.anonKey,
          "content-type": "application/json",
        },
        body: JSON.stringify(withClientBuild({
          command_id: request.commandId,
          client_version: CLIENT_PROTOCOL_VERSION,
          workspace_id: request.workspaceId,
          stream: { kind: "workspace" },
          command: request.command,
        })),
        signal: controller.signal,
      });
    } catch (error) {
      clearTimeout(timer);
      request.signal?.removeEventListener("abort", onCallerAbort);
      if (error instanceof HumanSessionError) throw error;
      if ((error as Error).name === "AbortError") throw new CommandTransportError("command request timed out");
      throw new CommandTransportError("command request failed before a response");
    }
    // The deadline covers reading the body too: a stalled body is a timeout, not an indefinite wait.
    let raw: unknown = null;
    try {
      raw = await parsedJson(response);
    } catch (error) {
      if ((error as Error).name === "AbortError") throw new CommandTransportError("command response timed out");
      if (response.ok || error instanceof CommandTransportError) throw error;
    } finally {
      clearTimeout(timer);
      request.signal?.removeEventListener("abort", onCallerAbort);
    }
    if (!response.ok) {
      const fields = raw && typeof raw === "object" && !Array.isArray(raw) ? raw as Record<string, unknown> : {};
      const code = typeof fields.error === "string" ? fields.error : undefined;
      const message = typeof fields.message === "string" && fields.message.length > 0 ? fields.message : code;
      throw new CommandHttpError(response.status, message ?? `command failed (HTTP ${response.status})`, code);
    }
    return { httpStatus: response.status, response: responseBody(raw) };
  }
}
