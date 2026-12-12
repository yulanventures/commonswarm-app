import { AgentSetupError, profilePathRemedy } from "../cloud/agent-profile.js";
import { AgentCredentialInputError } from "../cloud/agent-credential-input.js";
import { CommandHttpError } from "../cloud/command-client.js";
import { classifySignalReadFailure, followErrorEnvelope, followHttpDetails, LocalCredentialSecretAbsentError, SignalRecipientError } from "../cloud/signals.js";
import { RenewalCredentialCheckError, RenewalOutcomeUnknown, RenewalReauthorisationRequired, RenewalRefused, RenewalRetryError, RenewalRevoked, RenewalSuperseded, RenewalSuspended, RenewalUnsupported } from "../cloud/renewal.js";
import { SessionContextError } from "../cloud/session-context.js";
import { AGENT_SESSION_PROOF_REFUSAL_CODES } from "../cloud/session-wire.js";
import { FileLockTimeoutError, StoredRecordOversizedError } from "../cloud/storage.js";
import {
  AmbiguousArtifactScopeError,
  FileCommandRefused,
  FileTransportError,
  type ArtifactScopeMatch,
} from "../cloud/files.js";
import { FilePutPreflightError, RequestIdConflict } from "../cloud/exact-file-put.js";
import { isAskChainRefusalCode, printableAskRefusalMessage } from "../cloud/ask-chain-constants.js";
import { MENTION_REFUSAL_SENTENCES, MentionResolutionError } from "../protocol/mention-address.js";
import { reasonForErrorCode, type AxErrorReason } from "../protocol/error-catalog.js";

export function mcpErrorReason(code: string | null | undefined): AxErrorReason {
  return reasonForErrorCode(code) ?? "command_failed";
}

type Action = "retry the same call" | "retry this call with the same request_id" | "fix the named argument" | "a person must restore this agent's access outside this session" | "stop and tell the operator" | "stop and keep the same request id" | "use a new request_id for new content" | "read the topic again and use a NEW request_id for new content" | "check the named arguments; if they are right, a person may need to restore this agent's access" | "check the arguments; if the problem stays, ask a person" | "restart this MCP server with the current host session" | "wait, then retry the same call with the same request_id" | "send a new ask if it still matters" | "call check to read the replies" | "wait until 24 hours after the last re-raise, then use a new request_id" | "send it as a plain ask, without options, choices or multi";
type Sentence = { message: string; next_step: Action };
const RETRY: Action = "retry the same call";
const FIX: Action = "fix the named argument";
const PERSON: Action = "a person must restore this agent's access outside this session";
const STOP_OPERATOR: Action = "stop and tell the operator";
const STOP: Action = "stop and keep the same request id";
const CHECK_ACCESS: Action = "check the named arguments; if they are right, a person may need to restore this agent's access";
const CHECK_ARGUMENTS: Action = "check the arguments; if the problem stays, ask a person";
const RESTART_SESSION: Action = "restart this MCP server with the current host session";
const WAIT_AND_RETRY: Action = "wait, then retry the same call with the same request_id";
const FILE_RETRY: Action = "retry this call with the same request_id";
const NEW_ASK: Action = "send a new ask if it still matters";
const entry = (message: string, next_step: Action): Sentence => ({ message, next_step });

/** The only model-visible error prose. No producer message is copied here. */
export const MCP_ERROR_SENTENCES: Readonly<Record<string, Sentence>> = {
  ...Object.fromEntries(Object.entries(MENTION_REFUSAL_SENTENCES).map(([code, message]) => [code, entry(message, FIX)])),
  profile_path_invalid: entry("The profile path is invalid.", PERSON),
  profile_registry_invalid: entry("The saved profile inventory is damaged.", PERSON),
  agent_credential_invalid_json: entry("The saved agent credential is damaged.", PERSON),
  agent_credential_not_object: entry("The saved agent credential is damaged.", PERSON),
  agent_credential_missing_agent_token: entry("The saved agent credential is incomplete.", PERSON),
  agent_credential_invalid_agent_token: entry("The saved agent credential is invalid.", PERSON),
  agent_credential_fields_invalid: entry("The saved agent credential is damaged.", PERSON),
  profile_symlink: entry("The profile location is unsafe.", PERSON),
  profile_inside_repository: entry("The profile location is unsafe.", PERSON),
  profile_missing: entry("The profile is missing.", PERSON),
  profile_invalid: entry("The profile is damaged.", PERSON),
  profile_credential_missing: entry("The agent credential is missing.", PERSON),
  profile_identity_mismatch: entry("The credential belongs to another agent.", PERSON),
  profile_session_conflict: entry("The host session does not match this agent.", PERSON),
  profile_other_session: entry("This profile belongs to another session. Stop and tell the operator.", STOP_OPERATOR),
  profile_conflict: entry("The profile belongs to another agent or workspace.", PERSON),
  profile_exists: entry("The profile path already holds a connection.", PERSON),
  wake_input_unavailable: entry("This wake has no verified input from your owner. Its owner can review it in CommonSwarm.", STOP),
  wake_input_changed: entry("The wake changed during this check. Nothing was acknowledged.", STOP),
  wake_seat_mismatch: entry("This wake belongs to a different agent seat.", STOP),
  invite_destination_required: entry("Name a private file for the one-time invitation secret.", FIX),
  seat_destination_exists: entry("The new seat's file path already exists; no seat was created.", FIX),
  seat_destination_required: entry("Name exactly one place for the new seat's connection.", FIX),
  setup_connect_pending: entry("This profile directory has a connect in progress.", PERSON),
  connection_invalid: entry("The connection is invalid.", PERSON),
  connection_target_invalid: entry("The connection target is invalid.", PERSON),
  connection_identity_mismatch: entry("The connection names another agent.", PERSON),
  authenticated_identity_mismatch: entry("The service did not confirm this agent.", PERSON),
  check_state_invalid: entry("The saved message state is damaged.", PERSON),
  ask_context_invalid: entry("The handled-ask context is damaged; run a fresh check before posting another ask.", FIX),
  check_paging_unsupported: entry("The service cannot page messages safely.", PERSON),
  check_recipient_mismatch: entry("The service returned a message for another recipient.", RETRY),
  check_page_order_invalid: entry("The message page is out of order.", RETRY),
  check_timeout: entry("The message check timed out; the inbox state is unknown.", RETRY),
  message_id_invalid: entry("The message_id argument is invalid.", FIX),
  workspace_id_invalid: entry("The workspace_id argument is invalid.", FIX),
  message_not_cached: entry("That message is absent from the local cache.", FIX),
  host_session_required: entry("This agent requires its current host session.", RESTART_SESSION),
  setup_host_session_required: entry("Setup needs this session's ID or an intentional manual choice.", PERSON),
  host_session_invalid: entry("The host session is invalid.", PERSON),
  until_invalid: entry("The until argument is invalid.", FIX),
  recipient_unknown: entry("The to argument does not name a live recipient.", FIX),
  recipient_ambiguous: entry("The to argument names more than one recipient; use a unique identifier.", FIX),
  recipient_invalid: entry("The to argument is invalid.", FIX),
  command_id_conflict: entry("This request id was used for different arguments.", STOP),
  request_id_conflict: entry("This request id was used for different file content or arguments.", "use a new request_id for new content"),
  request_id_invalid: entry("The request id is invalid.", FIX),
  file_too_large: entry("The file exceeds the upload limit or is empty.", FIX),
  file_type_refused: entry("The file name has an unsupported extension.", FIX),
  if_version_invalid: entry("The if_version argument is invalid.", FIX),
  file_version_precondition_failed: entry("The brain topic changed since the named version.", "read the topic again and use a NEW request_id for new content"),
  file_path_invalid: entry("The path must name a readable regular file of at most 25 MiB.", FIX),
  file_path_protected: entry("The path is inside CommonSwarm's private credential or state location.", FIX),
  file_transport: entry("The file request did not complete.", FILE_RETRY),
  file_bytes_missing: entry("The uploaded bytes are not yet present for this version.", FILE_RETRY),
  file_commit_conflict: entry("This upload version can no longer be committed.", "use a new request_id for new content"),
  file_size_exceeds_declaration: entry("The uploaded file is larger than its declared size.", FIX),
  file_id_unavailable: entry("The selected file id is unavailable.", FIX),
  version_id_unavailable: entry("The selected version id is unavailable.", FIX),
  file_tombstoned: entry("The target file was removed.", FIX),
  file_version_cap: entry("The file has reached its version limit.", FIX),
  brain_version_in_flight_cap: entry("The brain topic has too many pending versions.", FIX),
  workspace_file_count: entry("The workspace has reached its file count limit.", FIX),
  workspace_quota_exceeded: entry("The workspace has reached its storage quota.", FIX),
  file_not_found: entry("The target file or pending version is unavailable.", FIX),
  ambiguous_artifact_scope: entry("Multiple files or Brain topics match that name across scopes; pass channel, scope=\"workspace\", or file_id.", FIX),
  channel_invalid: entry("The channel argument is invalid.", FIX),
  signal_attachment_scope_mismatch: entry("A channel-scoped file can only be attached to messages in that same channel.", FIX),
  signal_refused: entry("The service refused this signal.", PERSON),
  // The post_signal edge uses this same bare code for an ineligible reply,
  // an expired reference, an inactive recipient, and the scope gate.
  forbidden: entry("The service refused this post. Possible causes: a reply to your own ask; a reply to a signal that has expired or is not addressed to this agent; a recipient that is no longer active; a change to this agent's access.", CHECK_ACCESS),
  renewal_forbidden: entry("The service refused this agent's credential renewal.", PERSON),
  channel_not_found: entry("The channel argument names no channel in this workspace.", FIX),
  channel_archived: entry("The channel argument names an archived channel.", FIX),
  // reraise refusals: each names the ask's state and what can still be done.
  ask_expired: entry("That ask has expired, so it can't be re-raised.", NEW_ASK),
  ask_answered: entry("That ask already has an answer, so there's nothing to re-raise.", "call check to read the replies"),
  reraise_too_soon: entry("This ask was re-raised in the last 24 hours.", "wait until 24 hours after the last re-raise, then use a new request_id"),
  reraise_unsupported: entry("Only an ask sent to someone can be re-raised; this one went to the whole workspace.", NEW_ASK),
  // react refusals.
  signal_not_found: entry("The signal_id argument names no message this agent can read in this workspace.", FIX),
  reaction_limit_reached: entry("This agent already has 64 emojis on that message; remove one first.", FIX),
  // The server refuses ask_choice while SWARM_INTERACTIVE_REPLIES is off; nothing was sent.
  interactive_replies_unavailable: entry("Choice asks aren't turned on here, so nothing was sent.", "send it as a plain ask, without options, choices or multi"),
  outcome_still_unknown: entry("CommonSwarm still can't confirm whether this request was applied, after a retry with the same request_id.", STOP),
  invalid_request: entry("The service did not accept the named arguments.", FIX),
  payload_too_large: entry("The body or about argument is too large.", FIX),
  rate_limited: entry("The service rate limit was reached.", WAIT_AND_RETRY),
  ...Object.fromEntries(AGENT_SESSION_PROOF_REFUSAL_CODES.map(code =>
    [code, entry("The current host session was refused by the service.", RESTART_SESSION)])),
  unauthenticated: entry("The service refused this agent's credential.", PERSON),
  upgrade_required: entry("This client must be upgraded before access can resume.", PERSON),
  horizon_reached: entry("This agent reached its renewal horizon.", PERSON),
  grant_exhausted: entry("This agent exhausted its renewal grant.", PERSON),
  renewal_lineage_revoked: entry("This agent's renewal lineage was revoked.", PERSON),
  renewal_grant_revoked: entry("This agent's renewal grant was revoked.", PERSON),
  predecessor_revoked: entry("This agent's prior credential was revoked.", PERSON),
  predecessor_not_found: entry("This agent's prior credential is unavailable.", PERSON),
  predecessor_not_owned: entry("This agent's prior credential is unavailable.", PERSON),
  predecessor_expired: entry("This agent's credential expired.", PERSON),
  predecessor_expired_local: entry("This agent's credential expired.", PERSON),
  predecessor_superseded: entry("This agent's credential was renewed by another copy. Ask the owner to reconnect it from Your agents.", RETRY),
  successor_not_recoverable: entry("The renewed credential cannot be recovered.", PERSON),
  predecessor_not_presented: entry("The prior credential was not presented.", PERSON),
  predecessor_pending_first_use: entry("The prior credential is still pending first use.", RETRY),
  renewal_requires_agent_credential: entry("Renewal requires an agent credential.", PERSON),
  renewal_binding_incomplete: entry("The renewal binding is incomplete.", PERSON),
  renewal_grant_not_found: entry("The renewal grant is unavailable.", PERSON),
  renewal_grant_mismatch: entry("The renewal grant does not match this agent.", PERSON),
  renewal_horizon_reached: entry("This agent reached its renewal horizon.", PERSON),
  renewal_horizon_invalid: entry("The renewal horizon is invalid.", PERSON),
  renewal_successors_exhausted: entry("This agent exhausted its renewal grant.", PERSON),
  renewal_scope_widened: entry("The renewed credential would exceed its prior scope.", PERSON),
  renewal_idle_suspended: entry("This agent's renewal is suspended.", PERSON),
  renewal_grant_suspended: entry("This agent's renewal grant is suspended.", PERSON),
  renewal_revoked: entry("This agent's renewal was revoked.", PERSON),
  renewal_suspended: entry("This agent's renewal is suspended.", PERSON),
  renewal_device_unavailable: entry("This agent's renewal device is unavailable.", PERSON),
  renewal_device_mismatch: entry("This agent's renewal device does not match.", PERSON),
  renewal_unsupported: entry("This agent cannot renew its credential.", PERSON),
  renewal_outcome_unknown: entry("The renewal outcome is unknown.", RETRY),
  renewal_superseded: entry("Another process renewed this credential.", RETRY),
  renewal_retry: entry("The credential renewal is retrying.", RETRY),
  renewal_credential_check: entry("The service could not verify this credential.", PERSON),
  malformed_successor: entry("The service returned a malformed renewed credential.", RETRY),
  incomplete_successor: entry("The service returned an incomplete renewed credential.", RETRY),
  successor_expiry_missing: entry("The renewed credential has no expiry.", RETRY),
  successor_ttl_too_long: entry("The renewed credential lifetime exceeds the safe limit.", RETRY),
  malformed_wake: entry("The renewed credential has an invalid wake hint.", RETRY),
  read_refused: entry("The service refused this read.", PERSON),
  read_failed: entry("The service could not complete this read.", RETRY),
  read_malformed: entry("The service returned an invalid read response.", RETRY),
  read_transport: entry("The read could not reach the service.", RETRY),
  read_timeout: entry("The read timed out.", RETRY),
  session_context_invalid: entry("The host session context is invalid.", PERSON),
  file_lock_timeout: entry("The local credential store is busy.", RETRY),
  stored_record_oversized: entry("The saved credential state is too large.", PERSON),
  local_credential_absent: entry("The local credential is missing.", PERSON),
  mcp_call_failed: entry("The tool could not complete this call.", RETRY),
};

/** A send whose outcome was already unknown once came back unknown again for the same request id. */
export class OutcomeStillUnknown extends Error {
  constructor() { super("outcome still unknown"); this.name = "OutcomeStillUnknown"; }
}

export function mapMcpError(error: unknown): {
  code: string;
  message: string;
  next_step: string;
  status?: number;
  matches?: readonly ArtifactScopeMatch[];
} {
  if (error instanceof AmbiguousArtifactScopeError) {
    const sentence = MCP_ERROR_SENTENCES.ambiguous_artifact_scope!;
    return {
      code: error.code,
      ...sentence,
      matches: error.matches,
    };
  }
  const readHttp = followHttpDetails(error);
  const readCode = followErrorEnvelope(error).error;
  const readFailure = classifySignalReadFailure(error);
  const code = error instanceof OutcomeStillUnknown ? "outcome_still_unknown"
    : error instanceof AgentSetupError ? error.code
    : error instanceof AgentCredentialInputError ? error.code
    : error instanceof CommandHttpError ? error.code ?? `http_${error.status}`
    : error instanceof FileCommandRefused ? error.code
    : error instanceof RequestIdConflict ? error.code
    : error instanceof FilePutPreflightError ? error.code
    : error instanceof FileTransportError ? "file_transport"
    : error instanceof SignalRecipientError ? error.code
    : error instanceof MentionResolutionError ? error.code
    : readHttp ? (readCode && (AGENT_SESSION_PROOF_REFUSAL_CODES as readonly string[]).includes(readCode) ? readCode
      : [401, 403, 426].includes(readHttp.status) ? "read_refused"
      : readCode && Object.hasOwn(MCP_ERROR_SENTENCES, readCode) ? readCode : "read_failed")
    : error instanceof RenewalReauthorisationRequired ? error.reason
    : error instanceof RenewalRevoked && error.code === "forbidden" ? "renewal_forbidden"
    : error instanceof RenewalRefused || error instanceof RenewalRetryError || error instanceof RenewalRevoked || error instanceof RenewalSuspended ? error.code
    : error instanceof RenewalUnsupported ? "renewal_unsupported"
    : error instanceof RenewalSuperseded ? "renewal_superseded"
    : error instanceof RenewalOutcomeUnknown ? "renewal_outcome_unknown"
    : error instanceof RenewalCredentialCheckError ? "renewal_credential_check"
    : readFailure.code === "malformed_response" ? "read_malformed"
    : readFailure.code === "body_timeout" ? "read_timeout"
    : ["no_response", "host_ports_exhausted", "aborted"].includes(readFailure.code) ? "read_transport"
    : error instanceof SessionContextError ? "session_context_invalid"
    : error instanceof FileLockTimeoutError ? "file_lock_timeout"
    : error instanceof StoredRecordOversizedError ? "stored_record_oversized"
    : error instanceof LocalCredentialSecretAbsentError ? "local_credential_absent"
    : "mcp_call_failed";
  const safeCode = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/.test(code) && !code.includes("--") ? code : "mcp_call_failed";
  if (error instanceof CommandHttpError && isAskChainRefusalCode(error.code)) {
    return { code: error.code, message: printableAskRefusalMessage(error.message),
      next_step: error.code === "rate_limited" ? WAIT_AND_RETRY : CHECK_ARGUMENTS, status: error.status };
  }
  const fileStatus = error instanceof FileCommandRefused ? error.status : null;
  const sentence = fileStatus !== null && (fileStatus >= 500 || fileStatus === 429)
    ? entry(`The file service returned ${safeCode}.`, FILE_RETRY)
    : fileStatus === 401 || fileStatus === 403
    ? entry("The file service refused this agent's access.", PERSON)
    : fileStatus !== null && safeCode === "command_id_conflict"
    ? entry("This request id was used with different file arguments.", "use a new request_id for new content")
    : Object.hasOwn(MCP_ERROR_SENTENCES, safeCode)
    ? safeCode === "profile_path_invalid" ? entry(profilePathRemedy(), PERSON) : MCP_ERROR_SENTENCES[safeCode]!
    : entry(`The service returned ${safeCode}${error instanceof CommandHttpError ? ` with status ${error.status}` : ""}.`,
      fileStatus !== null ? fileStatus === 401 || fileStatus === 403 ? PERSON : FIX
        : error instanceof CommandHttpError && error.status >= 500 ? RETRY : error instanceof CommandHttpError && error.status >= 400 && error.status < 500 ? CHECK_ARGUMENTS : PERSON);
  const status = error instanceof CommandHttpError || error instanceof FileCommandRefused ? error.status : readHttp?.status ?? (error instanceof RenewalRefused || error instanceof RenewalCredentialCheckError ? error.status : undefined);
  return { code: safeCode, ...sentence, ...(status !== undefined && status >= 400 ? { status } : {}) };
}
