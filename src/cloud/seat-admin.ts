/** Seat admin, agent side: the agent reads its own admin access and sends the commands a grant allows. */
import { lstat } from "node:fs/promises";
import { dirname, join } from "node:path";
import { bindSessionProof } from "./session-proof.js";
import { sessionProofOf } from "./session-context.js";
import { AgentSetupError, assertPrivateLocation, openProfileCredential, profileTarget, profileWorkspaceSession, readAgentProfile,
  refusePendingConnectProfile, selectAgentWorkspace } from "./agent-profile.js";
import { assertInvitationToken, assertWorkspaceName, CommandHttpError, CommandTransportError, newCommandId, ThinCommandClient, type CommandHttpResponse, type SeatAdminCommand,
  type SeatAdminCreateSeatCommand, type WorkspaceLeadAdminCommand } from "./command-client.js";
import { encodeInviteLink, type InviteLinkPayload } from "./invite-link.js";
import { INVITATION_MAX_TTL_MS } from "../protocol/workspace-commands.js";
import { CHANNEL_PURPOSE_MAX, channelSlugProblem, normalizeChannelSlug } from "./channels.js";
import { AGENT_CREDENTIAL_MESSAGE_D088 } from "./agent-credential-input.js";
import type { AgentConnectionEnvelope } from "./agent-onboarding-contract.js";
import { checkedHostSessionId } from "./agent-receive.js";
import { CONNECT_PROFILE_FILES } from "./connect-profile-files.js";
import { deleteSecureJsonFile, writeSecureJsonFileExclusive } from "./storage.js";
import type { CloudTarget } from "./config.js";
import { H0_REQUEST_ID_RE } from "../h0/verbs.js";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;

export interface SeatAdminGrant {
  grant_id: string;
  level: "workspace" | "organization" | "scoped";
  scope_names: string[];
  workspace_ids: string[];
  organization_id: string | null;
  capability_names: string[];
  expires_at: string | null;
}
/** One of this agent's own grants that ended: by its owner, by another owner of a covered target, or at its end date. */
export interface SeatAdminEndedGrant {
  grant_id: string;
  level: "workspace" | "organization" | "scoped";
  workspace_ids: string[];
  organization_id: string | null;
  state: string;
  end_reason: string;
  ended_at: string;
  ended_by: "owner" | "another_owner" | null;
}
export type SeatAdminSelf = { enabled: false } | { enabled: true; registry_version: number; grants: SeatAdminGrant[]; ended: SeatAdminEndedGrant[] };

export const SEAT_ADMIN_VERBS = ["rename-workspace", "set-lead", "add-agent", "remove-agent", "remove-member", "revoke-invitation", "rename-organization"] as const;
export type SeatAdminVerb = (typeof SEAT_ADMIN_VERBS)[number];

export class SeatAdminRejected extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = "SeatAdminRejected";
  }
}

export class SeatAdminOutcomeUnknown extends Error {
  constructor(readonly commandId: string) {
    super("The outcome is unknown.");
    this.name = "SeatAdminOutcomeUnknown";
  }
}

/** The agent's own credential for one profile and workspace; never a person's session. */
export async function openSeatAdminProfile(profilePath: string, hostSessionId: string | undefined, workspaceId: string | undefined) {
  const home = await readAgentProfile(profilePath, hostSessionId);
  const profile = selectAgentWorkspace(home, workspaceId);
  const managed = await profileWorkspaceSession(home, profile, hostSessionId);
  const fetcher = bindSessionProof(fetch, managed ? sessionProofOf(managed.context) : null);
  return {
    profile,
    open: async () => ({ target: profileTarget(profile), token: await (await openProfileCredential(home, fetcher)).bearer(), fetcher }),
  };
}

export async function readSeatAdminSelf(target: CloudTarget, token: string, workspaceId: string, fetcher: typeof fetch = fetch): Promise<SeatAdminSelf> {
  const response = await fetcher(`${target.url}/functions/v1/read`, { method: "POST",
    headers: { apikey: target.anonKey, authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({ resource: "seat_admin_self", workspace_id: workspaceId }), signal: AbortSignal.timeout(10_000) });
  if (!response.ok) throw new Error(`Admin access read failed (HTTP ${response.status}).`);
  const value = await response.json() as Record<string, unknown>;
  if (value.enabled === false) return { enabled: false };
  if (value.enabled !== true || !Array.isArray(value.grants)) throw new Error("Admin access read returned an invalid answer.");
  // A server without the ended list answers with the active grants alone.
  const ended = Array.isArray(value.ended) ? value.ended as SeatAdminEndedGrant[] : [];
  return { enabled: true, registry_version: Number(value.registry_version), grants: value.grants as SeatAdminGrant[], ended };
}

/** "2026-11-17T21:04:09.123Z" as "2026-11-17 21:04Z"; anything else as given. */
function endedAt(value: string): string {
  const time = Date.parse(value);
  if (!Number.isFinite(time)) return value;
  const iso = new Date(time).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, 16)}Z`;
}

export function seatAdminEndedLine(grant: SeatAdminEndedGrant): string {
  const by = grant.ended_by === "owner" ? " by the owner" : grant.ended_by === "another_owner" ? " by another owner" : "";
  return `Ended ${endedAt(grant.ended_at)}${by} (${grant.end_reason}): ${grant.level} grant ${grant.grant_id.slice(0, 8)}`;
}

export function seatAdminStatusLines(self: SeatAdminSelf): string[] {
  if (!self.enabled) return ["Admin access is off."];
  const active = self.grants.length === 0 ? ["No admin access."] : self.grants.map(grant => {
    const where = grant.level === "organization" ? `organization ${grant.organization_id}` : `workspaces ${grant.workspace_ids.join(", ")}`;
    return `${grant.level} · ${where} · ${grant.expires_at === null ? "no end date" : `ends ${grant.expires_at}`}`;
  });
  return [...active, ...(self.ended ?? []).map(seatAdminEndedLine)];
}

function uuidArgument(value: string | undefined, label: string): string {
  if (value === undefined || !UUID.test(value)) throw new Error(`Use the full ${label}.`);
  return value.toLowerCase();
}

/** One verb, one command. Targets are ids only; nothing is resolved by name. */
export function seatAdminCommand(verb: SeatAdminVerb, value: string | undefined): SeatAdminCommand {
  switch (verb) {
    case "rename-workspace":
    case "rename-organization": {
      const name = (value ?? "").trim();
      assertWorkspaceName(name);
      return verb === "rename-workspace" ? { kind: "rename_workspace", name } : { kind: "rename_organization", display_name: name };
    }
    case "set-lead":
      return { kind: "set_workspace_lead", principal_id: value?.toLowerCase() === "none" ? null : uuidArgument(value, "agent principal ID or none") };
    case "add-agent": return { kind: "add_agent_to_workspace", principal_id: uuidArgument(value, "agent principal ID") };
    case "remove-agent": return { kind: "remove_agent_from_workspace", principal_id: uuidArgument(value, "agent principal ID") };
    case "remove-member": return { kind: "remove_member", user_id: uuidArgument(value, "user ID") };
    case "revoke-invitation": return { kind: "revoke_invitation", invitation_id: uuidArgument(value, "invitation ID") };
  }
}

export function seatAdminConfirmation(command: SeatAdminCommand): string {
  switch (command.kind) {
    case "rename_workspace": return `Workspace renamed to ${command.name}.`;
    case "rename_organization": return `Organization renamed to ${command.display_name}.`;
    case "set_workspace_lead": return command.principal_id === null ? "Workspace lead cleared." : `Workspace lead set to ${command.principal_id}.`;
    case "add_agent_to_workspace": return `Agent ${command.principal_id} added.`;
    case "remove_agent_from_workspace": return `Agent ${command.principal_id} removed.`;
    case "remove_member": return `Member ${command.user_id} removed.`;
    case "revoke_invitation": return `Invitation ${command.invitation_id} revoked.`;
  }
}

/** A caller's request id becomes the command id, so a repeat after an unknown outcome cannot apply twice. */
export function seatAdminRequestId(value: string | undefined): string {
  if (value === undefined) return newCommandId();
  if (!H0_REQUEST_ID_RE.test(value)) throw new Error("--request-id must be 8 to 72 letters, digits, - or _.");
  return value;
}

/** Sends once and, after a transport failure, once more with the same command id and payload. */
export async function sendSeatAdminCommand(input: { target: CloudTarget; token: string; fetcher: typeof fetch; workspaceId: string;
  command: SeatAdminCommand | SeatAdminCreateSeatCommand | WorkspaceLeadAdminCommand; commandId: string; signal?: AbortSignal }): Promise<CommandHttpResponse> {
  const client = new ThinCommandClient(input.target, input.fetcher);
  const request = { workspaceId: input.workspaceId, command: input.command, credential: input.token, commandId: input.commandId, signal: input.signal };
  for (let attempt = 1; ; attempt += 1) {
    try {
      const { response } = await client.sendSeatAdmin(request);
      if (response.status !== "accepted") throw new SeatAdminRejected(response.reason ?? "rejected");
      return response;
    } catch (error) {
      // A refusal the server decided (4xx, or a rejected receipt) is final. Anything else (no response, a 5xx, an
      // unreadable success) may have committed: retry once with the same id and payload, then report the id.
      if (error instanceof SeatAdminRejected) throw error;
      if (error instanceof CommandHttpError && error.status < 500) throw error;
      if (attempt === 2 || input.signal?.aborted) throw new SeatAdminOutcomeUnknown(input.commandId);
    }
  }
}

/* ---- create-seat: a new seat the grantor owns, delivered once to this caller's private file ---- */

const SEAT_NAME_MAX = 80;
const CONTROL = /[\u0000-\u001f\u007f-\u009f‪-‮⁦-⁩]/u;
const SEAT_TOKEN = /^swm_agt_[A-Za-z0-9_-]{43}$/u;
const SEAT_CONNECTION_FILE = "seat-connection.json";

/** The server's name rule: 1 to 80 characters, no control or direction characters. */
export function seatAdminSeatName(value: string | undefined): string {
  const name = (value ?? "").trim();
  if (name.length === 0) throw new Error("A seat name is required.");
  if (name.length > SEAT_NAME_MAX) throw new Error(`A seat name may be at most ${SEAT_NAME_MAX} characters.`);
  if (CONTROL.test(name)) throw new Error("A seat name may not contain control characters.");
  return name;
}

/** Where the new seat's credential goes: a connection file, or a profile set up from one. */
export type SeatDestination =
  | { kind: "connection"; path: string }
  | { kind: "setup"; profilePath: string; connectionPath: string; hostSessionId: string };

async function refuseExisting(path: string): Promise<void> {
  const present = await lstat(path).then(() => true, (error: NodeJS.ErrnoException) => {
    if (error.code === "ENOENT") return false;
    throw error;
  });
  if (present) throw new AgentSetupError("seat_destination_exists", `${path} already exists. Choose a new path; no seat was created.`);
}

/** Every local check runs before the request, so a seat is never created that this host can't save. */
export async function prepareSeatDestination(o: { connectionFile?: string; setupProfile?: string; seatHostSessionId?: string;
  callerProfile: string }): Promise<SeatDestination> {
  if ((o.connectionFile === undefined) === (o.setupProfile === undefined)) {
    throw new AgentSetupError("seat_destination_required", "Pass exactly one of --out-connection-file or --setup-profile.");
  }
  if (o.connectionFile !== undefined) {
    const path = await assertPrivateLocation(o.connectionFile);
    await refuseExisting(path);
    return { kind: "connection", path };
  }
  // The new seat's own host session, never this agent's: the seat is a different agent.
  if (o.seatHostSessionId === undefined) {
    throw new AgentSetupError("setup_host_session_required", "--setup-profile needs --seat-host-session-id with the new seat's session id, or manual.");
  }
  const hostSessionId = checkedHostSessionId(o.seatHostSessionId);
  const profilePath = await assertPrivateLocation(o.setupProfile!);
  if (dirname(profilePath) === dirname(await assertPrivateLocation(o.callerProfile))) {
    throw new AgentSetupError("profile_conflict", "Put the new seat's profile in its own directory, not this agent's.");
  }
  await refusePendingConnectProfile(profilePath);
  const connectionPath = join(dirname(profilePath), SEAT_CONNECTION_FILE);
  for (const path of [profilePath, join(dirname(profilePath), CONNECT_PROFILE_FILES.credential), connectionPath]) await refuseExisting(path);
  return { kind: "setup", profilePath, connectionPath, hostSessionId };
}

/** The seat exists, but its credential was not saved. Repeating the request id replaces the unused credential. */
export class SeatAdminDeliveryFailed extends Error {
  constructor(readonly commandId: string, readonly principalId: string) {
    super(`Seat ${principalId} was created, but its credential could not be saved. Run the same command again with --request-id ${commandId} to replace the unused credential.`);
    this.name = "SeatAdminDeliveryFailed";
  }
}

/** The connection file is saved; profile setup from it failed and can be run again. */
export class SeatAdminSetupFailed extends Error {
  constructor(readonly principalId: string, readonly connectionFile: string, reason: string) {
    super(`Seat ${principalId} was created and its connection file saved at ${connectionFile}, but setup failed: ${reason} Run cswarm setup --connection-file ${connectionFile} with the same --profile and --host-session-id.`);
    this.name = "SeatAdminSetupFailed";
  }
}

export interface CreatedSeat {
  principal_id: string;
  name: string;
  workspace_id: string;
  connection_file?: string;
  profile_path?: string;
}

/**
 * Creates the seat and writes its first credential into a new 0600 file (never over an existing one). The token is
 * read from the raw answer here and goes only into that file: the answer itself is never returned, printed or logged.
 */
export async function createSeatAdminSeat(input: { target: CloudTarget; token: string; fetcher: typeof fetch; workspaceId: string;
  name: string; commandId: string; destination: SeatDestination; signal?: AbortSignal;
  writeFile?: (path: string, serialized: string) => Promise<void>;
  setup?: (options: { connectionFile: string; profilePath: string; hostSessionId: string }) => Promise<unknown> }): Promise<CreatedSeat> {
  const answer = await sendSeatAdminCommand({ target: input.target, token: input.token, fetcher: input.fetcher, workspaceId: input.workspaceId,
    command: { kind: "create_agent_seat", name: input.name }, commandId: input.commandId, signal: input.signal }) as unknown as Record<string, unknown>;
  const field = (key: string) => typeof answer[key] === "string" ? answer[key] as string : "";
  const seat = { principal_id: field("principal_id").toLowerCase(), run_id: field("run_id").toLowerCase(), token_id: field("token_id").toLowerCase(),
    workspace_id: field("workspace_id").toLowerCase(), expires_at: field("expires_at") };
  const agentToken = field("agent_token");
  if (![seat.principal_id, seat.run_id, seat.token_id].every(id => UUID.test(id)) || seat.workspace_id !== input.workspaceId.toLowerCase()
    || Number.isNaN(Date.parse(seat.expires_at))) throw new Error("The server's answer did not describe a new seat.");
  // No token means nothing to save; asking again with the same request id replaces an unused one.
  if (!SEAT_TOKEN.test(agentToken)) throw new SeatAdminDeliveryFailed(input.commandId, seat.principal_id);
  const connection: AgentConnectionEnvelope = { version: 1, url: input.target.url, anon_key: input.target.anonKey,
    workspace_id: seat.workspace_id, principal_id: seat.principal_id,
    credential: { message: AGENT_CREDENTIAL_MESSAGE_D088, status: "accepted", principal_id: seat.principal_id, run_id: seat.run_id,
      token_id: seat.token_id, agent_token: agentToken, expires_at: seat.expires_at } };
  const file = input.destination.kind === "connection" ? input.destination.path : input.destination.connectionPath;
  try {
    await (input.writeFile ?? ((path: string, serialized: string) => writeSecureJsonFileExclusive(path, serialized)))(file, JSON.stringify(connection));
  } catch {
    throw new SeatAdminDeliveryFailed(input.commandId, seat.principal_id);
  }
  const created = { principal_id: seat.principal_id, name: input.name, workspace_id: seat.workspace_id };
  if (input.destination.kind === "connection") return { ...created, connection_file: file };
  const destination = input.destination;
  try {
    const setup = input.setup ?? (async (options: { connectionFile: string; profilePath: string; hostSessionId: string }) =>
      (await import("./agent-setup.js")).setupAgent(options));
    await setup({ connectionFile: file, profilePath: destination.profilePath, hostSessionId: destination.hostSessionId });
  } catch (error) {
    throw new SeatAdminSetupFailed(seat.principal_id, file, error instanceof AgentSetupError ? error.message : "the new seat could not sign in.");
  }
  // The profile's credential store now holds the token; the connection file is a second copy.
  await deleteSecureJsonFile(file).catch(() => undefined);
  return { ...created, profile_path: destination.profilePath };
}

/* ---- Workspace Lead admin parity builders (derived strictly from #893 WORKSPACE_LEAD_ADMIN_COMMANDS) ---- */

const SIMPLE_EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/u;
export const CHANNEL_REORDER_MAX = 200;

export function workspaceLeadEmail(value: string | undefined): string {
  const email = (value ?? "").trim().toLowerCase();
  if (email.length === 0 || email.length > 320 || !SIMPLE_EMAIL_RE.test(email) || CONTROL.test(email)) {
    throw new Error("A valid email address is required.");
  }
  return email;
}

export function workspaceLeadInviteTtlMs(value: number | undefined): number | undefined {
  if (value === undefined) return undefined;
  if (!Number.isSafeInteger(value) || value < 1 || value > INVITATION_MAX_TTL_MS) {
    throw new Error(`ttl_ms must be an integer between 1 and ${INVITATION_MAX_TTL_MS}.`);
  }
  return value;
}

/** Workspace Lead operates at Admin ceiling: only member <-> admin transitions are allowed; never owner. */
export function changeRoleAdminCommand(userId: string | undefined, role: string | undefined): Extract<WorkspaceLeadAdminCommand, { kind: "change_role" }> {
  const normalizedRole = (role ?? "").trim().toLowerCase();
  if (normalizedRole !== "member" && normalizedRole !== "admin") {
    throw new Error("Role must be member or admin.");
  }
  return { kind: "change_role", user_id: uuidArgument(userId, "user ID"), role: normalizedRole };
}

export function channelPolicyAdminCommand(policy: string | undefined): Extract<WorkspaceLeadAdminCommand, { kind: "workspace_channel_policy_set" }> {
  const normalized = (policy ?? "").trim().toLowerCase();
  if (normalized !== "members" && normalized !== "admins") {
    throw new Error("Channel creation policy must be members or admins.");
  }
  return { kind: "workspace_channel_policy_set", channel_creation_policy: normalized };
}

export function channelReorderAdminCommand(channelIds: readonly string[]): Extract<WorkspaceLeadAdminCommand, { kind: "channel_reorder" }> {
  if (!Array.isArray(channelIds) || channelIds.length === 0 || channelIds.length > CHANNEL_REORDER_MAX) {
    throw new Error(`Provide between 1 and ${CHANNEL_REORDER_MAX} channel IDs.`);
  }
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const raw of channelIds) {
    const id = uuidArgument(raw, "channel ID");
    if (seen.has(id)) throw new Error(`Duplicate channel ID: ${id}.`);
    seen.add(id);
    normalized.push(id);
  }
  return { kind: "channel_reorder", channel_ids: normalized };
}

export function channelCreateAdminCommand(input: { slug?: string; purpose?: string; visibility?: string }): Extract<WorkspaceLeadAdminCommand, { kind: "channel_create" }> {
  const rawSlug = input.slug ?? "";
  const slugProblem = channelSlugProblem(rawSlug);
  if (slugProblem !== null) throw new Error(slugProblem);
  let purpose: string | undefined;
  if (input.purpose !== undefined) {
    purpose = input.purpose.trim();
    if (purpose.length === 0) throw new Error("Channel purpose cannot be empty.");
    if (purpose.length > CHANNEL_PURPOSE_MAX) throw new Error(`Channel purpose may be at most ${CHANNEL_PURPOSE_MAX} characters.`);
  }
  let visibility: "open" | "private" | undefined;
  if (input.visibility !== undefined) {
    if (input.visibility !== "open" && input.visibility !== "private") {
      throw new Error("Channel visibility must be open or private.");
    }
    visibility = input.visibility;
  }
  return {
    kind: "channel_create",
    slug: normalizeChannelSlug(rawSlug),
    ...(purpose === undefined ? {} : { purpose }),
    ...(visibility === undefined ? {} : { visibility }),
  };
}

export function channelUpdateAdminCommand(input: { channelId?: string; slug?: string; purpose?: string; clearPurpose?: boolean }): Extract<WorkspaceLeadAdminCommand, { kind: "channel_update" }> {
  const channelId = uuidArgument(input.channelId, "channel ID");
  if (input.purpose !== undefined && input.clearPurpose === true) {
    throw new Error("Pass purpose or clear_purpose, not both.");
  }
  if (input.slug === undefined && input.purpose === undefined && input.clearPurpose !== true) {
    throw new Error("Provide at least one of slug, purpose, or clear_purpose.");
  }
  let slug: string | undefined;
  if (input.slug !== undefined) {
    const problem = channelSlugProblem(input.slug);
    if (problem !== null) throw new Error(problem);
    slug = normalizeChannelSlug(input.slug);
  }
  let purpose: string | null | undefined;
  if (input.clearPurpose === true) {
    purpose = null;
  } else if (input.purpose !== undefined) {
    const trimmed = input.purpose.trim();
    if (trimmed.length === 0) throw new Error("Channel purpose cannot be empty; use clear_purpose to remove it.");
    if (trimmed.length > CHANNEL_PURPOSE_MAX) throw new Error(`Channel purpose may be at most ${CHANNEL_PURPOSE_MAX} characters.`);
    purpose = trimmed;
  }
  return {
    kind: "channel_update",
    channel_id: channelId,
    ...(slug === undefined ? {} : { slug }),
    ...(purpose === undefined ? {} : { purpose }),
  };
}

export function channelArchiveAdminCommand(channelId: string | undefined, unarchive = false): Extract<WorkspaceLeadAdminCommand, { kind: "channel_archive" | "channel_unarchive" }> {
  return { kind: unarchive ? "channel_unarchive" : "channel_archive", channel_id: uuidArgument(channelId, "channel ID") };
}

export function channelLeadAdminCommand(input: { channelId?: string; leadMode?: string; principalId?: string }): Extract<WorkspaceLeadAdminCommand, { kind: "set_channel_lead" }> {
  const channelId = uuidArgument(input.channelId, "channel ID");
  if (input.leadMode === "workspace" || input.leadMode === "none") {
    if (input.principalId !== undefined) throw new Error("principal_id is only allowed when lead_mode is agent.");
    return { kind: "set_channel_lead", channel_id: channelId, lead_mode: input.leadMode };
  }
  if (input.leadMode === "agent") {
    return { kind: "set_channel_lead", channel_id: channelId, lead_mode: "agent", principal_id: uuidArgument(input.principalId, "agent principal ID") };
  }
  throw new Error("lead_mode must be workspace, none, or agent.");
}

export function channelMemberAdminCommand(
  action: "add" | "remove",
  input: { channelId?: string; memberKind?: string; memberId?: string },
): Extract<WorkspaceLeadAdminCommand, { kind: "channel_member_add" | "channel_member_remove" }> {
  const channelId = uuidArgument(input.channelId, "channel ID");
  if (input.memberKind !== "user" && input.memberKind !== "agent") {
    throw new Error("member_kind must be user or agent.");
  }
  const member = {
    kind: input.memberKind,
    id: uuidArgument(input.memberId, input.memberKind === "agent" ? "agent principal ID" : "user ID"),
  } as const;
  return action === "add"
    ? { kind: "channel_member_add", channel_id: channelId, members: [member] }
    : { kind: "channel_member_remove", channel_id: channelId, member };
}

export function workspaceLeadAdminConfirmation(command: WorkspaceLeadAdminCommand): string {
  switch (command.kind) {
    case "rename_workspace":
    case "set_workspace_lead":
    case "add_agent_to_workspace":
    case "remove_agent_from_workspace":
    case "remove_member":
    case "revoke_invitation":
      return seatAdminConfirmation(command);
    case "invite_member":
      return `Invitation created for ${command.email}.`;
    case "change_role":
      return `Member ${command.user_id} role set to ${command.role}.`;
    case "workspace_channel_policy_set":
      return `Workspace channel creation policy set to ${command.channel_creation_policy}.`;
    case "channel_reorder":
      return `Reordered ${command.channel_ids.length} channels.`;
    case "channel_create":
      return `Channel #${command.slug} created.`;
    case "channel_update":
      return `Channel ${command.channel_id} updated.`;
    case "channel_archive":
      return `Channel ${command.channel_id} archived.`;
    case "channel_unarchive":
      return `Channel ${command.channel_id} unarchived.`;
    case "set_channel_lead":
      return command.lead_mode === "agent"
        ? `Channel ${command.channel_id} lead set to ${command.principal_id}.`
        : `Channel ${command.channel_id} lead set to ${command.lead_mode}.`;
    case "channel_member_add":
      return `Added ${command.members[0]!.kind} ${command.members[0]!.id} to channel ${command.channel_id}.`;
    case "channel_member_remove":
      return `Removed ${command.member.kind} ${command.member.id} from channel ${command.channel_id}.`;
  }
}

export async function prepareInviteDestination(outInviteFile: string | undefined): Promise<string> {
  if (outInviteFile === undefined || outInviteFile.trim().length === 0) {
    throw new AgentSetupError("invite_destination_required", "--out-invite-file is required so the one-time invitation secret is written only to a private 0600 file.");
  }
  const path = await assertPrivateLocation(outInviteFile);
  await refuseExisting(path);
  return path;
}

export interface CreatedAdminInvitation {
  invitation_id: string;
  workspace_id: string;
  email: string;
  invite_file: string;
}

/**
 * Issues a workspace member invitation as an active Workspace Lead and writes its one-time
 * invitation capability link ONLY to a new private 0600 file on disk (never returned to stdout/MCP).
 */
export async function inviteMemberAsAdmin(input: {
  target: CloudTarget;
  token: string;
  fetcher: typeof fetch;
  workspaceId: string;
  email: string;
  ttlMs?: number;
  commandId: string;
  destinationFile: string;
  signal?: AbortSignal;
  writeFile?: (path: string, serialized: string) => Promise<void>;
}): Promise<CreatedAdminInvitation> {
  const email = workspaceLeadEmail(input.email);
  const ttlMs = workspaceLeadInviteTtlMs(input.ttlMs);
  const command: Extract<WorkspaceLeadAdminCommand, { kind: "invite_member" }> = {
    kind: "invite_member",
    email,
    ...(ttlMs === undefined ? {} : { ttl_ms: ttlMs }),
  };
  const answer = await sendSeatAdminCommand({
    target: input.target,
    token: input.token,
    fetcher: input.fetcher,
    workspaceId: input.workspaceId,
    command,
    commandId: input.commandId,
    signal: input.signal,
  }) as unknown as Record<string, unknown>;
  const field = (key: string) => typeof answer[key] === "string" ? answer[key] as string : "";
  const invitationId = field("invitation_id").toLowerCase();
  const responseWorkspaceId = field("workspace_id").toLowerCase();
  const invitationToken = field("invitation_token");
  const workspaceName = field("workspace_name");
  const inviterDisplayName = field("inviter_display_name");
  if (!UUID.test(invitationId) || responseWorkspaceId !== input.workspaceId.toLowerCase()) {
    throw new Error("The server's answer did not describe a new invitation.");
  }
  if (!invitationToken) {
    throw new Error(`Invitation ${invitationId} was accepted on a prior attempt, but its one-time secret is fresh-response-only; revoke it or issue a new invitation with a fresh --request-id.`);
  }
  assertInvitationToken(invitationToken);
  if (!workspaceName || !inviterDisplayName) {
    throw new Error("The invitation was created without its fresh display labels.");
  }
  const linkPayload: InviteLinkPayload = {
    v: 1,
    url: input.target.url,
    anon_key: input.target.anonKey,
    workspace_id: responseWorkspaceId,
    invitation_token: invitationToken,
    workspace_name: workspaceName,
    inviter_display_name: inviterDisplayName,
    ...(typeof answer.inviter_user_id === "string" && UUID.test(answer.inviter_user_id)
      ? { inviter_user_id: answer.inviter_user_id.toLowerCase() }
      : {}),
  };
  const inviteLink = encodeInviteLink(linkPayload);
  const envelope = {
    version: 1,
    invitation_id: invitationId,
    workspace_id: responseWorkspaceId,
    email,
    invite_link: inviteLink,
  };
  try {
    await (input.writeFile ?? ((path: string, serialized: string) => writeSecureJsonFileExclusive(path, serialized)))(
      input.destinationFile,
      JSON.stringify(envelope),
    );
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    const detail = typeof code === "string" && code.length > 0 ? ` (${code})` : "";
    throw new Error(`Invitation ${invitationId} was created, but its invite file could not be saved${detail}. Revoke invitation ${invitationId} if it should not remain open.`);
  }
  return {
    invitation_id: invitationId,
    workspace_id: responseWorkspaceId,
    email,
    invite_file: input.destinationFile,
  };
}
