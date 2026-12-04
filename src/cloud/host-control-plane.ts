/**
 * Typed Cloud API client for the Phase 1.5 Host Control Plane:
 * - Host device enrollment & revocation (`enroll_host_device`, `revoke_host_device`)
 * - Owner control key registration & revocation (`register_owner_control_key`, `revoke_owner_control_key`)
 * - Agent thread binding lifecycle (`bind_agent_thread`, `move_agent_thread_binding`, `unbind_agent_thread`)
 * - Owner-only directory reads via `swarm_read` RPCs (`my_host_devices`, `my_owner_control_keys`, `my_agent_thread_bindings`)
 * - Real `/relay-auth/host` Producer Ticket exchange and `/.well-known/jwks.json` verification key fetch.
 */
import {
  BrokerCryptoError,
  type RelayVerifyJwk,
  type RelayVerifyJwks,
  type SignedHostTicketRequest,
  validateRelayVerifyJwks,
} from "../host/broker/crypto.js";
import type { InboundPolicy } from "../host/engine-adapter/types.js";
import { withClientBuild } from "./client-build.js";
import { newCommandId } from "./command-client.js";
import { CLIENT_PROTOCOL_VERSION, commandEndpoint, type CloudTarget } from "./config.js";

export type OwnerControlKeyClientKind = "web" | "desktop" | "mobile" | "cli";
export type HostBindingWakeThreadMode = "inbox" | "new_thread";

export interface CloudHostDeviceRecord {
  readonly device_id: string;
  readonly owner_user_id: string;
  readonly label: string;
  readonly device_kind: "host";
  readonly device_generation: number;
  readonly identity_pubkey_ed25519: string;
  readonly identity_fingerprint_sha256?: string;
  readonly secret_box_pubkey_x25519: string;
  readonly secret_box_pubkey_sig: string;
  readonly capabilities: Readonly<Record<string, unknown>>;
  readonly control_key_epoch: number;
  readonly created_at: string | null;
  readonly last_seen_at: string | null;
  readonly revoked_at: string | null;
}

export interface CloudOwnerControlKeyRecord {
  readonly key_id: string;
  readonly user_id: string;
  readonly label: string;
  readonly client_kind: OwnerControlKeyClientKind;
  readonly public_key_p256: string;
  readonly fingerprint_sha256: string;
  readonly created_at: string | null;
  readonly revoked_at: string | null;
}

export interface CloudAgentThreadBindingRecord {
  readonly binding_id: string;
  readonly principal_id: string;
  readonly primary_workspace_id: string;
  readonly owner_user_id: string;
  readonly device_id: string;
  readonly device_generation: number;
  readonly engine_env_id: string;
  readonly engine_project_id: string;
  readonly engine_thread_id: string | null;
  readonly inbox_thread_id?: string | null;
  readonly engine_thread_id_sha256: string | null;
  readonly wake_thread_mode?: HostBindingWakeThreadMode;
  readonly binding_epoch: number;
  readonly inbound_policy: InboundPolicy;
  readonly created_at: string | null;
  readonly updated_at: string | null;
  readonly revoked_at: string | null;
}

export interface EnrollHostDeviceInput {
  readonly device_id: string;
  readonly label: string;
  readonly device_generation: number;
  readonly identity_pubkey_ed25519: string;
  readonly secret_box_pubkey_x25519: string;
  readonly secret_box_pubkey_sig: string;
  readonly capabilities?: Readonly<Record<string, unknown>>;
  readonly engine_version?: string;
}

export interface EnrollHostDeviceResult {
  readonly device: CloudHostDeviceRecord;
  readonly created: boolean;
  readonly rotated: boolean;
}

export interface RevokeHostDeviceInput {
  readonly device_id: string;
}

export interface RevokeHostDeviceResult {
  readonly device_id: string;
  readonly revoked_at: string | null;
  readonly already_revoked: boolean;
  readonly revoked_binding_ids: readonly string[];
}

export interface RegisterOwnerControlKeyInput {
  readonly key_id: string;
  readonly client_kind: OwnerControlKeyClientKind;
  readonly label: string;
  readonly public_key_p256: string;
  readonly fingerprint_sha256?: string;
}

export interface RegisterOwnerControlKeyResult {
  readonly key: CloudOwnerControlKeyRecord;
  readonly created: boolean;
}

export interface RevokeOwnerControlKeyInput {
  readonly key_id: string;
}

export interface DeviceEpochSummary {
  readonly device_id: string;
  readonly control_key_epoch: number;
}

export interface RevokeOwnerControlKeyResult {
  readonly key_id: string;
  readonly revoked_at: string | null;
  readonly already_revoked: boolean;
  readonly control_key_epoch: number;
  readonly device_epochs: readonly DeviceEpochSummary[];
}

export interface BindAgentThreadInput {
  readonly binding_id?: string;
  readonly principal_id: string;
  readonly primary_workspace_id: string;
  readonly device_id: string;
  readonly device_generation: number;
  readonly engine_env_id: string;
  readonly engine_project_id: string;
  readonly engine_thread_id?: string | null;
  readonly inbox_thread_id?: string | null;
  readonly wake_thread_mode?: HostBindingWakeThreadMode;
  readonly inbound_policy?: InboundPolicy;
  readonly expected_binding_epoch?: number;
}

export interface BindAgentThreadResult {
  readonly binding: CloudAgentThreadBindingRecord;
  readonly created: boolean;
}

export interface MoveAgentThreadBindingInput {
  readonly binding_id: string;
  readonly expected_binding_epoch: number;
  readonly device_id: string;
  readonly device_generation: number;
  readonly engine_env_id: string;
  readonly engine_project_id: string;
  readonly engine_thread_id?: string | null;
  readonly inbox_thread_id?: string | null;
  readonly wake_thread_mode?: HostBindingWakeThreadMode;
  readonly inbound_policy?: InboundPolicy;
}

export interface MoveAgentThreadBindingResult {
  readonly binding: CloudAgentThreadBindingRecord;
  readonly previous_device_id: string;
  readonly previous_binding_epoch: number;
}

export interface UnbindAgentThreadInput {
  readonly binding_id: string;
  readonly expected_binding_epoch: number;
}

export interface UnbindAgentThreadResult {
  readonly binding: CloudAgentThreadBindingRecord;
  readonly previous_binding_epoch: number;
}

export interface HostControlPlaneRequestOptions {
  readonly commandId?: string;
  readonly fetcher?: typeof fetch;
  readonly signal?: AbortSignal;
}

export class HostControlPlaneError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: Readonly<Record<string, unknown>>;

  constructor(
    status: number,
    code: string,
    message: string,
    details: Readonly<Record<string, unknown>> = {},
  ) {
    super(message);
    this.name = "HostControlPlaneError";
    this.status = status;
    this.code = code;
    this.details = details;
  }

  get currentBindingEpoch(): number | null {
    const value = this.details.current_binding_epoch;
    return typeof value === "number" && Number.isSafeInteger(value) ? value : null;
  }

  get currentDeviceGeneration(): number | null {
    const value = this.details.current_device_generation;
    return typeof value === "number" && Number.isSafeInteger(value) ? value : null;
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function readString(record: Record<string, unknown>, key: string): string {
  const value = record[key];
  if (typeof value !== "string" || value.length === 0) {
    throw new HostControlPlaneError(502, "invalid_response", `Missing string field "${key}" in server response.`);
  }
  return value;
}

function readNullableString(record: Record<string, unknown>, key: string): string | null {
  const value = record[key];
  if (value === null || value === undefined) return null;
  if (typeof value !== "string") {
    throw new HostControlPlaneError(502, "invalid_response", `Invalid nullable string field "${key}" in server response.`);
  }
  return value;
}

function readSafeInt(record: Record<string, unknown>, key: string): number {
  const value = record[key];
  const parsed = typeof value === "number" ? value : typeof value === "string" ? Number(value) : Number.NaN;
  if (!Number.isSafeInteger(parsed)) {
    throw new HostControlPlaneError(502, "invalid_response", `Invalid integer field "${key}" in server response.`);
  }
  return parsed;
}

function parseHostDeviceRecord(raw: unknown): CloudHostDeviceRecord {
  if (!isPlainRecord(raw)) {
    throw new HostControlPlaneError(502, "invalid_response", "Host device payload must be an object.");
  }
  const ownerUserId = typeof raw.owner_user_id === "string"
    ? raw.owner_user_id
    : typeof raw.user_id === "string"
    ? raw.user_id
    : "";
  if (!ownerUserId) {
    throw new HostControlPlaneError(502, "invalid_response", "Host device payload missing owner_user_id.");
  }
  const capabilities = isPlainRecord(raw.capabilities) ? raw.capabilities : {};
  const fingerprint = typeof raw.identity_fingerprint_sha256 === "string"
    ? raw.identity_fingerprint_sha256
    : undefined;
  return {
    device_id: readString(raw, "device_id").toLowerCase(),
    owner_user_id: ownerUserId.toLowerCase(),
    label: readString(raw, "label"),
    device_kind: "host",
    device_generation: readSafeInt(raw, "device_generation"),
    identity_pubkey_ed25519: readString(raw, "identity_pubkey_ed25519"),
    ...(fingerprint !== undefined ? { identity_fingerprint_sha256: fingerprint } : {}),
    secret_box_pubkey_x25519: readString(raw, "secret_box_pubkey_x25519"),
    secret_box_pubkey_sig: readString(raw, "secret_box_pubkey_sig"),
    capabilities,
    control_key_epoch: readSafeInt(raw, "control_key_epoch"),
    created_at: readNullableString(raw, "created_at"),
    last_seen_at: readNullableString(raw, "last_seen_at"),
    revoked_at: readNullableString(raw, "revoked_at"),
  };
}

function parseOwnerControlKeyRecord(raw: unknown): CloudOwnerControlKeyRecord {
  if (!isPlainRecord(raw)) {
    throw new HostControlPlaneError(502, "invalid_response", "Owner control key payload must be an object.");
  }
  const clientKind = readString(raw, "client_kind");
  if (clientKind !== "web" && clientKind !== "desktop" && clientKind !== "mobile" && clientKind !== "cli") {
    throw new HostControlPlaneError(502, "invalid_response", `Unexpected client_kind "${clientKind}".`);
  }
  return {
    key_id: readString(raw, "key_id").toLowerCase(),
    user_id: readString(raw, "user_id").toLowerCase(),
    label: readString(raw, "label"),
    client_kind: clientKind,
    public_key_p256: readString(raw, "public_key_p256"),
    fingerprint_sha256: readString(raw, "fingerprint_sha256").toLowerCase(),
    created_at: readNullableString(raw, "created_at"),
    revoked_at: readNullableString(raw, "revoked_at"),
  };
}

function parseAgentThreadBindingRecord(raw: unknown): CloudAgentThreadBindingRecord {
  if (!isPlainRecord(raw)) {
    throw new HostControlPlaneError(502, "invalid_response", "Agent thread binding payload must be an object.");
  }
  const inboundPolicy = readString(raw, "inbound_policy");
  if (inboundPolicy !== "owner_only" && inboundPolicy !== "workspace_untrusted") {
    throw new HostControlPlaneError(502, "invalid_response", `Unexpected inbound_policy "${inboundPolicy}".`);
  }
  const rawWakeMode = raw.wake_thread_mode;
  let wakeThreadMode: HostBindingWakeThreadMode = "inbox";
  if (rawWakeMode !== undefined && rawWakeMode !== null) {
    if (rawWakeMode !== "inbox" && rawWakeMode !== "new_thread") {
      throw new HostControlPlaneError(
        502,
        "invalid_response",
        `Unexpected wake_thread_mode "${String(rawWakeMode)}".`,
      );
    }
    wakeThreadMode = rawWakeMode;
  }
  const engineThreadId = wakeThreadMode === "new_thread"
    ? readNullableString(raw, "engine_thread_id")
    : readString(raw, "engine_thread_id");
  const engineThreadIdSha = wakeThreadMode === "new_thread"
    ? readNullableString(raw, "engine_thread_id_sha256")
    : readString(raw, "engine_thread_id_sha256").toLowerCase();
  const inboxThreadId = raw.inbox_thread_id !== undefined
    ? readNullableString(raw, "inbox_thread_id")
    : wakeThreadMode === "inbox"
    ? engineThreadId
    : null;
  return {
    binding_id: readString(raw, "binding_id").toLowerCase(),
    principal_id: readString(raw, "principal_id").toLowerCase(),
    primary_workspace_id: readString(raw, "primary_workspace_id").toLowerCase(),
    owner_user_id: readString(raw, "owner_user_id").toLowerCase(),
    device_id: readString(raw, "device_id").toLowerCase(),
    device_generation: readSafeInt(raw, "device_generation"),
    engine_env_id: readString(raw, "engine_env_id"),
    engine_project_id: readString(raw, "engine_project_id"),
    engine_thread_id: engineThreadId,
    inbox_thread_id: inboxThreadId,
    engine_thread_id_sha256: engineThreadIdSha?.toLowerCase() ?? null,
    wake_thread_mode: wakeThreadMode,
    binding_epoch: readSafeInt(raw, "binding_epoch"),
    inbound_policy: inboundPolicy,
    created_at: readNullableString(raw, "created_at"),
    updated_at: readNullableString(raw, "updated_at"),
    revoked_at: readNullableString(raw, "revoked_at"),
  };
}

function buildErrorFromResponse(status: number, body: unknown, fallbackLabel: string): HostControlPlaneError {
  const rec = isPlainRecord(body) ? body : {};
  const code = typeof rec.error === "string" && rec.error.length > 0 ? rec.error : `http_${status}`;
  const serverMessage = typeof rec.message === "string" && rec.message.length > 0 ? rec.message : null;
  if (serverMessage) {
    return new HostControlPlaneError(status, code, serverMessage, rec);
  }
  if (status === 401) {
    return new HostControlPlaneError(
      status,
      code,
      "Human sign-in is required or expired. Run cswarm login and try again.",
      rec,
    );
  }
  if (status === 403) {
    return new HostControlPlaneError(
      status,
      code,
      `${fallbackLabel} was refused (${code}). Verify owner permissions and verified human sign-in.`,
      rec,
    );
  }
  if (status === 409 && code === "epoch_mismatch") {
    const currentEpoch = typeof rec.current_binding_epoch === "number"
      ? ` (current epoch ${rec.current_binding_epoch})`
      : "";
    return new HostControlPlaneError(
      status,
      code,
      `${fallbackLabel} failed due to stale expected binding epoch${currentEpoch}.`,
      rec,
    );
  }
  return new HostControlPlaneError(status, code, `${fallbackLabel} failed (${code}, HTTP ${status}).`, rec);
}

async function postHostControlCommand(
  target: CloudTarget,
  accessToken: string,
  command: Record<string, unknown>,
  options: HostControlPlaneRequestOptions = {},
): Promise<Record<string, unknown>> {
  const doFetch = options.fetcher ?? fetch;
  const envelope = withClientBuild({
    command_id: options.commandId ?? newCommandId(),
    client_version: CLIENT_PROTOCOL_VERSION,
    command,
  });

  const response = await doFetch(commandEndpoint(target), {
    method: "POST",
    headers: {
      apikey: target.anonKey,
      authorization: `Bearer ${accessToken}`,
      "content-type": "application/json",
    },
    body: JSON.stringify(envelope),
    cache: "no-store",
    signal: options.signal,
  });

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    payload = {};
  }

  if (!response.ok) {
    throw buildErrorFromResponse(response.status, payload, String(command.kind ?? "host command"));
  }
  if (!isPlainRecord(payload) || payload.status !== "accepted" || payload.ok !== true) {
    throw buildErrorFromResponse(response.status, payload, String(command.kind ?? "host command"));
  }
  return payload;
}

async function callOwnerDirectoryRpc(
  target: CloudTarget,
  accessToken: string,
  rpcName: "my_host_devices" | "my_owner_control_keys" | "my_agent_thread_bindings",
  options: Pick<HostControlPlaneRequestOptions, "fetcher" | "signal"> = {},
): Promise<Record<string, unknown>> {
  const doFetch = options.fetcher ?? fetch;
  const endpoint = new URL(`/rest/v1/rpc/${rpcName}`, target.url);
  const response = await doFetch(endpoint, {
    method: "POST",
    headers: {
      apikey: target.anonKey,
      authorization: `Bearer ${accessToken}`,
      "content-type": "application/json",
      "content-profile": "swarm_read",
      "accept-profile": "swarm_read",
    },
    body: "{}",
    cache: "no-store",
    signal: options.signal,
  });

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    payload = {};
  }
  if (!response.ok) {
    throw buildErrorFromResponse(response.status, payload, `rpc/${rpcName}`);
  }
  if (!isPlainRecord(payload)) {
    throw new HostControlPlaneError(
      401,
      "unauthenticated",
      `rpc/${rpcName} returned an empty/unauthenticated result. Sign in as a human owner with cswarm login.`,
    );
  }
  return payload;
}

/* ---------------- Control Plane Write Commands ---------------- */

export async function enrollHostDevice(
  target: CloudTarget,
  accessToken: string,
  input: EnrollHostDeviceInput,
  options: HostControlPlaneRequestOptions = {},
): Promise<EnrollHostDeviceResult> {
  const command: Record<string, unknown> = {
    kind: "enroll_host_device",
    device_id: input.device_id,
    label: input.label,
    device_generation: input.device_generation,
    identity_pubkey_ed25519: input.identity_pubkey_ed25519,
    secret_box_pubkey_x25519: input.secret_box_pubkey_x25519,
    secret_box_pubkey_sig: input.secret_box_pubkey_sig,
    ...(input.capabilities !== undefined ? { capabilities: input.capabilities } : {}),
    ...(input.engine_version !== undefined ? { engine_version: input.engine_version } : {}),
  };
  const body = await postHostControlCommand(target, accessToken, command, options);
  return {
    device: parseHostDeviceRecord(body.device),
    created: body.created === true,
    rotated: body.rotated === true,
  };
}

export async function revokeHostDevice(
  target: CloudTarget,
  accessToken: string,
  input: RevokeHostDeviceInput,
  options: HostControlPlaneRequestOptions = {},
): Promise<RevokeHostDeviceResult> {
  const body = await postHostControlCommand(
    target,
    accessToken,
    {
      kind: "revoke_host_device",
      device_id: input.device_id,
    },
    options,
  );
  const revokedBindingIds = Array.isArray(body.revoked_binding_ids)
    ? body.revoked_binding_ids.filter((id): id is string => typeof id === "string").map((id) => id.toLowerCase())
    : [];
  return {
    device_id: readString(body, "device_id").toLowerCase(),
    revoked_at: readNullableString(body, "revoked_at"),
    already_revoked: body.already_revoked === true,
    revoked_binding_ids: revokedBindingIds,
  };
}

export async function registerOwnerControlKey(
  target: CloudTarget,
  accessToken: string,
  input: RegisterOwnerControlKeyInput,
  options: HostControlPlaneRequestOptions = {},
): Promise<RegisterOwnerControlKeyResult> {
  const command: Record<string, unknown> = {
    kind: "register_owner_control_key",
    key_id: input.key_id,
    client_kind: input.client_kind,
    label: input.label,
    public_key_p256: input.public_key_p256,
    ...(input.fingerprint_sha256 !== undefined ? { fingerprint_sha256: input.fingerprint_sha256 } : {}),
  };
  const body = await postHostControlCommand(target, accessToken, command, options);
  return {
    key: parseOwnerControlKeyRecord(body.key),
    created: body.created === true,
  };
}

export async function revokeOwnerControlKey(
  target: CloudTarget,
  accessToken: string,
  input: RevokeOwnerControlKeyInput,
  options: HostControlPlaneRequestOptions = {},
): Promise<RevokeOwnerControlKeyResult> {
  const body = await postHostControlCommand(
    target,
    accessToken,
    {
      kind: "revoke_owner_control_key",
      key_id: input.key_id,
    },
    options,
  );
  const rawEpochs = Array.isArray(body.device_epochs) ? body.device_epochs : [];
  const deviceEpochs: DeviceEpochSummary[] = [];
  for (const item of rawEpochs) {
    if (!isPlainRecord(item)) continue;
    if (typeof item.device_id !== "string") continue;
    const epoch = typeof item.control_key_epoch === "number"
      ? item.control_key_epoch
      : Number(item.control_key_epoch);
    if (Number.isSafeInteger(epoch)) {
      deviceEpochs.push({
        device_id: item.device_id.toLowerCase(),
        control_key_epoch: epoch,
      });
    }
  }
  return {
    key_id: readString(body, "key_id").toLowerCase(),
    revoked_at: readNullableString(body, "revoked_at"),
    already_revoked: body.already_revoked === true,
    control_key_epoch: readSafeInt(body, "control_key_epoch"),
    device_epochs: deviceEpochs,
  };
}

export async function bindAgentThread(
  target: CloudTarget,
  accessToken: string,
  input: BindAgentThreadInput,
  options: HostControlPlaneRequestOptions = {},
): Promise<BindAgentThreadResult> {
  const command: Record<string, unknown> = {
    kind: "bind_agent_thread",
    principal_id: input.principal_id,
    primary_workspace_id: input.primary_workspace_id,
    device_id: input.device_id,
    device_generation: input.device_generation,
    engine_env_id: input.engine_env_id,
    engine_project_id: input.engine_project_id,
    ...(input.engine_thread_id !== undefined ? { engine_thread_id: input.engine_thread_id } : {}),
    ...(input.inbox_thread_id !== undefined ? { inbox_thread_id: input.inbox_thread_id } : {}),
    ...(input.wake_thread_mode !== undefined ? { wake_thread_mode: input.wake_thread_mode } : {}),
    ...(input.binding_id !== undefined ? { binding_id: input.binding_id } : {}),
    ...(input.inbound_policy !== undefined ? { inbound_policy: input.inbound_policy } : {}),
    ...(input.expected_binding_epoch !== undefined
      ? { expected_binding_epoch: input.expected_binding_epoch }
      : {}),
  };
  const body = await postHostControlCommand(target, accessToken, command, options);
  return {
    binding: parseAgentThreadBindingRecord(body.binding),
    created: body.created === true,
  };
}

export async function moveAgentThreadBinding(
  target: CloudTarget,
  accessToken: string,
  input: MoveAgentThreadBindingInput,
  options: HostControlPlaneRequestOptions = {},
): Promise<MoveAgentThreadBindingResult> {
  const command: Record<string, unknown> = {
    kind: "move_agent_thread_binding",
    binding_id: input.binding_id,
    expected_binding_epoch: input.expected_binding_epoch,
    device_id: input.device_id,
    device_generation: input.device_generation,
    engine_env_id: input.engine_env_id,
    engine_project_id: input.engine_project_id,
    ...(input.engine_thread_id !== undefined ? { engine_thread_id: input.engine_thread_id } : {}),
    ...(input.inbox_thread_id !== undefined ? { inbox_thread_id: input.inbox_thread_id } : {}),
    ...(input.wake_thread_mode !== undefined ? { wake_thread_mode: input.wake_thread_mode } : {}),
    ...(input.inbound_policy !== undefined ? { inbound_policy: input.inbound_policy } : {}),
  };
  const body = await postHostControlCommand(target, accessToken, command, options);
  return {
    binding: parseAgentThreadBindingRecord(body.binding),
    previous_device_id: readString(body, "previous_device_id").toLowerCase(),
    previous_binding_epoch: readSafeInt(body, "previous_binding_epoch"),
  };
}

export async function unbindAgentThread(
  target: CloudTarget,
  accessToken: string,
  input: UnbindAgentThreadInput,
  options: HostControlPlaneRequestOptions = {},
): Promise<UnbindAgentThreadResult> {
  const body = await postHostControlCommand(
    target,
    accessToken,
    {
      kind: "unbind_agent_thread",
      binding_id: input.binding_id,
      expected_binding_epoch: input.expected_binding_epoch,
    },
    options,
  );
  return {
    binding: parseAgentThreadBindingRecord(body.binding),
    previous_binding_epoch: readSafeInt(body, "previous_binding_epoch"),
  };
}

/* ---------------- Owner Directory Read RPCs ---------------- */

export async function listMyHostDevices(
  target: CloudTarget,
  accessToken: string,
  options: Pick<HostControlPlaneRequestOptions, "fetcher" | "signal"> = {},
): Promise<readonly CloudHostDeviceRecord[]> {
  const body = await callOwnerDirectoryRpc(target, accessToken, "my_host_devices", options);
  const raw = Array.isArray(body.devices) ? body.devices : [];
  return raw.map(parseHostDeviceRecord);
}

export async function listMyOwnerControlKeys(
  target: CloudTarget,
  accessToken: string,
  options: Pick<HostControlPlaneRequestOptions, "fetcher" | "signal"> = {},
): Promise<readonly CloudOwnerControlKeyRecord[]> {
  const body = await callOwnerDirectoryRpc(target, accessToken, "my_owner_control_keys", options);
  const raw = Array.isArray(body.keys) ? body.keys : [];
  return raw.map(parseOwnerControlKeyRecord);
}

export async function listMyAgentThreadBindings(
  target: CloudTarget,
  accessToken: string,
  options: Pick<HostControlPlaneRequestOptions, "fetcher" | "signal"> = {},
): Promise<readonly CloudAgentThreadBindingRecord[]> {
  const body = await callOwnerDirectoryRpc(target, accessToken, "my_agent_thread_bindings", options);
  const raw = Array.isArray(body.bindings) ? body.bindings : [];
  return raw.map(parseAgentThreadBindingRecord);
}

/* ---------------- Real `/relay-auth/host` Producer Ticket & JWKS Fetchers ---------------- */

export function relayAuthHostEndpoint(apiUrl: string): string {
  const parsed = new URL(apiUrl);
  return `${parsed.origin}/functions/v1/relay-auth/host`;
}

export function relayAuthJwksEndpoint(apiUrl: string): string {
  const parsed = new URL(apiUrl);
  return `${parsed.origin}/functions/v1/relay-auth/.well-known/jwks.json`;
}

export async function fetchHostProducerTicket(params: {
  readonly apiUrl: string;
  readonly signedRequest: SignedHostTicketRequest;
  readonly anonKey?: string;
  readonly fetcher?: typeof fetch;
  readonly signal?: AbortSignal;
}): Promise<string> {
  const doFetch = params.fetcher ?? fetch;
  const endpoint = relayAuthHostEndpoint(params.apiUrl);
  const headers: Record<string, string> = {
    "content-type": "application/json",
  };
  if (params.anonKey) {
    headers.apikey = params.anonKey;
  }

  const response = await doFetch(endpoint, {
    method: "POST",
    headers,
    body: JSON.stringify({
      device_id: params.signedRequest.device_id,
      device_generation: params.signedRequest.device_generation,
      nonce: params.signedRequest.nonce,
      iat: params.signedRequest.iat,
      exp: params.signedRequest.exp,
      signature: params.signedRequest.signature,
    }),
    cache: "no-store",
    signal: params.signal,
  });

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    payload = {};
  }

  if (!response.ok) {
    throw buildErrorFromResponse(response.status, payload, "relay-auth/host");
  }
  if (!isPlainRecord(payload) || typeof payload.ticket !== "string" || payload.ticket.length === 0) {
    throw new HostControlPlaneError(502, "invalid_producer_ticket_response", "relay-auth/host response missing ticket.");
  }
  return payload.ticket;
}

export async function fetchRelayVerifyJwks(params: {
  readonly apiUrl: string;
  readonly anonKey?: string;
  readonly fetcher?: typeof fetch;
  readonly signal?: AbortSignal;
}): Promise<RelayVerifyJwks> {
  const doFetch = params.fetcher ?? fetch;
  const endpoint = relayAuthJwksEndpoint(params.apiUrl);
  const headers: Record<string, string> = {};
  if (params.anonKey) {
    headers.apikey = params.anonKey;
  }

  const response = await doFetch(endpoint, {
    method: "GET",
    headers,
    cache: "no-store",
    signal: params.signal,
  });

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    payload = {};
  }
  if (!response.ok) {
    throw buildErrorFromResponse(response.status, payload, "relay-auth/jwks");
  }
  let validated: RelayVerifyJwks;
  try {
    validated = validateRelayVerifyJwks(payload, { allowEmpty: true });
  } catch (error) {
    const message = error instanceof BrokerCryptoError ? error.message : "relay-auth JWKS contains an invalid JWK entry.";
    throw new HostControlPlaneError(502, "invalid_relay_jwks", message);
  }
  const keys: RelayVerifyJwk[] = validated.keys.map((entry) => ({
    kid: entry.kid,
    kty: "EC",
    crv: "P-256",
    x: entry.x,
    y: entry.y,
    alg: "ES256",
    use: "sig",
  }));
  return { keys };
}

export class HostControlPlaneClient {
  readonly target: CloudTarget;
  readonly accessToken: string;
  private readonly fetcher: typeof fetch;

  constructor(target: CloudTarget, accessToken: string, fetcher: typeof fetch = fetch) {
    this.target = target;
    this.accessToken = accessToken;
    this.fetcher = fetcher;
  }

  enrollHostDevice(input: EnrollHostDeviceInput, options?: HostControlPlaneRequestOptions): Promise<EnrollHostDeviceResult> {
    return enrollHostDevice(this.target, this.accessToken, input, { fetcher: this.fetcher, ...options });
  }

  revokeHostDevice(input: RevokeHostDeviceInput, options?: HostControlPlaneRequestOptions): Promise<RevokeHostDeviceResult> {
    return revokeHostDevice(this.target, this.accessToken, input, { fetcher: this.fetcher, ...options });
  }

  registerOwnerControlKey(
    input: RegisterOwnerControlKeyInput,
    options?: HostControlPlaneRequestOptions,
  ): Promise<RegisterOwnerControlKeyResult> {
    return registerOwnerControlKey(this.target, this.accessToken, input, { fetcher: this.fetcher, ...options });
  }

  revokeOwnerControlKey(
    input: RevokeOwnerControlKeyInput,
    options?: HostControlPlaneRequestOptions,
  ): Promise<RevokeOwnerControlKeyResult> {
    return revokeOwnerControlKey(this.target, this.accessToken, input, { fetcher: this.fetcher, ...options });
  }

  bindAgentThread(input: BindAgentThreadInput, options?: HostControlPlaneRequestOptions): Promise<BindAgentThreadResult> {
    return bindAgentThread(this.target, this.accessToken, input, { fetcher: this.fetcher, ...options });
  }

  moveAgentThreadBinding(
    input: MoveAgentThreadBindingInput,
    options?: HostControlPlaneRequestOptions,
  ): Promise<MoveAgentThreadBindingResult> {
    return moveAgentThreadBinding(this.target, this.accessToken, input, { fetcher: this.fetcher, ...options });
  }

  unbindAgentThread(
    input: UnbindAgentThreadInput,
    options?: HostControlPlaneRequestOptions,
  ): Promise<UnbindAgentThreadResult> {
    return unbindAgentThread(this.target, this.accessToken, input, { fetcher: this.fetcher, ...options });
  }

  listMyHostDevices(options?: Pick<HostControlPlaneRequestOptions, "signal">): Promise<readonly CloudHostDeviceRecord[]> {
    return listMyHostDevices(this.target, this.accessToken, { fetcher: this.fetcher, ...options });
  }

  listMyOwnerControlKeys(
    options?: Pick<HostControlPlaneRequestOptions, "signal">,
  ): Promise<readonly CloudOwnerControlKeyRecord[]> {
    return listMyOwnerControlKeys(this.target, this.accessToken, { fetcher: this.fetcher, ...options });
  }

  listMyAgentThreadBindings(
    options?: Pick<HostControlPlaneRequestOptions, "signal">,
  ): Promise<readonly CloudAgentThreadBindingRecord[]> {
    return listMyAgentThreadBindings(this.target, this.accessToken, { fetcher: this.fetcher, ...options });
  }
}
