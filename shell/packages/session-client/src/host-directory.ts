/**
 * Shared Owner-only Host Device & Agent Thread Binding directory loader (Web, Desktop, Mobile).
 *
 * Calls `swarm_read.my_host_devices()` and `swarm_read.my_agent_thread_bindings()` strictly under
 * `PinnedAccountContext` fencing with `cache: "no-store"`.
 *
 * Distinguishes authoritative responses (`ok`, including genuine empty lists), auth loss
 * (`unauthenticated`), pre-migration backends (`unsupported`), stale account/workspace context
 * (`stale_context`), and transient 5xx/network failures (`transient_error`) — NEVER collapsing
 * transient outages into an empty directory.
 */
import type { PinnedAccountContext } from "../../runtime/src/account-manager.ts";
import {
  computeKeyFingerprints,
  decodeBase64Url,
  webCryptoSessionProvider,
  type SessionCryptoProvider,
} from "./crypto.ts";
import {
  isInboundPolicy,
  type AgentThreadBindingDescriptor,
  type HostAccountIdentityDescriptor,
  type HostDeviceDescriptor,
  type HostDevicePqV2Descriptor,
  type HostPairingMode,
} from "./types.ts";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function readUuid(value: unknown): string | null {
  return typeof value === "string" && UUID_RE.test(value) ? value.toLowerCase() : null;
}

function readNonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
}

function readPositiveSafeInt(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1 ? value : null;
}

function readNullableString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
}

export function parseHostDeviceRow(raw: unknown): HostDeviceDescriptor | null {
  if (!isRecord(raw)) return null;
  const deviceId = readUuid(raw.device_id);
  const ownerUserId = readUuid(raw.owner_user_id ?? raw.user_id);
  const label = readNonEmptyString(raw.label);
  const deviceGeneration = readPositiveSafeInt(raw.device_generation);
  const identityPubEd25519 = readNonEmptyString(raw.identity_pubkey_ed25519);
  const secretBoxPubX25519 = readNonEmptyString(raw.secret_box_pubkey_x25519);
  const secretBoxPubSig = readNonEmptyString(raw.secret_box_pubkey_sig);
  const controlKeyEpoch = readPositiveSafeInt(raw.control_key_epoch) ?? 1;
  if (
    !deviceId ||
    !ownerUserId ||
    !label ||
    deviceGeneration === null ||
    !identityPubEd25519 ||
    !secretBoxPubX25519 ||
    !secretBoxPubSig
  ) {
    return null;
  }
  const revokedAt = readNullableString(raw.revoked_at);
  if (revokedAt !== null) return null;

  const capabilities = isRecord(raw.capabilities)
    ? Object.freeze({ ...raw.capabilities })
    : undefined;

  const pqProtocolFloor: 1 | 2 | undefined =
    raw.pq_protocol_floor === 1 || raw.pq_protocol_floor === 2
      ? raw.pq_protocol_floor
      : undefined;

  let pqV2: HostDevicePqV2Descriptor | undefined;
  const pqSuite = readNonEmptyString(raw.pq_suite);
  const pqIdentityKeyId = readNonEmptyString(raw.pq_identity_key_id);
  const pqIdentityMlDsa65Pk = readNonEmptyString(raw.pq_identity_pubkey_ml_dsa_65);
  const pqKemKeyId = readNonEmptyString(raw.pq_kem_key_id);
  const pqXwingPk = readNonEmptyString(raw.pq_kem_pubkey_xwing);
  const pqHybridFp = readNonEmptyString(raw.pq_hybrid_fingerprint_sha384);
  if (
    pqSuite === "ed25519+ml-dsa-65" &&
    pqIdentityKeyId &&
    pqIdentityMlDsa65Pk &&
    pqKemKeyId &&
    pqXwingPk &&
    pqHybridFp &&
    /^[0-9a-f]{96}$/i.test(pqHybridFp)
  ) {
    pqV2 = Object.freeze({
      v: 2 as const,
      suite: "ed25519+ml-dsa-65" as const,
      identityKeyId: pqIdentityKeyId,
      identityMlDsa65Pk: pqIdentityMlDsa65Pk,
      kemKeyId: pqKemKeyId,
      xwingPk: pqXwingPk,
      hybridFingerprintSha384: pqHybridFp.toLowerCase(),
      ...(isRecord(raw.pq_device_attestation_v2)
        ? { attestationCarrier: Object.freeze({ ...raw.pq_device_attestation_v2 }) }
        : {}),
      ...(isRecord(raw.pq_device_public_bundle_v2)
        ? { devicePublicBundleV2: Object.freeze({ ...raw.pq_device_public_bundle_v2 }) }
        : {}),
    });
  }

  let accountIdentity: HostAccountIdentityDescriptor | undefined;
  if (isRecord(raw.account_identity)) {
    const rawAi = raw.account_identity;
    const aiGen = readPositiveSafeInt(rawAi.device_generation);
    const aiEd25519 = readNonEmptyString(rawAi.identity_pubkey_ed25519);
    const aiMlDsa = readNonEmptyString(rawAi.identity_pubkey_ml_dsa_65);
    const aiFp = readNonEmptyString(rawAi.hybrid_fingerprint_sha384);
    const aiKeyId = readNonEmptyString(rawAi.identity_key_id);
    const aiMode: HostPairingMode | null =
      rawAi.pairing_mode === "account_auto" || rawAi.pairing_mode === "manual_sas"
        ? rawAi.pairing_mode
        : null;
    if (
      aiGen !== null &&
      aiEd25519 &&
      aiMlDsa &&
      aiFp &&
      /^[0-9a-f]{96}$/i.test(aiFp) &&
      aiKeyId &&
      isRecord(rawAi.attestation) &&
      aiMode !== null
    ) {
      accountIdentity = Object.freeze({
        deviceGeneration: aiGen,
        identityPubEd25519: aiEd25519,
        identityPubMlDsa65: aiMlDsa,
        hybridFingerprintSha384: aiFp.toLowerCase(),
        identityKeyId: aiKeyId,
        attestation: Object.freeze({ ...rawAi.attestation }),
        pairingMode: aiMode,
        publishedAt: readNullableString(rawAi.published_at),
      });
    }
  }

  return Object.freeze({
    deviceId,
    deviceGeneration,
    ownerUserId,
    label,
    identityPubEd25519,
    secretBoxPubX25519,
    secretBoxPubSig,
    controlKeyEpoch,
    lastSeenAt: readNullableString(raw.last_seen_at),
    createdAt: readNullableString(raw.created_at),
    revokedAt: null,
    ...(capabilities ? { capabilities } : {}),
    ...(pqProtocolFloor !== undefined ? { pqProtocolFloor } : {}),
    ...(pqV2 !== undefined ? { pqV2 } : {}),
    ...(accountIdentity !== undefined ? { accountIdentity } : {}),
  });
}

export function parseAgentThreadBindingRow(raw: unknown): AgentThreadBindingDescriptor | null {
  if (!isRecord(raw)) return null;
  const bindingId = readUuid(raw.binding_id);
  const principalId = readUuid(raw.principal_id);
  const primaryWorkspaceId = readUuid(raw.primary_workspace_id);
  const ownerUserId = readUuid(raw.owner_user_id);
  const deviceId = readUuid(raw.device_id);
  const deviceGeneration = readPositiveSafeInt(raw.device_generation);
  const bindingEpoch = readPositiveSafeInt(raw.binding_epoch);
  if (
    !bindingId ||
    !principalId ||
    !primaryWorkspaceId ||
    !ownerUserId ||
    !deviceId ||
    deviceGeneration === null ||
    bindingEpoch === null
  ) {
    return null;
  }
  const revokedAt = readNullableString(raw.revoked_at);
  if (revokedAt !== null) return null;

  const inboundPolicy = isInboundPolicy(raw.inbound_policy) ? raw.inbound_policy : "owner_only";
  const engineEnvId = readNullableString(raw.engine_env_id);
  const engineProjectId = readNullableString(raw.engine_project_id);
  const engineThreadId = readNullableString(raw.engine_thread_id);
  const wakeThreadMode = raw.wake_thread_mode === "new_thread" ? "new_thread" : "inbox";
  const inboxThreadId =
    raw.inbox_thread_id !== undefined
      ? readNullableString(raw.inbox_thread_id)
      : wakeThreadMode === "inbox"
        ? engineThreadId
        : null;

  return Object.freeze({
    bindingId,
    bindingEpoch,
    principalId,
    primaryWorkspaceId,
    ownerUserId,
    deviceId,
    deviceGeneration,
    inboundPolicy,
    ...(engineEnvId !== null ? { engineEnvId } : {}),
    ...(engineProjectId !== null ? { engineProjectId } : {}),
    ...(engineThreadId !== null ? { engineThreadId } : {}),
    ...(inboxThreadId !== null || raw.inbox_thread_id === null ? { inboxThreadId } : {}),
    ...(raw.wake_thread_mode !== undefined ? { wakeThreadMode } : {}),
    ...(raw.channel_wake_only === true ? { channelWakeOnly: true } : {}),
    lastSeenAt: readNullableString(raw.updated_at ?? raw.last_seen_at),
    revokedAt: null,
  });
}

export async function computeHostSasFingerprint(
  identityPubEd25519: string,
  cryptoProvider: SessionCryptoProvider = webCryptoSessionProvider,
): Promise<string | null> {
  const bytes = decodeBase64Url(identityPubEd25519);
  if (!bytes || bytes.byteLength !== 32) return null;
  try {
    const { sasFingerprint } = await computeKeyFingerprints(bytes, cryptoProvider);
    return sasFingerprint;
  } catch {
    return null;
  }
}

export interface OwnerHostDirectory {
  readonly devices: readonly HostDeviceDescriptor[];
  readonly bindings: readonly AgentThreadBindingDescriptor[];
  readonly hostFingerprints: Readonly<Record<string, string>>;
}

export const EMPTY_OWNER_HOST_DIRECTORY: OwnerHostDirectory = Object.freeze({
  devices: Object.freeze([]),
  bindings: Object.freeze([]),
  hostFingerprints: Object.freeze({}),
});

export type OwnerHostDirectoryFetchResult =
  | { readonly kind: "ok"; readonly directory: OwnerHostDirectory }
  | { readonly kind: "unauthenticated"; readonly status?: number; readonly message?: string }
  | { readonly kind: "unsupported"; readonly status?: number; readonly message?: string }
  | {
      readonly kind: "transient_error";
      readonly status?: number;
      readonly message: string;
      /**
       * Verified local facts (for example the pinned local host found over its owner socket) gathered
       * while the cloud directory was unreachable. Never authoritative: callers merge these onto
       * retained rows and must not drop remote rows because they are absent here.
       */
      readonly localFacts?: OwnerHostDirectory;
    }
  | { readonly kind: "stale_context" };

export type OwnerDirectoryRpcName = "my_host_devices" | "my_agent_thread_bindings";

export type OwnerDirectoryRpcReader = (
  rpcName: OwnerDirectoryRpcName,
  pinned: PinnedAccountContext,
  signal?: AbortSignal,
) => Promise<Record<string, unknown>>;

export interface FetchOwnerHostDirectoryParams {
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly pinned: PinnedAccountContext;
  readonly expectedWorkspaceId?: string | null;
  readonly getAccessToken: (pinned: PinnedAccountContext, signal?: AbortSignal) => Promise<string>;
  readonly readOwnerDirectoryRpc?: OwnerDirectoryRpcReader;
  readonly fetchFn?: typeof globalThis.fetch;
  readonly cryptoProvider?: SessionCryptoProvider;
  readonly signal?: AbortSignal;
}

type RpcCallResult =
  | { readonly kind: "ok"; readonly data: Record<string, unknown> }
  | { readonly kind: "unauthenticated"; readonly status: number; readonly message: string }
  | { readonly kind: "unsupported"; readonly status: number; readonly message: string }
  | { readonly kind: "transient_error"; readonly status?: number; readonly message: string };

async function callSwarmReadRpc(params: {
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly rpcName: "my_host_devices" | "my_agent_thread_bindings";
  readonly accessToken: string;
  readonly fetchFn: typeof globalThis.fetch;
  readonly signal?: AbortSignal;
}): Promise<RpcCallResult> {
  const endpoint = new URL(`/rest/v1/rpc/${params.rpcName}`, params.apiUrl);
  let response: Response;
  try {
    response = await params.fetchFn(endpoint, {
      method: "POST",
      headers: {
        apikey: params.anonKey,
        authorization: `Bearer ${params.accessToken}`,
        "content-type": "application/json",
        "content-profile": "swarm_read",
        "accept-profile": "swarm_read",
      },
      body: "{}",
      cache: "no-store",
      signal: params.signal,
    });
  } catch (err) {
    return {
      kind: "transient_error",
      message: err instanceof Error ? err.message : `Network error calling ${params.rpcName}.`,
    };
  }

  if (response.status === 401 || response.status === 403) {
    return {
      kind: "unauthenticated",
      status: response.status,
      message: `Directory RPC ${params.rpcName} rejected authentication (HTTP ${response.status}).`,
    };
  }
  if (response.status === 404) {
    return {
      kind: "unsupported",
      status: 404,
      message: `Directory RPC ${params.rpcName} is not deployed on this backend (HTTP 404).`,
    };
  }
  if (!response.ok) {
    return {
      kind: "transient_error",
      status: response.status,
      message: `Directory RPC ${params.rpcName} failed transiently with HTTP ${response.status}.`,
    };
  }

  try {
    const parsed = (await response.json()) as unknown;
    if (!isRecord(parsed)) {
      return {
        kind: "transient_error",
        status: response.status,
        message: `Directory RPC ${params.rpcName} returned a non-object JSON payload.`,
      };
    }
    return { kind: "ok", data: parsed };
  } catch (err) {
    return {
      kind: "transient_error",
      status: response.status,
      message: err instanceof Error ? err.message : `Malformed JSON response from ${params.rpcName}.`,
    };
  }
}

async function callSwarmReadViaReader(params: {
  readonly rpcName: OwnerDirectoryRpcName;
  readonly pinned: PinnedAccountContext;
  readonly expectedWorkspaceId?: string | null;
  readonly readOwnerDirectoryRpc: OwnerDirectoryRpcReader;
  readonly signal?: AbortSignal;
}): Promise<RpcCallResult | { readonly kind: "stale_context" }> {
  try {
    const parsed = await params.readOwnerDirectoryRpc(params.rpcName, params.pinned, params.signal);
    if (!params.pinned.isCurrent(params.expectedWorkspaceId)) {
      return { kind: "stale_context" };
    }
    if (!isRecord(parsed)) {
      return {
        kind: "transient_error",
        message: `Directory RPC ${params.rpcName} returned a non-object JSON payload.`,
      };
    }
    return { kind: "ok", data: parsed };
  } catch (err) {
    if (!params.pinned.isCurrent(params.expectedWorkspaceId)) {
      return { kind: "stale_context" };
    }
    const status = (err as { httpStatus?: number; status?: number } | null)?.httpStatus ??
      (err as { status?: number } | null)?.status;
    const code = (err as { code?: string } | null)?.code;
    const message = err instanceof Error ? err.message : `Directory RPC ${params.rpcName} failed.`;
    if (status === 409 || code === "stale_context") {
      return { kind: "stale_context" };
    }
    if (
      status === 401 ||
      status === 403 ||
      code === "unauthenticated" ||
      code === "auth_required" ||
      code === "auth_expired"
    ) {
      return { kind: "unauthenticated", status: status ?? 401, message };
    }
    if (status === 404) {
      return { kind: "unsupported", status: 404, message };
    }
    return {
      kind: "transient_error",
      ...(status !== undefined ? { status } : {}),
      message,
    };
  }
}

/**
 * Fetch the owner's enrolled host devices and agent thread bindings with structured error
 * classification (`ok`, `unauthenticated`, `unsupported`, `transient_error`, `stale_context`).
 */
export async function fetchOwnerHostDirectoryResult(
  params: FetchOwnerHostDirectoryParams,
): Promise<OwnerHostDirectoryFetchResult> {
  const {
    apiUrl,
    anonKey,
    pinned,
    expectedWorkspaceId,
    getAccessToken,
    readOwnerDirectoryRpc,
    fetchFn = (input, init) => globalThis.fetch(input, init),
    cryptoProvider = webCryptoSessionProvider,
    signal,
  } = params;

  if (!pinned.isCurrent(expectedWorkspaceId)) {
    return { kind: "stale_context" };
  }

  let devicesRes: RpcCallResult | { readonly kind: "stale_context" };
  let bindingsRes: RpcCallResult | { readonly kind: "stale_context" };

  if (readOwnerDirectoryRpc) {
    [devicesRes, bindingsRes] = await Promise.all([
      callSwarmReadViaReader({
        rpcName: "my_host_devices",
        pinned,
        expectedWorkspaceId,
        readOwnerDirectoryRpc,
        signal,
      }),
      callSwarmReadViaReader({
        rpcName: "my_agent_thread_bindings",
        pinned,
        expectedWorkspaceId,
        readOwnerDirectoryRpc,
        signal,
      }),
    ]);
  } else {
    let accessToken: string;
    try {
      accessToken = await getAccessToken(pinned, signal);
    } catch (err) {
      if (!pinned.isCurrent(expectedWorkspaceId)) {
        return { kind: "stale_context" };
      }
      const status = (err as { httpStatus?: number; status?: number } | null)?.httpStatus ??
        (err as { status?: number } | null)?.status;
      const code = (err as { code?: string } | null)?.code;
      const message = err instanceof Error ? err.message : "Failed to resolve access token.";
      if (status === 401 || status === 403 || code === "unauthenticated" || code === "auth_required") {
        return { kind: "unauthenticated", ...(status !== undefined ? { status } : {}), message };
      }
      return { kind: "transient_error", ...(status !== undefined ? { status } : {}), message };
    }

    if (!pinned.isCurrent(expectedWorkspaceId)) {
      return { kind: "stale_context" };
    }
    if (!accessToken || accessToken.trim().length === 0) {
      return { kind: "unauthenticated", status: 401, message: "Missing access token for host directory." };
    }

    [devicesRes, bindingsRes] = await Promise.all([
      callSwarmReadRpc({
        apiUrl,
        anonKey,
        rpcName: "my_host_devices",
        accessToken,
        fetchFn,
        signal,
      }),
      callSwarmReadRpc({
        apiUrl,
        anonKey,
        rpcName: "my_agent_thread_bindings",
        accessToken,
        fetchFn,
        signal,
      }),
    ]);
  }

  if (!pinned.isCurrent(expectedWorkspaceId)) {
    return { kind: "stale_context" };
  }

  if (devicesRes.kind === "stale_context" || bindingsRes.kind === "stale_context") {
    return { kind: "stale_context" };
  }

  if (devicesRes.kind === "unauthenticated") {
    return { kind: "unauthenticated", status: devicesRes.status, message: devicesRes.message };
  }
  if (bindingsRes.kind === "unauthenticated") {
    return { kind: "unauthenticated", status: bindingsRes.status, message: bindingsRes.message };
  }
  if (devicesRes.kind === "transient_error") {
    return {
      kind: "transient_error",
      ...(devicesRes.status !== undefined ? { status: devicesRes.status } : {}),
      message: devicesRes.message,
    };
  }
  if (bindingsRes.kind === "transient_error") {
    return {
      kind: "transient_error",
      ...(bindingsRes.status !== undefined ? { status: bindingsRes.status } : {}),
      message: bindingsRes.message,
    };
  }
  if (devicesRes.kind === "unsupported") {
    return {
      kind: "unsupported",
      status: devicesRes.status,
      message: devicesRes.message,
    };
  }
  if (bindingsRes.kind === "unsupported") {
    return {
      kind: "unsupported",
      status: bindingsRes.status,
      message: bindingsRes.message,
    };
  }

  const normalizedOwner = pinned.userId.toLowerCase();
  const deviceRows = Array.isArray(devicesRes.data.devices) ? devicesRes.data.devices : [];
  const bindingRows = Array.isArray(bindingsRes.data.bindings) ? bindingsRes.data.bindings : [];

  const devices: HostDeviceDescriptor[] = [];
  for (const row of deviceRows) {
    const parsed = parseHostDeviceRow(row);
    if (parsed && parsed.ownerUserId === normalizedOwner) {
      devices.push(parsed);
    }
  }

  const bindings: AgentThreadBindingDescriptor[] = [];
  for (const row of bindingRows) {
    const parsed = parseAgentThreadBindingRow(row);
    if (parsed && parsed.ownerUserId === normalizedOwner) {
      bindings.push(parsed);
    }
  }

  const fingerprintEntries = await Promise.all(
    devices.map(async (device) => {
      const sas = await computeHostSasFingerprint(device.identityPubEd25519, cryptoProvider);
      return [device.deviceId, sas] as const;
    }),
  );

  if (!pinned.isCurrent(expectedWorkspaceId)) {
    return { kind: "stale_context" };
  }

  const hostFingerprints: Record<string, string> = {};
  for (const [deviceId, sas] of fingerprintEntries) {
    if (sas) hostFingerprints[deviceId] = sas;
  }

  return {
    kind: "ok",
    directory: Object.freeze({
      devices: Object.freeze(devices),
      bindings: Object.freeze(bindings),
      hostFingerprints: Object.freeze(hostFingerprints),
    }),
  };
}

/**
 * Convenience wrapper returning `OwnerHostDirectory` directly (falls back to
 * `EMPTY_OWNER_HOST_DIRECTORY` on non-ok outcomes). Prefer `fetchOwnerHostDirectoryResult`
 * whenever callers need to distinguish transient outages from authoritative empty lists.
 */
export async function fetchOwnerHostDirectory(
  params: FetchOwnerHostDirectoryParams,
): Promise<OwnerHostDirectory> {
  const result = await fetchOwnerHostDirectoryResult(params);
  return result.kind === "ok" ? result.directory : EMPTY_OWNER_HOST_DIRECTORY;
}
