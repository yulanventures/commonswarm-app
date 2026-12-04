/**
 * Client-side OwnerControlKey enrollment, revocation, cloud key listing, and two-way SAS
 * Host identity pinning shared across Web, Electron Desktop, and Expo React Native.
 *
 * Security invariants:
 * - Zero Node-only imports (`node:*`, `Buffer`) or DOM APIs.
 * - Every read, network write, and `ControlKeyStore` mutation is fenced by
 *   `PinnedAccountContext.isCurrent(...)` before and after every async boundary.
 * - Fingerprints and Short Authentication Strings (SAS) are ALWAYS derived locally from raw
 *   public key bytes (65-byte uncompressed SEC1 P-256 or 32-byte raw Ed25519). Any cloud row
 *   whose reported `fingerprint_sha256` disagrees with the byte-derived digest is rejected.
 * - `pinHostDeviceIdentity` cryptographically verifies the host's Ed25519 attestation over
 *   its X25519 secret-box public key BEFORE persisting the local pin, and ALWAYS requires an
 *   owner-supplied `expectedSasFingerprint` obtained out-of-band from the host (`cswarm host status`).
 * - `formatHostPairCommand` validates strict UUID + 8x4-hex SAS syntax so untrusted data can
 *   never inject shell metacharacters into the copyable `cswarm host pair` command.
 */
import type { PinnedAccountContext } from "../../runtime/src/account-manager.ts";
import {
  computeKeyFingerprints,
  decodeBase64Url,
  verifyHostX25519Attestation,
  webCryptoSessionProvider,
  type ControlKeyScope,
  type ControlKeyStore,
  type GeneratedOwnerControlKey,
  type SessionCryptoProvider,
  type StoredControlKeyRecord,
} from "./crypto.ts";
import {
  SessionClientError,
  type HostDeviceDescriptor,
  type OwnerControlKeyClientKind,
  type OwnerControlKeyMetadata,
  type PinnedHostIdentity,
} from "./types.ts";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SAS_RE = /^[0-9a-f]{4}(?::[0-9a-f]{4}){7}$/;
const UNSAFE_LABEL_CHARS_RE =
  /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu;
const CONTROL_KEY_CLIENT_KIND_SET: ReadonlySet<string> = new Set<OwnerControlKeyClientKind>([
  "web",
  "desktop",
  "mobile",
  "cli",
]);
const SHELL_CLIENT_PROTOCOL_VERSION = "0.1.0";
const MAX_CONTROL_KEY_LABEL_LENGTH = 120;

export interface CloudOwnerControlKeyDescriptor {
  readonly keyId: string;
  readonly userId: string;
  readonly label: string;
  readonly clientKind: OwnerControlKeyClientKind;
  readonly publicKeyP256: string;
  readonly fingerprintSha256: string;
  readonly sasFingerprint: string;
  readonly createdAt: string;
  readonly revokedAt: string | null;
}

export type OwnerControlKeysFetchResult =
  | { readonly kind: "ok"; readonly keys: readonly CloudOwnerControlKeyDescriptor[] }
  | { readonly kind: "unauthenticated"; readonly status?: number; readonly message?: string }
  | { readonly kind: "unsupported"; readonly status?: number; readonly message?: string }
  | { readonly kind: "transient_error"; readonly status?: number; readonly message: string }
  | { readonly kind: "stale_context" };

export interface FetchOwnerControlKeysParams {
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly pinned: PinnedAccountContext;
  readonly expectedWorkspaceId?: string | null;
  readonly getAccessToken: (pinned: PinnedAccountContext, signal?: AbortSignal) => Promise<string>;
  readonly fetchFn?: typeof globalThis.fetch;
  readonly cryptoProvider?: SessionCryptoProvider;
  readonly signal?: AbortSignal;
}

export interface RegisterClientControlKeyParams {
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly pinned: PinnedAccountContext;
  readonly expectedWorkspaceId?: string | null;
  readonly getAccessToken: (pinned: PinnedAccountContext, signal?: AbortSignal) => Promise<string>;
  readonly controlKeyStore: ControlKeyStore;
  readonly clientKind: OwnerControlKeyClientKind;
  readonly label: string;
  /** When true, generates and registers a brand-new key instead of reusing the current local key. */
  readonly rotate?: boolean;
  /** When rotating, also revoke the superseded local key in the cloud after the new key succeeds. */
  readonly revokePrevious?: boolean;
  /**
   * Optional platform-specific generator+persister (e.g. `enrollMobileOwnerControlKey` on iOS/Android
   * to keep non-extractable private keys inside OS Keychain / Secure Enclave).
   */
  readonly generateAndPersistKey?: (
    scope: ControlKeyScope,
    options: { readonly label: string; readonly clientKind: OwnerControlKeyClientKind; readonly now: () => number },
  ) => Promise<GeneratedOwnerControlKey>;
  readonly fetchFn?: typeof globalThis.fetch;
  readonly cryptoProvider?: SessionCryptoProvider;
  readonly nowMs?: () => number;
  readonly signal?: AbortSignal;
}

export interface RegisterClientControlKeyResult {
  readonly status: "created" | "existing";
  readonly metadata: OwnerControlKeyMetadata;
  readonly cloudKey: CloudOwnerControlKeyDescriptor;
  readonly pairCommand: string;
  readonly previousRevokedKeyId: string | null;
}

export interface RevokeClientControlKeyParams {
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly pinned: PinnedAccountContext;
  readonly expectedWorkspaceId?: string | null;
  readonly getAccessToken: (pinned: PinnedAccountContext, signal?: AbortSignal) => Promise<string>;
  readonly controlKeyStore: ControlKeyStore;
  readonly keyId: string;
  readonly fetchFn?: typeof globalThis.fetch;
  readonly cryptoProvider?: SessionCryptoProvider;
  readonly signal?: AbortSignal;
}

export interface RevokeClientControlKeyResult {
  readonly keyId: string;
  readonly revokedAt: string | null;
  readonly alreadyRevoked: boolean;
  readonly controlKeyEpoch: number;
  readonly clearedLocalKey: boolean;
}

export interface PinHostDeviceIdentityParams {
  readonly apiUrl: string;
  readonly pinned: PinnedAccountContext;
  readonly expectedWorkspaceId?: string | null;
  readonly device: HostDeviceDescriptor;
  readonly controlKeyStore: ControlKeyStore;
  /** Required SAS fingerprint read out-of-band from `cswarm host status` for strict two-way verification. */
  readonly expectedSasFingerprint: string;
  readonly cryptoProvider?: SessionCryptoProvider;
  readonly nowMs?: () => number;
}

export interface UnpinHostDeviceIdentityParams {
  readonly apiUrl: string;
  readonly pinned: PinnedAccountContext;
  readonly expectedWorkspaceId?: string | null;
  readonly deviceId: string;
  readonly controlKeyStore: ControlKeyStore;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function resolveControlKeyScope(apiUrl: string, userId: string): ControlKeyScope {
  let origin = apiUrl;
  try {
    origin = new URL(apiUrl).origin;
  } catch {
    // Keep raw fallback for non-URL test strings.
  }
  return Object.freeze({
    origin,
    userId,
  });
}

function constantTimeAsciiEqual(left: string, right: string): boolean {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) {
    diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
  }
  return diff === 0;
}

export function normalizeSasFingerprint(raw: string): string | null {
  if (typeof raw !== "string") return null;
  const normalized = raw.trim().toLowerCase().replaceAll("-", ":").replace(/\s+/g, "");
  return SAS_RE.test(normalized) ? normalized : null;
}

export function sasFingerprintsEqual(left: string, right: string): boolean {
  const a = normalizeSasFingerprint(left);
  const b = normalizeSasFingerprint(right);
  if (a === null || b === null) return false;
  return constantTimeAsciiEqual(a, b);
}

export function sanitizeControlKeyLabel(raw: string, fallback = "Client device"): string {
  const cleaned = (typeof raw === "string" ? raw : "")
    .replace(UNSAFE_LABEL_CHARS_RE, " ")
    .replace(/\s+/g, " ")
    .trim();
  const resolved = cleaned.length > 0 ? cleaned : fallback;
  return resolved.slice(0, MAX_CONTROL_KEY_LABEL_LENGTH);
}

/**
 * Format the exact `cswarm host pair` CLI command with strict UUID and 8x4-hex SAS validation
 * so untrusted fields can never inject shell syntax.
 */
export function formatHostPairCommand(keyId: string, sasFingerprint: string): string {
  const cleanId = typeof keyId === "string" ? keyId.trim().toLowerCase() : "";
  const cleanSas = normalizeSasFingerprint(sasFingerprint);
  if (!UUID_RE.test(cleanId) || cleanSas === null) {
    throw new SessionClientError(
      "invalid_request",
      "Cannot format pair command: invalid key_id UUID or SAS fingerprint.",
      400,
    );
  }
  return `cswarm host pair --key-id ${cleanId} --confirm-sas ${cleanSas}`;
}

const HARDENED_HOST_CLI = "/opt/commonswarm/node/bin/node /opt/commonswarm/runtime/dist/cli.js";
const HARDENED_OWNER_SOCKET_ARG = "--owner-socket /opt/commonswarm/ipc-broker/owner.sock";

export function formatHardenedHostPairCommand(keyId: string, sasFingerprint: string): string {
  const standard = formatHostPairCommand(keyId, sasFingerprint);
  return `${HARDENED_HOST_CLI} ${standard.slice("cswarm ".length)} ${HARDENED_OWNER_SOCKET_ARG}`;
}

export const HARDENED_HOST_STATUS_COMMAND = `${HARDENED_HOST_CLI} host status ${HARDENED_OWNER_SOCKET_ARG}`;


export async function parseOwnerControlKeyRow(
  raw: unknown,
  cryptoProvider: SessionCryptoProvider = webCryptoSessionProvider,
): Promise<CloudOwnerControlKeyDescriptor | null> {
  if (!isRecord(raw)) return null;
  const keyId = typeof raw.key_id === "string" && UUID_RE.test(raw.key_id) ? raw.key_id.toLowerCase() : null;
  const userId = typeof raw.user_id === "string" && UUID_RE.test(raw.user_id) ? raw.user_id.toLowerCase() : null;
  const label = typeof raw.label === "string" && raw.label.trim().length > 0 ? raw.label.trim() : null;
  const clientKind =
    typeof raw.client_kind === "string" && CONTROL_KEY_CLIENT_KIND_SET.has(raw.client_kind)
      ? (raw.client_kind as OwnerControlKeyClientKind)
      : null;
  const publicKeyP256 =
    typeof raw.public_key_p256 === "string" && raw.public_key_p256.trim().length > 0
      ? raw.public_key_p256.trim()
      : null;
  const reportedFingerprint =
    typeof raw.fingerprint_sha256 === "string" ? raw.fingerprint_sha256.trim().toLowerCase() : "";
  const createdAt =
    typeof raw.created_at === "string" && raw.created_at.trim().length > 0 ? raw.created_at.trim() : null;
  const revokedAt =
    typeof raw.revoked_at === "string" && raw.revoked_at.trim().length > 0 ? raw.revoked_at.trim() : null;

  if (
    !keyId ||
    !userId ||
    !label ||
    !clientKind ||
    !publicKeyP256 ||
    !SHA256_HEX_RE.test(reportedFingerprint) ||
    !createdAt
  ) {
    return null;
  }

  const pubBytes = decodeBase64Url(publicKeyP256);
  if (!pubBytes || pubBytes.byteLength !== 65 || pubBytes[0] !== 0x04) {
    return null;
  }

  // Always derive SHA-256 + SAS strictly from raw P-256 public key bytes; reject cloud tampering.
  let derived: { readonly fingerprintSha256: string; readonly sasFingerprint: string };
  try {
    derived = await computeKeyFingerprints(pubBytes, cryptoProvider);
  } catch {
    return null;
  }
  if (!constantTimeAsciiEqual(derived.fingerprintSha256, reportedFingerprint)) {
    return null;
  }

  return Object.freeze({
    keyId,
    userId,
    label,
    clientKind,
    publicKeyP256,
    fingerprintSha256: derived.fingerprintSha256,
    sasFingerprint: derived.sasFingerprint,
    createdAt,
    revokedAt,
  });
}

function assertPinnedCurrent(pinned: PinnedAccountContext, expectedWorkspaceId?: string | null): void {
  if (!pinned.isCurrent(expectedWorkspaceId)) {
    throw new SessionClientError(
      "stale_context",
      "Account or workspace context changed during pairing operation.",
      409,
    );
  }
}

async function resolveAccessTokenOrThrow(params: {
  readonly pinned: PinnedAccountContext;
  readonly expectedWorkspaceId?: string | null;
  readonly getAccessToken: (pinned: PinnedAccountContext, signal?: AbortSignal) => Promise<string>;
  readonly signal?: AbortSignal;
}): Promise<string> {
  assertPinnedCurrent(params.pinned, params.expectedWorkspaceId);
  let token: string;
  try {
    token = await params.getAccessToken(params.pinned, params.signal);
  } catch (err) {
    assertPinnedCurrent(params.pinned, params.expectedWorkspaceId);
    const status =
      (err as { httpStatus?: number; status?: number } | null)?.httpStatus ??
      (err as { status?: number } | null)?.status;
    const code = (err as { code?: string } | null)?.code;
    const message = err instanceof Error ? err.message : "Failed to resolve access token.";
    if (status === 401 || status === 403 || code === "unauthenticated" || code === "auth_required") {
      throw new SessionClientError("unauthenticated", message, status ?? 401);
    }
    throw new SessionClientError("network_error", message, status);
  }
  assertPinnedCurrent(params.pinned, params.expectedWorkspaceId);
  if (!token || token.trim().length === 0) {
    throw new SessionClientError("unauthenticated", "Missing access token.", 401);
  }
  return token;
}

async function postHostControlPlaneCommand(params: {
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly accessToken: string;
  readonly command: Record<string, unknown>;
  readonly commandId: string;
  readonly fetchFn: typeof globalThis.fetch;
  readonly signal?: AbortSignal;
}): Promise<Record<string, unknown>> {
  const endpoint = new URL("/functions/v1/command", params.apiUrl);
  let response: Response;
  try {
    response = await params.fetchFn(endpoint, {
      method: "POST",
      headers: {
        apikey: params.anonKey,
        authorization: `Bearer ${params.accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        command_id: params.commandId,
        client_version: SHELL_CLIENT_PROTOCOL_VERSION,
        command: params.command,
      }),
      cache: "no-store",
      signal: params.signal,
    });
  } catch (err) {
    throw new SessionClientError(
      "network_error",
      err instanceof Error ? err.message : "Network error sending control-plane command.",
    );
  }

  let body: unknown;
  try {
    body = await response.json();
  } catch {
    body = {};
  }
  const rec = isRecord(body) ? body : {};
  const serverCode = typeof rec.error === "string" && rec.error.trim().length > 0 ? rec.error.trim() : undefined;

  if (!response.ok || rec.status !== "accepted" || rec.ok !== true) {
    if (response.status === 401) {
      throw new SessionClientError(
        "unauthenticated",
        `Authentication expired (${serverCode ?? "HTTP 401"}).`,
        401,
        serverCode,
      );
    }
    if (response.status === 403) {
      throw new SessionClientError(
        "forbidden",
        `Command refused (${serverCode ?? "HTTP 403"}).`,
        403,
        serverCode,
      );
    }
    if (response.status === 404) {
      throw new SessionClientError(
        "not_found",
        `Resource not found (${serverCode ?? "HTTP 404"}).`,
        404,
        serverCode,
      );
    }
    if (response.status >= 400 && response.status < 500) {
      throw new SessionClientError(
        "command_rejected",
        `Control key command rejected (${serverCode ?? `HTTP ${response.status}`}).`,
        response.status,
        serverCode,
      );
    }
    throw new SessionClientError(
      "unavailable",
      `Server error (${serverCode ?? `HTTP ${response.status}`}).`,
      response.status,
      serverCode,
    );
  }

  return rec;
}

/**
 * Fetch the owner's cloud-registered ECDSA P-256 control keys (`swarm_read.my_owner_control_keys`),
 * verifying every key's SHA-256 & SAS strictly from raw public key bytes.
 */
export async function fetchOwnerControlKeysResult(
  params: FetchOwnerControlKeysParams,
): Promise<OwnerControlKeysFetchResult> {
  const {
    apiUrl,
    anonKey,
    pinned,
    expectedWorkspaceId,
    getAccessToken,
    fetchFn = (input, init) => globalThis.fetch(input, init),
    cryptoProvider = webCryptoSessionProvider,
    signal,
  } = params;

  if (!pinned.isCurrent(expectedWorkspaceId)) {
    return { kind: "stale_context" };
  }

  let accessToken: string;
  try {
    accessToken = await resolveAccessTokenOrThrow({ pinned, expectedWorkspaceId, getAccessToken, signal });
  } catch (err) {
    if (err instanceof SessionClientError) {
      if (err.code === "stale_context") return { kind: "stale_context" };
      if (err.code === "unauthenticated") {
        return { kind: "unauthenticated", ...(err.httpStatus !== undefined ? { status: err.httpStatus } : {}), message: err.message };
      }
      return { kind: "transient_error", ...(err.httpStatus !== undefined ? { status: err.httpStatus } : {}), message: err.message };
    }
    return { kind: "transient_error", message: err instanceof Error ? err.message : "Could not resolve access token." };
  }

  const endpoint = new URL("/rest/v1/rpc/my_owner_control_keys", apiUrl);
  let response: Response;
  try {
    response = await fetchFn(endpoint, {
      method: "POST",
      headers: {
        apikey: anonKey,
        authorization: `Bearer ${accessToken}`,
        "content-type": "application/json",
        "content-profile": "swarm_read",
        "accept-profile": "swarm_read",
      },
      body: "{}",
      cache: "no-store",
      signal,
    });
  } catch (err) {
    if (!pinned.isCurrent(expectedWorkspaceId)) return { kind: "stale_context" };
    return {
      kind: "transient_error",
      message: err instanceof Error ? err.message : "Network error calling my_owner_control_keys.",
    };
  }

  if (!pinned.isCurrent(expectedWorkspaceId)) {
    return { kind: "stale_context" };
  }
  if (response.status === 401 || response.status === 403) {
    return {
      kind: "unauthenticated",
      status: response.status,
      message: `Control key directory rejected authentication (HTTP ${response.status}).`,
    };
  }
  if (response.status === 404) {
    return {
      kind: "unsupported",
      status: 404,
      message: "Control key directory RPC is not deployed on this backend (HTTP 404).",
    };
  }
  if (!response.ok) {
    return {
      kind: "transient_error",
      status: response.status,
      message: `Control key directory failed transiently with HTTP ${response.status}.`,
    };
  }

  let payload: unknown;
  try {
    payload = await response.json();
  } catch (err) {
    return {
      kind: "transient_error",
      status: response.status,
      message: err instanceof Error ? err.message : "Malformed JSON from my_owner_control_keys.",
    };
  }
  if (!isRecord(payload)) {
    return {
      kind: "transient_error",
      status: response.status,
      message: "Control key directory returned a non-object JSON payload.",
    };
  }

  const normalizedOwner = pinned.userId.toLowerCase();
  const rawKeys = Array.isArray(payload.keys) ? payload.keys : [];
  const parsedKeys = await Promise.all(rawKeys.map((row) => parseOwnerControlKeyRow(row, cryptoProvider)));

  if (!pinned.isCurrent(expectedWorkspaceId)) {
    return { kind: "stale_context" };
  }

  const keys: CloudOwnerControlKeyDescriptor[] = [];
  for (const parsed of parsedKeys) {
    if (parsed && parsed.userId === normalizedOwner) {
      keys.push(parsed);
    }
  }
  return { kind: "ok", keys: Object.freeze(keys) };
}

/**
 * Ensure this client device has a non-extractable ECDSA P-256 `OwnerControlKey` stored locally
 * and registered in cloud `swarm.owner_control_keys`.
 *
 * - Reuses an active local key idempotently unless `rotate: true` is passed.
 * - Automatically recovers if the existing local key was revoked in the cloud (`409 control_key_revoked`).
 * - Verifies the server's returned key bytes & SHA-256 fingerprint before completing.
 * - Rolls back a newly generated local key if cloud registration fails with a non-retryable 4xx error.
 */
export async function registerClientControlKey(
  params: RegisterClientControlKeyParams,
): Promise<RegisterClientControlKeyResult> {
  const {
    apiUrl,
    anonKey,
    pinned,
    expectedWorkspaceId,
    getAccessToken,
    controlKeyStore,
    clientKind,
    rotate = false,
    revokePrevious = false,
    generateAndPersistKey,
    fetchFn = (input, init) => globalThis.fetch(input, init),
    cryptoProvider = webCryptoSessionProvider,
    nowMs = () => Date.now(),
    signal,
  } = params;

  assertPinnedCurrent(pinned, expectedWorkspaceId);
  const label = sanitizeControlKeyLabel(params.label, clientKind === "desktop" ? "Desktop" : clientKind === "mobile" ? "Mobile" : "Web browser");
  const scope = resolveControlKeyScope(apiUrl, pinned.userId);
  const accessToken = await resolveAccessTokenOrThrow({
    pinned,
    expectedWorkspaceId,
    getAccessToken,
    signal,
  });

  const existingLocal = await controlKeyStore.getControlKey(scope);
  assertPinnedCurrent(pinned, expectedWorkspaceId);
  const previousLocalKeyId = existingLocal?.metadata.keyId.toLowerCase() ?? null;

  const registerRecordInCloud = async (
    record: StoredControlKeyRecord,
    effectiveClientKind: OwnerControlKeyClientKind,
    effectiveLabel: string,
  ): Promise<CloudOwnerControlKeyDescriptor> => {
    const body = await postHostControlPlaneCommand({
      apiUrl,
      anonKey,
      accessToken,
      commandId: cryptoProvider.randomUuid(),
      command: {
        kind: "register_owner_control_key",
        key_id: record.metadata.keyId.toLowerCase(),
        client_kind: effectiveClientKind,
        label: effectiveLabel,
        public_key_p256: record.metadata.publicKeyP256,
        fingerprint_sha256: record.metadata.fingerprintSha256,
      },
      fetchFn,
      signal,
    });
    assertPinnedCurrent(pinned, expectedWorkspaceId);
    const parsed = await parseOwnerControlKeyRow(body.key, cryptoProvider);
    assertPinnedCurrent(pinned, expectedWorkspaceId);
    if (
      !parsed ||
      parsed.keyId !== record.metadata.keyId.toLowerCase() ||
      parsed.userId !== pinned.userId.toLowerCase() ||
      parsed.publicKeyP256 !== record.metadata.publicKeyP256 ||
      parsed.fingerprintSha256 !== record.metadata.fingerprintSha256 ||
      parsed.revokedAt !== null
    ) {
      throw new SessionClientError(
        "invalid_crypto_key",
        "Cloud registration response did not match local P-256 control key bytes.",
        502,
      );
    }
    return parsed;
  };

  // Reuse an existing local key idempotently unless caller explicitly requested rotation.
  if (existingLocal && !rotate) {
    try {
      const effectiveKind = existingLocal.metadata.clientKind ?? clientKind;
      const effectiveLabel = sanitizeControlKeyLabel(existingLocal.metadata.label ?? label, label);
      const cloudKey = await registerRecordInCloud(existingLocal, effectiveKind, effectiveLabel);
      return Object.freeze({
        status: "existing",
        metadata: existingLocal.metadata,
        cloudKey,
        pairCommand: formatHostPairCommand(cloudKey.keyId, cloudKey.sasFingerprint),
        previousRevokedKeyId: null,
      });
    } catch (err) {
      const isRevokedOrConflicted =
        err instanceof SessionClientError &&
        err.code === "command_rejected" &&
        (err.serverCode === "control_key_revoked" || err.serverCode === "control_key_conflict");
      if (!isRevokedOrConflicted) {
        throw err;
      }
      // Dead/revoked local key: wipe it cleanly and fall through to create a fresh key.
      assertPinnedCurrent(pinned, expectedWorkspaceId);
      await controlKeyStore.deleteControlKey(scope);
    }
  }

  assertPinnedCurrent(pinned, expectedWorkspaceId);

  let generated: GeneratedOwnerControlKey;
  let alreadyPersistedLocally = false;
  if (generateAndPersistKey) {
    generated = await generateAndPersistKey(scope, {
      label,
      clientKind,
      now: nowMs,
    });
    alreadyPersistedLocally = true;
  } else {
    generated = await cryptoProvider.generateOwnerControlKeyP256(undefined, {
      label,
      clientKind,
      now: nowMs,
    });
  }

  const candidateRecord: StoredControlKeyRecord = {
    metadata: generated.metadata,
    privateKey: generated.privateKey,
    publicKey: generated.publicKey,
  };

  let cloudKey: CloudOwnerControlKeyDescriptor;
  try {
    assertPinnedCurrent(pinned, expectedWorkspaceId);
    cloudKey = await registerRecordInCloud(candidateRecord, clientKind, label);
  } catch (err) {
    if (alreadyPersistedLocally) {
      // Only wipe newly created local key on non-retryable 4xx/stale errors; keep on transient 5xx/network
      // unless a previous active key existed before rotation.
      const shouldRollback =
        existingLocal === null
          ? !(err instanceof SessionClientError && (err.code === "network_error" || err.code === "unavailable"))
          : true;
      if (shouldRollback) {
        await controlKeyStore.deleteControlKey(scope).catch(() => {});
      }
    }
    throw err;
  }

  if (!alreadyPersistedLocally) {
    assertPinnedCurrent(pinned, expectedWorkspaceId);
    await controlKeyStore.putControlKey(scope, candidateRecord);
  }

  let previousRevokedKeyId: string | null = null;
  if (
    rotate &&
    revokePrevious &&
    previousLocalKeyId &&
    previousLocalKeyId !== generated.metadata.keyId.toLowerCase() &&
    pinned.isCurrent(expectedWorkspaceId)
  ) {
    try {
      await postHostControlPlaneCommand({
        apiUrl,
        anonKey,
        accessToken,
        commandId: cryptoProvider.randomUuid(),
        command: {
          kind: "revoke_owner_control_key",
          key_id: previousLocalKeyId,
        },
        fetchFn,
        signal,
      });
      previousRevokedKeyId = previousLocalKeyId;
    } catch {
      // New key is already enrolled and active; caller can revoke the old key explicitly from the key list.
    }
  }

  return Object.freeze({
    status: "created",
    metadata: generated.metadata,
    cloudKey,
    pairCommand: formatHostPairCommand(cloudKey.keyId, cloudKey.sasFingerprint),
    previousRevokedKeyId,
  });
}

/**
 * Irreversibly revoke an owner control key in the cloud (bumping `control_key_epoch` across all
 * active host devices) and clear the local key slot if it matches the revoked `keyId`.
 */
export async function revokeClientControlKey(
  params: RevokeClientControlKeyParams,
): Promise<RevokeClientControlKeyResult> {
  const {
    apiUrl,
    anonKey,
    pinned,
    expectedWorkspaceId,
    getAccessToken,
    controlKeyStore,
    fetchFn = (input, init) => globalThis.fetch(input, init),
    cryptoProvider = webCryptoSessionProvider,
    signal,
  } = params;

  assertPinnedCurrent(pinned, expectedWorkspaceId);
  const cleanKeyId = typeof params.keyId === "string" ? params.keyId.trim().toLowerCase() : "";
  if (!UUID_RE.test(cleanKeyId)) {
    throw new SessionClientError("invalid_request", "Control key_id must be a valid UUID.", 400);
  }

  const accessToken = await resolveAccessTokenOrThrow({
    pinned,
    expectedWorkspaceId,
    getAccessToken,
    signal,
  });

  const body = await postHostControlPlaneCommand({
    apiUrl,
    anonKey,
    accessToken,
    commandId: cryptoProvider.randomUuid(),
    command: {
      kind: "revoke_owner_control_key",
      key_id: cleanKeyId,
    },
    fetchFn,
    signal,
  });

  assertPinnedCurrent(pinned, expectedWorkspaceId);

  const scope = resolveControlKeyScope(apiUrl, pinned.userId);
  let clearedLocalKey = false;
  const local = await controlKeyStore.getControlKey(scope);
  if (local && local.metadata.keyId.toLowerCase() === cleanKeyId && pinned.isCurrent(expectedWorkspaceId)) {
    await controlKeyStore.deleteControlKey(scope);
    clearedLocalKey = true;
  }

  const rawEpoch = body.control_key_epoch;
  const controlKeyEpoch =
    typeof rawEpoch === "number" && Number.isSafeInteger(rawEpoch) ? rawEpoch : 0;

  return Object.freeze({
    keyId: cleanKeyId,
    revokedAt: typeof body.revoked_at === "string" ? body.revoked_at : null,
    alreadyRevoked: body.already_revoked === true,
    controlKeyEpoch,
    clearedLocalKey,
  });
}

/**
 * Cryptographically verify and locally pin a host device's Ed25519 identity for the signed-in owner.
 *
 * Security invariants:
 * - Refuses revoked hosts or hosts belonging to another user.
 * - Verifies the host's Ed25519 attestation over its X25519 secret-box public key BEFORE pinning.
 * - Derives SHA-256 and SAS strictly from the 32-byte raw Ed25519 public key.
 * - Requires an explicit owner-entered `expectedSasFingerprint` obtained directly from the host
 *   (`cswarm host status`); rejects missing, blank, malformed, or mismatched values before writing.
 */
export async function pinHostDeviceIdentity(
  params: PinHostDeviceIdentityParams,
): Promise<PinnedHostIdentity> {
  const {
    apiUrl,
    pinned,
    expectedWorkspaceId,
    device,
    controlKeyStore,
    expectedSasFingerprint,
    cryptoProvider = webCryptoSessionProvider,
    nowMs = () => Date.now(),
  } = params;

  assertPinnedCurrent(pinned, expectedWorkspaceId);

  if (device.revokedAt !== null && device.revokedAt !== undefined) {
    throw new SessionClientError("forbidden", "Cannot pin a revoked host device.", 403);
  }
  if (device.ownerUserId.toLowerCase() !== pinned.userId.toLowerCase()) {
    throw new SessionClientError("forbidden", "Cannot pin a host device owned by another user.", 403);
  }

  const normalizedExpectedSas =
    typeof expectedSasFingerprint === "string" ? normalizeSasFingerprint(expectedSasFingerprint) : null;
  if (normalizedExpectedSas === null) {
    throw new SessionClientError(
      "sas_mismatch",
      "Host SAS confirmation is required: enter the 8-group SAS fingerprint from cswarm host status.",
      403,
    );
  }

  const ed25519Bytes = decodeBase64Url(device.identityPubEd25519);
  if (!ed25519Bytes || ed25519Bytes.byteLength !== 32) {
    throw new SessionClientError(
      "invalid_crypto_key",
      "Host device Ed25519 identity public key must be 32 raw bytes.",
      400,
    );
  }

  const attested = await verifyHostX25519Attestation(
    {
      pinnedDeviceIdentityPubEd25519: device.identityPubEd25519,
      deviceId: device.deviceId.toLowerCase(),
      deviceGeneration: device.deviceGeneration,
      secretBoxPubX25519: device.secretBoxPubX25519,
      secretBoxPubSig: device.secretBoxPubSig,
    },
    cryptoProvider,
  );
  assertPinnedCurrent(pinned, expectedWorkspaceId);
  if (!attested) {
    throw new SessionClientError(
      "x25519_attestation_failed",
      "Host X25519 secret-box public key failed Ed25519 attestation; refusing to pin untrusted host.",
      403,
    );
  }

  const { fingerprintSha256, sasFingerprint } = await computeKeyFingerprints(ed25519Bytes, cryptoProvider);
  assertPinnedCurrent(pinned, expectedWorkspaceId);

  if (!sasFingerprintsEqual(normalizedExpectedSas, sasFingerprint)) {
    throw new SessionClientError(
      "sas_mismatch",
      "Host SAS verification failed: provided fingerprint does not match the host's Ed25519 key.",
      403,
    );
  }

  const identity = Object.freeze({
    deviceId: device.deviceId.toLowerCase(),
    deviceGeneration: device.deviceGeneration,
    identityPubEd25519: device.identityPubEd25519,
    identityFingerprintSha256: fingerprintSha256,
    identitySasFingerprint: sasFingerprint,
    pinnedAt: new Date(nowMs()).toISOString(),
    secretBoxPubX25519: device.secretBoxPubX25519,
    secretBoxPubSig: device.secretBoxPubSig,
  });

  const scope = resolveControlKeyScope(apiUrl, pinned.userId);
  await controlKeyStore.putPinnedHost(scope, identity);
  return identity;
}

/**
 * Remove a locally pinned host identity from `ControlKeyStore`.
 */
export async function unpinHostDeviceIdentity(params: UnpinHostDeviceIdentityParams): Promise<void> {
  const { apiUrl, pinned, expectedWorkspaceId, deviceId, controlKeyStore } = params;
  assertPinnedCurrent(pinned, expectedWorkspaceId);
  const cleanId = typeof deviceId === "string" ? deviceId.trim().toLowerCase() : "";
  if (!UUID_RE.test(cleanId)) {
    throw new SessionClientError("invalid_request", "Host deviceId must be a valid UUID.", 400);
  }
  const scope = resolveControlKeyScope(apiUrl, pinned.userId);
  await controlKeyStore.deletePinnedHost(scope, cleanId);
}
