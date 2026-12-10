/**
 * Cryptographic primitives for Host Broker & Client control/secret boundaries:
 * - Host device Ed25519 identity + Ed25519-attested X25519 key (`commonswarm-device-x25519-v1`)
 * - OwnerControlKey (`ECDSA P-256` IEEE P1363 64-byte canonical; optional locally-pinned `Ed25519`)
 *   signing the exact 12-line newline-delimited canonical preimage (`commonswarm-owner-cmd-v1`)
 * - Stateless `ES256` Relay Ticket verification against `RELAY_TICKET_VERIFY_JWKS`
 * - Ephemeral-static E2EE Sealed-Box `request_secret` (`X25519 + HKDF-SHA256 + AES-256-GCM`)
 *   with strict AAD binding and client-side Ed25519 attestation verification before sealing.
 */
import {
  type KeyObject,
  type webcrypto,
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  randomUUID,
  sign,
  timingSafeEqual,
  verify,
} from "node:crypto";
import { type OwnerCommandKind, isOwnerCommandKind } from "../engine-adapter/types.js";
import {
  PQ_ED25519_PUBLIC_KEY_BYTES,
  PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
  PQ_ML_DSA_65_SECRET_KEY_BYTES,
  PQ_P256_PUBLIC_KEY_BYTES,
  PQ_PROTOCOL_VERSION_V2,
  mlDsa65GenerateKeyPair,
  pqComputeAuthorityRootFingerprint,
  pqComputeHybridKeyFingerprint,
  pqDecodeBase64Url,
  pqEncodeBase64Url,
  pqZeroBytes,
  signDeviceAttestationV2,
  signRelayTicketAuthorityV2,
  verifyRelayTicketAuthorityV2,
  xwingGenerateKeyPair,
  type DeviceAttestationV2Carrier,
  type PqAuthorityAttestationV2Carrier,
  type PqAuthorityRootPin,
  type PqAuthorityRootPinSet,
  type PqSigSuiteV2,
} from "./pq-crypto.js";

export type JsonWebKey = webcrypto.JsonWebKey;

export const DEVICE_X25519_ATTESTATION_DOMAIN = "commonswarm-device-x25519-v1";
export const OWNER_COMMAND_PREIMAGE_DOMAIN = "commonswarm-owner-cmd-v1";
export const DELEGATED_LEAD_COMMAND_PREIMAGE_DOMAIN = "commonswarm-delegated-lead-cmd-v1";
export const SECRET_BOX_DOMAIN = "commonswarm-secret-box-v1";
export const HOST_TICKET_REQ_DOMAIN = "commonswarm-relay-host-auth-v1";
export const HOST_GRANT_STATUS_REQ_DOMAIN = "commonswarm-relay-host-grant-status-v1";
export const RELAY_TICKET_ISSUER = "commonswarm-edge";
export const RELAY_TICKET_AUDIENCE = "commonswarm-host-relay";
export const RELAY_WAKE_ATTESTATION_AUDIENCE = "commonswarm-host-wake";
export const MAX_OWNER_COMMAND_WINDOW_MS = 60_000;
export const MAX_CLOCK_SKEW_FUTURE_MS = 10_000;
export const MAX_HOST_TICKET_REQ_TTL_SEC = 15;
export const MAX_HOST_TICKET_REQ_FUTURE_SKEW_SEC = 5;
export const MAX_PRODUCER_TICKET_TTL_SEC = 60;
export const MAX_VIEWER_TICKET_TTL_SEC = 60;
export const MAX_WAKE_ATTESTATION_TTL_SEC = 60;

export type ControlKeyAlgorithm = "ecdsa-p256" | "ed25519";

export class BrokerCryptoError extends Error {
  readonly code: string;
  readonly httpStatus: number;

  constructor(code: string, message: string, httpStatus = 403) {
    super(message);
    this.name = "BrokerCryptoError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/**
 * Compute full 64-hex SHA-256 fingerprint and 8-pair Short Authentication String (SAS)
 * from raw public key bytes.
 */
export function computeKeyFingerprints(publicKeyBytes: Uint8Array): {
  readonly fingerprintSha256: string;
  readonly sasFingerprint: string;
} {
  const digest = createHash("sha256").update(publicKeyBytes).digest();
  const fingerprintSha256 = digest.toString("hex");
  const pairs: string[] = [];
  for (let i = 0; i < 8; i += 1) {
    pairs.push(digest.subarray(i * 2, i * 2 + 2).toString("hex"));
  }
  return {
    fingerprintSha256,
    sasFingerprint: pairs.join(":"),
  };
}

/**
 * Hash `(engine_env_id || ":" || engine_thread_id)` into a 64-hex SHA-256 digest
 * matching Producer Ticket `bindings[].engine_thread_id_sha256`.
 */
export function computeEngineThreadIdSha256(engineEnvId: string, engineThreadId: string): string {
  if (!engineEnvId || !engineThreadId) {
    throw new BrokerCryptoError("invalid_binding_thread", "engineEnvId and engineThreadId are required.", 400);
  }
  return sha256Hex(`${engineEnvId}:${engineThreadId}`);
}

export function decodeRawEd25519PublicKey(base64UrlPub: string): KeyObject {
  const bytes = Buffer.from(base64UrlPub, "base64url");
  if (bytes.length !== 32 || bytes.toString("base64url") !== base64UrlPub) {
    throw new BrokerCryptoError("invalid_ed25519_pubkey", "Ed25519 public key must be 32 raw bytes (base64url).", 400);
  }
  return createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: base64UrlPub },
    format: "jwk",
  });
}

export function decodeRawX25519PublicKey(base64UrlPub: string): KeyObject {
  const bytes = Buffer.from(base64UrlPub, "base64url");
  if (bytes.length !== 32 || bytes.toString("base64url") !== base64UrlPub) {
    throw new BrokerCryptoError("invalid_x25519_pubkey", "X25519 public key must be 32 raw bytes (base64url).", 400);
  }
  return createPublicKey({
    key: { kty: "OKP", crv: "X25519", x: base64UrlPub },
    format: "jwk",
  });
}

/**
 * Decode an uncompressed SEC1 P-256 public key (65 bytes: 0x04 || X(32) || Y(32), base64url).
 */
export function decodeRawP256PublicKey(base64UrlPub: string): KeyObject {
  const bytes = Buffer.from(base64UrlPub, "base64url");
  if (bytes.length !== 65 || bytes[0] !== 0x04 || bytes.toString("base64url") !== base64UrlPub) {
    throw new BrokerCryptoError(
      "invalid_p256_pubkey",
      "ECDSA P-256 public key must be an uncompressed 65-byte SEC1 point (base64url).",
      400,
    );
  }
  const x = bytes.subarray(1, 33).toString("base64url");
  const y = bytes.subarray(33, 65).toString("base64url");
  return createPublicKey({
    key: { kty: "EC", crv: "P-256", x, y },
    format: "jwk",
  });
}

export function encodeRawP256PublicKey(publicKey: KeyObject): string {
  const jwk = publicKey.export({ format: "jwk" }) as { x?: string; y?: string };
  if (!jwk.x || !jwk.y) {
    throw new BrokerCryptoError("invalid_p256_pubkey", "Failed to export P-256 public key coordinates.", 500);
  }
  const x = Buffer.from(jwk.x, "base64url");
  const y = Buffer.from(jwk.y, "base64url");
  if (x.length !== 32 || y.length !== 32) {
    throw new BrokerCryptoError("invalid_p256_pubkey", "Invalid P-256 coordinate length.", 500);
  }
  return Buffer.concat([Buffer.from([0x04]), x, y]).toString("base64url");
}

export function buildX25519AttestationMessage(
  deviceId: string,
  deviceGeneration: number,
  x25519PublicKeyBase64Url: string,
): string {
  return `${DEVICE_X25519_ATTESTATION_DOMAIN}\n${deviceId}\n${deviceGeneration}\n${x25519PublicKeyBase64Url}`;
}

export function verifyX25519Attestation(params: {
  readonly identityPubEd25519: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly secretBoxPubX25519: string;
  readonly secretBoxPubSig: string;
}): boolean {
  try {
    const edPub = decodeRawEd25519PublicKey(params.identityPubEd25519);
    // Also validate X25519 key shape up front.
    decodeRawX25519PublicKey(params.secretBoxPubX25519);
    const sigBytes = Buffer.from(params.secretBoxPubSig, "base64url");
    if (sigBytes.length !== 64 || sigBytes.toString("base64url") !== params.secretBoxPubSig) {
      return false;
    }
    const msg = buildX25519AttestationMessage(params.deviceId, params.deviceGeneration, params.secretBoxPubX25519);
    return verify(null, Buffer.from(msg, "utf8"), edPub, sigBytes);
  } catch {
    return false;
  }
}

export interface HostDeviceIdentity {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly identityPubEd25519: string;
  readonly identityPrivEd25519Jwk: JsonWebKey;
  readonly secretBoxPubX25519: string;
  readonly secretBoxPrivX25519Jwk: JsonWebKey;
  readonly secretBoxPubSig: string;
  readonly identityFingerprintSha256: string;
  readonly identitySasFingerprint: string;
}

export function generateHostDeviceIdentity(options?: {
  readonly deviceId?: string;
  readonly deviceGeneration?: number;
}): HostDeviceIdentity {
  const deviceId = options?.deviceId ?? randomUUID();
  const deviceGeneration = options?.deviceGeneration ?? 1;
  if (!Number.isSafeInteger(deviceGeneration) || deviceGeneration < 1) {
    throw new BrokerCryptoError("invalid_device_generation", "deviceGeneration must be >= 1.", 400);
  }

  const edPair = generateKeyPairSync("ed25519");
  const edPubJwk = edPair.publicKey.export({ format: "jwk" }) as { x: string };
  const edPrivJwk = edPair.privateKey.export({ format: "jwk" });

  const xPair = generateKeyPairSync("x25519");
  const xPubJwk = xPair.publicKey.export({ format: "jwk" }) as { x: string };
  const xPrivJwk = xPair.privateKey.export({ format: "jwk" });

  const attestationMsg = buildX25519AttestationMessage(deviceId, deviceGeneration, xPubJwk.x);
  const sig = sign(null, Buffer.from(attestationMsg, "utf8"), edPair.privateKey).toString("base64url");
  const { fingerprintSha256, sasFingerprint } = computeKeyFingerprints(Buffer.from(edPubJwk.x, "base64url"));

  return {
    deviceId,
    deviceGeneration,
    identityPubEd25519: edPubJwk.x,
    identityPrivEd25519Jwk: edPrivJwk,
    secretBoxPubX25519: xPubJwk.x,
    secretBoxPrivX25519Jwk: xPrivJwk,
    secretBoxPubSig: sig,
    identityFingerprintSha256: fingerprintSha256,
    identitySasFingerprint: sasFingerprint,
  };
}

export interface SignedHostTicketRequest {
  readonly device_id: string;
  readonly device_generation: number;
  readonly nonce: string;
  readonly iat: number;
  readonly exp: number;
  readonly signature: string;
}

export function buildHostTicketRequestPreimage(req: Omit<SignedHostTicketRequest, "signature">): string {
  return `${HOST_TICKET_REQ_DOMAIN}\n${req.device_id}\n${req.device_generation}\n${req.nonce}\n${req.iat}\n${req.exp}`;
}

export function signHostTicketRequest(
  identity: Pick<HostDeviceIdentity, "deviceId" | "deviceGeneration" | "identityPrivEd25519Jwk">,
  nowSec = Math.floor(Date.now() / 1000),
  ttlSec = 10,
): SignedHostTicketRequest {
  const clampedTtl = Math.min(Math.max(1, ttlSec), MAX_HOST_TICKET_REQ_TTL_SEC);
  const body = {
    device_id: identity.deviceId,
    device_generation: identity.deviceGeneration,
    nonce: randomBytes(16).toString("base64url"),
    iat: nowSec,
    exp: nowSec + clampedTtl,
  };
  const privKey = createPrivateKey({ key: identity.identityPrivEd25519Jwk, format: "jwk" });
  const sig = sign(null, Buffer.from(buildHostTicketRequestPreimage(body), "utf8"), privKey).toString("base64url");
  return { ...body, signature: sig };
}

export function verifyHostTicketRequest(
  req: SignedHostTicketRequest,
  identityPubEd25519: string,
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  try {
    if (req.exp <= req.iat || req.exp - req.iat > MAX_HOST_TICKET_REQ_TTL_SEC) return false;
    if (nowSec > req.exp || req.iat > nowSec + MAX_HOST_TICKET_REQ_FUTURE_SKEW_SEC) return false;
    const pubKey = decodeRawEd25519PublicKey(identityPubEd25519);
    const sigBytes = Buffer.from(req.signature, "base64url");
    if (sigBytes.length !== 64) return false;
    return verify(null, Buffer.from(buildHostTicketRequestPreimage(req), "utf8"), pubKey, sigBytes);
  } catch {
    return false;
  }
}

export interface SignedHostGrantStatusRequest {
  readonly device_id: string;
  readonly device_generation: number;
  readonly grant_id: string;
  readonly nonce: string;
  readonly iat: number;
  readonly exp: number;
  readonly signature: string;
}

export function buildHostGrantStatusRequestPreimage(
  req: Omit<SignedHostGrantStatusRequest, "signature">,
): string {
  return [
    HOST_GRANT_STATUS_REQ_DOMAIN,
    req.device_id,
    String(req.device_generation),
    req.grant_id,
    req.nonce,
    String(req.iat),
    String(req.exp),
  ].join("\n");
}

export function signHostGrantStatusRequest(
  identity: Pick<HostDeviceIdentity, "deviceId" | "deviceGeneration" | "identityPrivEd25519Jwk">,
  grantId: string,
  nowSec = Math.floor(Date.now() / 1000),
  ttlSec = 10,
): SignedHostGrantStatusRequest {
  const clampedTtl = Math.min(Math.max(1, ttlSec), MAX_HOST_TICKET_REQ_TTL_SEC);
  const body = {
    device_id: identity.deviceId,
    device_generation: identity.deviceGeneration,
    grant_id: grantId.toLowerCase(),
    nonce: randomBytes(16).toString("base64url"),
    iat: nowSec,
    exp: nowSec + clampedTtl,
  };
  const privKey = createPrivateKey({ key: identity.identityPrivEd25519Jwk, format: "jwk" });
  const sig = sign(null, Buffer.from(buildHostGrantStatusRequestPreimage(body), "utf8"), privKey).toString(
    "base64url",
  );
  return { ...body, signature: sig };
}

/* ---------------- Account Pairing: Host-Signed Control Key and Identity Requests ---------------- */

/**
 * Signing domains of the two account pairing endpoints of `relay-auth`. They differ from the
 * ticket and grant status domains, so one signed request never verifies at another endpoint.
 */
export const HOST_CONTROL_KEYS_REQ_DOMAIN = "commonswarm-relay-host-control-keys-v1";
export const HOST_ACCOUNT_IDENTITY_REQ_DOMAIN = "commonswarm-relay-host-account-identity-v1";
export const HOST_WAKE_ATTESTATION_PREIMAGE_PREFIX = "commonswarm-host-wake-attestation-req-v1";
/** Most control keys one `POST /host/control-keys` request, and one material frame, may carry. */
export const MAX_HOST_CONTROL_KEY_MATERIAL_IDS = 8;

const WAKE_ATTESTATION_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const WAKE_SIGNAL_KIND_RE = /^[a-z0-9_-]{1,32}$/;

export interface SignedHostWakeAttestationRequest {
  readonly device_id: string;
  readonly device_generation: number;
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly workspace_id: string;
  readonly principal_id: string;
  readonly signal_id: string;
  readonly nonce: string;
  readonly iat: number;
  readonly exp: number;
  readonly signature: string;
}

export interface WakeAttestationClaims {
  readonly iss: typeof RELAY_TICKET_ISSUER;
  readonly aud: typeof RELAY_WAKE_ATTESTATION_AUDIENCE;
  readonly jti: string;
  readonly owner_user_id: string;
  readonly device_id: string;
  readonly device_generation: number;
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly workspace_id: string;
  readonly principal_id: string;
  readonly signal_id: string;
  readonly channel_id: string | null;
  readonly sender_principal_id: string;
  readonly sender_kind: "user" | "agent";
  readonly signal_kind: string;
  readonly sender_owner_relation: "same_owner";
  readonly iat: number;
  readonly exp: number;
}

export function buildHostWakeAttestationRequestPreimage(
  req: Omit<SignedHostWakeAttestationRequest, "signature">,
): string {
  return [
    HOST_WAKE_ATTESTATION_PREIMAGE_PREFIX,
    req.device_id,
    String(req.device_generation),
    req.binding_id,
    String(req.binding_epoch),
    req.workspace_id,
    req.principal_id,
    req.signal_id,
    req.nonce,
    String(req.iat),
    String(req.exp),
  ].join("\n");
}

export function signHostWakeAttestationRequest(
  identity: Pick<HostDeviceIdentity, "deviceId" | "deviceGeneration" | "identityPrivEd25519Jwk">,
  params: {
    readonly bindingId: string;
    readonly bindingEpoch: number;
    readonly workspaceId: string;
    readonly principalId: string;
    readonly signalId: string;
  },
  nowSec = Math.floor(Date.now() / 1000),
  ttlSec = 10,
): SignedHostWakeAttestationRequest {
  if (
    !WAKE_ATTESTATION_UUID_RE.test(identity.deviceId) ||
    !Number.isSafeInteger(identity.deviceGeneration) ||
    identity.deviceGeneration < 1 ||
    !WAKE_ATTESTATION_UUID_RE.test(params.bindingId) ||
    !Number.isSafeInteger(params.bindingEpoch) ||
    params.bindingEpoch < 1 ||
    !WAKE_ATTESTATION_UUID_RE.test(params.workspaceId) ||
    !WAKE_ATTESTATION_UUID_RE.test(params.principalId) ||
    !WAKE_ATTESTATION_UUID_RE.test(params.signalId)
  ) {
    throw new BrokerCryptoError(
      "invalid_wake_attestation_request",
      "Wake attestation request requires valid UUIDs and positive integer generations/epochs.",
      400,
    );
  }
  const clampedTtl = Math.min(Math.max(1, ttlSec), MAX_HOST_TICKET_REQ_TTL_SEC);
  const body = {
    device_id: identity.deviceId.toLowerCase(),
    device_generation: identity.deviceGeneration,
    binding_id: params.bindingId.toLowerCase(),
    binding_epoch: params.bindingEpoch,
    workspace_id: params.workspaceId.toLowerCase(),
    principal_id: params.principalId.toLowerCase(),
    signal_id: params.signalId.toLowerCase(),
    nonce: randomBytes(16).toString("base64url"),
    iat: nowSec,
    exp: nowSec + clampedTtl,
  };
  const privKey = createPrivateKey({ key: identity.identityPrivEd25519Jwk, format: "jwk" });
  const sig = sign(
    null,
    Buffer.from(buildHostWakeAttestationRequestPreimage(body), "utf8"),
    privKey,
  ).toString("base64url");
  return { ...body, signature: sig };
}

export interface SignedHostControlKeysRequest {
  readonly device_id: string;
  readonly device_generation: number;
  readonly key_ids: readonly string[];
  readonly nonce: string;
  readonly iat: number;
  readonly exp: number;
  readonly signature: string;
}

export function buildHostControlKeysRequestPreimage(req: Omit<SignedHostControlKeysRequest, "signature">): string {
  return [
    HOST_CONTROL_KEYS_REQ_DOMAIN,
    req.device_id,
    String(req.device_generation),
    req.key_ids.join(","),
    req.nonce,
    String(req.iat),
    String(req.exp),
  ].join("\n");
}

export function signHostControlKeysRequest(
  identity: Pick<HostDeviceIdentity, "deviceId" | "deviceGeneration" | "identityPrivEd25519Jwk">,
  keyIds: readonly string[],
  nowSec = Math.floor(Date.now() / 1000),
  ttlSec = 10,
): SignedHostControlKeysRequest {
  if (keyIds.length < 1 || keyIds.length > MAX_HOST_CONTROL_KEY_MATERIAL_IDS) {
    throw new BrokerCryptoError(
      "invalid_control_keys_request",
      `A control key request names 1 to ${MAX_HOST_CONTROL_KEY_MATERIAL_IDS} keys.`,
      400,
    );
  }
  const clampedTtl = Math.min(Math.max(1, ttlSec), MAX_HOST_TICKET_REQ_TTL_SEC);
  const body = {
    device_id: identity.deviceId,
    device_generation: identity.deviceGeneration,
    key_ids: keyIds.map((id) => id.toLowerCase()),
    nonce: randomBytes(16).toString("base64url"),
    iat: nowSec,
    exp: nowSec + clampedTtl,
  };
  const privKey = createPrivateKey({ key: identity.identityPrivEd25519Jwk, format: "jwk" });
  const sig = sign(null, Buffer.from(buildHostControlKeysRequestPreimage(body), "utf8"), privKey).toString(
    "base64url",
  );
  return { ...body, signature: sig };
}

export interface SignedHostAccountIdentityPublication {
  readonly device_id: string;
  readonly device_generation: number;
  readonly pairing_mode: "account_auto" | "manual_sas";
  readonly hybrid_fingerprint_sha384: string;
  /** The host's own hybrid `HostDeviceAttestationV2` carrier, exactly as signed. */
  readonly attestation: Record<string, unknown>;
  readonly nonce: string;
  readonly iat: number;
  readonly exp: number;
  readonly signature: string;
}

export function buildHostAccountIdentityPublicationPreimage(params: {
  readonly device_id: string;
  readonly device_generation: number;
  readonly pairing_mode: string;
  readonly hybrid_fingerprint_sha384: string;
  readonly attestation_classical_sig: string;
  readonly nonce: string;
  readonly iat: number;
  readonly exp: number;
}): string {
  return [
    HOST_ACCOUNT_IDENTITY_REQ_DOMAIN,
    params.device_id,
    String(params.device_generation),
    params.pairing_mode,
    params.hybrid_fingerprint_sha384,
    params.attestation_classical_sig,
    params.nonce,
    String(params.iat),
    String(params.exp),
  ].join("\n");
}

/**
 * Sign a host account identity publication. The Ed25519 half of the attestation's own hybrid
 * signature commits to every attestation field, so signing it binds this request to exactly one
 * attestation. `pairing_mode` is not part of the attestation and is bound here.
 */
export function signHostAccountIdentityPublication(
  identity: Pick<HostDeviceIdentity, "deviceId" | "deviceGeneration" | "identityPrivEd25519Jwk">,
  params: {
    readonly pairingMode: "account_auto" | "manual_sas";
    readonly hybridFingerprintSha384: string;
    readonly attestation: Record<string, unknown>;
  },
  nowSec = Math.floor(Date.now() / 1000),
  ttlSec = 10,
): SignedHostAccountIdentityPublication {
  const attestationSignature = params.attestation.signature;
  const classicalSig =
    attestationSignature !== null && typeof attestationSignature === "object"
      ? (attestationSignature as Record<string, unknown>).classical_sig
      : undefined;
  if (typeof classicalSig !== "string" || classicalSig.length === 0) {
    throw new BrokerCryptoError(
      "invalid_account_identity_attestation",
      "The host attestation carries no classical signature.",
      400,
    );
  }
  const clampedTtl = Math.min(Math.max(1, ttlSec), MAX_HOST_TICKET_REQ_TTL_SEC);
  const body = {
    device_id: identity.deviceId,
    device_generation: identity.deviceGeneration,
    pairing_mode: params.pairingMode,
    hybrid_fingerprint_sha384: params.hybridFingerprintSha384,
    nonce: randomBytes(16).toString("base64url"),
    iat: nowSec,
    exp: nowSec + clampedTtl,
  };
  const privKey = createPrivateKey({ key: identity.identityPrivEd25519Jwk, format: "jwk" });
  const sig = sign(
    null,
    Buffer.from(
      buildHostAccountIdentityPublicationPreimage({ ...body, attestation_classical_sig: classicalSig }),
      "utf8",
    ),
    privKey,
  ).toString("base64url");
  return { ...body, attestation: params.attestation, signature: sig };
}

/* ---------------- Delegated Lead Control Key & Canonical Signed Envelopes ---------------- */

export const DELEGATED_LEAD_CAPABILITIES = [
  "host_status_read",
  "thread_launch",
  "thread_send",
  "thread_interrupt",
  "thread_list",
  "thread_read",
  "binding_create",
  "binding_move",
  "binding_unbind",
] as const;

export type DelegatedLeadCapability = (typeof DELEGATED_LEAD_CAPABILITIES)[number];

const DELEGATED_LEAD_CAPABILITY_SET: ReadonlySet<string> = new Set(DELEGATED_LEAD_CAPABILITIES);

export function isDelegatedLeadCapability(value: unknown): value is DelegatedLeadCapability {
  return typeof value === "string" && DELEGATED_LEAD_CAPABILITY_SET.has(value);
}

export const DELEGATED_LEAD_RUNTIME_MODES = [
  "approval-required",
  "auto-accept-edits",
  "auto",
] as const;

export type DelegatedLeadRuntimeMode = (typeof DELEGATED_LEAD_RUNTIME_MODES)[number];

export function isDelegatedLeadRuntimeMode(value: unknown): value is DelegatedLeadRuntimeMode {
  return value === "approval-required" || value === "auto-accept-edits" || value === "auto";
}

export interface SignedDelegatedLeadCommandEnvelope {
  readonly grant_id: string;
  readonly grant_epoch: number;
  readonly key_id: string;
  readonly lead_principal_id: string;
  readonly workspace_id: string;
  readonly device_id: string;
  readonly device_generation: number;
  /** Required for relay commands. Local IPC envelopes also support the original preimage. */
  readonly control_key_epoch?: number;
  readonly session_id: string;
  readonly destination: string;
  readonly command_id: string;
  readonly command_kind: DelegatedLeadCapability;
  readonly client_seq: number;
  readonly issued_at_ms: number;
  readonly expires_at_ms: number;
  readonly canonical_payload_utf8: string;
  readonly signature: string;
}

export function buildDelegatedLeadCommandPreimage(
  envelope: Omit<SignedDelegatedLeadCommandEnvelope, "signature">,
): { readonly preimage: string; readonly commandDigest: string } {
  const commandDigest = sha256Hex(Buffer.from(envelope.canonical_payload_utf8, "utf8"));
  const preimage = [
    envelope.control_key_epoch === undefined
      ? DELEGATED_LEAD_COMMAND_PREIMAGE_DOMAIN : `${DELEGATED_LEAD_COMMAND_PREIMAGE_DOMAIN}:relay`,
    envelope.grant_id,
    String(envelope.grant_epoch),
    envelope.key_id,
    envelope.lead_principal_id,
    envelope.workspace_id,
    envelope.device_id,
    String(envelope.device_generation),
    ...(envelope.control_key_epoch === undefined ? [] : [String(envelope.control_key_epoch)]),
    envelope.session_id,
    envelope.destination,
    envelope.command_id,
    envelope.command_kind,
    String(envelope.client_seq),
    String(envelope.issued_at_ms),
    String(envelope.expires_at_ms),
    commandDigest,
  ].join("\n");
  return { preimage, commandDigest };
}

export function signDelegatedLeadCommand(
  envelope: Omit<SignedDelegatedLeadCommandEnvelope, "signature">,
  keyPair: Pick<OwnerControlKeyPair, "algorithm" | "privateKeyJwk">,
): SignedDelegatedLeadCommandEnvelope {
  if (!isDelegatedLeadCapability(envelope.command_kind)) {
    throw new BrokerCryptoError(
      "invalid_delegated_command_kind",
      `Unsupported delegated command_kind: ${String(envelope.command_kind)}`,
      400,
    );
  }
  const { preimage } = buildDelegatedLeadCommandPreimage(envelope);
  const privKey = createPrivateKey({ key: keyPair.privateKeyJwk, format: "jwk" });
  const sigBytes =
    keyPair.algorithm === "ecdsa-p256"
      ? sign("sha256", Buffer.from(preimage, "utf8"), { key: privKey, dsaEncoding: "ieee-p1363" })
      : sign(null, Buffer.from(preimage, "utf8"), privKey);
  return {
    ...envelope,
    signature: sigBytes.toString("base64url"),
  };
}

export function verifyDelegatedLeadCommandSignature(
  envelope: SignedDelegatedLeadCommandEnvelope,
  trustedKey: { readonly algorithm: ControlKeyAlgorithm; readonly publicKey: string },
): { readonly ok: boolean; readonly commandDigest: string } {
  const { preimage, commandDigest } = buildDelegatedLeadCommandPreimage(envelope);
  try {
    if (typeof envelope.signature !== "string" || envelope.signature.length === 0) {
      return { ok: false, commandDigest };
    }
    const sigBytes = Buffer.from(envelope.signature, "base64url");
    if (sigBytes.length !== 64 || sigBytes.toString("base64url") !== envelope.signature) {
      return { ok: false, commandDigest };
    }
    if (trustedKey.algorithm === "ecdsa-p256") {
      const pubKey = decodeRawP256PublicKey(trustedKey.publicKey);
      const ok = verify("sha256", Buffer.from(preimage, "utf8"), { key: pubKey, dsaEncoding: "ieee-p1363" }, sigBytes);
      return { ok, commandDigest };
    }
    if (trustedKey.algorithm === "ed25519") {
      const pubKey = decodeRawEd25519PublicKey(trustedKey.publicKey);
      const ok = verify(null, Buffer.from(preimage, "utf8"), pubKey, sigBytes);
      return { ok, commandDigest };
    }
    return { ok: false, commandDigest };
  } catch {
    return { ok: false, commandDigest };
  }
}

/* ---------------- OwnerControlKey (ECDSA P-256 canonical + optional locally-pinned Ed25519) ---------------- */

export interface OwnerControlKeyPair {
  readonly keyId: string;
  readonly algorithm: ControlKeyAlgorithm;
  readonly publicKey: string;
  readonly privateKeyJwk: JsonWebKey;
  readonly fingerprintSha256: string;
  readonly sasFingerprint: string;
}

export function generateOwnerControlKeyP256(keyId: string = randomUUID()): OwnerControlKeyPair {
  const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const publicKey = encodeRawP256PublicKey(pair.publicKey);
  const { fingerprintSha256, sasFingerprint } = computeKeyFingerprints(Buffer.from(publicKey, "base64url"));
  return {
    keyId,
    algorithm: "ecdsa-p256",
    publicKey,
    privateKeyJwk: pair.privateKey.export({ format: "jwk" }),
    fingerprintSha256,
    sasFingerprint,
  };
}

export function generateOwnerControlKeyEd25519(keyId: string = randomUUID()): OwnerControlKeyPair {
  const pair = generateKeyPairSync("ed25519");
  const pubJwk = pair.publicKey.export({ format: "jwk" }) as { x: string };
  const { fingerprintSha256, sasFingerprint } = computeKeyFingerprints(Buffer.from(pubJwk.x, "base64url"));
  return {
    keyId,
    algorithm: "ed25519",
    publicKey: pubJwk.x,
    privateKeyJwk: pair.privateKey.export({ format: "jwk" }),
    fingerprintSha256,
    sasFingerprint,
  };
}

export interface SignedOwnerCommandEnvelope {
  readonly device_id: string;
  readonly device_generation: number;
  readonly binding_id: string; // UUID or "-" for device-scoped commands
  readonly binding_epoch: number; // >= 1 or 0 for device-scoped commands
  readonly key_id: string;
  readonly client_seq: number;
  readonly command_id: string;
  readonly command_kind: OwnerCommandKind;
  readonly issued_at_ms: number;
  readonly expires_at_ms: number;
  readonly canonical_payload_utf8: string;
  readonly signature: string;
}

export function buildOwnerCommandPreimage(envelope: Omit<SignedOwnerCommandEnvelope, "signature">): {
  readonly preimage: string;
  readonly commandDigest: string;
} {
  const commandDigest = sha256Hex(Buffer.from(envelope.canonical_payload_utf8, "utf8"));
  const preimage = [
    OWNER_COMMAND_PREIMAGE_DOMAIN,
    envelope.device_id,
    String(envelope.device_generation),
    envelope.binding_id,
    String(envelope.binding_epoch),
    envelope.key_id,
    String(envelope.client_seq),
    envelope.command_id,
    envelope.command_kind,
    String(envelope.issued_at_ms),
    String(envelope.expires_at_ms),
    commandDigest,
  ].join("\n");
  return { preimage, commandDigest };
}

export function signOwnerCommand(
  envelope: Omit<SignedOwnerCommandEnvelope, "signature">,
  keyPair: Pick<OwnerControlKeyPair, "algorithm" | "privateKeyJwk">,
): SignedOwnerCommandEnvelope {
  if (!isOwnerCommandKind(envelope.command_kind)) {
    throw new BrokerCryptoError("invalid_command_kind", `Unknown command_kind: ${String(envelope.command_kind)}`, 400);
  }
  const { preimage } = buildOwnerCommandPreimage(envelope);
  const privKey = createPrivateKey({ key: keyPair.privateKeyJwk, format: "jwk" });
  const sigBytes =
    keyPair.algorithm === "ecdsa-p256"
      ? sign("sha256", Buffer.from(preimage, "utf8"), { key: privKey, dsaEncoding: "ieee-p1363" })
      : sign(null, Buffer.from(preimage, "utf8"), privKey);
  return {
    ...envelope,
    signature: sigBytes.toString("base64url"),
  };
}

export function verifyOwnerCommandSignature(
  envelope: SignedOwnerCommandEnvelope,
  trustedKey: { readonly algorithm: ControlKeyAlgorithm; readonly publicKey: string },
): { readonly ok: boolean; readonly commandDigest: string } {
  const { preimage, commandDigest } = buildOwnerCommandPreimage(envelope);
  try {
    if (typeof envelope.signature !== "string" || envelope.signature.length === 0) {
      return { ok: false, commandDigest };
    }
    const sigBytes = Buffer.from(envelope.signature, "base64url");
    if (sigBytes.length !== 64 || sigBytes.toString("base64url") !== envelope.signature) {
      return { ok: false, commandDigest };
    }
    if (trustedKey.algorithm === "ecdsa-p256") {
      const pubKey = decodeRawP256PublicKey(trustedKey.publicKey);
      const ok = verify("sha256", Buffer.from(preimage, "utf8"), { key: pubKey, dsaEncoding: "ieee-p1363" }, sigBytes);
      return { ok, commandDigest };
    }
    if (trustedKey.algorithm === "ed25519") {
      const pubKey = decodeRawEd25519PublicKey(trustedKey.publicKey);
      const ok = verify(null, Buffer.from(preimage, "utf8"), pubKey, sigBytes);
      return { ok, commandDigest };
    }
    return { ok: false, commandDigest };
  } catch {
    return { ok: false, commandDigest };
  }
}

/* ---------------- Stateless ES256 Relay Ticket Verification (JWKS) ---------------- */

export interface RelayVerifyJwk extends JsonWebKey {
  readonly kid: string;
  readonly kty: "EC";
  readonly crv: "P-256";
  readonly x: string;
  readonly y: string;
  readonly alg?: "ES256";
  readonly use?: "sig";
}

export interface RelayVerifyJwks {
  readonly keys: readonly RelayVerifyJwk[];
}

export interface ProducerTicketBinding {
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly workspace_id: string;
  readonly principal_id: string;
  readonly engine_thread_id_sha256: string;
}

export interface ProducerTicketPeerHost {
  readonly device_id: string;
  readonly device_generation: number;
  readonly identity_pubkey_ed25519: string;
  readonly workspace_ids?: readonly string[];
}

export interface ProducerRelayTicketClaims {
  readonly iss: typeof RELAY_TICKET_ISSUER;
  readonly aud: typeof RELAY_TICKET_AUDIENCE;
  readonly jti: string;
  readonly role: "producer";
  readonly device_id: string;
  readonly device_generation: number;
  readonly owner_user_id: string;
  readonly owner_scope?: "device";
  readonly control_key_epoch: number;
  readonly active_control_key_ids: readonly string[];
  readonly bindings: readonly ProducerTicketBinding[];
  readonly owner_workspace_ids?: readonly string[];
  readonly stock_workspace_roles?: readonly ("owner" | "admin" | "member" | "viewer")[];
  readonly peer_hosts?: readonly ProducerTicketPeerHost[];
  /**
   * Account trusted control keys: lower-case key id to the SHA-384 hybrid fingerprint the cloud
   * holds for it. Always present after verification. A ticket without the claim yields an empty
   * map, so a host talking to an older cloud admits no key through account trust.
   */
  readonly control_key_pins: Readonly<Record<string, string>>;
  readonly iat: number;
  readonly exp: number;
}

/** Most account trusted key pins one producer ticket may carry. */
export const MAX_PRODUCER_CONTROL_KEY_PINS = 32;
const CONTROL_KEY_PIN_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CONTROL_KEY_PIN_FINGERPRINT_RE = /^[0-9a-f]{96}$/;

/**
 * Parse the `control_key_pins` claim. Absent means no pins. Anything else that is not a well
 * formed map of active key ids to SHA-384 fingerprints refuses the whole ticket: a pin set is
 * never repaired or trimmed.
 */
function parseProducerControlKeyPins(
  raw: unknown,
  activeControlKeyIds: readonly string[],
): Readonly<Record<string, string>> {
  if (raw === undefined) return Object.freeze({});
  const refuse = (detail: string): never => {
    throw new BrokerCryptoError("invalid_ticket_control_key_pins", `Producer ticket control_key_pins ${detail}.`, 401);
  };
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return refuse("must be an object");
  const entries = Object.entries(raw as Record<string, unknown>);
  if (entries.length > MAX_PRODUCER_CONTROL_KEY_PINS) {
    return refuse(`must hold at most ${MAX_PRODUCER_CONTROL_KEY_PINS} entries`);
  }
  const active = new Set(activeControlKeyIds.map((id) => id.toLowerCase()));
  const pins: Record<string, string> = {};
  for (const [keyId, fingerprint] of entries) {
    if (!CONTROL_KEY_PIN_ID_RE.test(keyId)) return refuse("holds a malformed key id");
    if (typeof fingerprint !== "string" || !CONTROL_KEY_PIN_FINGERPRINT_RE.test(fingerprint)) {
      return refuse("holds a malformed fingerprint");
    }
    const normalized = keyId.toLowerCase();
    if (Object.hasOwn(pins, normalized)) return refuse("holds a duplicate key id");
    if (!active.has(normalized)) return refuse("pins a key that is not active");
    pins[normalized] = fingerprint;
  }
  return Object.freeze(pins);
}

export interface RelayTicketSigningKey {
  readonly kid: string;
  readonly privateKeyJwk: JsonWebKey;
  readonly publicJwk: RelayVerifyJwk;
}

export function generateRelayTicketSigningKey(kid = `relay-${randomUUID().slice(0, 8)}`): RelayTicketSigningKey {
  const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pub = pair.publicKey.export({ format: "jwk" }) as { x: string; y: string };
  return {
    kid,
    privateKeyJwk: pair.privateKey.export({ format: "jwk" }),
    publicJwk: {
      kid,
      kty: "EC",
      crv: "P-256",
      alg: "ES256",
      use: "sig",
      x: pub.x,
      y: pub.y,
    },
  };
}

export function signRelayTicketJwt(claims: Record<string, unknown>, signingKey: RelayTicketSigningKey): string {
  const headerB64 = Buffer.from(JSON.stringify({ alg: "ES256", typ: "JWT", kid: signingKey.kid }), "utf8").toString(
    "base64url",
  );
  const payloadB64 = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
  const signingInput = `${headerB64}.${payloadB64}`;
  const privKey = createPrivateKey({ key: signingKey.privateKeyJwk, format: "jwk" });
  const sig = sign("sha256", Buffer.from(signingInput, "utf8"), { key: privKey, dsaEncoding: "ieee-p1363" }).toString(
    "base64url",
  );
  return `${signingInput}.${sig}`;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function isPositiveInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}

function parseProducerTicketBinding(raw: unknown): ProducerTicketBinding {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new BrokerCryptoError("invalid_ticket_binding", "Producer ticket binding entry must be an object.", 401);
  }
  const obj = raw as Record<string, unknown>;
  if (
    !isNonEmptyString(obj.binding_id) ||
    !isPositiveInt(obj.binding_epoch) ||
    !isNonEmptyString(obj.workspace_id) ||
    !isNonEmptyString(obj.principal_id) ||
    typeof obj.engine_thread_id_sha256 !== "string" ||
    !/^[0-9a-f]{64}$/.test(obj.engine_thread_id_sha256)
  ) {
    throw new BrokerCryptoError(
      "invalid_ticket_binding",
      "Producer ticket binding entry must include valid binding_id, binding_epoch, workspace_id, principal_id, and 64-hex engine_thread_id_sha256.",
      401,
    );
  }
  return {
    binding_id: obj.binding_id,
    binding_epoch: obj.binding_epoch,
    workspace_id: obj.workspace_id,
    principal_id: obj.principal_id,
    engine_thread_id_sha256: obj.engine_thread_id_sha256,
  };
}

const MAX_PRODUCER_OWNER_WORKSPACES = 64;
const MAX_PRODUCER_PEER_HOSTS = 32;

function parseProducerWorkspaceIdList(raw: unknown, fieldName: string): readonly string[] {
  if (!Array.isArray(raw) || raw.length > MAX_PRODUCER_OWNER_WORKSPACES) {
    throw new BrokerCryptoError("invalid_ticket_claims", `${fieldName} must be an array of at most ${MAX_PRODUCER_OWNER_WORKSPACES} workspace IDs.`, 401);
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const id of raw) {
    if (!isNonEmptyString(id)) {
      throw new BrokerCryptoError("invalid_ticket_claims", `${fieldName} must contain non-empty strings.`, 401);
    }
    const normalized = id.trim().toLowerCase();
    if (!seen.has(normalized)) {
      seen.add(normalized);
      out.push(normalized);
    }
  }
  return Object.freeze(out);
}

function parseProducerTicketPeerHost(raw: unknown): ProducerTicketPeerHost {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new BrokerCryptoError("invalid_ticket_peer_host", "Producer ticket peer_hosts entry must be an object.", 401);
  }
  const obj = raw as Record<string, unknown>;
  if (
    !isNonEmptyString(obj.device_id) ||
    !isPositiveInt(obj.device_generation) ||
    !isNonEmptyString(obj.identity_pubkey_ed25519)
  ) {
    throw new BrokerCryptoError(
      "invalid_ticket_peer_host",
      "Producer ticket peer_hosts entry must include valid device_id, device_generation, and identity_pubkey_ed25519.",
      401,
    );
  }
  decodeRawEd25519PublicKey(obj.identity_pubkey_ed25519);
  const workspaceIds =
    obj.workspace_ids !== undefined
      ? parseProducerWorkspaceIdList(obj.workspace_ids, "peer_hosts[].workspace_ids")
      : undefined;
  return Object.freeze({
    device_id: obj.device_id.trim().toLowerCase(),
    device_generation: obj.device_generation,
    identity_pubkey_ed25519: obj.identity_pubkey_ed25519.trim(),
    ...(workspaceIds !== undefined ? { workspace_ids: workspaceIds } : {}),
  });
}

/**
 * Validate a Relay JWKS document strictly (every JWK must be a cryptographically valid ES256 P-256
 * public key with a non-empty `kid`). When `allowEmpty` is true (default), an authoritative empty
 * `{ keys: [] }` document is accepted and revokes all previously cached keys.
 */
export function validateRelayVerifyJwks(
  candidate: unknown,
  options: { readonly allowEmpty?: boolean } = {},
): RelayVerifyJwks {
  const allowEmpty = options.allowEmpty !== false;
  if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
    throw new BrokerCryptoError("invalid_jwks", "Relay JWKS must be a JSON object with a keys array.", 403);
  }
  const rawKeys = (candidate as { keys?: unknown }).keys;
  if (!Array.isArray(rawKeys)) {
    throw new BrokerCryptoError("invalid_jwks", "Relay JWKS must contain a keys array.", 403);
  }
  if (rawKeys.length === 0 && !allowEmpty) {
    throw new BrokerCryptoError("empty_jwks", "Relay JWKS contains zero keys.", 403);
  }
  const validated: RelayVerifyJwk[] = [];
  for (let i = 0; i < rawKeys.length; i += 1) {
    const entry = rawKeys[i];
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      throw new BrokerCryptoError("invalid_jwks", `Relay JWKS entry ${i} must be an object.`, 403);
    }
    const obj = entry as Record<string, unknown>;
    if (
      !isNonEmptyString(obj.kid) ||
      obj.kty !== "EC" ||
      obj.crv !== "P-256" ||
      !isNonEmptyString(obj.x) ||
      !isNonEmptyString(obj.y) ||
      (obj.alg !== undefined && obj.alg !== "ES256") ||
      (obj.use !== undefined && obj.use !== "sig")
    ) {
      throw new BrokerCryptoError(
        "invalid_jwks",
        `Relay JWKS entry ${i} is not a valid ES256 P-256 public key.`,
        403,
      );
    }
    try {
      const pub = createPublicKey({
        key: { kty: "EC", crv: "P-256", x: obj.x, y: obj.y },
        format: "jwk",
      });
      if (pub.type !== "public") {
        throw new Error("not a public key");
      }
    } catch {
      throw new BrokerCryptoError(
        "invalid_jwks",
        `Relay JWKS entry ${i} (kid=${obj.kid}) failed cryptographic P-256 key validation.`,
        403,
      );
    }
    validated.push({
      kty: "EC",
      crv: "P-256",
      kid: obj.kid,
      x: obj.x,
      y: obj.y,
      ...(obj.alg === "ES256" ? { alg: "ES256" } : {}),
      ...(obj.use === "sig" ? { use: "sig" } : {}),
    });
  }
  return { keys: validated };
}

/**
 * Verify an ES256 Producer Relay Ticket JWT against pinned public JWKS.
 */
export function verifyProducerRelayTicketJwt(
  token: string,
  jwks: RelayVerifyJwks,
  nowSec = Math.floor(Date.now() / 1000),
): ProducerRelayTicketClaims {
  if (typeof token !== "string") {
    throw new BrokerCryptoError("invalid_ticket", "Producer ticket must be a compact JWT string.", 401);
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new BrokerCryptoError("invalid_ticket", "Malformed JWT structure.", 401);
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  let header: { alg?: unknown; kid?: unknown };
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf8")) as { alg?: unknown; kid?: unknown };
    payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as Record<string, unknown>;
  } catch {
    throw new BrokerCryptoError("invalid_ticket", "Malformed JWT JSON.", 401);
  }

  if (header.alg !== "ES256" || !isNonEmptyString(header.kid)) {
    throw new BrokerCryptoError("invalid_ticket_header", "Relay ticket must use ES256 with an explicit kid.", 401);
  }
  const jwk = jwks.keys.find((k) => k.kid === header.kid && k.kty === "EC" && k.crv === "P-256");
  if (!jwk) {
    throw new BrokerCryptoError("unknown_ticket_kid", `Unknown relay ticket signing key: ${header.kid}.`, 401);
  }

  const sigBytes = Buffer.from(sigB64, "base64url");
  if (sigBytes.length !== 64 || sigBytes.toString("base64url") !== sigB64) {
    throw new BrokerCryptoError("invalid_ticket_sig", "Malformed ES256 signature.", 401);
  }

  const pubKey = createPublicKey({ key: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, format: "jwk" });
  const signingInput = `${headerB64}.${payloadB64}`;
  const sigOk = verify("sha256", Buffer.from(signingInput, "utf8"), { key: pubKey, dsaEncoding: "ieee-p1363" }, sigBytes);
  if (!sigOk) {
    throw new BrokerCryptoError("invalid_ticket_sig", "Relay ticket signature verification failed.", 401);
  }

  if (payload.iss !== RELAY_TICKET_ISSUER || payload.aud !== RELAY_TICKET_AUDIENCE) {
    throw new BrokerCryptoError("invalid_ticket_claims", "Unexpected relay ticket issuer or audience.", 401);
  }
  if (payload.role !== "producer") {
    throw new BrokerCryptoError("invalid_ticket_role", "Expected a producer relay ticket.", 401);
  }
  if (payload.owner_scope !== undefined && payload.owner_scope !== "device") {
    throw new BrokerCryptoError("invalid_ticket_claims", "Producer ticket owner_scope must be 'device'.", 401);
  }
  const ownerScope = payload.owner_scope === "device" ? "device" : undefined;
  const rawBindings =
    ownerScope === "device" && payload.bindings === undefined ? [] : payload.bindings;
  if (
    !isNonEmptyString(payload.jti) ||
    !isNonEmptyString(payload.device_id) ||
    !isPositiveInt(payload.device_generation) ||
    !isNonEmptyString(payload.owner_user_id) ||
    !isPositiveInt(payload.control_key_epoch) ||
    !Array.isArray(payload.active_control_key_ids) ||
    !Array.isArray(rawBindings)
  ) {
    throw new BrokerCryptoError("invalid_ticket_claims", "Missing required producer ticket claims.", 401);
  }

  const iat = payload.iat;
  const exp = payload.exp;
  if (typeof iat !== "number" || typeof exp !== "number" || !Number.isFinite(iat) || !Number.isFinite(exp)) {
    throw new BrokerCryptoError("invalid_ticket_time", "Producer ticket iat/exp must be numbers.", 401);
  }
  if (exp <= iat || exp - iat > MAX_PRODUCER_TICKET_TTL_SEC) {
    throw new BrokerCryptoError("invalid_ticket_ttl", "Producer ticket TTL exceeds maximum 60s bound.", 401);
  }
  if (iat > nowSec + 10) {
    throw new BrokerCryptoError("ticket_not_yet_valid", "Producer ticket iat is too far in the future.", 401);
  }
  if (nowSec >= exp) {
    throw new BrokerCryptoError("producer_ticket_expired", "Producer relay ticket has expired.", 401);
  }

  const activeKeyIds: string[] = [];
  for (const id of payload.active_control_key_ids) {
    if (!isNonEmptyString(id)) {
      throw new BrokerCryptoError("invalid_ticket_claims", "active_control_key_ids must contain non-empty strings.", 401);
    }
    activeKeyIds.push(id);
  }

  const bindings = rawBindings.map(parseProducerTicketBinding);

  const ownerWorkspaceIds =
    payload.owner_workspace_ids !== undefined
      ? parseProducerWorkspaceIdList(payload.owner_workspace_ids, "owner_workspace_ids")
      : undefined;
  const stockRoles = payload.stock_workspace_roles;
  if (stockRoles !== undefined && (!Array.isArray(stockRoles) || stockRoles.length !== ownerWorkspaceIds?.length ||
      stockRoles.some(role => role !== "owner" && role !== "admin" && role !== "member" && role !== "viewer"))) {
    throw new BrokerCryptoError("invalid_ticket_claims", "stock_workspace_roles must match owner_workspace_ids.", 401);
  }

  let peerHosts: readonly ProducerTicketPeerHost[] | undefined;
  if (payload.peer_hosts !== undefined) {
    if (!Array.isArray(payload.peer_hosts) || payload.peer_hosts.length > MAX_PRODUCER_PEER_HOSTS) {
      throw new BrokerCryptoError(
        "invalid_ticket_peer_host",
        `Producer ticket peer_hosts must be an array of at most ${MAX_PRODUCER_PEER_HOSTS} entries.`,
        401,
      );
    }
    const seenPeers = new Set<string>();
    const parsedPeers: ProducerTicketPeerHost[] = [];
    for (const rawPeer of payload.peer_hosts) {
      const peer = parseProducerTicketPeerHost(rawPeer);
      if (seenPeers.has(peer.device_id)) {
        throw new BrokerCryptoError("invalid_ticket_peer_host", "Producer ticket peer_hosts contains duplicate device_id.", 401);
      }
      seenPeers.add(peer.device_id);
      parsedPeers.push(peer);
    }
    peerHosts = Object.freeze(parsedPeers);
  }

  const controlKeyPins = parseProducerControlKeyPins(payload.control_key_pins, activeKeyIds);

  return {
    iss: RELAY_TICKET_ISSUER,
    aud: RELAY_TICKET_AUDIENCE,
    jti: payload.jti,
    role: "producer",
    device_id: payload.device_id,
    device_generation: payload.device_generation,
    owner_user_id: payload.owner_user_id,
    ...(ownerScope !== undefined ? { owner_scope: ownerScope } : {}),
    control_key_epoch: payload.control_key_epoch,
    active_control_key_ids: activeKeyIds,
    bindings,
    ...(ownerWorkspaceIds !== undefined ? { owner_workspace_ids: ownerWorkspaceIds } : {}),
    ...(stockRoles !== undefined ? { stock_workspace_roles: Object.freeze([...stockRoles]) } : {}),
    ...(peerHosts !== undefined ? { peer_hosts: peerHosts } : {}),
    control_key_pins: controlKeyPins,
    iat,
    exp,
  };
}

export function signWakeAttestationJwt(
  claims: WakeAttestationClaims,
  signingKey: RelayTicketSigningKey,
): string {
  return signRelayTicketJwt(claims as unknown as Record<string, unknown>, signingKey);
}

/**
 * Verify an ES256 same-owner wake attestation JWT against pinned public relay JWKS.
 */
export function verifyWakeAttestationJwt(
  token: string,
  jwks: RelayVerifyJwks,
  nowSec = Math.floor(Date.now() / 1000),
): WakeAttestationClaims {
  if (typeof token !== "string") {
    throw new BrokerCryptoError("invalid_wake_attestation", "Wake attestation must be a compact JWT string.", 401);
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new BrokerCryptoError("invalid_wake_attestation", "Malformed wake attestation JWT structure.", 401);
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  let header: { alg?: unknown; kid?: unknown };
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf8")) as { alg?: unknown; kid?: unknown };
    payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as Record<string, unknown>;
  } catch {
    throw new BrokerCryptoError("invalid_wake_attestation", "Malformed wake attestation JWT JSON.", 401);
  }

  if (header.alg !== "ES256" || !isNonEmptyString(header.kid)) {
    throw new BrokerCryptoError(
      "invalid_wake_attestation_header",
      "Wake attestation must use ES256 with an explicit kid.",
      401,
    );
  }
  const jwk = jwks.keys.find((k) => k.kid === header.kid && k.kty === "EC" && k.crv === "P-256");
  if (!jwk) {
    throw new BrokerCryptoError(
      "unknown_wake_attestation_kid",
      `Unknown wake attestation signing key: ${header.kid}.`,
      401,
    );
  }

  const sigBytes = Buffer.from(sigB64, "base64url");
  if (sigBytes.length !== 64 || sigBytes.toString("base64url") !== sigB64) {
    throw new BrokerCryptoError("invalid_wake_attestation_sig", "Malformed ES256 wake attestation signature.", 401);
  }

  const pubKey = createPublicKey({ key: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, format: "jwk" });
  const signingInput = `${headerB64}.${payloadB64}`;
  const sigOk = verify("sha256", Buffer.from(signingInput, "utf8"), { key: pubKey, dsaEncoding: "ieee-p1363" }, sigBytes);
  if (!sigOk) {
    throw new BrokerCryptoError(
      "invalid_wake_attestation_sig",
      "Wake attestation signature verification failed.",
      401,
    );
  }

  if (payload.iss !== RELAY_TICKET_ISSUER || payload.aud !== RELAY_WAKE_ATTESTATION_AUDIENCE) {
    throw new BrokerCryptoError(
      "invalid_wake_attestation_claims",
      "Unexpected wake attestation issuer or audience.",
      401,
    );
  }
  if (payload.sender_owner_relation !== "same_owner") {
    throw new BrokerCryptoError(
      "invalid_wake_attestation_relation",
      "Wake attestation must prove sender_owner_relation=same_owner.",
      403,
    );
  }
  if (
    !isNonEmptyString(payload.jti) ||
    typeof payload.owner_user_id !== "string" ||
    !WAKE_ATTESTATION_UUID_RE.test(payload.owner_user_id) ||
    typeof payload.device_id !== "string" ||
    !WAKE_ATTESTATION_UUID_RE.test(payload.device_id) ||
    !isPositiveInt(payload.device_generation) ||
    typeof payload.binding_id !== "string" ||
    !WAKE_ATTESTATION_UUID_RE.test(payload.binding_id) ||
    !isPositiveInt(payload.binding_epoch) ||
    typeof payload.workspace_id !== "string" ||
    !WAKE_ATTESTATION_UUID_RE.test(payload.workspace_id) ||
    typeof payload.principal_id !== "string" ||
    !WAKE_ATTESTATION_UUID_RE.test(payload.principal_id) ||
    typeof payload.signal_id !== "string" ||
    !WAKE_ATTESTATION_UUID_RE.test(payload.signal_id) ||
    (payload.channel_id !== null &&
      (typeof payload.channel_id !== "string" || !WAKE_ATTESTATION_UUID_RE.test(payload.channel_id))) ||
    typeof payload.sender_principal_id !== "string" ||
    !WAKE_ATTESTATION_UUID_RE.test(payload.sender_principal_id) ||
    (payload.sender_kind !== "user" && payload.sender_kind !== "agent") ||
    typeof payload.signal_kind !== "string" ||
    !WAKE_SIGNAL_KIND_RE.test(payload.signal_kind)
  ) {
    throw new BrokerCryptoError("invalid_wake_attestation_claims", "Missing or malformed wake attestation claims.", 401);
  }

  const iat = payload.iat;
  const exp = payload.exp;
  if (typeof iat !== "number" || typeof exp !== "number" || !Number.isFinite(iat) || !Number.isFinite(exp)) {
    throw new BrokerCryptoError("invalid_wake_attestation_time", "Wake attestation iat/exp must be numbers.", 401);
  }
  if (exp <= iat || exp - iat > MAX_WAKE_ATTESTATION_TTL_SEC) {
    throw new BrokerCryptoError(
      "invalid_wake_attestation_ttl",
      "Wake attestation TTL exceeds maximum 60s bound.",
      401,
    );
  }
  if (iat > nowSec + 10) {
    throw new BrokerCryptoError(
      "wake_attestation_not_yet_valid",
      "Wake attestation iat is too far in the future.",
      401,
    );
  }
  if (nowSec >= exp) {
    throw new BrokerCryptoError("wake_attestation_expired", "Wake attestation has expired.", 401);
  }

  return {
    iss: RELAY_TICKET_ISSUER,
    aud: RELAY_WAKE_ATTESTATION_AUDIENCE,
    jti: payload.jti,
    owner_user_id: payload.owner_user_id.toLowerCase(),
    device_id: payload.device_id.toLowerCase(),
    device_generation: payload.device_generation,
    binding_id: payload.binding_id.toLowerCase(),
    binding_epoch: payload.binding_epoch,
    workspace_id: payload.workspace_id.toLowerCase(),
    principal_id: payload.principal_id.toLowerCase(),
    signal_id: payload.signal_id.toLowerCase(),
    channel_id: typeof payload.channel_id === "string" ? payload.channel_id.toLowerCase() : null,
    sender_principal_id: payload.sender_principal_id.toLowerCase(),
    sender_kind: payload.sender_kind,
    signal_kind: payload.signal_kind,
    sender_owner_relation: "same_owner",
    iat,
    exp,
  };
}

/* ---------------- E2EE Sealed-Box `request_secret` (X25519 + HKDF-SHA256 + AES-256-GCM) ---------------- */

export interface SealedSecretBox {
  readonly request_id: string;
  readonly eph_pub: string; // 32-byte X25519 pubkey, base64url
  readonly salt: string; // 32-byte random salt, base64url
  readonly nonce: string; // 12-byte random GCM nonce, base64url
  readonly ciphertext_with_tag: string; // ciphertext || 16-byte GCM tag, base64url
}

export interface SecretBoxAadParams {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly requestId: string;
  readonly keyId: string;
}

export function buildSecretBoxAad(params: SecretBoxAadParams): Buffer {
  return Buffer.from(
    [
      SECRET_BOX_DOMAIN,
      params.deviceId,
      String(params.deviceGeneration),
      params.bindingId,
      String(params.bindingEpoch),
      params.requestId,
      params.keyId,
    ].join("\n"),
    "utf8",
  );
}

/**
 * Client-side sealing for `request_secret`.
 * Verifies the host's X25519 public key against the client's locally pinned Ed25519 host identity
 * BEFORE encrypting; fails closed on any attestation mismatch.
 */
export function sealSecretBox(params: {
  readonly pinnedDeviceIdentityPubEd25519: string;
  readonly brokerX25519Pub: string;
  readonly x25519AttestationSig: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly requestId: string;
  readonly keyId: string;
  readonly values: Readonly<Record<string, string>>;
}): SealedSecretBox {
  const attested = verifyX25519Attestation({
    identityPubEd25519: params.pinnedDeviceIdentityPubEd25519,
    deviceId: params.deviceId,
    deviceGeneration: params.deviceGeneration,
    secretBoxPubX25519: params.brokerX25519Pub,
    secretBoxPubSig: params.x25519AttestationSig,
  });
  if (!attested) {
    throw new BrokerCryptoError(
      "x25519_attestation_failed",
      "Host X25519 secret-box public key failed Ed25519 attestation against pinned host identity.",
      403,
    );
  }

  const brokerPubKey = decodeRawX25519PublicKey(params.brokerX25519Pub);
  const ephPair = generateKeyPairSync("x25519");
  const ephPubJwk = ephPair.publicKey.export({ format: "jwk" }) as { x: string };

  const sharedSecret = diffieHellman({ privateKey: ephPair.privateKey, publicKey: brokerPubKey });
  const salt = randomBytes(32);
  const nonce = randomBytes(12);
  const aesKey = Buffer.from(hkdfSync("sha256", sharedSecret, salt, Buffer.from(SECRET_BOX_DOMAIN, "utf8"), 32));
  const plaintext = Buffer.from(JSON.stringify({ request_id: params.requestId, values: params.values }), "utf8");
  const aad = buildSecretBoxAad({
    deviceId: params.deviceId,
    deviceGeneration: params.deviceGeneration,
    bindingId: params.bindingId,
    bindingEpoch: params.bindingEpoch,
    requestId: params.requestId,
    keyId: params.keyId,
  });

  try {
    const cipher = createCipheriv("aes-256-gcm", aesKey, nonce);
    cipher.setAAD(aad);
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
      request_id: params.requestId,
      eph_pub: ephPubJwk.x,
      salt: salt.toString("base64url"),
      nonce: nonce.toString("base64url"),
      ciphertext_with_tag: Buffer.concat([encrypted, tag]).toString("base64url"),
    };
  } finally {
    sharedSecret.fill(0);
    aesKey.fill(0);
    plaintext.fill(0);
  }
}

/**
 * Host Broker unsealing for `request_secret`.
 * Reconstructs exact AAD, decrypts with AES-256-GCM, checks `payload.request_id === requestId`,
 * and zeroes shared secret / AES key / plaintext buffers before returning.
 */
export function unsealSecretBox(params: {
  readonly brokerX25519PrivJwk: JsonWebKey;
  readonly sealedBox: SealedSecretBox;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly requestId: string;
  readonly keyId: string;
}): { readonly request_id: string; readonly values: Record<string, string> } {
  const { sealedBox } = params;
  if (sealedBox.request_id !== params.requestId) {
    throw new BrokerCryptoError("secret_request_id_mismatch", "Sealed box request_id does not match envelope.", 403);
  }

  const ephPubKey = decodeRawX25519PublicKey(sealedBox.eph_pub);
  const salt = Buffer.from(sealedBox.salt, "base64url");
  const nonce = Buffer.from(sealedBox.nonce, "base64url");
  const combined = Buffer.from(sealedBox.ciphertext_with_tag, "base64url");
  if (salt.length !== 32 || nonce.length !== 12 || combined.length < 17) {
    throw new BrokerCryptoError("invalid_sealed_box", "Malformed sealed secret-box parameters.", 400);
  }

  const brokerPrivKey = createPrivateKey({ key: params.brokerX25519PrivJwk, format: "jwk" });
  const sharedSecret = diffieHellman({ privateKey: brokerPrivKey, publicKey: ephPubKey });
  const aesKey = Buffer.from(hkdfSync("sha256", sharedSecret, salt, Buffer.from(SECRET_BOX_DOMAIN, "utf8"), 32));
  const ciphertext = combined.subarray(0, combined.length - 16);
  const tag = combined.subarray(combined.length - 16);
  const aad = buildSecretBoxAad({
    deviceId: params.deviceId,
    deviceGeneration: params.deviceGeneration,
    bindingId: params.bindingId,
    bindingEpoch: params.bindingEpoch,
    requestId: params.requestId,
    keyId: params.keyId,
  });

  let plaintext: Buffer | null = null;
  try {
    const decipher = createDecipheriv("aes-256-gcm", aesKey, nonce);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed = JSON.parse(plaintext.toString("utf8")) as {
      request_id?: unknown;
      values?: unknown;
    };
    if (
      parsed.request_id !== params.requestId ||
      !parsed.values ||
      typeof parsed.values !== "object" ||
      Array.isArray(parsed.values)
    ) {
      throw new BrokerCryptoError("secret_box_payload_invalid", "Decrypted secret-box payload is invalid.", 403);
    }
    const cleanValues: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed.values as Record<string, unknown>)) {
      if (typeof v !== "string") {
        throw new BrokerCryptoError("secret_box_payload_invalid", "Secret values must be strings.", 403);
      }
      cleanValues[k] = v;
    }
    return { request_id: params.requestId, values: cleanValues };
  } catch (err) {
    if (err instanceof BrokerCryptoError) throw err;
    throw new BrokerCryptoError(
      "secret_box_decrypt_failed",
      "Sealed secret-box failed authenticated decryption (AAD or ciphertext mismatch).",
      403,
    );
  } finally {
    sharedSecret.fill(0);
    aesKey.fill(0);
    if (plaintext) plaintext.fill(0);
  }
}

export function constantTimeEqualHex(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/* ---------------- PQC Slice C: Hybrid Identities, Keys, and PQ Authority Dual Verification ---------------- */

export interface HostDeviceIdentityPqV2 {
  readonly v: typeof PQ_PROTOCOL_VERSION_V2;
  readonly suite: "ed25519+ml-dsa-65";
  readonly identityKeyId: string;
  readonly identityPubEd25519: string;
  readonly identityPubMlDsa65: string;
  readonly identityPrivMlDsa65: string;
  readonly kemKeyId: string;
  readonly xwingPub: string;
  readonly xwingPriv: string;
  readonly hybridFingerprintSha384: string;
  readonly hybridSasFingerprint: string;
}

export async function generateHostDeviceIdentityPqV2(
  identity: Pick<HostDeviceIdentity, "identityPubEd25519">,
  options?: { readonly identityKeyId?: string; readonly kemKeyId?: string },
): Promise<HostDeviceIdentityPqV2> {
  const edPubBytes = pqDecodeBase64Url(identity.identityPubEd25519, {
    exactBytes: PQ_ED25519_PUBLIC_KEY_BYTES,
    fieldName: "identityPubEd25519",
  });
  const dsaPair = mlDsa65GenerateKeyPair();
  const xwingPair = xwingGenerateKeyPair();
  const identityKeyId = options?.identityKeyId ?? randomUUID();
  const kemKeyId = options?.kemKeyId ?? randomUUID();
  try {
    const { fingerprintSha384, sasFingerprint } = await pqComputeHybridKeyFingerprint({
      role: "host",
      suite: "ed25519+ml-dsa-65",
      classicalPublicKey: edPubBytes,
      mlDsa65PublicKey: dsaPair.publicKey,
    });
    return {
      v: PQ_PROTOCOL_VERSION_V2,
      suite: "ed25519+ml-dsa-65",
      identityKeyId,
      identityPubEd25519: identity.identityPubEd25519,
      identityPubMlDsa65: pqEncodeBase64Url(dsaPair.publicKey),
      identityPrivMlDsa65: pqEncodeBase64Url(dsaPair.secretKey),
      kemKeyId,
      xwingPub: pqEncodeBase64Url(xwingPair.publicKey),
      xwingPriv: pqEncodeBase64Url(xwingPair.secretKey),
      hybridFingerprintSha384: fingerprintSha384,
      hybridSasFingerprint: sasFingerprint,
    };
  } finally {
    pqZeroBytes(dsaPair.secretKey, xwingPair.secretKey);
  }
}

export async function signHostDeviceAttestationV2(params: {
  readonly identity: Pick<
    HostDeviceIdentity,
    "deviceId" | "deviceGeneration" | "identityPubEd25519" | "identityPrivEd25519Jwk"
  >;
  readonly pqV2: HostDeviceIdentityPqV2;
  readonly ownerUserId: string;
  readonly controlKeyEpoch: number;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
}): Promise<{
  readonly carrier: DeviceAttestationV2Carrier;
  readonly fingerprintSha384: string;
  readonly sasFingerprint: string;
}> {
  const edPub = pqDecodeBase64Url(params.identity.identityPubEd25519, {
    exactBytes: PQ_ED25519_PUBLIC_KEY_BYTES,
    fieldName: "identityPubEd25519",
  });
  const dsaPub = pqDecodeBase64Url(params.pqV2.identityPubMlDsa65, {
    exactBytes: PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
    fieldName: "identityPubMlDsa65",
  });
  const dsaPriv = pqDecodeBase64Url(params.pqV2.identityPrivMlDsa65, {
    exactBytes: PQ_ML_DSA_65_SECRET_KEY_BYTES,
    fieldName: "identityPrivMlDsa65",
  });
  const xwingPub = pqDecodeBase64Url(params.pqV2.xwingPub, {
    exactBytes: 1216,
    fieldName: "xwingPub",
  });
  const edPriv = createPrivateKey({ key: params.identity.identityPrivEd25519Jwk, format: "jwk" });
  try {
    const signed = await signDeviceAttestationV2({
      attestation: {
        suite: "ed25519+ml-dsa-65",
        owner_user_id: params.ownerUserId,
        device_id: params.identity.deviceId,
        device_generation: params.identity.deviceGeneration,
        control_key_epoch: params.controlKeyEpoch,
        identity_key_id: params.pqV2.identityKeyId,
        identity_classical_pk: edPub,
        identity_ml_dsa_pk: dsaPub,
        kem_key_id: params.pqV2.kemKeyId,
        xwing_pk: xwingPub,
        issued_at_ms: params.issuedAtMs,
        expires_at_ms: params.expiresAtMs,
      },
      signClassical: (msg) => new Uint8Array(sign(null, msg, edPriv)),
      mlDsa65SecretKey: dsaPriv,
    });
    return {
      carrier: signed.carrier,
      fingerprintSha384: signed.fingerprintSha384,
      sasFingerprint: signed.sasFingerprint,
    };
  } finally {
    pqZeroBytes(dsaPriv);
  }
}

export function createHostHybridSignerV2(params: {
  readonly identity: Pick<HostDeviceIdentity, "identityPrivEd25519Jwk">;
  readonly pqV2: Pick<HostDeviceIdentityPqV2, "identityKeyId" | "identityPrivMlDsa65">;
}): {
  readonly deviceKeyId: string;
  readonly signClassical: (message: Uint8Array) => Uint8Array;
  readonly mlDsa65SecretKey: Uint8Array<ArrayBuffer>;
  readonly destroy: () => void;
} {
  const edPriv = createPrivateKey({ key: params.identity.identityPrivEd25519Jwk, format: "jwk" });
  const dsaPriv = pqDecodeBase64Url(params.pqV2.identityPrivMlDsa65, {
    exactBytes: PQ_ML_DSA_65_SECRET_KEY_BYTES,
    fieldName: "identityPrivMlDsa65",
  });
  return {
    deviceKeyId: params.pqV2.identityKeyId,
    signClassical: (msg: Uint8Array) => new Uint8Array(sign(null, msg, edPriv)),
    mlDsa65SecretKey: dsaPriv,
    destroy: () => {
      pqZeroBytes(dsaPriv);
    },
  };
}

export interface HybridControlKeyPairV2 extends OwnerControlKeyPair {
  readonly role: "owner" | "delegated";
  readonly suite: PqSigSuiteV2;
  readonly mlDsa65PublicKey: string;
  readonly mlDsa65SecretKey: string;
  readonly hybridFingerprintSha384: string;
  readonly hybridSasFingerprint: string;
  readonly existingEd25519OwnerProfile?: boolean;
}

export async function generateOwnerControlKeyHybridP256V2(
  keyId: string = randomUUID(),
): Promise<HybridControlKeyPairV2> {
  const classical = generateOwnerControlKeyP256(keyId);
  const classicalBytes = pqDecodeBase64Url(classical.publicKey, {
    exactBytes: PQ_P256_PUBLIC_KEY_BYTES,
    fieldName: "publicKey",
  });
  const dsa = mlDsa65GenerateKeyPair();
  try {
    const { fingerprintSha384, sasFingerprint } = await pqComputeHybridKeyFingerprint({
      role: "owner",
      suite: "ecdsa-p256+ml-dsa-65",
      classicalPublicKey: classicalBytes,
      mlDsa65PublicKey: dsa.publicKey,
    });
    return {
      ...classical,
      role: "owner",
      suite: "ecdsa-p256+ml-dsa-65",
      mlDsa65PublicKey: pqEncodeBase64Url(dsa.publicKey),
      mlDsa65SecretKey: pqEncodeBase64Url(dsa.secretKey),
      hybridFingerprintSha384: fingerprintSha384,
      hybridSasFingerprint: sasFingerprint,
    };
  } finally {
    pqZeroBytes(dsa.secretKey);
  }
}

export async function generateOwnerControlKeyHybridEd25519V2(
  keyId: string = randomUUID(),
): Promise<HybridControlKeyPairV2> {
  const classical = generateOwnerControlKeyEd25519(keyId);
  const classicalBytes = pqDecodeBase64Url(classical.publicKey, {
    exactBytes: PQ_ED25519_PUBLIC_KEY_BYTES,
    fieldName: "publicKey",
  });
  const dsa = mlDsa65GenerateKeyPair();
  try {
    const { fingerprintSha384, sasFingerprint } = await pqComputeHybridKeyFingerprint({
      role: "owner",
      suite: "ed25519+ml-dsa-65",
      classicalPublicKey: classicalBytes,
      mlDsa65PublicKey: dsa.publicKey,
    });
    return {
      ...classical,
      role: "owner",
      suite: "ed25519+ml-dsa-65",
      mlDsa65PublicKey: pqEncodeBase64Url(dsa.publicKey),
      mlDsa65SecretKey: pqEncodeBase64Url(dsa.secretKey),
      hybridFingerprintSha384: fingerprintSha384,
      hybridSasFingerprint: sasFingerprint,
      existingEd25519OwnerProfile: true,
    };
  } finally {
    pqZeroBytes(dsa.secretKey);
  }
}

export async function generateDelegatedLeadKeyHybridV2(
  keyId: string = randomUUID(),
): Promise<HybridControlKeyPairV2> {
  const classical = generateOwnerControlKeyEd25519(keyId);
  const classicalBytes = pqDecodeBase64Url(classical.publicKey, {
    exactBytes: PQ_ED25519_PUBLIC_KEY_BYTES,
    fieldName: "publicKey",
  });
  const dsa = mlDsa65GenerateKeyPair();
  try {
    const { fingerprintSha384, sasFingerprint } = await pqComputeHybridKeyFingerprint({
      role: "delegated",
      suite: "ed25519+ml-dsa-65",
      classicalPublicKey: classicalBytes,
      mlDsa65PublicKey: dsa.publicKey,
    });
    return {
      ...classical,
      role: "delegated",
      suite: "ed25519+ml-dsa-65",
      mlDsa65PublicKey: pqEncodeBase64Url(dsa.publicKey),
      mlDsa65SecretKey: pqEncodeBase64Url(dsa.secretKey),
      hybridFingerprintSha384: fingerprintSha384,
      hybridSasFingerprint: sasFingerprint,
    };
  } finally {
    pqZeroBytes(dsa.secretKey);
  }
}

export interface PqAuthoritySigningRoot {
  readonly rootId: string;
  readonly suite: "ed25519+ml-dsa-65";
  readonly ed25519PrivateJwk: JsonWebKey;
  readonly ed25519PublicB64u: string;
  readonly mlDsa65SecretKeyB64u: string;
  readonly mlDsa65PublicKeyB64u: string;
  readonly pin: PqAuthorityRootPin;
}

export async function generatePqAuthoritySigningRoot(
  rootId = `pq-root-${randomUUID().slice(0, 8)}`,
): Promise<PqAuthoritySigningRoot> {
  const edPair = generateKeyPairSync("ed25519");
  const edPubJwk = edPair.publicKey.export({ format: "jwk" }) as { x: string };
  const edPrivJwk = edPair.privateKey.export({ format: "jwk" });
  const edPubBytes = pqDecodeBase64Url(edPubJwk.x, {
    exactBytes: PQ_ED25519_PUBLIC_KEY_BYTES,
    fieldName: "ed25519_pk",
  });
  const dsa = mlDsa65GenerateKeyPair();
  try {
    const fingerprintSha384 = await pqComputeAuthorityRootFingerprint({
      root_id: rootId,
      suite: "ed25519+ml-dsa-65",
      ed25519PublicKey: edPubBytes,
      mlDsa65PublicKey: dsa.publicKey,
    });
    const mlDsaPubB64u = pqEncodeBase64Url(dsa.publicKey);
    const mlDsaSkB64u = pqEncodeBase64Url(dsa.secretKey);
    return {
      rootId,
      suite: "ed25519+ml-dsa-65",
      ed25519PrivateJwk: edPrivJwk,
      ed25519PublicB64u: edPubJwk.x,
      mlDsa65SecretKeyB64u: mlDsaSkB64u,
      mlDsa65PublicKeyB64u: mlDsaPubB64u,
      pin: {
        v: PQ_PROTOCOL_VERSION_V2,
        root_id: rootId,
        suite: "ed25519+ml-dsa-65",
        ed25519_pk: edPubJwk.x,
        ml_dsa_65_pk: mlDsaPubB64u,
        fingerprint_sha384: fingerprintSha384,
      },
    };
  } finally {
    pqZeroBytes(dsa.secretKey);
  }
}

export async function signRelayTicketWithPqAuthority(
  claims: Record<string, unknown> & { readonly iat: number; readonly exp: number },
  es256SigningKey: RelayTicketSigningKey,
  pqRoot: PqAuthoritySigningRoot,
): Promise<{
  readonly ticket: string;
  readonly pq_authority: PqAuthorityAttestationV2Carrier;
}> {
  const ticket = signRelayTicketJwt(claims, es256SigningKey);
  const edPriv = createPrivateKey({ key: pqRoot.ed25519PrivateJwk, format: "jwk" });
  const dsaPriv = pqDecodeBase64Url(pqRoot.mlDsa65SecretKeyB64u, {
    exactBytes: PQ_ML_DSA_65_SECRET_KEY_BYTES,
    fieldName: "mlDsa65SecretKey",
  });
  try {
    const pqAuthority = await signRelayTicketAuthorityV2({
      root_id: pqRoot.rootId,
      suite: pqRoot.suite,
      ticket_jwt: ticket,
      issued_at_sec: claims.iat,
      expires_at_sec: claims.exp,
      signEd25519: (msg) => new Uint8Array(sign(null, msg, edPriv)),
      mlDsa65SecretKey: dsaPriv,
    });
    return { ticket, pq_authority: pqAuthority };
  } finally {
    pqZeroBytes(dsaPriv);
  }
}

/**
 * Dual-verify a Producer Relay Ticket:
 * - Always verifies classical ES256 JWT against `jwks`.
 * - Whenever `pqAuthorityPins` is active (non-null/non-undefined), REQUIRES a valid
 *   `pqAuthorityAttestation` verified over canonical LP bytes under a pinned PQ signing root.
 *   Fails closed on missing or invalid PQ component.
 */
export async function verifyProducerRelayTicketWithPqAuthority(params: {
  readonly token: string;
  readonly jwks: RelayVerifyJwks;
  readonly pqAuthorityPins?: PqAuthorityRootPinSet | null;
  readonly pqAuthorityAttestation?: unknown;
  readonly nowSec?: number;
}): Promise<ProducerRelayTicketClaims> {
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const claims = verifyProducerRelayTicketJwt(params.token, params.jwks, nowSec);
  if (params.pqAuthorityPins !== undefined && params.pqAuthorityPins !== null) {
    if (params.pqAuthorityAttestation === undefined || params.pqAuthorityAttestation === null) {
      throw new BrokerCryptoError(
        "missing_pq_authority_signature",
        "Active PQ authority pin requires a dual-verified PQ authority signature on relay tickets.",
        401,
      );
    }
    const pqCheck = await verifyRelayTicketAuthorityV2({
      ticket_jwt: params.token,
      expected_iat_sec: claims.iat,
      expected_exp_sec: claims.exp,
      attestation: params.pqAuthorityAttestation,
      pinnedRoots: params.pqAuthorityPins,
      nowSec,
    });
    if (!pqCheck.ok) {
      throw new BrokerCryptoError(
        "pq_authority_verification_failed",
        `Relay ticket PQ authority dual verification failed (${pqCheck.reason}).`,
        401,
      );
    }
  }
  return claims;
}
