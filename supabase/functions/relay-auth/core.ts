/**
 * Core HTTP, cryptographic, and authorization contract for `supabase/functions/relay-auth`.
 *
 * Pure Web Standard implementation (zero Deno-only globals or external packages) so
 * both the Deno edge runtime and Node security-witness suites exercise the exact same
 * handler, ES256/Ed25519 verification, JWKS projection, and fail-closed gates.
 */
import { presentsAdminCredential } from "../_shared/admin-credential-boundary.ts";
import { readBoundedJson } from "../_shared/bounded-json.ts";
import {
  type GrantStatusAuthorityPayloadV2,
  type LoadedPqAuthoritySigningKey,
  type PqAuthorityAttestationV2Carrier,
  type PqAuthorityRootPin,
  type PqAuthorityRootPinSet,
  type PqDsa65Backend,
  buildGrantStatusAuthorityV2PreimageEdge,
  buildRelayTicketAuthorityV2PreimageEdge,
  encodeBase64UrlEdge,
  loadPqAuthoritySigningKey,
  signGrantStatusAuthorityV2Edge,
  signRelayTicketAuthorityV2Edge,
  validatePqAuthorityRootPinSetEdge,
  verifyDeviceAttestationV2Edge,
  verifyGrantStatusAuthorityV2Edge,
  verifyRelayTicketAuthorityV2Edge,
} from "../_shared/pq-authority.ts";
import {
  commandAllowedOrigins,
  withCommandCors,
} from "../command/cors.ts";

export const RELAY_TICKET_ISSUER = "commonswarm-edge";
export const RELAY_TICKET_AUDIENCE = "commonswarm-host-relay";
export const RELAY_WAKE_ATTESTATION_AUDIENCE = "commonswarm-host-wake";
export const RELAY_TICKET_TTL_SECONDS = 60;
export const HOST_AUTH_MAX_TTL_SECONDS = 15;
export const HOST_AUTH_MAX_STRETCH_SECONDS = 75;
export const HOST_AUTH_MAX_FUTURE_IAT_SKEW_SECONDS = 5;
export const HOST_AUTH_PREIMAGE_PREFIX = "commonswarm-relay-host-auth-v1";
export const HOST_GRANT_STATUS_PREIMAGE_PREFIX =
  "commonswarm-relay-host-grant-status-v1";
/**
 * Signing domains of the two account pairing endpoints. Each host-signed request starts with the
 * domain of the one endpoint it was made for, so a request signed for the ticket mint, for the
 * grant status check or for the other pairing endpoint never verifies here.
 */
export const HOST_CONTROL_KEYS_PREIMAGE_PREFIX =
  "commonswarm-relay-host-control-keys-v1";
export const HOST_ACCOUNT_IDENTITY_PREIMAGE_PREFIX =
  "commonswarm-relay-host-account-identity-v1";
export const HOST_WAKE_ATTESTATION_PREIMAGE_PREFIX =
  "commonswarm-host-wake-attestation-req-v1";
export const HOST_WAKE_STATUS_PREIMAGE_PREFIX =
  "commonswarm-host-wake-status-req-v1";
/** Largest encoded ticket the relay accepts. A larger producer ticket is refused, never trimmed. */
export const RELAY_TICKET_MAX_BYTES = 16_384;
/** Most account trusted key pins one producer ticket may carry. */
export const MAX_CONTROL_KEY_PINS = 32;
/** Most control keys one `POST /host/control-keys` request may ask for. */
export const MAX_HOST_CONTROL_KEY_MATERIAL_IDS = 8;
export const HOST_PAIRING_MODES = ["account_auto", "manual_sas"] as const;
export type HostPairingMode = (typeof HOST_PAIRING_MODES)[number];
const MAX_HOST_IDENTITY_KEY_ID_LENGTH = 128;
export const DELEGATED_LEAD_RELAY_ENABLED_ENV =
  "SWARM_DELEGATED_LEAD_RELAY_ENABLED";
export const DELEGATED_LEAD_V2_PRODUCTION_ENABLED_ENV =
  "SWARM_DELEGATED_LEAD_V2_PRODUCTION_ENABLED";
export const RELAY_PQ_AUTHORITY_SIGNING_KEY_ENV =
  "RELAY_PQ_AUTHORITY_SIGNING_KEY";
export const RELAY_PQ_AUTHORITY_VERIFY_ROOTS_ENV =
  "RELAY_PQ_AUTHORITY_VERIFY_ROOTS";
export const RELAY_PQ_AUTHORITY_SIGNER_URL_ENV =
  "RELAY_PQ_AUTHORITY_SIGNER_URL";
export const RELAY_PQ_AUTHORITY_SIGNER_AUTH_TOKEN_ENV =
  "RELAY_PQ_AUTHORITY_SIGNER_AUTH_TOKEN";
export const RELAY_PQ_AUTHORITY_SIGNER_ROOT_ID_ENV =
  "RELAY_PQ_AUTHORITY_SIGNER_ROOT_ID";
export const RELAY_PQ_AUTHORITY_SIGNER_TIMEOUT_MS = 5_000;
export const RELAY_AUTH_MAX_BODY_BYTES = 16 * 1024;
export const JWKS_CACHE_CONTROL = "public, max-age=300";

const DELEGATED_LEAD_CAPABILITIES: ReadonlySet<string> = new Set([
  "host_status_read",
  "thread_launch",
  "thread_send",
  "thread_interrupt",
  "thread_list",
  "thread_read",
  "binding_create",
  "binding_move",
  "binding_unbind",
]);
const DELEGATED_LEAD_RUNTIME_MODES: ReadonlySet<string> = new Set([
  "approval-required",
  "auto-accept-edits",
  "auto",
]);
const PROVIDER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MANDATORY_OWNER_ONLY_PROVIDER_RE = /^(openclaw|hermes)($|[-_])/;
const ROOT_CONTROL_RE = /[\u0000-\u001f\u007f]/;
const ROOT_DOT_SEGMENT_RE = /(^|\/)(\.|\.\.)(\/|$)/;

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const AGENT_TOKEN_RE = /^swm_agt_[A-Za-z0-9_-]{43}$/;
const BEARER_RE = /^Bearer +([^\s]+)$/i;
const KID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const ED25519_PUBKEY_B64U_RE = /^[A-Za-z0-9_-]{43}$/;
const ED25519_SIG_B64U_RE = /^[A-Za-z0-9_-]{86}$/;
const HOST_NONCE_RE = /^[A-Za-z0-9_-]{16,128}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SHA384_HEX_RE = /^[0-9a-f]{96}$/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export interface PublicEcJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
  kid: string;
  use: "sig";
  alg: "ES256";
}

export interface RelayJwks {
  keys: PublicEcJwk[];
  pq_authority_roots?: PqAuthorityRootPin[];
}

export interface ProducerTicketBinding {
  binding_id: string;
  binding_epoch: number;
  workspace_id: string;
  principal_id: string;
  engine_thread_id_sha256: string;
}

export interface ProducerTicketPeerHost {
  device_id: string;
  device_generation: number;
  identity_pubkey_ed25519: string;
  workspace_ids?: string[];
}

export interface ProducerRelayTicketClaims {
  iss: typeof RELAY_TICKET_ISSUER;
  aud: typeof RELAY_TICKET_AUDIENCE;
  jti: string;
  role: "producer";
  device_id: string;
  device_generation: number;
  owner_user_id: string;
  owner_scope?: "device";
  control_key_epoch: number;
  active_control_key_ids: string[];
  /**
   * Key id to hybrid fingerprint (SHA-384 hex) for the owner's control keys that are active,
   * hybrid and account trusted. Every key is also listed in `active_control_key_ids`.
   */
  control_key_pins?: Record<string, string>;
  bindings: ProducerTicketBinding[];
  owner_workspace_ids?: string[];
  stock_workspace_roles?: Array<"owner" | "admin" | "member" | "viewer">;
  peer_hosts?: ProducerTicketPeerHost[];
  iat: number;
  exp: number;
}

export interface OwnerViewerRelayTicketClaims {
  iss: typeof RELAY_TICKET_ISSUER;
  aud: typeof RELAY_TICKET_AUDIENCE;
  jti: string;
  sub: string;
  role: "viewer";
  lane: "owner";
  device_id: string;
  device_generation: number;
  binding_id: string;
  binding_epoch: number;
  control_key_epoch: number;
  iat: number;
  exp: number;
}

export interface WorkspaceStatusViewerRelayTicketClaims {
  iss: typeof RELAY_TICKET_ISSUER;
  aud: typeof RELAY_TICKET_AUDIENCE;
  jti: string;
  sub: string;
  role: "viewer";
  lane: "workspace_status";
  workspace_id: string;
  iat: number;
  exp: number;
}

export type DelegatedLeadRuntimeMode =
  | "approval-required"
  | "auto-accept-edits"
  | "auto";

export interface DelegatedLeadGrantSnapshot {
  grant_id: string;
  grant_epoch: number;
  workspace_id: string;
  grantor_user_id: string;
  lead_principal_id: string;
  device_id: string;
  device_generation: number;
  delegated_key_id: string;
  delegated_key_fingerprint_sha256: string;
  pq_protocol_floor?: 1 | 2;
  delegated_key_pq_suite?: "ed25519+ml-dsa-65" | null;
  delegated_key_hybrid_fingerprint_sha384?: string | null;
  capabilities: string[];
  allowed_providers: string[];
  max_runtime_mode: DelegatedLeadRuntimeMode;
  allowed_workspace_roots: string[];
  grant_expires_at: string;
}

export interface DelegatedLeadViewerRelayTicketClaims extends DelegatedLeadGrantSnapshot {
  iss: typeof RELAY_TICKET_ISSUER;
  aud: typeof RELAY_TICKET_AUDIENCE;
  jti: string;
  sub: string;
  role: "viewer";
  lane: "delegated_lead";
  control_key_epoch: number;
  iat: number;
  exp: number;
}

export type RelayTicketClaims =
  | ProducerRelayTicketClaims
  | OwnerViewerRelayTicketClaims
  | WorkspaceStatusViewerRelayTicketClaims
  | DelegatedLeadViewerRelayTicketClaims;

export interface LoadedRelaySigningKeys {
  kid: string;
  signingKey: CryptoKey;
  publicJwk: PublicEcJwk;
  jwks: RelayJwks;
}

export type RelayKeyLoadResult =
  | { ok: true; keys: LoadedRelaySigningKeys }
  | { ok: false; reason: string };

export type GoTrueUserVerificationResult =
  | { ok: true; userId: string; sessionId: string }
  | { ok: false; reason: "unauthenticated" | "unavailable" };

export type OwnerTicketContextResult =
  | { status: "unauthenticated" }
  | { status: "not_found" }
  | { status: "forbidden" }
  | {
    status: "ok";
    owner_user_id: string;
    device_id: string;
    device_generation: number;
    binding_id: string;
    binding_epoch: number;
    control_key_epoch: number;
    workspace_id?: string;
    principal_id?: string;
    inbound_policy?: "owner_only" | "workspace_untrusted";
  };

export type WorkspaceStatusContextResult =
  | { status: "unauthenticated" }
  | { status: "forbidden" }
  | {
    status: "ok";
    actor_id: string;
    actor_kind: "user" | "agent";
    workspace_id: string;
  };

export interface HostProducerContext {
  device_id: string;
  device_generation: number;
  owner_user_id: string;
  identity_pubkey_ed25519: string;
  control_key_epoch: number;
  active_control_key_ids: string[];
  /**
   * Absent on a database that predates account pairing (no key is trusted there). Null when the
   * database found more trusted keys than a ticket may pin, which refuses the mint.
   */
  control_key_pins?: Record<string, string> | null;
  bindings: ProducerTicketBinding[];
  owner_workspace_ids?: string[];
  stock_workspace_roles?: ProducerRelayTicketClaims["stock_workspace_roles"];
  peer_hosts?: ProducerTicketPeerHost[];
}

/** Public material of one owner control key, as returned to that owner's own host. */
export interface HostControlKeyMaterial {
  key_id: string;
  client_kind: string;
  public_key_p256: string;
  fingerprint_sha256: string;
  pq_protocol_floor: 1 | 2;
  pq_suite: "ecdsa-p256+ml-dsa-65" | null;
  pq_pubkey_ml_dsa_65: string | null;
  pq_hybrid_fingerprint_sha384: string | null;
}

export interface HostControlKeyMaterialContext {
  device_id: string;
  device_generation: number;
  owner_user_id: string;
  identity_pubkey_ed25519: string;
  control_key_epoch: number;
  keys: HostControlKeyMaterial[];
}

export interface HostWakeAttestationContext {
  device_id: string;
  device_generation: number;
  owner_user_id: string;
  identity_pubkey_ed25519: string;
  binding_id: string;
  binding_epoch: number;
  workspace_id: string;
  principal_id: string;
  signal_id: string;
  channel_id: string | null;
  sender_principal_id: string;
  sender_kind: "user" | "agent";
  signal_kind: string;
  sender_owner_relation: "same_owner" | "cross_owner" | "unknown";
}

export interface WakeAttestationClaims {
  iss: typeof RELAY_TICKET_ISSUER;
  aud: typeof RELAY_WAKE_ATTESTATION_AUDIENCE;
  jti: string;
  owner_user_id: string;
  device_id: string;
  device_generation: number;
  binding_id: string;
  binding_epoch: number;
  workspace_id: string;
  principal_id: string;
  signal_id: string;
  channel_id: string | null;
  sender_principal_id: string;
  sender_kind: "user" | "agent";
  signal_kind: string;
  sender_owner_relation: "same_owner";
  iat: number;
  exp: number;
}

export interface HostAccountIdentityPublication {
  device_id: string;
  device_generation: number;
  identity_pubkey_ed25519: string;
  identity_pubkey_ml_dsa_65: string;
  hybrid_fingerprint_sha384: string;
  identity_key_id: string;
  attestation: Record<string, unknown>;
  pairing_mode: HostPairingMode;
}

export type HostAccountIdentityPublishResult =
  | { status: "invalid" | "identity_mismatch" | "identity_conflict" }
  | {
    status: "published" | "unchanged" | "pairing_mode_updated" | "replaced";
    device_id: string;
    device_generation: number;
    owner_user_id: string;
    hybrid_fingerprint_sha384: string;
    pairing_mode: string;
    published_at: string;
  };

export type DelegatedLeadTicketContextResult =
  | { status: "unauthenticated" }
  | { status: "forbidden" }
  | ({
    status: "ok";
    control_key_epoch: number;
  } & DelegatedLeadGrantSnapshot);

export type HostDelegatedGrantStatusResult =
  | {
    device_id: string;
    device_generation: number;
    owner_user_id: string;
    identity_pubkey_ed25519: string;
    control_key_epoch: number;
    active: false;
    reason: string;
  }
  | {
    device_id: string;
    device_generation: number;
    owner_user_id: string;
    identity_pubkey_ed25519: string;
    control_key_epoch: number;
    active: true;
    grant: DelegatedLeadGrantSnapshot;
  };

export interface RelayAuthStore {
  getOwnerTicketContext(
    callerUserId: string,
    sessionId: string,
    target: { bindingId: string | null; deviceId: string | null },
  ): Promise<OwnerTicketContextResult | null>;
  getWorkspaceStatusContext(
    workspaceId: string,
    auth:
      | { kind: "user"; userId: string; sessionId: string }
      | { kind: "agent"; tokenHash: Uint8Array },
  ): Promise<WorkspaceStatusContextResult | null>;
  getHostProducerContext(
    deviceId: string,
    deviceGeneration: number,
  ): Promise<HostProducerContext | null>;
  consumeWakeNonce?(
    deviceId: string, deviceGeneration: number, digest: Uint8Array, iat: number, exp: number,
  ): Promise<unknown>;
  wakeAllowed?(
    scope: Record<string, string | number | string[]>, grantId: string, generation: number,
    op: HostWakeStatusRequest["op"], channelId: string | null, signalId: string | null,
    leaseId: string | null, publicKey: string,
  ): Promise<unknown>;
  recordHostHeartbeat?(
    deviceId: string,
    deviceGeneration: number,
  ): Promise<void>;
  getDelegatedLeadTicketContext?(
    grantId: string,
    deviceId: string,
    tokenHash: Uint8Array,
  ): Promise<DelegatedLeadTicketContextResult | null>;
  getHostDelegatedGrantStatus?(
    deviceId: string,
    deviceGeneration: number,
    grantId: string,
  ): Promise<HostDelegatedGrantStatusResult | null>;
  /**
   * Device context plus public material for the given key ids (at most 8), restricted to active
   * keys of the device's own owner. An empty id list returns the device context alone. Null when
   * the device is not an active host at that generation.
   */
  getHostControlKeyMaterial?(
    deviceId: string,
    deviceGeneration: number,
    keyIds: readonly string[],
  ): Promise<HostControlKeyMaterialContext | null>;
  /** Null when the device is not an active host at that generation. */
  publishHostAccountIdentity?(
    publication: HostAccountIdentityPublication,
  ): Promise<HostAccountIdentityPublishResult | null>;
  /** Metadata-only delivery context for host-signed same-owner wake attestation. */
  getHostWakeAttestationContext?(params: {
    deviceId: string;
    deviceGeneration: number;
    bindingId: string;
    bindingEpoch: number;
    workspaceId: string;
    principalId: string;
    signalId: string;
  }): Promise<HostWakeAttestationContext | null>;
}

export interface PqAuthoritySignerPort {
  readonly mode: "remote_isolated" | "local_rehearsal";
  readonly activeRootId: string;
  readonly verifyRoots: readonly PqAuthorityRootPin[];
  signRelayTicketAttestation(params: {
    readonly ticket_jwt: string;
    readonly issued_at_sec: number;
    readonly expires_at_sec: number;
  }): Promise<PqAuthorityAttestationV2Carrier>;
  signGrantStatusAttestation(params: {
    readonly issued_at_sec: number;
    readonly expires_at_sec: number;
    readonly status: GrantStatusAuthorityPayloadV2;
  }): Promise<PqAuthorityAttestationV2Carrier>;
}

export interface RemotePqAuthoritySignerOptions {
  readonly signerUrl: string;
  readonly authToken: string;
  readonly activeRootId: string;
  readonly verifyRoots: readonly PqAuthorityRootPin[];
  readonly pqDsaBackend: PqDsa65Backend;
  readonly fetchImpl?: typeof fetch;
  readonly timeoutMs?: number;
  readonly allowInsecureLoopback?: boolean;
}

export interface RelayAuthHandlerDeps {
  getEnv(name: string): string | undefined;
  verifyGoTrueUser(accessToken: string): Promise<GoTrueUserVerificationResult>;
  store: RelayAuthStore;
  nowMs?: () => number;
  randomUuid?: () => string;
  pqDsaBackend?: PqDsa65Backend;
  pqAuthoritySigner?: PqAuthoritySignerPort;
  fetchImpl?: typeof fetch;
}

export function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

export function decodeBase64Url(value: string): Uint8Array<ArrayBuffer> | null {
  if (value.length === 0 || !BASE64URL_RE.test(value)) return null;
  if (value.length % 4 === 1) return null;
  const padded = value.replaceAll("-", "+").replaceAll("_", "/") +
    "=".repeat((4 - (value.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const buffer = new ArrayBuffer(binary.length);
    const out = new Uint8Array(buffer);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    // Reject non-canonical trailing bits so two base64url strings never alias.
    if (encodeBase64Url(out) !== value) return null;
    return out;
  } catch {
    return null;
  }
}

function utf8Bytes(value: string): Uint8Array<ArrayBuffer> {
  const encoded = textEncoder.encode(value);
  const buffer = new ArrayBuffer(encoded.byteLength);
  const out = new Uint8Array(buffer);
  out.set(encoded);
  return out;
}

export async function sha256Bytes(value: string): Promise<Uint8Array<ArrayBuffer>> {
  const digest = await crypto.subtle.digest("SHA-256", utf8Bytes(value));
  return new Uint8Array(digest);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isPositiveSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}

function isNonNegativeSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function hasExactKeys(record: Record<string, unknown>, allowed: readonly string[]): boolean {
  const keys = Object.keys(record);
  if (keys.length !== allowed.length) return false;
  for (const key of allowed) {
    if (!Object.prototype.hasOwnProperty.call(record, key)) return false;
  }
  return true;
}

function parsePublicEcJwk(raw: unknown, allowPrivate: boolean): {
  publicJwk: PublicEcJwk;
  privateD?: string;
} | null {
  if (!isPlainRecord(raw)) return null;
  if (raw.kty !== "EC" || raw.crv !== "P-256") return null;
  if (raw.alg !== undefined && raw.alg !== "ES256") return null;
  if (raw.use !== undefined && raw.use !== "sig") return null;
  if (typeof raw.kid !== "string" || !KID_RE.test(raw.kid)) return null;
  if (typeof raw.x !== "string" || typeof raw.y !== "string") return null;

  const xBytes = decodeBase64Url(raw.x);
  const yBytes = decodeBase64Url(raw.y);
  if (xBytes === null || xBytes.byteLength !== 32) return null;
  if (yBytes === null || yBytes.byteLength !== 32) return null;

  if (!allowPrivate && Object.prototype.hasOwnProperty.call(raw, "d")) {
    return null;
  }

  let privateD: string | undefined;
  if (allowPrivate) {
    if (typeof raw.d !== "string") return null;
    const dBytes = decodeBase64Url(raw.d);
    if (dBytes === null || dBytes.byteLength !== 32) return null;
    privateD = raw.d;
  }

  const publicJwk: PublicEcJwk = {
    kty: "EC",
    crv: "P-256",
    x: raw.x,
    y: raw.y,
    kid: raw.kid,
    use: "sig",
    alg: "ES256",
  };
  return privateD === undefined ? { publicJwk } : { publicJwk, privateD };
}

export async function loadRelaySigningKeys(config: {
  signingJwkRaw: string | undefined;
  fallbackSigningJwkRaw?: string | undefined;
  verifyJwksRaw?: string | undefined;
}): Promise<RelayKeyLoadResult> {
  const rawSigning = (config.signingJwkRaw ?? "").trim() ||
    (config.fallbackSigningJwkRaw ?? "").trim();
  if (!rawSigning) {
    return { ok: false, reason: "missing_signing_key" };
  }

  let parsedSigning: unknown;
  try {
    parsedSigning = JSON.parse(rawSigning);
  } catch {
    return { ok: false, reason: "malformed_signing_key_json" };
  }

  const validated = parsePublicEcJwk(parsedSigning, true);
  if (validated === null || validated.privateD === undefined) {
    return { ok: false, reason: "invalid_signing_jwk" };
  }

  const privateImport: JsonWebKey = {
    kty: "EC",
    crv: "P-256",
    x: validated.publicJwk.x,
    y: validated.publicJwk.y,
    d: validated.privateD,
    ext: false,
    key_ops: ["sign"],
  };
  const publicImport: JsonWebKey = {
    kty: "EC",
    crv: "P-256",
    x: validated.publicJwk.x,
    y: validated.publicJwk.y,
    ext: true,
    key_ops: ["verify"],
  };

  let signingKey: CryptoKey;
  let verifyKey: CryptoKey;
  try {
    signingKey = await crypto.subtle.importKey(
      "jwk",
      privateImport,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
    verifyKey = await crypto.subtle.importKey(
      "jwk",
      publicImport,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    // Self-check that public (x, y) truly corresponds to private scalar d.
    const probe = utf8Bytes("commonswarm-relay-auth-key-self-check");
    const sig = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      signingKey,
      probe,
    );
    if (sig.byteLength !== 64) {
      return { ok: false, reason: "invalid_signing_jwk_signature_size" };
    }
    const verified = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      verifyKey,
      sig,
      probe,
    );
    if (!verified) {
      return { ok: false, reason: "mismatched_signing_keypair" };
    }
  } catch {
    return { ok: false, reason: "invalid_signing_jwk_crypto" };
  }

  const jwksByKid = new Map<string, PublicEcJwk>([
    [validated.publicJwk.kid, validated.publicJwk],
  ]);

  const rawVerify = (config.verifyJwksRaw ?? "").trim();
  if (rawVerify.length > 0) {
    let parsedVerify: unknown;
    try {
      parsedVerify = JSON.parse(rawVerify);
    } catch {
      return { ok: false, reason: "malformed_verify_jwks_json" };
    }
    if (!isPlainRecord(parsedVerify) || !Array.isArray(parsedVerify.keys)) {
      return { ok: false, reason: "invalid_verify_jwks_shape" };
    }
    if (parsedVerify.keys.length === 0 || parsedVerify.keys.length > 16) {
      return { ok: false, reason: "invalid_verify_jwks_count" };
    }
    for (const entry of parsedVerify.keys) {
      const parsedEntry = parsePublicEcJwk(entry, false);
      if (parsedEntry === null) {
        return { ok: false, reason: "invalid_verify_jwk_entry" };
      }
      const existing = jwksByKid.get(parsedEntry.publicJwk.kid);
      if (existing !== undefined) {
        if (existing.x !== parsedEntry.publicJwk.x || existing.y !== parsedEntry.publicJwk.y) {
          return { ok: false, reason: "conflicting_verify_jwk_kid" };
        }
        continue;
      }
      try {
        await crypto.subtle.importKey(
          "jwk",
          {
            kty: "EC",
            crv: "P-256",
            x: parsedEntry.publicJwk.x,
            y: parsedEntry.publicJwk.y,
            ext: true,
            key_ops: ["verify"],
          },
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["verify"],
        );
      } catch {
        return { ok: false, reason: "invalid_verify_jwk_crypto" };
      }
      jwksByKid.set(parsedEntry.publicJwk.kid, parsedEntry.publicJwk);
    }
  }

  return {
    ok: true,
    keys: {
      kid: validated.publicJwk.kid,
      signingKey,
      publicJwk: validated.publicJwk,
      jwks: { keys: [...jwksByKid.values()] },
    },
  };
}

export async function signRelayTicket(
  claims: RelayTicketClaims,
  signing: { kid: string; signingKey: CryptoKey },
): Promise<string> {
  const header = { alg: "ES256", typ: "JWT", kid: signing.kid };
  const headerPart = encodeBase64Url(utf8Bytes(JSON.stringify(header)));
  const payloadPart = encodeBase64Url(utf8Bytes(JSON.stringify(claims)));
  const signingInput = `${headerPart}.${payloadPart}`;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    signing.signingKey,
    utf8Bytes(signingInput),
  );
  const sigBytes = new Uint8Array(signature);
  if (sigBytes.byteLength !== 64) {
    throw new Error("unexpected ES256 signature length");
  }
  return `${signingInput}.${encodeBase64Url(sigBytes)}`;
}

export type VerifyRelayTicketResult =
  | { ok: true; kid: string; claims: RelayTicketClaims; pqAuthorityRootId?: string }
  | { ok: false; reason: string };

export interface VerifyRelayTicketOptions {
  pqAuthorityPins?: PqAuthorityRootPinSet;
  pqAuthorityAttestation?: unknown;
  pqDsaBackend?: PqDsa65Backend;
}

export async function verifyRelayTicket(
  ticket: string,
  jwks: RelayJwks,
  nowSec = Math.floor(Date.now() / 1000),
  options?: VerifyRelayTicketOptions,
): Promise<VerifyRelayTicketResult> {
  const baseResult = await verifyRelayTicketEs256(ticket, jwks, nowSec);
  if (!baseResult.ok) return baseResult;
  if (options?.pqAuthorityPins !== undefined) {
    if (options.pqAuthorityAttestation === undefined || options.pqAuthorityAttestation === null) {
      return { ok: false, reason: "missing_pq_authority_signature" };
    }
    const pqCheck = await verifyRelayTicketAuthorityV2Edge({
      ticket_jwt: ticket,
      expected_iat_sec: baseResult.claims.iat,
      expected_exp_sec: baseResult.claims.exp,
      attestation: options.pqAuthorityAttestation,
      pinnedRoots: options.pqAuthorityPins,
      pqDsaBackend: options.pqDsaBackend,
      nowSec,
    });
    if (!pqCheck.ok) {
      return { ok: false, reason: pqCheck.reason };
    }
    return {
      ok: true,
      kid: baseResult.kid,
      claims: baseResult.claims,
      pqAuthorityRootId: pqCheck.rootId,
    };
  }
  return baseResult;
}

async function verifyRelayTicketEs256(
  ticket: string,
  jwks: RelayJwks,
  nowSec: number,
): Promise<VerifyRelayTicketResult> {
  const parts = ticket.split(".");
  if (parts.length !== 3) return { ok: false, reason: "malformed_jwt" };
  const [headerPart, payloadPart, sigPart] = parts as [string, string, string];
  const headerBytes = decodeBase64Url(headerPart);
  const payloadBytes = decodeBase64Url(payloadPart);
  const sigBytes = decodeBase64Url(sigPart);
  if (headerBytes === null || payloadBytes === null || sigBytes === null) {
    return { ok: false, reason: "malformed_base64url" };
  }
  if (sigBytes.byteLength !== 64) {
    return { ok: false, reason: "invalid_signature_length" };
  }

  let header: unknown;
  let payload: unknown;
  try {
    header = JSON.parse(textDecoder.decode(headerBytes));
    payload = JSON.parse(textDecoder.decode(payloadBytes));
  } catch {
    return { ok: false, reason: "malformed_json" };
  }

  if (
    !isPlainRecord(header) ||
    header.alg !== "ES256" ||
    header.typ !== "JWT" ||
    typeof header.kid !== "string" ||
    !KID_RE.test(header.kid)
  ) {
    return { ok: false, reason: "invalid_header" };
  }

  const matchedJwk = jwks.keys.find((key) => key.kid === header.kid);
  if (!matchedJwk) {
    return { ok: false, reason: "unknown_kid" };
  }

  let verified = false;
  try {
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      {
        kty: "EC",
        crv: "P-256",
        x: matchedJwk.x,
        y: matchedJwk.y,
        ext: true,
        key_ops: ["verify"],
      },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    verified = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      sigBytes,
      utf8Bytes(`${headerPart}.${payloadPart}`),
    );
  } catch {
    return { ok: false, reason: "signature_verification_error" };
  }

  if (!verified) {
    return { ok: false, reason: "invalid_signature" };
  }

  if (!isPlainRecord(payload)) {
    return { ok: false, reason: "invalid_claims" };
  }
  if (payload.iss !== RELAY_TICKET_ISSUER || payload.aud !== RELAY_TICKET_AUDIENCE) {
    return { ok: false, reason: "invalid_issuer_or_audience" };
  }
  if (typeof payload.jti !== "string" || !UUID_RE.test(payload.jti)) {
    return { ok: false, reason: "invalid_jti" };
  }
  if (!isPositiveSafeInt(payload.iat) || !isPositiveSafeInt(payload.exp)) {
    return { ok: false, reason: "invalid_timestamps" };
  }
  if (payload.exp <= payload.iat || payload.exp - payload.iat > RELAY_TICKET_TTL_SECONDS) {
    return { ok: false, reason: "invalid_ttl" };
  }
  if (nowSec >= payload.exp) {
    return { ok: false, reason: "ticket_expired" };
  }
  if (payload.iat > nowSec + HOST_AUTH_MAX_FUTURE_IAT_SKEW_SECONDS) {
    return { ok: false, reason: "ticket_not_yet_valid" };
  }

  if (payload.role === "producer") {
    if (
      payload.owner_scope !== undefined &&
      payload.owner_scope !== "device"
    ) {
      return { ok: false, reason: "invalid_producer_claims" };
    }
    const rawBindings =
      payload.owner_scope === "device" && payload.bindings === undefined
        ? []
        : payload.bindings;
    if (
      typeof payload.device_id !== "string" ||
      !UUID_RE.test(payload.device_id) ||
      !isPositiveSafeInt(payload.device_generation) ||
      typeof payload.owner_user_id !== "string" ||
      !UUID_RE.test(payload.owner_user_id) ||
      !isPositiveSafeInt(payload.control_key_epoch) ||
      !Array.isArray(payload.active_control_key_ids) ||
      !Array.isArray(rawBindings)
    ) {
      return { ok: false, reason: "invalid_producer_claims" };
    }
    const bindings = validateProducerBindings(rawBindings);
    if (bindings === null) {
      return { ok: false, reason: "invalid_producer_bindings" };
    }
    const ownerWorkspaceIds = validateOwnerWorkspaceIds(payload.owner_workspace_ids);
    if (ownerWorkspaceIds === null) {
      return { ok: false, reason: "invalid_producer_owner_workspaces" };
    }
    const stockWorkspaceRoles = validateStockWorkspaceRoles(payload.stock_workspace_roles, ownerWorkspaceIds);
    if (stockWorkspaceRoles === null) return { ok: false, reason: "invalid_stock_workspace_roles" };
    const peerHosts = validateProducerPeerHosts(payload.peer_hosts, payload.device_id);
    if (peerHosts === null) {
      return { ok: false, reason: "invalid_producer_peer_hosts" };
    }
    const controlKeyPins = payload.control_key_pins === undefined
      ? undefined
      : validateControlKeyPins(payload.control_key_pins, payload.active_control_key_ids);
    if (controlKeyPins === null) {
      return { ok: false, reason: "invalid_producer_control_key_pins" };
    }
    return {
      ok: true,
      kid: header.kid,
      claims: {
        ...(payload as unknown as ProducerRelayTicketClaims),
        bindings,
        ...(ownerWorkspaceIds !== undefined ? { owner_workspace_ids: ownerWorkspaceIds } : {}),
        ...(stockWorkspaceRoles ? { stock_workspace_roles: stockWorkspaceRoles } : {}),
        ...(peerHosts !== undefined ? { peer_hosts: peerHosts } : {}),
        ...(controlKeyPins !== undefined ? { control_key_pins: controlKeyPins } : {}),
      },
    };
  }

  if (payload.role === "viewer" && payload.lane === "owner") {
    if (
      typeof payload.sub !== "string" ||
      !UUID_RE.test(payload.sub) ||
      typeof payload.device_id !== "string" ||
      !UUID_RE.test(payload.device_id) ||
      !isPositiveSafeInt(payload.device_generation) ||
      !isPositiveSafeInt(payload.control_key_epoch) ||
      typeof payload.binding_id !== "string" ||
      (payload.binding_id !== "-" && !UUID_RE.test(payload.binding_id)) ||
      !isNonNegativeSafeInt(payload.binding_epoch) ||
      (payload.binding_id === "-" ? payload.binding_epoch !== 0 : payload.binding_epoch < 1)
    ) {
      return { ok: false, reason: "invalid_owner_viewer_claims" };
    }
    return {
      ok: true,
      kid: header.kid,
      claims: payload as unknown as OwnerViewerRelayTicketClaims,
    };
  }

  if (payload.role === "viewer" && payload.lane === "workspace_status") {
    if (
      typeof payload.sub !== "string" ||
      !UUID_RE.test(payload.sub) ||
      typeof payload.workspace_id !== "string" ||
      !UUID_RE.test(payload.workspace_id)
    ) {
      return { ok: false, reason: "invalid_workspace_viewer_claims" };
    }
    return {
      ok: true,
      kid: header.kid,
      claims: payload as unknown as WorkspaceStatusViewerRelayTicketClaims,
    };
  }

  if (payload.role === "viewer" && payload.lane === "delegated_lead") {
    const grant = validateDelegatedLeadGrantSnapshot(payload);
    if (
      grant === null ||
      typeof payload.sub !== "string" ||
      !UUID_RE.test(payload.sub) ||
      payload.sub.toLowerCase() !== grant.lead_principal_id ||
      !isPositiveSafeInt(payload.control_key_epoch)
    ) {
      return { ok: false, reason: "invalid_delegated_lead_viewer_claims" };
    }
    return {
      ok: true,
      kid: header.kid,
      claims: {
        iss: RELAY_TICKET_ISSUER,
        aud: RELAY_TICKET_AUDIENCE,
        jti: payload.jti,
        sub: payload.sub.toLowerCase(),
        role: "viewer",
        lane: "delegated_lead",
        control_key_epoch: payload.control_key_epoch,
        ...grant,
        iat: payload.iat,
        exp: payload.exp,
      },
    };
  }

  return { ok: false, reason: "unsupported_role_or_lane" };
}

export function validateDelegatedLeadGrantSnapshot(
  raw: unknown,
): DelegatedLeadGrantSnapshot | null {
  if (!isPlainRecord(raw)) return null;
  if (
    typeof raw.grant_id !== "string" ||
    !UUID_RE.test(raw.grant_id) ||
    !isPositiveSafeInt(raw.grant_epoch) ||
    typeof raw.workspace_id !== "string" ||
    !UUID_RE.test(raw.workspace_id) ||
    typeof raw.grantor_user_id !== "string" ||
    !UUID_RE.test(raw.grantor_user_id) ||
    typeof raw.lead_principal_id !== "string" ||
    !UUID_RE.test(raw.lead_principal_id) ||
    typeof raw.device_id !== "string" ||
    !UUID_RE.test(raw.device_id) ||
    !isPositiveSafeInt(raw.device_generation) ||
    typeof raw.delegated_key_id !== "string" ||
    !UUID_RE.test(raw.delegated_key_id) ||
    typeof raw.delegated_key_fingerprint_sha256 !== "string" ||
    !SHA256_HEX_RE.test(raw.delegated_key_fingerprint_sha256) ||
    typeof raw.max_runtime_mode !== "string" ||
    !DELEGATED_LEAD_RUNTIME_MODES.has(raw.max_runtime_mode) ||
    typeof raw.grant_expires_at !== "string" ||
    !Number.isFinite(Date.parse(raw.grant_expires_at))
  ) {
    return null;
  }

  if (
    !Array.isArray(raw.capabilities) ||
    raw.capabilities.length < 1 ||
    raw.capabilities.length > DELEGATED_LEAD_CAPABILITIES.size
  ) {
    return null;
  }
  const capsSeen = new Set<string>();
  for (const item of raw.capabilities) {
    if (typeof item !== "string" || !DELEGATED_LEAD_CAPABILITIES.has(item) || capsSeen.has(item)) {
      return null;
    }
    capsSeen.add(item);
  }

  if (
    !Array.isArray(raw.allowed_providers) ||
    raw.allowed_providers.length < 1 ||
    raw.allowed_providers.length > 16
  ) {
    return null;
  }
  const provSeen = new Set<string>();
  const providers: string[] = [];
  for (const item of raw.allowed_providers) {
    if (typeof item !== "string" || !PROVIDER_RE.test(item)) return null;
    const lower = item.toLowerCase();
    if (MANDATORY_OWNER_ONLY_PROVIDER_RE.test(lower) || provSeen.has(lower)) {
      return null;
    }
    provSeen.add(lower);
    providers.push(item);
  }

  if (
    !Array.isArray(raw.allowed_workspace_roots) ||
    raw.allowed_workspace_roots.length < 1 ||
    raw.allowed_workspace_roots.length > 16
  ) {
    return null;
  }
  const rootSeen = new Set<string>();
  const roots: string[] = [];
  for (const item of raw.allowed_workspace_roots) {
    if (
      typeof item !== "string" ||
      item.length < 2 ||
      item.length > 512 ||
      !item.startsWith("/") ||
      item.endsWith("/") ||
      item.includes("//") ||
      ROOT_CONTROL_RE.test(item) ||
      ROOT_DOT_SEGMENT_RE.test(item) ||
      rootSeen.has(item)
    ) {
      return null;
    }
    rootSeen.add(item);
    roots.push(item);
  }

  let pqFloor: 1 | 2 | undefined;
  let pqSuite: "ed25519+ml-dsa-65" | undefined;
  let pqHybridFp: string | undefined;
  const hasFloor = raw.pq_protocol_floor !== undefined && raw.pq_protocol_floor !== null;
  const hasSuite = raw.delegated_key_pq_suite !== undefined && raw.delegated_key_pq_suite !== null;
  const hasHybridFp =
    raw.delegated_key_hybrid_fingerprint_sha384 !== undefined &&
    raw.delegated_key_hybrid_fingerprint_sha384 !== null;
  if (hasFloor) {
    if (raw.pq_protocol_floor !== 1 && raw.pq_protocol_floor !== 2) return null;
    pqFloor = raw.pq_protocol_floor;
  }
  if (hasSuite || hasHybridFp || pqFloor === 2) {
    if (raw.delegated_key_pq_suite !== "ed25519+ml-dsa-65") return null;
    if (
      typeof raw.delegated_key_hybrid_fingerprint_sha384 !== "string" ||
      !SHA384_HEX_RE.test(raw.delegated_key_hybrid_fingerprint_sha384)
    ) {
      return null;
    }
    if (pqFloor === 1) return null;
    pqFloor = 2;
    pqSuite = "ed25519+ml-dsa-65";
    pqHybridFp = raw.delegated_key_hybrid_fingerprint_sha384.toLowerCase();
  }

  return {
    grant_id: raw.grant_id.toLowerCase(),
    grant_epoch: raw.grant_epoch,
    workspace_id: raw.workspace_id.toLowerCase(),
    grantor_user_id: raw.grantor_user_id.toLowerCase(),
    lead_principal_id: raw.lead_principal_id.toLowerCase(),
    device_id: raw.device_id.toLowerCase(),
    device_generation: raw.device_generation,
    delegated_key_id: raw.delegated_key_id.toLowerCase(),
    delegated_key_fingerprint_sha256: raw.delegated_key_fingerprint_sha256.toLowerCase(),
    ...(pqFloor !== undefined ? { pq_protocol_floor: pqFloor } : {}),
    ...(pqSuite !== undefined ? { delegated_key_pq_suite: pqSuite } : {}),
    ...(pqHybridFp !== undefined ? { delegated_key_hybrid_fingerprint_sha384: pqHybridFp } : {}),
    capabilities: [...capsSeen].sort(),
    allowed_providers: providers.sort(),
    max_runtime_mode: raw.max_runtime_mode as DelegatedLeadRuntimeMode,
    allowed_workspace_roots: roots.sort(),
    grant_expires_at: raw.grant_expires_at,
  };
}

export function buildHostGrantStatusPreimage(params: {
  device_id: string;
  device_generation: number;
  grant_id: string;
  nonce: string;
  iat: number;
  exp: number;
}): string {
  return [
    HOST_GRANT_STATUS_PREIMAGE_PREFIX,
    params.device_id,
    String(params.device_generation),
    params.grant_id,
    params.nonce,
    String(params.iat),
    String(params.exp),
  ].join("\n");
}

export async function signWakeAttestationToken(
  claims: WakeAttestationClaims,
  signing: { kid: string; signingKey: CryptoKey },
): Promise<string> {
  const header = { alg: "ES256", typ: "JWT", kid: signing.kid };
  const headerPart = encodeBase64Url(utf8Bytes(JSON.stringify(header)));
  const payloadPart = encodeBase64Url(utf8Bytes(JSON.stringify(claims)));
  const signingInput = `${headerPart}.${payloadPart}`;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    signing.signingKey,
    utf8Bytes(signingInput),
  );
  const sigBytes = new Uint8Array(signature);
  if (sigBytes.byteLength !== 64) {
    throw new Error("unexpected ES256 signature length");
  }
  return `${signingInput}.${encodeBase64Url(sigBytes)}`;
}

const WAKE_SCOPE_KEYS = [
  "origin", "owner_user_id", "device_id", "device_generation", "workspace_id", "principal_id",
  "binding_id", "binding_epoch", "engine_env_id", "engine_project_id", "engine_thread_id",
  "provider", "channel_ids",
] as const;
const WAKE_SIGNED_KEYS = [
  ...WAKE_SCOPE_KEYS, "grant_id", "generation", "op", "channel_id", "signal_id", "lease_id",
  "nonce", "iat", "exp",
] as const;
const WAKE_OPS = ["seat", "dispatch", "issue", "check", "reply", "observe"] as const;

export interface HostWakeStatusRequest {
  origin: string;
  owner_user_id: string;
  device_id: string;
  device_generation: number;
  workspace_id: string;
  principal_id: string;
  binding_id: string;
  binding_epoch: number;
  engine_env_id: string;
  engine_project_id: string;
  engine_thread_id: string;
  provider: "codex";
  channel_ids: string[];
  grant_id: string;
  generation: number;
  op: (typeof WAKE_OPS)[number];
  channel_id: string | null;
  signal_id: string | null;
  lease_id: string | null;
  nonce: string;
  iat: number;
  exp: number;
  signature: string;
}

export function buildHostWakeStatusPreimage(body: Omit<HostWakeStatusRequest, "signature">): string {
  const values = WAKE_SIGNED_KEYS.map((key) => {
    switch (key) {
      case "engine_env_id":
      case "engine_project_id":
      case "engine_thread_id":
        return encodeBase64Url(utf8Bytes(body[key]));
      case "channel_ids":
        return body.channel_ids.join(",");
      default:
        return body[key] ?? "-";
    }
  });
  return [HOST_WAKE_STATUS_PREIMAGE_PREFIX, ...values].join("\n");
}

function parseFlatWakeJson(json: string): unknown {
  const body: unknown = JSON.parse(json);
  if (!isPlainRecord(body)) return null;
  // In valid JSON every colon outside a string denotes one member. This schema
  // has no nested objects, so any excess over the decoded keys is a duplicate
  // (including escaped aliases) or a forbidden nested member.
  const members = json.replace(/"(?:[^"\\]|\\.)*"/gu, "").match(/:/g);
  return members?.length === Object.keys(body).length ? body : null;
}

function canonicalWakeOrigin(value: unknown): value is string {
  if (typeof value !== "string" || !value.startsWith("https://")) return false;
  try {
    return new URL(value).origin === value;
  } catch {
    return false;
  }
}

function isWakeUuid(value: unknown): value is string {
  return typeof value === "string" && UUID_RE.test(value) && value === value.toLowerCase();
}

function isWakeEngineId(value: unknown): boolean {
  return typeof value === "string" && /^[^\p{Cc}\p{Cs}]{1,128}$/u.test(value);
}

function isWakeStatusRequest(value: unknown): value is HostWakeStatusRequest {
  if (!isPlainRecord(value) || !hasExactKeys(value, [...WAKE_SIGNED_KEYS, "signature"])) return false;
  const channels = value.channel_ids;
  return canonicalWakeOrigin(value.origin) &&
    isWakeUuid(value.owner_user_id) && isWakeUuid(value.device_id) &&
    isPositiveSafeInt(value.device_generation) && isWakeUuid(value.workspace_id) &&
    isWakeUuid(value.principal_id) && isWakeUuid(value.binding_id) && isPositiveSafeInt(value.binding_epoch) &&
    isWakeEngineId(value.engine_env_id) && isWakeEngineId(value.engine_project_id) &&
    isWakeEngineId(value.engine_thread_id) && value.provider === "codex" &&
    Array.isArray(channels) && channels.length >= 1 && channels.length <= 128 &&
    channels.every((id, i) => isWakeUuid(id) && (i === 0 || channels[i - 1] < id)) &&
    isWakeUuid(value.grant_id) && isPositiveSafeInt(value.generation) &&
    WAKE_OPS.some((op) => op === value.op) &&
    [value.channel_id, value.signal_id, value.lease_id].every((id) =>
      value.op === "seat" ? id === null : isWakeUuid(id)
    ) &&
    typeof value.nonce === "string" && decodeBase64Url(value.nonce)?.length === 32 &&
    isPositiveSafeInt(value.iat) && isPositiveSafeInt(value.exp) &&
    typeof value.signature === "string" && decodeBase64Url(value.signature)?.length === 64;
}

export function buildHostWakeAttestationPreimage(params: {
  device_id: string;
  device_generation: number;
  binding_id: string;
  binding_epoch: number;
  workspace_id: string;
  principal_id: string;
  signal_id: string;
  nonce: string;
  iat: number;
  exp: number;
}): string {
  return [
    HOST_WAKE_ATTESTATION_PREIMAGE_PREFIX,
    params.device_id,
    String(params.device_generation),
    params.binding_id,
    String(params.binding_epoch),
    params.workspace_id,
    params.principal_id,
    params.signal_id,
    params.nonce,
    String(params.iat),
    String(params.exp),
  ].join("\n");
}

export function buildHostControlKeysPreimage(params: {
  device_id: string;
  device_generation: number;
  key_ids: readonly string[];
  nonce: string;
  iat: number;
  exp: number;
}): string {
  return [
    HOST_CONTROL_KEYS_PREIMAGE_PREFIX,
    params.device_id,
    String(params.device_generation),
    params.key_ids.join(","),
    params.nonce,
    String(params.iat),
    String(params.exp),
  ].join("\n");
}

/**
 * `attestation_classical_sig` is the Ed25519 half of the attestation's own hybrid signature. It
 * commits to every attestation field, so signing it binds this request to exactly one attestation
 * without a second canonical encoding. `pairing_mode` is not part of the attestation and is bound
 * here.
 */
export function buildHostAccountIdentityPreimage(params: {
  device_id: string;
  device_generation: number;
  pairing_mode: string;
  hybrid_fingerprint_sha384: string;
  attestation_classical_sig: string;
  nonce: string;
  iat: number;
  exp: number;
}): string {
  return [
    HOST_ACCOUNT_IDENTITY_PREIMAGE_PREFIX,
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

export function buildHostAuthPreimage(params: {
  device_id: string;
  device_generation: number;
  nonce: string;
  iat: number;
  exp: number;
}): string {
  return [
    HOST_AUTH_PREIMAGE_PREFIX,
    params.device_id,
    String(params.device_generation),
    params.nonce,
    String(params.iat),
    String(params.exp),
  ].join("\n");
}

export async function verifyHostAuthSignature(params: {
  publicKeyBase64Url: string;
  preimage: string;
  signatureBase64Url: string;
}): Promise<boolean> {
  if (!ED25519_PUBKEY_B64U_RE.test(params.publicKeyBase64Url)) return false;
  if (!ED25519_SIG_B64U_RE.test(params.signatureBase64Url)) return false;
  const pubBytes = decodeBase64Url(params.publicKeyBase64Url);
  const sigBytes = decodeBase64Url(params.signatureBase64Url);
  if (pubBytes === null || pubBytes.byteLength !== 32) return false;
  if (sigBytes === null || sigBytes.byteLength !== 64) return false;

  try {
    const key = await crypto.subtle.importKey(
      "raw",
      pubBytes,
      "Ed25519",
      false,
      ["verify"],
    );
    return await crypto.subtle.verify("Ed25519", key, sigBytes, utf8Bytes(params.preimage));
  } catch {
    return false;
  }
}

export function validateProducerBindings(raw: unknown): ProducerTicketBinding[] | null {
  if (!Array.isArray(raw)) return null;
  const result: ProducerTicketBinding[] = [];
  for (const item of raw) {
    if (!isPlainRecord(item)) return null;
    if (
      !hasExactKeys(item, [
        "binding_id",
        "binding_epoch",
        "workspace_id",
        "principal_id",
        "engine_thread_id_sha256",
      ])
    ) {
      return null;
    }
    if (
      typeof item.binding_id !== "string" ||
      !UUID_RE.test(item.binding_id) ||
      !isPositiveSafeInt(item.binding_epoch) ||
      typeof item.workspace_id !== "string" ||
      !UUID_RE.test(item.workspace_id) ||
      typeof item.principal_id !== "string" ||
      !UUID_RE.test(item.principal_id) ||
      typeof item.engine_thread_id_sha256 !== "string" ||
      !SHA256_HEX_RE.test(item.engine_thread_id_sha256)
    ) {
      return null;
    }
    result.push({
      binding_id: item.binding_id.toLowerCase(),
      binding_epoch: item.binding_epoch,
      workspace_id: item.workspace_id.toLowerCase(),
      principal_id: item.principal_id.toLowerCase(),
      engine_thread_id_sha256: item.engine_thread_id_sha256,
    });
  }
  return result;
}

const MAX_PRODUCER_OWNER_WORKSPACES = 64;
const MAX_PRODUCER_PEER_HOSTS = 32;

export function validateOwnerWorkspaceIds(raw: unknown): string[] | undefined | null {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw) || raw.length > MAX_PRODUCER_OWNER_WORKSPACES) return null;
  const seen = new Set<string>();
  const result: string[] = [];
  for (const id of raw) {
    if (typeof id !== "string" || !UUID_RE.test(id)) return null;
    const normalized = id.toLowerCase();
    if (!seen.has(normalized)) {
      seen.add(normalized);
      result.push(normalized);
    }
  }
  return result;
}

function validateStockWorkspaceRoles(
  raw: unknown,
  workspaces: readonly string[] | undefined,
): ProducerRelayTicketClaims["stock_workspace_roles"] | null {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw) || raw.length !== workspaces?.length ||
      raw.some(role => role !== "owner" && role !== "admin" && role !== "member" && role !== "viewer")) return null;
  return raw;
}

export function validateProducerPeerHosts(
  raw: unknown,
  selfDeviceId?: string,
): ProducerTicketPeerHost[] | undefined | null {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw) || raw.length > MAX_PRODUCER_PEER_HOSTS) return null;
  const normalizedSelf = selfDeviceId ? selfDeviceId.toLowerCase() : null;
  const seen = new Set<string>();
  const result: ProducerTicketPeerHost[] = [];
  for (const item of raw) {
    if (!isPlainRecord(item)) return null;
    const keys = Object.keys(item);
    for (const key of keys) {
      if (
        key !== "device_id" &&
        key !== "device_generation" &&
        key !== "identity_pubkey_ed25519" &&
        key !== "workspace_ids"
      ) {
        return null;
      }
    }
    if (
      typeof item.device_id !== "string" ||
      !UUID_RE.test(item.device_id) ||
      !isPositiveSafeInt(item.device_generation) ||
      typeof item.identity_pubkey_ed25519 !== "string" ||
      !ED25519_PUBKEY_B64U_RE.test(item.identity_pubkey_ed25519)
    ) {
      return null;
    }
    const pubBytes = decodeBase64Url(item.identity_pubkey_ed25519);
    if (pubBytes === null || pubBytes.byteLength !== 32) {
      return null;
    }
    const workspaceIds = validateOwnerWorkspaceIds(item.workspace_ids);
    if (workspaceIds === null) {
      return null;
    }
    const normalizedDeviceId = item.device_id.toLowerCase();
    if (seen.has(normalizedDeviceId)) {
      return null;
    }
    seen.add(normalizedDeviceId);
    if (normalizedSelf !== null && normalizedDeviceId === normalizedSelf) {
      continue;
    }
    result.push({
      device_id: normalizedDeviceId,
      device_generation: item.device_generation,
      identity_pubkey_ed25519: item.identity_pubkey_ed25519,
      ...(workspaceIds !== undefined ? { workspace_ids: workspaceIds } : {}),
    });
  }
  return result;
}

/**
 * Validates a `control_key_pins` map: at most 32 entries, each a control key id that is also in
 * `activeControlKeyIds`, each value a SHA-384 hex fingerprint. Returns the map with lower-case
 * key ids in sorted order, or null when anything is off. It never drops an entry.
 */
export function validateControlKeyPins(
  raw: unknown,
  activeControlKeyIds: readonly unknown[],
): Record<string, string> | null {
  if (!isPlainRecord(raw)) return null;
  const entries = Object.entries(raw);
  if (entries.length > MAX_CONTROL_KEY_PINS) return null;
  const active = new Set<string>();
  for (const id of activeControlKeyIds) {
    if (typeof id !== "string") return null;
    active.add(id.toLowerCase());
  }
  const pins = new Map<string, string>();
  for (const [keyId, fingerprint] of entries) {
    if (
      !UUID_RE.test(keyId) ||
      typeof fingerprint !== "string" ||
      !SHA384_HEX_RE.test(fingerprint)
    ) {
      return null;
    }
    const normalized = keyId.toLowerCase();
    if (!active.has(normalized) || pins.has(normalized)) return null;
    pins.set(normalized, fingerprint);
  }
  const result: Record<string, string> = {};
  for (const keyId of [...pins.keys()].sort()) {
    result[keyId] = pins.get(keyId)!;
  }
  return result;
}

function validateHostControlKeyMaterial(
  raw: unknown,
  requestedKeyIds: ReadonlySet<string>,
): HostControlKeyMaterial[] | null {
  if (!Array.isArray(raw) || raw.length > requestedKeyIds.size) return null;
  const seen = new Set<string>();
  const result: HostControlKeyMaterial[] = [];
  for (const item of raw) {
    if (!isPlainRecord(item)) return null;
    if (
      typeof item.key_id !== "string" ||
      !UUID_RE.test(item.key_id) ||
      typeof item.client_kind !== "string" ||
      item.client_kind.length === 0 ||
      item.client_kind.length > 32 ||
      typeof item.public_key_p256 !== "string" ||
      item.public_key_p256.length === 0 ||
      item.public_key_p256.length > 128 ||
      typeof item.fingerprint_sha256 !== "string" ||
      !SHA256_HEX_RE.test(item.fingerprint_sha256)
    ) {
      return null;
    }
    const keyId = item.key_id.toLowerCase();
    if (!requestedKeyIds.has(keyId) || seen.has(keyId)) return null;
    seen.add(keyId);
    if (item.pq_protocol_floor === 2) {
      if (
        item.pq_suite !== "ecdsa-p256+ml-dsa-65" ||
        typeof item.pq_pubkey_ml_dsa_65 !== "string" ||
        !BASE64URL_RE.test(item.pq_pubkey_ml_dsa_65) ||
        item.pq_pubkey_ml_dsa_65.length > 4096 ||
        typeof item.pq_hybrid_fingerprint_sha384 !== "string" ||
        !SHA384_HEX_RE.test(item.pq_hybrid_fingerprint_sha384)
      ) {
        return null;
      }
      result.push({
        key_id: keyId,
        client_kind: item.client_kind,
        public_key_p256: item.public_key_p256,
        fingerprint_sha256: item.fingerprint_sha256,
        pq_protocol_floor: 2,
        pq_suite: "ecdsa-p256+ml-dsa-65",
        pq_pubkey_ml_dsa_65: item.pq_pubkey_ml_dsa_65,
        pq_hybrid_fingerprint_sha384: item.pq_hybrid_fingerprint_sha384,
      });
      continue;
    }
    if (
      item.pq_protocol_floor !== 1 ||
      (item.pq_suite ?? null) !== null ||
      (item.pq_pubkey_ml_dsa_65 ?? null) !== null ||
      (item.pq_hybrid_fingerprint_sha384 ?? null) !== null
    ) {
      return null;
    }
    result.push({
      key_id: keyId,
      client_kind: item.client_kind,
      public_key_p256: item.public_key_p256,
      fingerprint_sha256: item.fingerprint_sha256,
      pq_protocol_floor: 1,
      pq_suite: null,
      pq_pubkey_ml_dsa_65: null,
      pq_hybrid_fingerprint_sha384: null,
    });
  }
  return result;
}

/** Shared freshness rule of every host-signed request: at most 15 seconds, small future skew. */
function hostSignedRequestIsCurrent(iat: number, exp: number, nowSec: number): boolean {
  return !(
    exp <= iat ||
    exp - iat > HOST_AUTH_MAX_TTL_SECONDS ||
    exp > nowSec + HOST_AUTH_MAX_TTL_SECONDS ||
    iat > nowSec + HOST_AUTH_MAX_FUTURE_IAT_SKEW_SECONDS ||
    nowSec > exp
  );
}

function bearerToken(request: Request): string | null {
  const header = request.headers.get("authorization");
  if (header === null) return null;
  const match = BEARER_RE.exec(header);
  return match?.[1] ?? null;
}

/** Denial-only JWT payload check: reject tokens carrying agent_principal_id on owner lane. */
function jwtClaimsContainAgentPrincipal(token: string): boolean {
  const parts = token.split(".");
  if (parts.length !== 3 || token.length > 16 * 1024) return false;
  const payloadBytes = decodeBase64Url(parts[1]!);
  if (payloadBytes === null) return false;
  try {
    const claims = JSON.parse(textDecoder.decode(payloadBytes));
    return isPlainRecord(claims) &&
      Object.prototype.hasOwnProperty.call(claims, "agent_principal_id");
  } catch {
    return false;
  }
}

function normalizeRelayAuthPath(pathname: string): string {
  if (pathname === "/relay-auth" || pathname === "/relay-auth/") return "/";
  if (pathname.startsWith("/relay-auth/")) return pathname.slice("/relay-auth".length);
  return pathname;
}

function jsonNoStore(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function relayPreflight(): Response {
  return new Response(null, {
    status: 204,
    headers: {
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "access-control-allow-headers": "authorization, content-type, apikey",
      "access-control-max-age": "600",
      "cache-control": "no-store",
    },
  });
}

class BoundedNonceReplayCache {
  private readonly seen = new Map<string, number>();
  private readonly maxEntries = 4096;
  private readonly ttlMs = 90_000;

  /** Returns true if fresh and recorded; false if already seen within TTL. */
  admit(key: string, nowMs: number): boolean {
    for (const [entryKey, expiresAt] of this.seen) {
      if (expiresAt <= nowMs) {
        this.seen.delete(entryKey);
      } else {
        break;
      }
    }
    const existing = this.seen.get(key);
    if (existing !== undefined && existing > nowMs) {
      return false;
    }
    if (this.seen.size >= this.maxEntries) {
      const oldest = this.seen.keys().next().value;
      if (oldest !== undefined) this.seen.delete(oldest);
    }
    this.seen.set(key, nowMs + this.ttlMs);
    return true;
  }
}

const SIGNER_AUTH_TOKEN_INVALID_RE = /[\s\u0000-\u001f\u007f]/;

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.toLowerCase();
  return normalized === "127.0.0.1" || normalized === "localhost" || normalized === "::1" || normalized === "[::1]";
}

function validateRemotePqAuthoritySignerUrl(
  rawUrl: string,
  allowInsecureLoopback: boolean,
): { readonly ok: true; readonly url: string } | { readonly ok: false; readonly reason: string } {
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || trimmed.length > 2048) {
    return { ok: false, reason: "invalid_pq_authority_signer_url" };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: "invalid_pq_authority_signer_url" };
  }
  if (parsed.username !== "" || parsed.password !== "" || parsed.search !== "" || parsed.hash !== "") {
    return { ok: false, reason: "invalid_pq_authority_signer_url" };
  }
  if (parsed.protocol === "https:") {
    return { ok: true, url: parsed.toString() };
  }
  if (parsed.protocol === "http:" && allowInsecureLoopback && isLoopbackHost(parsed.hostname)) {
    return { ok: true, url: parsed.toString() };
  }
  return { ok: false, reason: "insecure_pq_authority_signer_url" };
}

function createLocalPqAuthoritySigner(params: {
  readonly signing: LoadedPqAuthoritySigningKey;
  readonly verifyRoots: readonly PqAuthorityRootPin[];
  readonly pqDsaBackend: PqDsa65Backend;
}): PqAuthoritySignerPort {
  return {
    mode: "local_rehearsal",
    activeRootId: params.signing.root_id,
    verifyRoots: params.verifyRoots,
    async signRelayTicketAttestation(input) {
      return await signRelayTicketAuthorityV2Edge({
        signing: params.signing,
        ticket_jwt: input.ticket_jwt,
        issued_at_sec: input.issued_at_sec,
        expires_at_sec: input.expires_at_sec,
        pqDsaBackend: params.pqDsaBackend,
      });
    },
    async signGrantStatusAttestation(input) {
      return await signGrantStatusAuthorityV2Edge({
        signing: params.signing,
        issued_at_sec: input.issued_at_sec,
        expires_at_sec: input.expires_at_sec,
        status: input.status,
        pqDsaBackend: params.pqDsaBackend,
      });
    },
  };
}

/**
 * Isolated external PQ authority signer adapter for production deployments where
 * authority root private keys (Ed25519 + ML-DSA-65) remain completely outside the
 * Edge worker process.
 *
 * Security invariants:
 * - Zero authority private key bytes ever enter Edge worker memory.
 * - Authenticates over HTTPS (or loopback HTTP only when `allowInsecureLoopback` is
 *   explicitly enabled for local tests) using a bearer token.
 * - Verifies EVERY returned Ed25519 + ML-DSA-65 attestation against the pinned
 *   `activeRootId` in `verifyRoots` before returning; fails closed on any HTTP error,
 *   timeout, malformed body, root mismatch, or signature mismatch.
 */
export function createRemotePqAuthoritySigner(
  options: RemotePqAuthoritySignerOptions,
): PqAuthoritySignerPort {
  const urlCheck = validateRemotePqAuthoritySignerUrl(
    options.signerUrl,
    options.allowInsecureLoopback === true,
  );
  if (!urlCheck.ok) {
    throw new Error(urlCheck.reason);
  }
  const signerUrl = urlCheck.url;
  const authToken = options.authToken.trim();
  if (authToken.length === 0 || SIGNER_AUTH_TOKEN_INVALID_RE.test(authToken)) {
    throw new Error("invalid_pq_authority_signer_auth_token");
  }
  const activePin = options.verifyRoots.find((r) => r.root_id === options.activeRootId);
  if (!activePin) {
    throw new Error("unknown_pq_authority_signer_root_id");
  }
  const activePinSet: PqAuthorityRootPinSet = {
    v: 2,
    roots: [activePin],
  };
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new Error("pq_authority_signer_fetch_unavailable");
  }
  const timeoutMs =
    typeof options.timeoutMs === "number" && Number.isSafeInteger(options.timeoutMs) && options.timeoutMs >= 100
      ? options.timeoutMs
      : RELAY_PQ_AUTHORITY_SIGNER_TIMEOUT_MS;

  async function readBoundedResponseJson(response: Response, maxBytes: number): Promise<unknown> {
    if (!response.body) {
      const text = await response.text();
      if (textEncoder.encode(text).byteLength > maxBytes) {
        throw new Error("pq_authority_signer_oversize_response");
      }
      return JSON.parse(text);
    }
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          throw new Error("pq_authority_signer_oversize_response");
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return JSON.parse(textDecoder.decode(merged));
  }

  async function requestRemoteAttestation(payload: {
    readonly kind: "relay_ticket" | "grant_status";
    readonly issued_at_sec: number;
    readonly expires_at_sec: number;
    readonly preimage: Uint8Array<ArrayBuffer>;
  }): Promise<unknown> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetchImpl(signerUrl, {
        method: "POST",
        redirect: "error",
        headers: {
          authorization: `Bearer ${authToken}`,
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store",
        },
        body: JSON.stringify({
          v: 2,
          kind: payload.kind,
          root_id: activePin!.root_id,
          suite: activePin!.suite,
          issued_at_sec: String(payload.issued_at_sec),
          expires_at_sec: String(payload.expires_at_sec),
          preimage_b64url: encodeBase64UrlEdge(payload.preimage),
        }),
        signal: controller.signal,
      });
      if (response.redirected || (response.status >= 300 && response.status < 400)) {
        throw new Error("pq_authority_signer_redirect_refused");
      }
      if (!response.ok) {
        throw new Error(`pq_authority_signer_http_${response.status}`);
      }
      return await readBoundedResponseJson(response, RELAY_AUTH_MAX_BODY_BYTES);
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    mode: "remote_isolated",
    activeRootId: activePin.root_id,
    verifyRoots: options.verifyRoots,
    async signRelayTicketAttestation(input) {
      const preimage = buildRelayTicketAuthorityV2PreimageEdge({
        root_id: activePin.root_id,
        suite: activePin.suite,
        ticket_jwt: input.ticket_jwt,
        issued_at_sec: BigInt(input.issued_at_sec),
        expires_at_sec: BigInt(input.expires_at_sec),
      });
      const candidate = await requestRemoteAttestation({
        kind: "relay_ticket",
        issued_at_sec: input.issued_at_sec,
        expires_at_sec: input.expires_at_sec,
        preimage,
      });
      const verified = await verifyRelayTicketAuthorityV2Edge({
        ticket_jwt: input.ticket_jwt,
        expected_iat_sec: input.issued_at_sec,
        expected_exp_sec: input.expires_at_sec,
        attestation: candidate,
        pinnedRoots: activePinSet,
        pqDsaBackend: options.pqDsaBackend,
      });
      if (!verified.ok || verified.rootId !== activePin.root_id) {
        throw new Error(
          `pq_authority_remote_verification_failed:${verified.ok ? "root_id_mismatch" : verified.reason}`,
        );
      }
      return candidate as PqAuthorityAttestationV2Carrier;
    },
    async signGrantStatusAttestation(input) {
      const preimage = await buildGrantStatusAuthorityV2PreimageEdge({
        root_id: activePin.root_id,
        suite: activePin.suite,
        issued_at_sec: BigInt(input.issued_at_sec),
        expires_at_sec: BigInt(input.expires_at_sec),
        status: input.status,
      });
      const candidate = await requestRemoteAttestation({
        kind: "grant_status",
        issued_at_sec: input.issued_at_sec,
        expires_at_sec: input.expires_at_sec,
        preimage,
      });
      const verified = await verifyGrantStatusAuthorityV2Edge({
        status: input.status,
        expected_iat_sec: input.issued_at_sec,
        expected_exp_sec: input.expires_at_sec,
        attestation: candidate,
        pinnedRoots: activePinSet,
        pqDsaBackend: options.pqDsaBackend,
      });
      if (!verified.ok || verified.rootId !== activePin.root_id) {
        throw new Error(
          `pq_authority_remote_verification_failed:${verified.ok ? "root_id_mismatch" : verified.reason}`,
        );
      }
      return candidate as PqAuthorityAttestationV2Carrier;
    },
  };
}

type PqAuthorityLoadState =
  | { readonly ok: true; readonly configured: false }
  | {
    readonly ok: true;
    readonly configured: true;
    readonly signer: PqAuthoritySignerPort;
    readonly verifyRoots: readonly PqAuthorityRootPin[];
  }
  | { readonly ok: false; readonly reason: string };

async function loadPqAuthorityStateFromConfig(params: {
  readonly signingKeyJson: string | undefined;
  readonly verifyRootsJson: string | undefined;
  readonly signerUrl: string | undefined;
  readonly signerAuthToken: string | undefined;
  readonly signerRootId: string | undefined;
  readonly allowInsecureLoopback: boolean;
  readonly pqDsaBackend?: PqDsa65Backend;
  readonly injectedSigner?: PqAuthoritySignerPort;
  readonly fetchImpl?: typeof fetch;
}): Promise<PqAuthorityLoadState> {
  if (params.injectedSigner) {
    if (!params.pqDsaBackend) {
      return { ok: false, reason: "pq_authority_backend_unavailable" };
    }
    const validated = await validatePqAuthorityRootPinSetEdge({
      v: 2,
      roots: [...params.injectedSigner.verifyRoots],
    });
    if (!validated.ok) {
      return { ok: false, reason: validated.reason };
    }
    if (!validated.pinSet.roots.some((r) => r.root_id === params.injectedSigner!.activeRootId)) {
      return { ok: false, reason: "unknown_pq_authority_signer_root_id" };
    }
    return {
      ok: true,
      configured: true,
      signer: params.injectedSigner,
      verifyRoots: validated.pinSet.roots,
    };
  }

  const rawSigning = (params.signingKeyJson ?? "").trim();
  const rawVerify = (params.verifyRootsJson ?? "").trim();
  const rawSignerUrl = (params.signerUrl ?? "").trim();
  const rawSignerToken = (params.signerAuthToken ?? "").trim();
  const rawSignerRootId = (params.signerRootId ?? "").trim();

  const hasLocalKey = rawSigning.length > 0;
  const hasRemoteConfig =
    rawSignerUrl.length > 0 || rawSignerToken.length > 0 || rawSignerRootId.length > 0;

  if (hasLocalKey && hasRemoteConfig) {
    return { ok: false, reason: "conflicting_pq_authority_signer_config" };
  }

  if (hasRemoteConfig) {
    if (!params.pqDsaBackend) {
      return { ok: false, reason: "pq_authority_backend_unavailable" };
    }
    if (rawSignerUrl.length === 0) {
      return { ok: false, reason: "missing_pq_authority_signer_url" };
    }
    if (rawSignerToken.length === 0) {
      return { ok: false, reason: "missing_pq_authority_signer_auth_token" };
    }
    if (rawVerify.length === 0) {
      return { ok: false, reason: "missing_pq_authority_verify_roots" };
    }
    let parsedVerify: unknown;
    try {
      parsedVerify = JSON.parse(rawVerify);
    } catch {
      return { ok: false, reason: "malformed_pq_authority_verify_roots_json" };
    }
    const validatedSet = await validatePqAuthorityRootPinSetEdge(parsedVerify);
    if (!validatedSet.ok) {
      return { ok: false, reason: validatedSet.reason };
    }
    let activeRootId = rawSignerRootId;
    if (activeRootId.length === 0) {
      if (validatedSet.pinSet.roots.length !== 1) {
        return { ok: false, reason: "ambiguous_pq_authority_signer_root_id" };
      }
      activeRootId = validatedSet.pinSet.roots[0]!.root_id;
    }
    try {
      const signer = createRemotePqAuthoritySigner({
        signerUrl: rawSignerUrl,
        authToken: rawSignerToken,
        activeRootId,
        verifyRoots: validatedSet.pinSet.roots,
        pqDsaBackend: params.pqDsaBackend,
        fetchImpl: params.fetchImpl,
        allowInsecureLoopback: params.allowInsecureLoopback,
      });
      return {
        ok: true,
        configured: true,
        signer,
        verifyRoots: validatedSet.pinSet.roots,
      };
    } catch (err) {
      return {
        ok: false,
        reason: err instanceof Error ? err.message : "invalid_pq_authority_signer_config",
      };
    }
  }

  if (hasLocalKey) {
    const loaded = await loadPqAuthoritySigningKey({
      signingKeyJson: rawSigning,
      verifyRootsJson: rawVerify,
      pqDsaBackend: params.pqDsaBackend,
    });
    if (!loaded.ok) return loaded;
    if (!loaded.configured) return { ok: true, configured: false };
    return {
      ok: true,
      configured: true,
      signer: createLocalPqAuthoritySigner({
        signing: loaded.signing,
        verifyRoots: loaded.verifyRoots,
        pqDsaBackend: params.pqDsaBackend!,
      }),
      verifyRoots: loaded.verifyRoots,
    };
  }

  if (rawVerify.length > 0) {
    return { ok: false, reason: "pq_authority_signer_unconfigured" };
  }

  return { ok: true, configured: false };
}

export function createRelayAuthHandler(
  deps: RelayAuthHandlerDeps,
): (request: Request) => Promise<Response> {
  const nowMs = deps.nowMs ?? (() => Date.now());
  const randomUuid = deps.randomUuid ?? (() => crypto.randomUUID());
  const nonceCache = new BoundedNonceReplayCache();

  let cachedKeySignature: string | null = null;
  let cachedKeyPromise: Promise<RelayKeyLoadResult> | null = null;
  let cachedPqSignature: string | null = null;
  let cachedPqPromise: Promise<PqAuthorityLoadState> | null = null;

  function resolveKeys(): Promise<RelayKeyLoadResult> {
    const signingJwkRaw = deps.getEnv("RELAY_TICKET_SIGNING_JWK");
    const fallbackSigningJwkRaw = deps.getEnv("RELAY_AUTH_SIGNING_PRIVATE_JWK");
    const verifyJwksRaw = deps.getEnv("RELAY_TICKET_VERIFY_JWKS");
    const signature = JSON.stringify([
      signingJwkRaw ?? "",
      fallbackSigningJwkRaw ?? "",
      verifyJwksRaw ?? "",
    ]);
    if (cachedKeySignature !== signature || cachedKeyPromise === null) {
      cachedKeySignature = signature;
      cachedKeyPromise = loadRelaySigningKeys({
        signingJwkRaw,
        fallbackSigningJwkRaw,
        verifyJwksRaw,
      });
    }
    return cachedKeyPromise;
  }

  function resolvePqAuthority(): Promise<PqAuthorityLoadState> {
    const pqSigningRaw = deps.getEnv(RELAY_PQ_AUTHORITY_SIGNING_KEY_ENV);
    const pqVerifyRaw = deps.getEnv(RELAY_PQ_AUTHORITY_VERIFY_ROOTS_ENV);
    const pqSignerUrl = deps.getEnv(RELAY_PQ_AUTHORITY_SIGNER_URL_ENV);
    const pqSignerAuthToken = deps.getEnv(RELAY_PQ_AUTHORITY_SIGNER_AUTH_TOKEN_ENV);
    const pqSignerRootId = deps.getEnv(RELAY_PQ_AUTHORITY_SIGNER_ROOT_ID_ENV);
    const allowInsecureLoopback = deps.getEnv("SWARM_ENV") === "test";
    const signature = JSON.stringify([
      pqSigningRaw ?? "",
      pqVerifyRaw ?? "",
      pqSignerUrl ?? "",
      pqSignerAuthToken ?? "",
      pqSignerRootId ?? "",
      allowInsecureLoopback ? "1" : "0",
      deps.pqDsaBackend !== undefined ? "1" : "0",
      deps.pqAuthoritySigner !== undefined ? deps.pqAuthoritySigner.activeRootId : "",
    ]);
    if (cachedPqSignature !== signature || cachedPqPromise === null) {
      cachedPqSignature = signature;
      cachedPqPromise = loadPqAuthorityStateFromConfig({
        signingKeyJson: pqSigningRaw,
        verifyRootsJson: pqVerifyRaw,
        signerUrl: pqSignerUrl,
        signerAuthToken: pqSignerAuthToken,
        signerRootId: pqSignerRootId,
        allowInsecureLoopback,
        pqDsaBackend: deps.pqDsaBackend,
        injectedSigner: deps.pqAuthoritySigner,
        fetchImpl: deps.fetchImpl,
      });
    }
    return cachedPqPromise;
  }

  async function maybeSignTicketPqAuthority(params: {
    pqState: PqAuthorityLoadState;
    ticket: string;
    iat: number;
    exp: number;
  }): Promise<
    | { readonly ok: true; readonly attestation: PqAuthorityAttestationV2Carrier | undefined }
    | { readonly ok: false }
  > {
    if (!params.pqState.ok || !params.pqState.configured) {
      return { ok: true, attestation: undefined };
    }
    if (!deps.pqDsaBackend) {
      return { ok: false };
    }
    try {
      const attestation = await params.pqState.signer.signRelayTicketAttestation({
        ticket_jwt: params.ticket,
        issued_at_sec: params.iat,
        expires_at_sec: params.exp,
      });
      const verified = await verifyRelayTicketAuthorityV2Edge({
        ticket_jwt: params.ticket,
        expected_iat_sec: params.iat,
        expected_exp_sec: params.exp,
        attestation,
        pinnedRoots: { v: 2, roots: params.pqState.verifyRoots },
        pqDsaBackend: deps.pqDsaBackend,
      });
      if (!verified.ok || verified.rootId !== params.pqState.signer.activeRootId) {
        return { ok: false };
      }
      return { ok: true, attestation };
    } catch {
      return { ok: false };
    }
  }

  async function maybeSignGrantStatusPqAuthority(params: {
    pqState: PqAuthorityLoadState;
    iat: number;
    exp: number;
    status: GrantStatusAuthorityPayloadV2;
  }): Promise<
    | { readonly ok: true; readonly attestation: PqAuthorityAttestationV2Carrier | undefined }
    | { readonly ok: false }
  > {
    if (!params.pqState.ok || !params.pqState.configured) {
      return { ok: true, attestation: undefined };
    }
    if (!deps.pqDsaBackend) {
      return { ok: false };
    }
    try {
      const attestation = await params.pqState.signer.signGrantStatusAttestation({
        issued_at_sec: params.iat,
        expires_at_sec: params.exp,
        status: params.status,
      });
      const verified = await verifyGrantStatusAuthorityV2Edge({
        status: params.status,
        expected_iat_sec: params.iat,
        expected_exp_sec: params.exp,
        attestation,
        pinnedRoots: { v: 2, roots: params.pqState.verifyRoots },
        pqDsaBackend: deps.pqDsaBackend,
      });
      if (!verified.ok || verified.rootId !== params.pqState.signer.activeRootId) {
        return { ok: false };
      }
      return { ok: true, attestation };
    } catch {
      return { ok: false };
    }
  }

  // The edge owns per-IP bounds. Only authenticated devices reach the shared
  // database rate limit, and this route never uses the isolate's nonce cache.
  async function wakeStatus(request: Request): Promise<Response> {
    if (request.method !== "POST") return jsonNoStore(405, { error: "method_not_allowed" });
    if (deps.getEnv("SWARM_WAKE_STATUS_ENABLED") !== "1") {
      return jsonNoStore(403, { error: "wake_status_disabled" });
    }
    if (request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
      return jsonNoStore(415, { error: "unsupported_media_type" });
    }
    const parsed = await readBoundedJson(request, RELAY_AUTH_MAX_BODY_BYTES, parseFlatWakeJson);
    if (!parsed.ok) return jsonNoStore(413, { error: "payload_too_large" });
    const body = parsed.value;
    if (!isWakeStatusRequest(body)) return jsonNoStore(400, { error: "invalid_request" });

    const origin = deps.getEnv("SUPABASE_URL");
    if (!canonicalWakeOrigin(origin)) return jsonNoStore(503, { error: "temporarily_unavailable" });
    if (body.origin !== origin) return jsonNoStore(401, { error: "unauthenticated" });
    const current = (): boolean => {
      const now = Math.floor(nowMs() / 1000);
      return now < body.exp && hostSignedRequestIsCurrent(body.iat, body.exp, now);
    };
    if (!current()) return jsonNoStore(401, { error: "request_expired" });

    const { store } = deps;
    // The producer RPC excludes non-host, revoked and tombstoned devices.
    const ctx = await store.getHostProducerContext(body.device_id, body.device_generation);
    if (!ctx || ctx.device_id !== body.device_id || ctx.device_generation !== body.device_generation ||
        ctx.owner_user_id !== body.owner_user_id) {
      return jsonNoStore(401, { error: "unauthenticated" });
    }
    const publicKey = ctx.identity_pubkey_ed25519;
    if (typeof publicKey !== "string" || decodeBase64Url(publicKey)?.length !== 32) {
      return jsonNoStore(503, { error: "temporarily_unavailable" });
    }
    const verified = await verifyHostAuthSignature({
      publicKeyBase64Url: publicKey,
      preimage: buildHostWakeStatusPreimage(body),
      signatureBase64Url: body.signature,
    });
    if (!verified) return jsonNoStore(401, { error: "unauthenticated" });

    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", decodeBase64Url(body.nonce)!));
    const outcome = await store.consumeWakeNonce?.(
      body.device_id, body.device_generation, digest, body.iat, body.exp,
    );
    switch (outcome) {
      case "ok": break;
      case "request_expired":
      case "nonce_replayed": return jsonNoStore(401, { error: outcome });
      case "rate_limited": return jsonNoStore(429, { error: "rate_limited" });
      default: return jsonNoStore(503, { error: "temporarily_unavailable" });
    }

    const scope = Object.fromEntries(WAKE_SCOPE_KEYS.map((key) => [key, body[key]]));
    const allowed = await store.wakeAllowed?.(
      scope, body.grant_id, body.generation, body.op, body.channel_id, body.signal_id, body.lease_id, publicKey,
    );
    if (typeof allowed !== "boolean") return jsonNoStore(503, { error: "temporarily_unavailable" });
    // A grant lock may have made us wait past the exclusive deadline.
    if (!current()) return jsonNoStore(401, { error: "request_expired" });
    return allowed ? jsonNoStore(200, { ok: true }) : jsonNoStore(403, { error: "wake_denied" });
  }

  async function handleInner(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const subpath = normalizeRelayAuthPath(url.pathname);

    if (request.method === "OPTIONS") {
      return relayPreflight();
    }

    // Never accept query strings on any relay-auth route (blocks token-in-URL leaks).
    if (url.search.length > 0) {
      return jsonNoStore(400, { error: "query_string_not_allowed" });
    }

    if (subpath === "/host/wake-status") {
      const start = performance.now();
      const response = await wakeStatus(request).catch(() =>
        jsonNoStore(503, { error: "temporarily_unavailable" })
      );
      console.info(JSON.stringify({
        request_id: randomUuid(), route: subpath, status: response.status,
        latency_ms: Math.round(performance.now() - start),
      }));
      return response;
    }

    // 1. Public JWKS endpoint (/.well-known/jwks.json and /jwks).
    if (subpath === "/.well-known/jwks.json" || subpath === "/jwks") {
      if (request.method !== "GET") {
        return jsonNoStore(405, { error: "method_not_allowed" });
      }
      const keyResult = await resolveKeys();
      const pqResult = await resolvePqAuthority();
      if (!keyResult.ok || !pqResult.ok) {
        return jsonNoStore(503, { error: "relay_auth_unconfigured" });
      }
      const jwksBody: RelayJwks = pqResult.configured
        ? {
            keys: keyResult.keys.jwks.keys,
            pq_authority_roots: [...pqResult.verifyRoots],
          }
        : keyResult.keys.jwks;
      return new Response(JSON.stringify(jwksBody), {
        status: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": JWKS_CACHE_CONTROL,
        },
      });
    }

    // Reject admin credentials across all ticket-minting routes.
    if (presentsAdminCredential(request)) {
      return jsonNoStore(401, { error: "unauthenticated" });
    }

    // 2. Host Producer Ticket Mint (POST /host).
    if (subpath === "/host") {
      if (request.method !== "POST") {
        return jsonNoStore(405, { error: "method_not_allowed" });
      }
      const keyResult = await resolveKeys();
      const pqResult = await resolvePqAuthority();
      if (!keyResult.ok || !pqResult.ok) {
        return jsonNoStore(503, { error: "relay_auth_unconfigured" });
      }
      const parsedBody = await readBoundedJson(request, RELAY_AUTH_MAX_BODY_BYTES);
      if (!parsedBody.ok) {
        return jsonNoStore(413, { error: "payload_too_large" });
      }
      const body = parsedBody.value;
      if (
        !isPlainRecord(body) ||
        !hasExactKeys(body, [
          "device_id",
          "device_generation",
          "nonce",
          "iat",
          "exp",
          "signature",
        ])
      ) {
        return jsonNoStore(400, { error: "invalid_request" });
      }
      if (
        typeof body.device_id !== "string" ||
        !UUID_RE.test(body.device_id) ||
        !isPositiveSafeInt(body.device_generation) ||
        typeof body.nonce !== "string" ||
        !HOST_NONCE_RE.test(body.nonce) ||
        !isPositiveSafeInt(body.iat) ||
        !isPositiveSafeInt(body.exp) ||
        typeof body.signature !== "string" ||
        !ED25519_SIG_B64U_RE.test(body.signature)
      ) {
        return jsonNoStore(400, { error: "invalid_request" });
      }

      const currentMs = nowMs();
      const nowSec = Math.floor(currentMs / 1000);
      if (
        body.exp <= body.iat ||
        body.exp - body.iat > HOST_AUTH_MAX_TTL_SECONDS ||
        body.exp > nowSec + HOST_AUTH_MAX_TTL_SECONDS ||
        body.iat > nowSec + HOST_AUTH_MAX_FUTURE_IAT_SKEW_SECONDS ||
        nowSec > body.exp
      ) {
        return jsonNoStore(401, { error: "request_expired" });
      }

      const ticketExp = Math.min(
        nowSec + RELAY_TICKET_TTL_SECONDS,
        body.iat + HOST_AUTH_MAX_STRETCH_SECONDS,
      );
      if (ticketExp <= nowSec) {
        return jsonNoStore(401, { error: "request_expired" });
      }

      const normalizedDeviceId = body.device_id.toLowerCase();
      let ctx: HostProducerContext | null;
      try {
        ctx = await deps.store.getHostProducerContext(
          normalizedDeviceId,
          body.device_generation,
        );
      } catch {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }

      if (ctx === null) {
        return jsonNoStore(401, { error: "unauthenticated" });
      }

      const preimage = buildHostAuthPreimage({
        device_id: body.device_id,
        device_generation: body.device_generation,
        nonce: body.nonce,
        iat: body.iat,
        exp: body.exp,
      });
      const sigOk = await verifyHostAuthSignature({
        publicKeyBase64Url: ctx.identity_pubkey_ed25519,
        preimage,
        signatureBase64Url: body.signature,
      });
      if (!sigOk) {
        return jsonNoStore(401, { error: "unauthenticated" });
      }

      const nonceKey = `${normalizedDeviceId}:${body.device_generation}:${body.nonce}`;
      if (!nonceCache.admit(nonceKey, currentMs)) {
        return jsonNoStore(401, { error: "nonce_replayed" });
      }

      const bindings = validateProducerBindings(ctx.bindings);
      const ownerWorkspaceIds = validateOwnerWorkspaceIds(ctx.owner_workspace_ids);
      const stockWorkspaceRoles = validateStockWorkspaceRoles(ctx.stock_workspace_roles, ownerWorkspaceIds ?? undefined);
      const peerHosts = validateProducerPeerHosts(ctx.peer_hosts, ctx.device_id);
      if (
        bindings === null ||
        ownerWorkspaceIds === null ||
        stockWorkspaceRoles === null ||
        peerHosts === null ||
        !UUID_RE.test(ctx.device_id) ||
        !UUID_RE.test(ctx.owner_user_id) ||
        !isPositiveSafeInt(ctx.device_generation) ||
        !isPositiveSafeInt(ctx.control_key_epoch) ||
        !Array.isArray(ctx.active_control_key_ids) ||
        !ctx.active_control_key_ids.every(
          (id) => typeof id === "string" && UUID_RE.test(id),
        )
      ) {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }

      const activeKeyIds = ctx.active_control_key_ids.map((id) => id.toLowerCase());
      // A database that predates account pairing reports no pins at all, which is an empty map:
      // nothing is trusted there. Anything else that is not a valid map, including the null the
      // database returns above 32 trusted keys, refuses the mint. Pins are never dropped.
      const controlKeyPins = ctx.control_key_pins === undefined
        ? {}
        : validateControlKeyPins(ctx.control_key_pins, activeKeyIds);
      if (controlKeyPins === null) {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }
      const claims: ProducerRelayTicketClaims = {
        iss: RELAY_TICKET_ISSUER,
        aud: RELAY_TICKET_AUDIENCE,
        jti: randomUuid(),
        role: "producer",
        device_id: ctx.device_id.toLowerCase(),
        device_generation: ctx.device_generation,
        owner_user_id: ctx.owner_user_id.toLowerCase(),
        owner_scope: "device",
        control_key_epoch: ctx.control_key_epoch,
        active_control_key_ids: activeKeyIds,
        control_key_pins: controlKeyPins,
        bindings,
        ...(ownerWorkspaceIds !== undefined ? { owner_workspace_ids: ownerWorkspaceIds } : {}),
        ...(stockWorkspaceRoles ? { stock_workspace_roles: stockWorkspaceRoles } : {}),
        ...(peerHosts !== undefined ? { peer_hosts: peerHosts } : {}),
        iat: nowSec,
        exp: ticketExp,
      };

      const ticket = await signRelayTicket(claims, keyResult.keys);
      // The relay refuses a longer ticket, and a ticket with fewer pins than the database holds
      // would silently change which keys a host admits. Refuse the mint instead of trimming.
      if (utf8Bytes(ticket).byteLength > RELAY_TICKET_MAX_BYTES) {
        return jsonNoStore(503, { error: "relay_ticket_too_large" });
      }
      const pqSignResult = await maybeSignTicketPqAuthority({
        pqState: pqResult,
        ticket,
        iat: claims.iat,
        exp: claims.exp,
      });
      if (!pqSignResult.ok) {
        return jsonNoStore(503, { error: "pq_authority_unavailable" });
      }
      if (deps.store.recordHostHeartbeat) {
        try {
          await deps.store.recordHostHeartbeat(
            claims.device_id,
            claims.device_generation,
          );
        } catch {
          // Best-effort heartbeat; transient DB errors must not block ticket minting.
        }
      }
      return jsonNoStore(200, {
        ticket,
        ...(pqSignResult.attestation !== undefined ? { pq_authority: pqSignResult.attestation } : {}),
        role: "producer",
        device_id: claims.device_id,
        device_generation: claims.device_generation,
        owner_user_id: claims.owner_user_id,
        control_key_epoch: claims.control_key_epoch,
        active_control_key_ids: claims.active_control_key_ids,
        bindings: claims.bindings,
        expires_at: new Date(ticketExp * 1000).toISOString(),
        ttl_seconds: ticketExp - nowSec,
      });
    }

    // 2b. Live Host Broker Delegated Grant Status Check (POST /host/grant-status, dark by default).
    if (subpath === "/host/grant-status") {
      if (request.method !== "POST") {
        return jsonNoStore(405, { error: "method_not_allowed" });
      }
      if (deps.getEnv(DELEGATED_LEAD_RELAY_ENABLED_ENV) !== "1") {
        return jsonNoStore(403, { error: "delegated_lead_disabled" });
      }
      const keyResult = await resolveKeys();
      const pqResult = await resolvePqAuthority();
      if (!keyResult.ok || !pqResult.ok) {
        return jsonNoStore(503, { error: "relay_auth_unconfigured" });
      }
      if (typeof deps.store.getHostDelegatedGrantStatus !== "function") {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }
      const parsedBody = await readBoundedJson(request, RELAY_AUTH_MAX_BODY_BYTES);
      if (!parsedBody.ok) {
        return jsonNoStore(413, { error: "payload_too_large" });
      }
      const body = parsedBody.value;
      if (
        !isPlainRecord(body) ||
        !hasExactKeys(body, [
          "device_id",
          "device_generation",
          "grant_id",
          "nonce",
          "iat",
          "exp",
          "signature",
        ])
      ) {
        return jsonNoStore(400, { error: "invalid_request" });
      }
      if (
        typeof body.device_id !== "string" ||
        !UUID_RE.test(body.device_id) ||
        !isPositiveSafeInt(body.device_generation) ||
        typeof body.grant_id !== "string" ||
        !UUID_RE.test(body.grant_id) ||
        typeof body.nonce !== "string" ||
        !HOST_NONCE_RE.test(body.nonce) ||
        !isPositiveSafeInt(body.iat) ||
        !isPositiveSafeInt(body.exp) ||
        typeof body.signature !== "string" ||
        !ED25519_SIG_B64U_RE.test(body.signature)
      ) {
        return jsonNoStore(400, { error: "invalid_request" });
      }

      const currentMs = nowMs();
      const nowSec = Math.floor(currentMs / 1000);
      if (
        body.exp <= body.iat ||
        body.exp - body.iat > HOST_AUTH_MAX_TTL_SECONDS ||
        body.exp > nowSec + HOST_AUTH_MAX_TTL_SECONDS ||
        body.iat > nowSec + HOST_AUTH_MAX_FUTURE_IAT_SKEW_SECONDS ||
        nowSec > body.exp
      ) {
        return jsonNoStore(401, { error: "request_expired" });
      }

      const normalizedDeviceId = body.device_id.toLowerCase();
      const normalizedGrantId = body.grant_id.toLowerCase();
      let ctx: HostDelegatedGrantStatusResult | null;
      try {
        ctx = await deps.store.getHostDelegatedGrantStatus(
          normalizedDeviceId,
          body.device_generation,
          normalizedGrantId,
        );
      } catch {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }
      if (ctx === null) {
        return jsonNoStore(401, { error: "unauthenticated" });
      }

      const preimage = buildHostGrantStatusPreimage({
        device_id: body.device_id,
        device_generation: body.device_generation,
        grant_id: body.grant_id,
        nonce: body.nonce,
        iat: body.iat,
        exp: body.exp,
      });
      const sigOk = await verifyHostAuthSignature({
        publicKeyBase64Url: ctx.identity_pubkey_ed25519,
        preimage,
        signatureBase64Url: body.signature,
      });
      if (!sigOk) {
        return jsonNoStore(401, { error: "unauthenticated" });
      }

      const nonceKey = `grant-status:${normalizedDeviceId}:${body.device_generation}:${body.nonce}`;
      if (!nonceCache.admit(nonceKey, currentMs)) {
        return jsonNoStore(401, { error: "nonce_replayed" });
      }

      if (
        !UUID_RE.test(ctx.device_id) ||
        !isPositiveSafeInt(ctx.device_generation) ||
        !isPositiveSafeInt(ctx.control_key_epoch)
      ) {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }

      const checkedAt = new Date(currentMs).toISOString();
      if (!ctx.active) {
        const reason = typeof ctx.reason === "string" && ctx.reason.length > 0 ? ctx.reason : "inactive";
        const pqSignResult = await maybeSignGrantStatusPqAuthority({
          pqState: pqResult,
          iat: nowSec,
          exp: nowSec + RELAY_TICKET_TTL_SECONDS,
          status: {
            device_id: ctx.device_id.toLowerCase(),
            device_generation: ctx.device_generation,
            grant_id: normalizedGrantId,
            control_key_epoch: ctx.control_key_epoch,
            active: false,
            reason,
            checked_at: checkedAt,
            request_nonce: body.nonce,
          },
        });
        if (!pqSignResult.ok) {
          return jsonNoStore(503, { error: "pq_authority_unavailable" });
        }
        return jsonNoStore(200, {
          active: false,
          reason,
          device_id: ctx.device_id.toLowerCase(),
          device_generation: ctx.device_generation,
          control_key_epoch: ctx.control_key_epoch,
          checked_at: checkedAt,
          ...(pqSignResult.attestation !== undefined
            ? { request_nonce: body.nonce, pq_authority: pqSignResult.attestation }
            : {}),
        });
      }

      const grant = validateDelegatedLeadGrantSnapshot(ctx.grant);
      if (
        grant === null ||
        grant.grant_id !== normalizedGrantId ||
        grant.device_id !== normalizedDeviceId ||
        grant.device_generation !== body.device_generation
      ) {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }

      const pqSignResult = await maybeSignGrantStatusPqAuthority({
        pqState: pqResult,
        iat: nowSec,
        exp: nowSec + RELAY_TICKET_TTL_SECONDS,
        status: {
          device_id: ctx.device_id.toLowerCase(),
          device_generation: ctx.device_generation,
          grant_id: normalizedGrantId,
          control_key_epoch: ctx.control_key_epoch,
          active: true,
          checked_at: checkedAt,
          request_nonce: body.nonce,
          grant,
        },
      });
      if (!pqSignResult.ok) {
        return jsonNoStore(503, { error: "pq_authority_unavailable" });
      }

      return jsonNoStore(200, {
        active: true,
        device_id: ctx.device_id.toLowerCase(),
        device_generation: ctx.device_generation,
        control_key_epoch: ctx.control_key_epoch,
        checked_at: checkedAt,
        grant,
        ...(pqSignResult.attestation !== undefined
          ? { request_nonce: body.nonce, pq_authority: pqSignResult.attestation }
          : {}),
      });
    }

    // 2c. Public control key material for a host (POST /host/control-keys).
    if (subpath === "/host/control-keys") {
      if (request.method !== "POST") {
        return jsonNoStore(405, { error: "method_not_allowed" });
      }
      if (typeof deps.store.getHostControlKeyMaterial !== "function") {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }
      const parsedBody = await readBoundedJson(request, RELAY_AUTH_MAX_BODY_BYTES);
      if (!parsedBody.ok) {
        return jsonNoStore(413, { error: "payload_too_large" });
      }
      const body = parsedBody.value;
      if (
        !isPlainRecord(body) ||
        !hasExactKeys(body, [
          "device_id",
          "device_generation",
          "key_ids",
          "nonce",
          "iat",
          "exp",
          "signature",
        ])
      ) {
        return jsonNoStore(400, { error: "invalid_request" });
      }
      if (
        typeof body.device_id !== "string" ||
        !UUID_RE.test(body.device_id) ||
        !isPositiveSafeInt(body.device_generation) ||
        !Array.isArray(body.key_ids) ||
        body.key_ids.length < 1 ||
        body.key_ids.length > MAX_HOST_CONTROL_KEY_MATERIAL_IDS ||
        !body.key_ids.every((id) => typeof id === "string" && UUID_RE.test(id)) ||
        typeof body.nonce !== "string" ||
        !HOST_NONCE_RE.test(body.nonce) ||
        !isPositiveSafeInt(body.iat) ||
        !isPositiveSafeInt(body.exp) ||
        typeof body.signature !== "string" ||
        !ED25519_SIG_B64U_RE.test(body.signature)
      ) {
        return jsonNoStore(400, { error: "invalid_request" });
      }
      const requestedKeyIds = body.key_ids as string[];
      const normalizedKeyIds = requestedKeyIds.map((id) => id.toLowerCase());
      const requestedKeyIdSet = new Set(normalizedKeyIds);
      if (requestedKeyIdSet.size !== normalizedKeyIds.length) {
        return jsonNoStore(400, { error: "invalid_request" });
      }

      const currentMs = nowMs();
      const nowSec = Math.floor(currentMs / 1000);
      if (!hostSignedRequestIsCurrent(body.iat, body.exp, nowSec)) {
        return jsonNoStore(401, { error: "request_expired" });
      }

      const normalizedDeviceId = body.device_id.toLowerCase();
      let ctx: HostControlKeyMaterialContext | null;
      try {
        ctx = await deps.store.getHostControlKeyMaterial(
          normalizedDeviceId,
          body.device_generation,
          normalizedKeyIds,
        );
      } catch {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }
      if (ctx === null) {
        return jsonNoStore(401, { error: "unauthenticated" });
      }

      const sigOk = await verifyHostAuthSignature({
        publicKeyBase64Url: ctx.identity_pubkey_ed25519,
        preimage: buildHostControlKeysPreimage({
          device_id: body.device_id,
          device_generation: body.device_generation,
          key_ids: requestedKeyIds,
          nonce: body.nonce,
          iat: body.iat,
          exp: body.exp,
        }),
        signatureBase64Url: body.signature,
      });
      if (!sigOk) {
        return jsonNoStore(401, { error: "unauthenticated" });
      }

      const nonceKey = `control-keys:${normalizedDeviceId}:${body.device_generation}:${body.nonce}`;
      if (!nonceCache.admit(nonceKey, currentMs)) {
        return jsonNoStore(401, { error: "nonce_replayed" });
      }

      const keys = validateHostControlKeyMaterial(ctx.keys, requestedKeyIdSet);
      if (
        keys === null ||
        typeof ctx.device_id !== "string" ||
        ctx.device_id.toLowerCase() !== normalizedDeviceId ||
        ctx.device_generation !== body.device_generation ||
        typeof ctx.owner_user_id !== "string" ||
        !UUID_RE.test(ctx.owner_user_id) ||
        !isPositiveSafeInt(ctx.control_key_epoch)
      ) {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }

      // Material only. Which keys a host may admit is decided by the `control_key_pins` claim of
      // a signed producer ticket, never by this response.
      return jsonNoStore(200, {
        device_id: normalizedDeviceId,
        device_generation: ctx.device_generation,
        owner_user_id: ctx.owner_user_id.toLowerCase(),
        control_key_epoch: ctx.control_key_epoch,
        keys,
      });
    }

    // 2d. Host account identity publication (POST /host/account-identity).
    if (subpath === "/host/account-identity") {
      if (request.method !== "POST") {
        return jsonNoStore(405, { error: "method_not_allowed" });
      }
      if (
        typeof deps.store.getHostControlKeyMaterial !== "function" ||
        typeof deps.store.publishHostAccountIdentity !== "function"
      ) {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }
      if (deps.pqDsaBackend === undefined) {
        return jsonNoStore(503, { error: "pq_authority_unavailable" });
      }
      const parsedBody = await readBoundedJson(request, RELAY_AUTH_MAX_BODY_BYTES);
      if (!parsedBody.ok) {
        return jsonNoStore(413, { error: "payload_too_large" });
      }
      const body = parsedBody.value;
      if (
        !isPlainRecord(body) ||
        !hasExactKeys(body, [
          "device_id",
          "device_generation",
          "pairing_mode",
          "hybrid_fingerprint_sha384",
          "attestation",
          "nonce",
          "iat",
          "exp",
          "signature",
        ])
      ) {
        return jsonNoStore(400, { error: "invalid_request" });
      }
      const attestation = body.attestation;
      const attestationSignature = isPlainRecord(attestation) ? attestation.signature : null;
      const attestationClassicalSig = isPlainRecord(attestationSignature)
        ? attestationSignature.classical_sig
        : null;
      if (
        typeof body.device_id !== "string" ||
        !UUID_RE.test(body.device_id) ||
        !isPositiveSafeInt(body.device_generation) ||
        typeof body.pairing_mode !== "string" ||
        !(HOST_PAIRING_MODES as readonly string[]).includes(body.pairing_mode) ||
        typeof body.hybrid_fingerprint_sha384 !== "string" ||
        !SHA384_HEX_RE.test(body.hybrid_fingerprint_sha384) ||
        !isPlainRecord(attestation) ||
        typeof attestationClassicalSig !== "string" ||
        !ED25519_SIG_B64U_RE.test(attestationClassicalSig) ||
        typeof attestation.identity_key_id !== "string" ||
        attestation.identity_key_id.length === 0 ||
        attestation.identity_key_id.length > MAX_HOST_IDENTITY_KEY_ID_LENGTH ||
        typeof body.nonce !== "string" ||
        !HOST_NONCE_RE.test(body.nonce) ||
        !isPositiveSafeInt(body.iat) ||
        !isPositiveSafeInt(body.exp) ||
        typeof body.signature !== "string" ||
        !ED25519_SIG_B64U_RE.test(body.signature)
      ) {
        return jsonNoStore(400, { error: "invalid_request" });
      }
      const pairingMode = body.pairing_mode as HostPairingMode;

      const currentMs = nowMs();
      const nowSec = Math.floor(currentMs / 1000);
      if (!hostSignedRequestIsCurrent(body.iat, body.exp, nowSec)) {
        return jsonNoStore(401, { error: "request_expired" });
      }

      const normalizedDeviceId = body.device_id.toLowerCase();
      let ctx: HostControlKeyMaterialContext | null;
      try {
        ctx = await deps.store.getHostControlKeyMaterial(
          normalizedDeviceId,
          body.device_generation,
          [],
        );
      } catch {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }
      if (ctx === null) {
        return jsonNoStore(401, { error: "unauthenticated" });
      }

      const sigOk = await verifyHostAuthSignature({
        publicKeyBase64Url: ctx.identity_pubkey_ed25519,
        preimage: buildHostAccountIdentityPreimage({
          device_id: body.device_id,
          device_generation: body.device_generation,
          pairing_mode: pairingMode,
          hybrid_fingerprint_sha384: body.hybrid_fingerprint_sha384,
          attestation_classical_sig: attestationClassicalSig,
          nonce: body.nonce,
          iat: body.iat,
          exp: body.exp,
        }),
        signatureBase64Url: body.signature,
      });
      if (!sigOk) {
        return jsonNoStore(401, { error: "unauthenticated" });
      }

      const nonceKey = `account-identity:${normalizedDeviceId}:${body.device_generation}:${body.nonce}`;
      if (!nonceCache.admit(nonceKey, currentMs)) {
        return jsonNoStore(401, { error: "nonce_replayed" });
      }

      if (
        typeof ctx.device_id !== "string" ||
        ctx.device_id.toLowerCase() !== normalizedDeviceId ||
        ctx.device_generation !== body.device_generation ||
        typeof ctx.owner_user_id !== "string" ||
        !UUID_RE.test(ctx.owner_user_id) ||
        typeof ctx.identity_pubkey_ed25519 !== "string" ||
        !ED25519_PUBKEY_B64U_RE.test(ctx.identity_pubkey_ed25519)
      ) {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }

      // The attestation must be the host's own current hybrid self-signature: both halves verify,
      // and it names this owner, this device, this generation and the Ed25519 key the device row
      // holds. The fingerprint is recomputed from the attested key bytes, never taken on trust.
      const attested = await verifyDeviceAttestationV2Edge({
        rawAttestation: attestation,
        expectedOwnerUserId: ctx.owner_user_id,
        expectedDeviceId: normalizedDeviceId,
        expectedDeviceGeneration: body.device_generation,
        expectedIdentityEd25519: ctx.identity_pubkey_ed25519,
        nowMs: currentMs,
        pqDsaBackend: deps.pqDsaBackend,
      });
      if (!attested.ok) {
        if (attested.reason === "pq_authority_unavailable") {
          return jsonNoStore(503, { error: "pq_authority_unavailable" });
        }
        return jsonNoStore(400, {
          error: "invalid_account_identity_attestation",
          reason: attested.reason,
        });
      }
      if (attested.hybridFingerprintSha384 !== body.hybrid_fingerprint_sha384) {
        return jsonNoStore(400, { error: "hybrid_fingerprint_mismatch" });
      }

      let published: HostAccountIdentityPublishResult | null;
      try {
        published = await deps.store.publishHostAccountIdentity({
          device_id: normalizedDeviceId,
          device_generation: body.device_generation,
          identity_pubkey_ed25519: ctx.identity_pubkey_ed25519,
          identity_pubkey_ml_dsa_65: attested.identityMlDsa65Pk,
          hybrid_fingerprint_sha384: attested.hybridFingerprintSha384,
          identity_key_id: attestation.identity_key_id,
          attestation,
          pairing_mode: pairingMode,
        });
      } catch {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }
      if (published === null) {
        return jsonNoStore(401, { error: "unauthenticated" });
      }
      if (published.status === "identity_conflict" || published.status === "identity_mismatch") {
        return jsonNoStore(409, { error: published.status });
      }
      if (
        published.status !== "published" &&
        published.status !== "unchanged" &&
        published.status !== "pairing_mode_updated" &&
        published.status !== "replaced"
      ) {
        return jsonNoStore(400, { error: "invalid_request" });
      }
      if (
        published.hybrid_fingerprint_sha384 !== attested.hybridFingerprintSha384 ||
        published.pairing_mode !== pairingMode ||
        published.device_generation !== body.device_generation
      ) {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }
      return jsonNoStore(200, {
        status: published.status,
        device_id: normalizedDeviceId,
        device_generation: published.device_generation,
        pairing_mode: published.pairing_mode,
        hybrid_fingerprint_sha384: published.hybrid_fingerprint_sha384,
        published_at: published.published_at,
      });
    }

    // 2e. Host-signed same-owner wake attestation (POST /host/wake-attestation).
    if (subpath === "/host/wake-attestation") {
      if (request.method !== "POST") {
        return jsonNoStore(405, { error: "method_not_allowed" });
      }
      if (typeof deps.store.getHostWakeAttestationContext !== "function") {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }
      const keyResult = await resolveKeys();
      if (!keyResult.ok) {
        return jsonNoStore(503, { error: "relay_auth_unconfigured" });
      }
      const parsedBody = await readBoundedJson(request, RELAY_AUTH_MAX_BODY_BYTES);
      if (!parsedBody.ok) {
        return jsonNoStore(413, { error: "payload_too_large" });
      }
      const body = parsedBody.value;
      if (
        !isPlainRecord(body) ||
        !hasExactKeys(body, [
          "device_id",
          "device_generation",
          "binding_id",
          "binding_epoch",
          "workspace_id",
          "principal_id",
          "signal_id",
          "nonce",
          "iat",
          "exp",
          "signature",
        ])
      ) {
        return jsonNoStore(400, { error: "invalid_request" });
      }
      if (
        typeof body.device_id !== "string" ||
        !UUID_RE.test(body.device_id) ||
        !isPositiveSafeInt(body.device_generation) ||
        typeof body.binding_id !== "string" ||
        !UUID_RE.test(body.binding_id) ||
        !isPositiveSafeInt(body.binding_epoch) ||
        typeof body.workspace_id !== "string" ||
        !UUID_RE.test(body.workspace_id) ||
        typeof body.principal_id !== "string" ||
        !UUID_RE.test(body.principal_id) ||
        typeof body.signal_id !== "string" ||
        !UUID_RE.test(body.signal_id) ||
        typeof body.nonce !== "string" ||
        !HOST_NONCE_RE.test(body.nonce) ||
        !isPositiveSafeInt(body.iat) ||
        !isPositiveSafeInt(body.exp) ||
        typeof body.signature !== "string" ||
        !ED25519_SIG_B64U_RE.test(body.signature)
      ) {
        return jsonNoStore(400, { error: "invalid_request" });
      }

      const currentMs = nowMs();
      const nowSec = Math.floor(currentMs / 1000);
      if (!hostSignedRequestIsCurrent(body.iat, body.exp, nowSec)) {
        return jsonNoStore(401, { error: "request_expired" });
      }

      const normalizedDeviceId = body.device_id.toLowerCase();
      const normalizedBindingId = body.binding_id.toLowerCase();
      const normalizedWorkspaceId = body.workspace_id.toLowerCase();
      const normalizedPrincipalId = body.principal_id.toLowerCase();
      const normalizedSignalId = body.signal_id.toLowerCase();

      let ctx: HostWakeAttestationContext | null;
      try {
        ctx = await deps.store.getHostWakeAttestationContext({
          deviceId: normalizedDeviceId,
          deviceGeneration: body.device_generation,
          bindingId: normalizedBindingId,
          bindingEpoch: body.binding_epoch,
          workspaceId: normalizedWorkspaceId,
          principalId: normalizedPrincipalId,
          signalId: normalizedSignalId,
        });
      } catch {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }
      if (ctx === null) {
        return jsonNoStore(401, { error: "unauthenticated" });
      }

      const sigOk = await verifyHostAuthSignature({
        publicKeyBase64Url: ctx.identity_pubkey_ed25519,
        preimage: buildHostWakeAttestationPreimage({
          device_id: body.device_id,
          device_generation: body.device_generation,
          binding_id: body.binding_id,
          binding_epoch: body.binding_epoch,
          workspace_id: body.workspace_id,
          principal_id: body.principal_id,
          signal_id: body.signal_id,
          nonce: body.nonce,
          iat: body.iat,
          exp: body.exp,
        }),
        signatureBase64Url: body.signature,
      });
      if (!sigOk) {
        return jsonNoStore(401, { error: "unauthenticated" });
      }

      const nonceKey = `wake-attestation:${normalizedDeviceId}:${body.device_generation}:${body.nonce}`;
      if (!nonceCache.admit(nonceKey, currentMs)) {
        return jsonNoStore(401, { error: "nonce_replayed" });
      }

      if (
        typeof ctx.device_id !== "string" ||
        ctx.device_id.toLowerCase() !== normalizedDeviceId ||
        ctx.device_generation !== body.device_generation ||
        typeof ctx.binding_id !== "string" ||
        ctx.binding_id.toLowerCase() !== normalizedBindingId ||
        ctx.binding_epoch !== body.binding_epoch ||
        typeof ctx.workspace_id !== "string" ||
        ctx.workspace_id.toLowerCase() !== normalizedWorkspaceId ||
        typeof ctx.principal_id !== "string" ||
        ctx.principal_id.toLowerCase() !== normalizedPrincipalId ||
        typeof ctx.signal_id !== "string" ||
        ctx.signal_id.toLowerCase() !== normalizedSignalId ||
        typeof ctx.owner_user_id !== "string" ||
        !UUID_RE.test(ctx.owner_user_id) ||
        typeof ctx.sender_principal_id !== "string" ||
        !UUID_RE.test(ctx.sender_principal_id) ||
        (ctx.sender_kind !== "user" && ctx.sender_kind !== "agent") ||
        typeof ctx.signal_kind !== "string" ||
        !/^[a-z0-9_-]{1,32}$/.test(ctx.signal_kind) ||
        (ctx.channel_id !== null && (typeof ctx.channel_id !== "string" || !UUID_RE.test(ctx.channel_id)))
      ) {
        return jsonNoStore(503, { error: "temporarily_unavailable" });
      }

      if (ctx.sender_owner_relation !== "same_owner") {
        return jsonNoStore(403, { error: "not_same_owner" });
      }

      const claims: WakeAttestationClaims = {
        iss: RELAY_TICKET_ISSUER,
        aud: RELAY_WAKE_ATTESTATION_AUDIENCE,
        jti: crypto.randomUUID(),
        owner_user_id: ctx.owner_user_id.toLowerCase(),
        device_id: normalizedDeviceId,
        device_generation: body.device_generation,
        binding_id: normalizedBindingId,
        binding_epoch: body.binding_epoch,
        workspace_id: normalizedWorkspaceId,
        principal_id: normalizedPrincipalId,
        signal_id: normalizedSignalId,
        channel_id: ctx.channel_id ? ctx.channel_id.toLowerCase() : null,
        sender_principal_id: ctx.sender_principal_id.toLowerCase(),
        sender_kind: ctx.sender_kind,
        signal_kind: ctx.signal_kind,
        sender_owner_relation: "same_owner",
        iat: nowSec,
        exp: nowSec + RELAY_TICKET_TTL_SECONDS,
      };
      const attestation = await signWakeAttestationToken(claims, keyResult.keys);
      return jsonNoStore(200, {
        attestation,
        ttl_seconds: RELAY_TICKET_TTL_SECONDS,
      });
    }

    // 3. Viewer / Consumer Ticket Mint (POST /).
    if (subpath === "/") {
      if (request.method !== "POST") {
        return jsonNoStore(405, { error: "method_not_allowed" });
      }
      const keyResult = await resolveKeys();
      const pqResult = await resolvePqAuthority();
      if (!keyResult.ok || !pqResult.ok) {
        return jsonNoStore(503, { error: "relay_auth_unconfigured" });
      }

      const token = bearerToken(request);
      if (token === null) {
        return jsonNoStore(401, { error: "unauthenticated" });
      }

      const parsedBody = await readBoundedJson(request, RELAY_AUTH_MAX_BODY_BYTES);
      if (!parsedBody.ok) {
        return jsonNoStore(413, { error: "payload_too_large" });
      }
      const body = parsedBody.value;
      if (!isPlainRecord(body) || typeof body.lane !== "string") {
        return jsonNoStore(400, { error: "invalid_request" });
      }

      const nowSec = Math.floor(nowMs() / 1000);
      const expSec = nowSec + RELAY_TICKET_TTL_SECONDS;

      if (body.lane === "owner") {
        const hasBinding = hasExactKeys(body, ["lane", "binding_id"]);
        const hasDevice = hasExactKeys(body, ["lane", "device_id"]);
        if (!hasBinding && !hasDevice) {
          return jsonNoStore(400, { error: "invalid_request" });
        }

        const bindingId = hasBinding && typeof body.binding_id === "string" && UUID_RE.test(body.binding_id)
          ? body.binding_id.toLowerCase()
          : null;
        const deviceId = hasDevice && typeof body.device_id === "string" && UUID_RE.test(body.device_id)
          ? body.device_id.toLowerCase()
          : null;
        if (bindingId === null && deviceId === null) {
          return jsonNoStore(400, { error: "invalid_request" });
        }

        // Agent and hosted-MCP credentials are never admitted to the Owner lane.
        if (token.startsWith("swm_agt_") || jwtClaimsContainAgentPrincipal(token)) {
          return jsonNoStore(403, { error: "forbidden" });
        }
        if (token.startsWith("swm_")) {
          return jsonNoStore(401, { error: "unauthenticated" });
        }

        let authResult: GoTrueUserVerificationResult;
        try {
          authResult = await deps.verifyGoTrueUser(token);
        } catch {
          return jsonNoStore(503, { error: "auth_unavailable" });
        }
        if (!authResult.ok) {
          return authResult.reason === "unavailable"
            ? jsonNoStore(503, { error: "auth_unavailable" })
            : jsonNoStore(401, { error: "unauthenticated" });
        }
        if (!UUID_RE.test(authResult.userId) || !UUID_RE.test(authResult.sessionId)) {
          return jsonNoStore(401, { error: "unauthenticated" });
        }
        const callerUserId = authResult.userId.toLowerCase();
        const callerSessionId = authResult.sessionId.toLowerCase();

        let ctx: OwnerTicketContextResult | null;
        try {
          ctx = await deps.store.getOwnerTicketContext(callerUserId, callerSessionId, {
            bindingId,
            deviceId,
          });
        } catch {
          return jsonNoStore(503, { error: "temporarily_unavailable" });
        }

        if (ctx === null || ctx.status === "not_found") {
          return jsonNoStore(404, { error: "not_found" });
        }
        if (ctx.status === "unauthenticated") {
          return jsonNoStore(401, { error: "unauthenticated" });
        }
        if (ctx.status === "forbidden") {
          return jsonNoStore(403, { error: "forbidden" });
        }

        // Defense-in-depth owner agreement check even after SQL check.
        if (
          ctx.owner_user_id.toLowerCase() !== callerUserId ||
          !UUID_RE.test(ctx.device_id) ||
          !isPositiveSafeInt(ctx.device_generation) ||
          !isPositiveSafeInt(ctx.control_key_epoch) ||
          (ctx.binding_id !== "-" && !UUID_RE.test(ctx.binding_id)) ||
          !isNonNegativeSafeInt(ctx.binding_epoch)
        ) {
          return jsonNoStore(403, { error: "forbidden" });
        }

        const claims: OwnerViewerRelayTicketClaims = {
          iss: RELAY_TICKET_ISSUER,
          aud: RELAY_TICKET_AUDIENCE,
          jti: randomUuid(),
          sub: callerUserId,
          role: "viewer",
          lane: "owner",
          device_id: ctx.device_id.toLowerCase(),
          device_generation: ctx.device_generation,
          binding_id: ctx.binding_id === "-" ? "-" : ctx.binding_id.toLowerCase(),
          binding_epoch: ctx.binding_epoch,
          control_key_epoch: ctx.control_key_epoch,
          iat: nowSec,
          exp: expSec,
        };

        const ticket = await signRelayTicket(claims, keyResult.keys);
        const pqSignResult = await maybeSignTicketPqAuthority({
          pqState: pqResult,
          ticket,
          iat: claims.iat,
          exp: claims.exp,
        });
        if (!pqSignResult.ok) {
          return jsonNoStore(503, { error: "pq_authority_unavailable" });
        }
        return jsonNoStore(200, {
          ticket,
          ...(pqSignResult.attestation !== undefined ? { pq_authority: pqSignResult.attestation } : {}),
          role: "viewer",
          lane: "owner",
          device_id: claims.device_id,
          device_generation: claims.device_generation,
          binding_id: claims.binding_id,
          binding_epoch: claims.binding_epoch,
          control_key_epoch: claims.control_key_epoch,
          expires_at: new Date(expSec * 1000).toISOString(),
          ttl_seconds: RELAY_TICKET_TTL_SECONDS,
        });
      }

      if (body.lane === "workspace_status") {
        if (
          !hasExactKeys(body, ["lane", "workspace_id"]) ||
          typeof body.workspace_id !== "string" ||
          !UUID_RE.test(body.workspace_id)
        ) {
          return jsonNoStore(400, { error: "invalid_request" });
        }
        const workspaceId = body.workspace_id.toLowerCase();

        let auth:
          | { kind: "user"; userId: string; sessionId: string }
          | { kind: "agent"; tokenHash: Uint8Array };
        if (AGENT_TOKEN_RE.test(token)) {
          auth = { kind: "agent", tokenHash: await sha256Bytes(token) };
        } else if (token.startsWith("swm_")) {
          return jsonNoStore(401, { error: "unauthenticated" });
        } else {
          let authResult: GoTrueUserVerificationResult;
          try {
            authResult = await deps.verifyGoTrueUser(token);
          } catch {
            return jsonNoStore(503, { error: "auth_unavailable" });
          }
          if (!authResult.ok) {
            return authResult.reason === "unavailable"
              ? jsonNoStore(503, { error: "auth_unavailable" })
              : jsonNoStore(401, { error: "unauthenticated" });
          }
          if (!UUID_RE.test(authResult.userId) || !UUID_RE.test(authResult.sessionId)) {
            return jsonNoStore(401, { error: "unauthenticated" });
          }
          auth = {
            kind: "user",
            userId: authResult.userId.toLowerCase(),
            sessionId: authResult.sessionId.toLowerCase(),
          };
        }

        let ctx: WorkspaceStatusContextResult | null;
        try {
          ctx = await deps.store.getWorkspaceStatusContext(workspaceId, auth);
        } catch {
          return jsonNoStore(503, { error: "temporarily_unavailable" });
        }

        if (ctx === null || ctx.status === "unauthenticated") {
          return jsonNoStore(401, { error: "unauthenticated" });
        }
        if (ctx.status === "forbidden" || !UUID_RE.test(ctx.actor_id)) {
          return jsonNoStore(403, { error: "forbidden" });
        }

        const claims: WorkspaceStatusViewerRelayTicketClaims = {
          iss: RELAY_TICKET_ISSUER,
          aud: RELAY_TICKET_AUDIENCE,
          jti: randomUuid(),
          sub: ctx.actor_id.toLowerCase(),
          role: "viewer",
          lane: "workspace_status",
          workspace_id: workspaceId,
          iat: nowSec,
          exp: expSec,
        };

        const ticket = await signRelayTicket(claims, keyResult.keys);
        const pqSignResult = await maybeSignTicketPqAuthority({
          pqState: pqResult,
          ticket,
          iat: claims.iat,
          exp: claims.exp,
        });
        if (!pqSignResult.ok) {
          return jsonNoStore(503, { error: "pq_authority_unavailable" });
        }
        return jsonNoStore(200, {
          ticket,
          ...(pqSignResult.attestation !== undefined ? { pq_authority: pqSignResult.attestation } : {}),
          role: "viewer",
          lane: "workspace_status",
          workspace_id: workspaceId,
          expires_at: new Date(expSec * 1000).toISOString(),
          ttl_seconds: RELAY_TICKET_TTL_SECONDS,
        });
      }

      if (body.lane === "delegated_lead") {
        if (deps.getEnv(DELEGATED_LEAD_RELAY_ENABLED_ENV) !== "1") {
          return jsonNoStore(403, { error: "delegated_lead_disabled" });
        }
        if (typeof deps.store.getDelegatedLeadTicketContext !== "function") {
          return jsonNoStore(503, { error: "temporarily_unavailable" });
        }
        if (
          !hasExactKeys(body, ["lane", "grant_id", "device_id"]) ||
          typeof body.grant_id !== "string" ||
          !UUID_RE.test(body.grant_id) ||
          typeof body.device_id !== "string" ||
          !UUID_RE.test(body.device_id)
        ) {
          return jsonNoStore(400, { error: "invalid_request" });
        }

        // Only live local agent credentials may mint delegated_lead viewer tickets.
        if (!AGENT_TOKEN_RE.test(token)) {
          return token.startsWith("swm_")
            ? jsonNoStore(401, { error: "unauthenticated" })
            : jsonNoStore(403, { error: "forbidden" });
        }

        const grantId = body.grant_id.toLowerCase();
        const deviceId = body.device_id.toLowerCase();
        let ctx: DelegatedLeadTicketContextResult | null;
        try {
          ctx = await deps.store.getDelegatedLeadTicketContext(
            grantId,
            deviceId,
            await sha256Bytes(token),
          );
        } catch {
          return jsonNoStore(503, { error: "temporarily_unavailable" });
        }

        if (ctx === null || ctx.status === "unauthenticated") {
          return jsonNoStore(401, { error: "unauthenticated" });
        }
        if (ctx.status === "forbidden") {
          return jsonNoStore(403, { error: "forbidden" });
        }

        const grant = validateDelegatedLeadGrantSnapshot(ctx);
        if (
          grant === null ||
          !isPositiveSafeInt(ctx.control_key_epoch) ||
          grant.grant_id !== grantId ||
          grant.device_id !== deviceId
        ) {
          return jsonNoStore(503, { error: "temporarily_unavailable" });
        }

        if (
          grant.pq_protocol_floor === 2 &&
          (deps.getEnv(DELEGATED_LEAD_V2_PRODUCTION_ENABLED_ENV) !== "1" || !pqResult.configured)
        ) {
          return jsonNoStore(403, { error: "delegated_lead_v2_disabled" });
        }

        const grantExpSec = Math.floor(Date.parse(grant.grant_expires_at) / 1000);
        const boundedExpSec = Math.min(expSec, grantExpSec);
        if (boundedExpSec <= nowSec) {
          return jsonNoStore(403, { error: "forbidden" });
        }

        const claims: DelegatedLeadViewerRelayTicketClaims = {
          iss: RELAY_TICKET_ISSUER,
          aud: RELAY_TICKET_AUDIENCE,
          jti: randomUuid(),
          sub: grant.lead_principal_id,
          role: "viewer",
          lane: "delegated_lead",
          control_key_epoch: ctx.control_key_epoch,
          ...grant,
          iat: nowSec,
          exp: boundedExpSec,
        };

        const ticket = await signRelayTicket(claims, keyResult.keys);
        const pqSignResult = await maybeSignTicketPqAuthority({
          pqState: pqResult,
          ticket,
          iat: claims.iat,
          exp: claims.exp,
        });
        if (!pqSignResult.ok) {
          return jsonNoStore(503, { error: "pq_authority_unavailable" });
        }
        return jsonNoStore(200, {
          ticket,
          ...(pqSignResult.attestation !== undefined ? { pq_authority: pqSignResult.attestation } : {}),
          role: "viewer",
          lane: "delegated_lead",
          grant_id: claims.grant_id,
          grant_epoch: claims.grant_epoch,
          workspace_id: claims.workspace_id,
          lead_principal_id: claims.lead_principal_id,
          device_id: claims.device_id,
          device_generation: claims.device_generation,
          control_key_epoch: claims.control_key_epoch,
          delegated_key_id: claims.delegated_key_id,
          delegated_key_fingerprint_sha256: claims.delegated_key_fingerprint_sha256,
          ...(claims.pq_protocol_floor !== undefined ? { pq_protocol_floor: claims.pq_protocol_floor } : {}),
          ...(claims.delegated_key_pq_suite !== undefined ? { delegated_key_pq_suite: claims.delegated_key_pq_suite } : {}),
          ...(claims.delegated_key_hybrid_fingerprint_sha384 !== undefined
            ? { delegated_key_hybrid_fingerprint_sha384: claims.delegated_key_hybrid_fingerprint_sha384 }
            : {}),
          capabilities: claims.capabilities,
          allowed_providers: claims.allowed_providers,
          max_runtime_mode: claims.max_runtime_mode,
          allowed_workspace_roots: claims.allowed_workspace_roots,
          grant_expires_at: claims.grant_expires_at,
          expires_at: new Date(boundedExpSec * 1000).toISOString(),
          ttl_seconds: boundedExpSec - nowSec,
        });
      }

      return jsonNoStore(400, { error: "invalid_request" });
    }

    return jsonNoStore(404, { error: "not_found" });
  }

  return async (request: Request): Promise<Response> => {
    const allowedOrigins = commandAllowedOrigins(deps.getEnv("SWARM_COMMAND_ALLOWED_ORIGINS"));
    const environment = deps.getEnv("SWARM_ENV");
    const response = await handleInner(request);
    return withCommandCors(request, response, allowedOrigins, environment);
  };
}
