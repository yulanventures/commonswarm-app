/**
 * Cloud Host Control Plane commands (Phase 1.5 PR-P1.5-B).
 *
 * Dedicated module invoked from `supabase/functions/command/index.ts` alongside
 * `register_device`. Pure Web Standard + `postgres` types so both Deno edge
 * runtime and Node PostgreSQL integration tests exercise the exact same handler.
 *
 * Security invariants:
 * - Every command requires a live, verified human user session (`credentialKind === "user"`,
 *   non-null `actor.user`, null `agent`, `identityVerified === true`); agent tokens, join
 *   credentials, and unauthenticated callers are refused (`401`/`403`) before any DB mutation.
 * - `enroll_host_device` verifies the Ed25519 X25519 attestation signature over
 *   `commonswarm-device-x25519-v1\n<device_id>\n<device_generation>\n<secret_box_pubkey_x25519>`
 *   server-side via WebCrypto before persisting and enforces monotonic `device_generation`.
 * - `register_owner_control_key` validates the raw 65-byte uncompressed P-256 public key on
 *   curve via WebCrypto and computes `fingerprint_sha256` strictly from the decoded bytes,
 *   rejecting any caller-supplied fingerprint mismatch.
 * - `revoke_host_device` atomically revokes the device, records its device tombstone, and
 *   revokes all active `agent_thread_bindings` on that device in the same transaction.
 * - `revoke_owner_control_key` irreversibly revokes the key (trigger
 *   `owner_control_keys_bump_device_epoch` atomically bumps `control_key_epoch` on all active
 *   devices for the owner) and returns the bumped `control_key_epoch`.
 * - `bind_agent_thread`, `move_agent_thread_binding`, and `unbind_agent_thread` enforce
 *   owner-only ownership, live workspace/seat/device liveness, SHA-256 commitment over
 *   `<engine_env_id>:<engine_thread_id>`, and strict expected-epoch CAS (`409 epoch_mismatch`).
 * - Every accepted and refused decision writes an audit row via `insertAudit`.
 */
import type postgres from "postgres";
import {
  FRESH_INTERACTIVE_AUTH_CLOCK_SKEW_SECONDS,
  FRESH_PRIMARY_SIGN_IN_SECONDS,
  hasFreshPrimarySignIn,
} from "./fresh-auth.ts";
import {
  type PqDsa65Backend,
  verifyDeviceAttestationV2Edge,
  verifyOwnerControlKeyPopV2Edge,
} from "../_shared/pq-authority.ts";

export interface HostControlPlaneCommandInput {
  command_id?: unknown;
  client_version?: unknown;
  client_build?: unknown;
  workspace_id?: unknown;
  stream?: unknown;
  command?: unknown;
  [key: string]: unknown;
}

export interface HostControlPlaneCommandResult {
  status: number;
  headers?: Record<string, string>;
  body: Record<string, unknown>;
}

export type HostControlPlaneSql = postgres.TransactionSql<Record<string, unknown>>;

export const HOST_CONTROL_PLANE_COMMAND_KINDS = [
  "enroll_host_device",
  "revoke_host_device",
  "register_owner_control_key",
  "revoke_owner_control_key",
  "bind_agent_thread",
  "reconcile_channel_wake_policy",
  "move_agent_thread_binding",
  "unbind_agent_thread",
] as const;

export type HostControlPlaneCommandKind =
  (typeof HOST_CONTROL_PLANE_COMMAND_KINDS)[number];

const HOST_CONTROL_PLANE_KIND_SET: ReadonlySet<string> = new Set(
  HOST_CONTROL_PLANE_COMMAND_KINDS,
);

export function isHostControlPlaneCommandKind(
  kind: unknown,
): kind is HostControlPlaneCommandKind {
  return typeof kind === "string" && HOST_CONTROL_PLANE_KIND_SET.has(kind);
}

export const DEVICE_X25519_ATTESTATION_DOMAIN = "commonswarm-device-x25519-v1";
export const HOST_CONTROL_KEY_CLIENT_KINDS = [
  "web",
  "desktop",
  "mobile",
  "cli",
] as const;
export type HostControlKeyClientKind =
  (typeof HOST_CONTROL_KEY_CLIENT_KINDS)[number];

export const HOST_BINDING_INBOUND_POLICIES = [
  "owner_only",
  "workspace_untrusted",
] as const;
export type HostBindingInboundPolicy =
  (typeof HOST_BINDING_INBOUND_POLICIES)[number];

export const HOST_BINDING_WAKE_THREAD_MODES = [
  "inbox",
  "new_thread",
] as const;
export type HostBindingWakeThreadMode =
  (typeof HOST_BINDING_WAKE_THREAD_MODES)[number];

export interface HostControlPlaneAuthContext {
  credentialKind: "user" | "agent" | "hosted_seat";
  actor: {
    user: string | null;
    agent_principal: string | null;
    run: string | null;
  };
  agent: unknown | null;
  identityVerified: boolean;
  /**
   * Newest primary sign-in of the presented human session, in epoch seconds.
   * Absent or null means no fresh primary sign-in can be shown, which refuses
   * every account trust request.
   */
  primarySignInAtSeconds?: number | null;
}

export interface HostControlPlaneAuditEntry {
  auth: HostControlPlaneAuthContext;
  commandKind: string;
  workspaceId?: string | null;
  streamId?: string | null;
  outcome: string;
  reason?: string | null;
  detail?: string | null;
}

export interface HandleHostControlPlaneParams {
  tx: HostControlPlaneSql;
  body: HostControlPlaneCommandInput;
  auth: HostControlPlaneAuthContext | null;
  ignoredIdentity: string | null;
  insertAudit: (audit: HostControlPlaneAuditEntry) => Promise<void>;
  pqDsaBackend?: PqDsa65Backend;
  nowMs?: () => number;
}

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$/;
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const ED25519_PUBKEY_B64U_RE = /^[A-Za-z0-9_-]{43}$/;
const ED25519_SIG_B64U_RE = /^[A-Za-z0-9_-]{86}$/;
const P256_RAW_B64U_RE = /^[A-Za-z0-9_-]{87}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SHA384_HEX_RE = /^[0-9a-f]{96}$/;
const MAX_CAPABILITIES_BYTES = 32_768;
/**
 * Active owner control keys allowed per owner, account trusted or not. The
 * producer relay ticket lists every active key and pins every trusted one, so
 * this bound also bounds the ticket.
 */
export const MAX_ACTIVE_OWNER_CONTROL_KEYS = 32;

const textEncoder = new TextEncoder();

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function hasAllowedKeys(
  record: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[] = [],
): boolean {
  const allowed = new Set([...required, ...optional]);
  for (const key of required) {
    if (!Object.prototype.hasOwnProperty.call(record, key)) return false;
  }
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) return false;
  }
  return true;
}

function boundedText(value: unknown, maxLength: number): value is string {
  return (
    typeof value === "string" &&
    value.length >= 1 &&
    value.length <= maxLength &&
    value.trim().length > 0 &&
    !CONTROL_RE.test(value)
  );
}

function isPositiveSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}

function parseUuid(value: unknown): string | null {
  if (typeof value !== "string" || !UUID_RE.test(value)) return null;
  return value.toLowerCase();
}

function parseDbBigInt(value: string | number | bigint): number {
  const num = typeof value === "number" ? value : Number(value);
  if (!Number.isSafeInteger(num)) {
    throw new Error(`unsafe integer from database: ${String(value)}`);
  }
  return num;
}

function toIsoString(value: Date | string | null | undefined): string | null {
  if (value === null || value === undefined) return null;
  if (value instanceof Date) return value.toISOString();
  return value;
}

function compareSemver(left: string, right: string): number | null {
  const a = SEMVER_RE.exec(left);
  const b = SEMVER_RE.exec(right);
  if (!a || !b) return null;
  for (let i = 1; i <= 3; i += 1) {
    const diff = Number(a[i]) - Number(b[i]);
    if (diff !== 0) return diff;
  }
  return 0;
}

function utf8Bytes(value: string): Uint8Array<ArrayBuffer> {
  const encoded = textEncoder.encode(value);
  const buffer = new ArrayBuffer(encoded.byteLength);
  const out = new Uint8Array(buffer);
  out.set(encoded);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/u, "");
}

function decodeCanonicalBase64Url(value: string): Uint8Array<ArrayBuffer> | null {
  if (value.length === 0 || !BASE64URL_RE.test(value) || value.length % 4 === 1) {
    return null;
  }
  const padded = value.replaceAll("-", "+").replaceAll("_", "/") +
    "=".repeat((4 - (value.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const buffer = new ArrayBuffer(binary.length);
    const out = new Uint8Array(buffer);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    // Reject non-canonical trailing bits so two base64url encodings never alias.
    if (encodeBase64Url(out) !== value) return null;
    return out;
  } catch {
    return null;
  }
}

async function sha256HexBytes(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(digest));
}

async function sha256HexText(text: string): Promise<string> {
  return await sha256HexBytes(utf8Bytes(text));
}

export function buildHostX25519AttestationPreimage(params: {
  deviceId: string;
  deviceGeneration: number;
  secretBoxPubkeyX25519: string;
}): string {
  return [
    DEVICE_X25519_ATTESTATION_DOMAIN,
    params.deviceId,
    String(params.deviceGeneration),
    params.secretBoxPubkeyX25519,
  ].join("\n");
}

export async function verifyHostX25519AttestationServerSide(params: {
  deviceId: string;
  deviceGeneration: number;
  identityPubkeyEd25519: string;
  secretBoxPubkeyX25519: string;
  secretBoxPubkeySig: string;
}): Promise<{ ok: true; identityFingerprintSha256: string } | { ok: false; reason: string }> {
  if (
    !ED25519_PUBKEY_B64U_RE.test(params.identityPubkeyEd25519) ||
    !ED25519_PUBKEY_B64U_RE.test(params.secretBoxPubkeyX25519) ||
    !ED25519_SIG_B64U_RE.test(params.secretBoxPubkeySig)
  ) {
    return { ok: false, reason: "invalid_host_key_encoding" };
  }

  const edPubBytes = decodeCanonicalBase64Url(params.identityPubkeyEd25519);
  const xPubBytes = decodeCanonicalBase64Url(params.secretBoxPubkeyX25519);
  const sigBytes = decodeCanonicalBase64Url(params.secretBoxPubkeySig);
  if (
    edPubBytes === null || edPubBytes.byteLength !== 32 ||
    xPubBytes === null || xPubBytes.byteLength !== 32 ||
    sigBytes === null || sigBytes.byteLength !== 64
  ) {
    return { ok: false, reason: "invalid_host_key_bytes" };
  }

  // Reject the all-zero low-order X25519 public key.
  if (xPubBytes.every((b) => b === 0)) {
    return { ok: false, reason: "invalid_x25519_public_key" };
  }

  let verified = false;
  try {
    const edKey = await crypto.subtle.importKey(
      "raw",
      edPubBytes,
      "Ed25519",
      false,
      ["verify"],
    );
    const preimage = buildHostX25519AttestationPreimage({
      deviceId: params.deviceId,
      deviceGeneration: params.deviceGeneration,
      secretBoxPubkeyX25519: params.secretBoxPubkeyX25519,
    });
    verified = await crypto.subtle.verify(
      "Ed25519",
      edKey,
      sigBytes,
      utf8Bytes(preimage),
    );
  } catch {
    return { ok: false, reason: "invalid_x25519_attestation" };
  }

  if (!verified) {
    return { ok: false, reason: "invalid_x25519_attestation" };
  }

  const identityFingerprintSha256 = await sha256HexBytes(edPubBytes);
  return { ok: true, identityFingerprintSha256 };
}

export async function validateAndFingerprintP256PublicKey(
  publicKeyP256: string,
): Promise<{ ok: true; fingerprintSha256: string } | { ok: false; reason: string }> {
  if (!P256_RAW_B64U_RE.test(publicKeyP256)) {
    return { ok: false, reason: "invalid_p256_public_key" };
  }
  const bytes = decodeCanonicalBase64Url(publicKeyP256);
  if (bytes === null || bytes.byteLength !== 65 || bytes[0] !== 0x04) {
    return { ok: false, reason: "invalid_p256_public_key" };
  }
  try {
    // WebCrypto validates that (X, Y) lies on the NIST P-256 curve.
    await crypto.subtle.importKey(
      "raw",
      bytes,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  } catch {
    return { ok: false, reason: "invalid_p256_public_key" };
  }
  const fingerprintSha256 = await sha256HexBytes(bytes);
  return { ok: true, fingerprintSha256 };
}

function validateAndMergeCapabilities(
  rawCapabilities: unknown,
  rawEngineVersion: unknown,
): { ok: true; capabilities: Record<string, unknown> } | { ok: false; reason: string } {
  let capabilities: Record<string, unknown>;
  if (rawCapabilities === undefined) {
    capabilities = {};
  } else {
    if (!isPlainRecord(rawCapabilities)) {
      return { ok: false, reason: "invalid_capabilities" };
    }
    capabilities = { ...rawCapabilities };
  }

  if (rawEngineVersion !== undefined) {
    if (!boundedText(rawEngineVersion, 64)) {
      return { ok: false, reason: "invalid_engine_version" };
    }
    if (
      capabilities.engine_version !== undefined &&
      capabilities.engine_version !== rawEngineVersion
    ) {
      return { ok: false, reason: "conflicting_engine_version" };
    }
    capabilities.engine_version = rawEngineVersion;
  }

  if (
    Object.prototype.hasOwnProperty.call(capabilities, "providers") &&
    !Array.isArray(capabilities.providers)
  ) {
    return { ok: false, reason: "invalid_capabilities_providers" };
  }
  if (
    Object.prototype.hasOwnProperty.call(capabilities, "projects") &&
    !Array.isArray(capabilities.projects)
  ) {
    return { ok: false, reason: "invalid_capabilities_projects" };
  }

  let serialized: string;
  try {
    serialized = JSON.stringify(capabilities);
  } catch {
    return { ok: false, reason: "invalid_capabilities" };
  }
  // Postgres jsonb::text can add single spaces after ':' and ','; stay safely within 32 KiB.
  if (textEncoder.encode(serialized).byteLength > MAX_CAPABILITIES_BYTES) {
    return { ok: false, reason: "capabilities_too_large" };
  }

  return { ok: true, capabilities };
}

function pgErrorCode(error: unknown): string | null {
  if (!error || typeof error !== "object") return null;
  const code = (error as { code?: unknown }).code;
  return typeof code === "string" ? code : null;
}

function pgConstraintName(error: unknown): string | null {
  if (!error || typeof error !== "object") return null;
  const name = (error as { constraint_name?: unknown }).constraint_name;
  return typeof name === "string" ? name : null;
}

interface HostDeviceDbRow {
  device_id: string;
  user_id: string;
  label: string;
  device_kind: string;
  device_generation: string | number;
  identity_pubkey_ed25519: string | null;
  secret_box_pubkey_x25519: string | null;
  secret_box_pubkey_sig: string | null;
  capabilities: Record<string, unknown>;
  control_key_epoch: string | number;
  created_at: Date | string;
  last_seen_at: Date | string | null;
  revoked_at: Date | string | null;
  pq_protocol_floor?: number | null;
  pq_suite?: string | null;
  identity_pubkey_ml_dsa_65?: string | null;
  kem_pubkey_xwing?: string | null;
  pq_attestation_v2?: Record<string, unknown> | null;
  pq_hybrid_fingerprint_sha384?: string | null;
}

interface OwnerControlKeyDbRow {
  key_id: string;
  user_id: string;
  label: string;
  client_kind: string;
  public_key_p256: string;
  fingerprint_sha256: string;
  created_at: Date | string;
  revoked_at: Date | string | null;
  pq_protocol_floor?: number | null;
  pq_suite?: string | null;
  pq_pubkey_ml_dsa_65?: string | null;
  pq_hybrid_fingerprint_sha384?: string | null;
  /** Selected only for account trust requests. */
  account_trusted_at?: Date | string | null;
}

interface AgentThreadBindingDbRow {
  binding_id: string;
  principal_id: string;
  primary_workspace_id: string;
  owner_user_id: string;
  device_id: string;
  device_generation: string | number;
  engine_env_id: string;
  engine_project_id: string;
  engine_thread_id: string | null;
  inbox_thread_id?: string | null;
  engine_thread_id_sha256: string | null;
  wake_thread_mode: string;
  binding_epoch: string | number;
  inbound_policy: string;
  created_at: Date | string;
  updated_at: Date | string;
  revoked_at: Date | string | null;
}

function serializeHostDevice(
  row: HostDeviceDbRow,
  identityFingerprintSha256: string,
): Record<string, unknown> {
  const hasPqV2 =
    row.pq_protocol_floor === 2 &&
    typeof row.pq_suite === "string" &&
    typeof row.identity_pubkey_ml_dsa_65 === "string" &&
    typeof row.kem_pubkey_xwing === "string" &&
    typeof row.pq_hybrid_fingerprint_sha384 === "string";
  return {
    device_id: row.device_id.toLowerCase(),
    owner_user_id: row.user_id.toLowerCase(),
    label: row.label,
    device_kind: row.device_kind,
    device_generation: parseDbBigInt(row.device_generation),
    identity_pubkey_ed25519: row.identity_pubkey_ed25519,
    identity_fingerprint_sha256: identityFingerprintSha256,
    secret_box_pubkey_x25519: row.secret_box_pubkey_x25519,
    secret_box_pubkey_sig: row.secret_box_pubkey_sig,
    capabilities: row.capabilities,
    control_key_epoch: parseDbBigInt(row.control_key_epoch),
    created_at: toIsoString(row.created_at),
    last_seen_at: toIsoString(row.last_seen_at),
    revoked_at: toIsoString(row.revoked_at),
    ...(row.pq_protocol_floor !== undefined && row.pq_protocol_floor !== null
      ? { pq_protocol_floor: row.pq_protocol_floor }
      : {}),
    ...(hasPqV2
      ? {
          pq_v2: {
            v: 2,
            suite: row.pq_suite,
            identity_pubkey_ml_dsa_65: row.identity_pubkey_ml_dsa_65,
            kem_pubkey_xwing: row.kem_pubkey_xwing,
            hybrid_fingerprint_sha384: row.pq_hybrid_fingerprint_sha384,
            ...(row.pq_attestation_v2 ? { attestation: row.pq_attestation_v2 } : {}),
          },
        }
      : {}),
  };
}

function serializeOwnerControlKey(row: OwnerControlKeyDbRow): Record<string, unknown> {
  const hasPqV2 =
    row.pq_protocol_floor === 2 &&
    typeof row.pq_suite === "string" &&
    typeof row.pq_pubkey_ml_dsa_65 === "string" &&
    typeof row.pq_hybrid_fingerprint_sha384 === "string";
  return {
    key_id: row.key_id.toLowerCase(),
    user_id: row.user_id.toLowerCase(),
    label: row.label,
    client_kind: row.client_kind,
    public_key_p256: row.public_key_p256,
    fingerprint_sha256: row.fingerprint_sha256,
    created_at: toIsoString(row.created_at),
    revoked_at: toIsoString(row.revoked_at),
    ...(row.pq_protocol_floor !== undefined && row.pq_protocol_floor !== null
      ? { pq_protocol_floor: row.pq_protocol_floor }
      : {}),
    ...(hasPqV2
      ? {
          pq_v2: {
            v: 2,
            suite: row.pq_suite,
            ml_dsa_65_public_key: row.pq_pubkey_ml_dsa_65,
            hybrid_fingerprint_sha384: row.pq_hybrid_fingerprint_sha384,
          },
        }
      : {}),
    ...(row.account_trusted_at !== undefined
      ? { account_trusted_at: toIsoString(row.account_trusted_at) }
      : {}),
  };
}

function serializeAgentThreadBinding(
  row: AgentThreadBindingDbRow,
): Record<string, unknown> {
  const wakeThreadMode = row.wake_thread_mode === "new_thread" ? "new_thread" : "inbox";
  const inboxThreadId = row.inbox_thread_id !== undefined
    ? row.inbox_thread_id
    : wakeThreadMode === "inbox"
    ? row.engine_thread_id
    : null;
  return {
    binding_id: row.binding_id.toLowerCase(),
    principal_id: row.principal_id.toLowerCase(),
    primary_workspace_id: row.primary_workspace_id.toLowerCase(),
    owner_user_id: row.owner_user_id.toLowerCase(),
    device_id: row.device_id.toLowerCase(),
    device_generation: parseDbBigInt(row.device_generation),
    engine_env_id: row.engine_env_id,
    engine_project_id: row.engine_project_id,
    engine_thread_id: row.engine_thread_id,
    inbox_thread_id: inboxThreadId,
    engine_thread_id_sha256: row.engine_thread_id_sha256,
    wake_thread_mode: wakeThreadMode,
    binding_epoch: parseDbBigInt(row.binding_epoch),
    inbound_policy: row.inbound_policy,
    created_at: toIsoString(row.created_at),
    updated_at: toIsoString(row.updated_at),
    revoked_at: toIsoString(row.revoked_at),
  };
}

async function checkMinClientVersion(
  tx: HostControlPlaneSql,
  clientVersion: unknown,
): Promise<
  | { ok: true; minClientVersion: string }
  | { ok: false; status: 400 | 426; error: string; reason: string; minClientVersion?: string }
> {
  if (typeof clientVersion !== "string") {
    return {
      ok: false,
      status: 400,
      error: "invalid_request",
      reason: "missing client_version",
    };
  }
  const configRows = await tx<{ value: unknown }[]>`
    SELECT value FROM swarm.config WHERE key = 'min_client_version' LIMIT 1
  `;
  const minClientVersion = configRows[0]?.value;
  if (
    typeof minClientVersion !== "string" ||
    compareSemver(clientVersion, minClientVersion) === null
  ) {
    return {
      ok: false,
      status: 400,
      error: "invalid_request",
      reason: "invalid client_version",
    };
  }
  if (compareSemver(clientVersion, minClientVersion)! < 0) {
    return {
      ok: false,
      status: 426,
      error: "upgrade_required",
      reason: "client_unsupported",
      minClientVersion,
    };
  }
  return { ok: true, minClientVersion };
}

async function verifyActiveHostDeviceOwned(
  tx: HostControlPlaneSql,
  ownerUserId: string,
  deviceId: string,
  expectedGeneration: number,
): Promise<
  | { ok: true }
  | { ok: false; status: 403 | 409; error: string; reason: string; extra?: Record<string, unknown> }
> {
  const rows = await tx<{
    device_id: string;
    user_id: string;
    device_kind: string;
    device_generation: string | number;
    revoked_at: Date | string | null;
    tombstoned: boolean;
  }[]>`
    SELECT
      d.device_id,
      d.user_id,
      d.device_kind,
      d.device_generation,
      d.revoked_at,
      EXISTS (
        SELECT 1
        FROM swarm.revocation_tombstones AS rt
        WHERE rt.kind = 'device'
          AND rt.target_id = d.device_id
      ) AS tombstoned
    FROM swarm.devices AS d
    WHERE d.device_id = ${deviceId}::uuid
    FOR SHARE
  `;
  const device = rows[0];
  if (
    !device ||
    device.user_id.toLowerCase() !== ownerUserId ||
    device.device_kind !== "host" ||
    device.revoked_at !== null ||
    device.tombstoned
  ) {
    return {
      ok: false,
      status: 403,
      error: "forbidden",
      reason: "active_host_device_required",
    };
  }
  const currentGeneration = parseDbBigInt(device.device_generation);
  if (currentGeneration !== expectedGeneration) {
    return {
      ok: false,
      status: 409,
      error: "device_generation_mismatch",
      reason: "device_generation_mismatch",
      extra: { current_device_generation: currentGeneration },
    };
  }
  return { ok: true };
}

async function verifyActiveSeatAndWorkspaceOwned(
  tx: HostControlPlaneSql,
  ownerUserId: string,
  principalId: string,
  primaryWorkspaceId: string,
): Promise<{ ok: true } | { ok: false; reason: string }> {
  const [ownerMembership] = await tx<{ workspace_id: string }[]>`
    SELECT m.workspace_id
    FROM swarm.memberships AS m
    JOIN swarm.workspaces AS w
      ON w.workspace_id = m.workspace_id
    WHERE m.workspace_id = ${primaryWorkspaceId}::uuid
      AND m.user_id = ${ownerUserId}::uuid
      AND m.revoked_at IS NULL
      AND w.archived_at IS NULL
    FOR SHARE OF m
  `;
  if (!ownerMembership) {
    return { ok: false, reason: "workspace_membership_required" };
  }

  const [principal] = await tx<{
    principal_id: string;
    transport: string;
    revoked_at: Date | string | null;
    tombstoned: boolean;
  }[]>`
    SELECT
      p.principal_id,
      p.transport,
      p.revoked_at,
      EXISTS (
        SELECT 1
        FROM swarm.revocation_tombstones AS rt
        WHERE rt.kind = 'agent_principal'
          AND rt.target_id = p.principal_id
      ) AS tombstoned
    FROM swarm.agent_principals AS p
    WHERE p.principal_id = ${principalId}::uuid
      AND p.owner_user_id = ${ownerUserId}::uuid
    FOR SHARE
  `;
  if (
    !principal ||
    principal.transport !== "local" ||
    principal.revoked_at !== null ||
    principal.tombstoned
  ) {
    return { ok: false, reason: "active_local_principal_required" };
  }

  // No row lock here: `swarm_command` has ONLY a `FOR SELECT` RLS policy (`server_select`)
  // on `swarm.agent_workspace_memberships`, and PostgreSQL applies both SELECT and UPDATE
  // RLS policies to `SELECT ... FOR SHARE`, which would silently filter out every row
  // (see `seat-admin.ts`). Owner membership, agent principal, host device, and binding rows
  // remain locked (`FOR SHARE`/`FOR UPDATE`), `guard_agent_thread_bindings()` re-checks live
  // `awm.revoked_at IS NULL` on write, and every relay authorization RPC live-joins
  // `awm.revoked_at IS NULL` so membership revocation takes effect immediately.
  const [seatMembership] = await tx<{ principal_id: string }[]>`
    SELECT awm.principal_id
    FROM swarm.agent_workspace_memberships AS awm
    WHERE awm.principal_id = ${principalId}::uuid
      AND awm.workspace_id = ${primaryWorkspaceId}::uuid
      AND awm.owner_user_id = ${ownerUserId}::uuid
      AND awm.revoked_at IS NULL
  `;
  if (!seatMembership) {
    return { ok: false, reason: "seat_workspace_membership_required" };
  }

  return { ok: true };
}

export async function handleHostControlPlaneCommand(
  params: HandleHostControlPlaneParams,
): Promise<HostControlPlaneCommandResult> {
  const { tx, body, auth, ignoredIdentity, insertAudit, pqDsaBackend, nowMs } = params;
  const command = isPlainRecord(body.command) ? body.command : null;
  const kind = command && typeof command.kind === "string" ? command.kind : "unknown";

  if (!isHostControlPlaneCommandKind(kind)) {
    return { status: 400, body: { error: "invalid_request" } };
  }

  // 1. Live human user session gate (refuse unauthenticated, agent tokens, and unverified identities).
  if (auth === null) {
    return { status: 401, body: { error: "unauthenticated" } };
  }
  if (auth.credentialKind !== "user" || auth.agent !== null) {
    await insertAudit({
      auth,
      commandKind: kind,
      outcome: "authz",
      reason: "forbidden",
      detail: ignoredIdentity,
    });
    return { status: 403, body: { error: "forbidden" } };
  }
  if (auth.actor.user === null || !UUID_RE.test(auth.actor.user)) {
    return { status: 401, body: { error: "unauthenticated" } };
  }
  if (!auth.identityVerified) {
    await insertAudit({
      auth,
      commandKind: kind,
      outcome: "authz",
      reason: "identity_unverified",
      detail: ignoredIdentity,
    });
    return { status: 403, body: { error: "forbidden" } };
  }

  const ownerUserId = auth.actor.user.toLowerCase();

  // 2. Account-scoped envelope validation (matching register_device: no workspace_id/stream header).
  if (body.workspace_id !== undefined || body.stream !== undefined) {
    await insertAudit({
      auth,
      commandKind: kind,
      outcome: "validation",
      reason: "unexpected_envelope_route",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "invalid_request" } };
  }

  const versionCheck = await checkMinClientVersion(tx, body.client_version);
  if (!versionCheck.ok) {
    await insertAudit({
      auth,
      commandKind: kind,
      outcome: "validation",
      reason: versionCheck.reason,
      detail: ignoredIdentity,
    });
    return {
      status: versionCheck.status,
      body: {
        error: versionCheck.error,
        ...(versionCheck.minClientVersion !== undefined
          ? { min_client_version: versionCheck.minClientVersion }
          : {}),
      },
    };
  }
  const { minClientVersion } = versionCheck;

  switch (kind) {
    case "enroll_host_device":
      return await handleEnrollHostDevice(
        tx,
        command!,
        auth,
        ownerUserId,
        minClientVersion,
        ignoredIdentity,
        insertAudit,
        pqDsaBackend,
        nowMs,
      );
    case "revoke_host_device":
      return await handleRevokeHostDevice(
        tx,
        command!,
        auth,
        ownerUserId,
        minClientVersion,
        ignoredIdentity,
        insertAudit,
      );
    case "register_owner_control_key":
      return await handleRegisterOwnerControlKey(
        tx,
        command!,
        auth,
        ownerUserId,
        minClientVersion,
        ignoredIdentity,
        insertAudit,
        pqDsaBackend,
        nowMs,
      );
    case "revoke_owner_control_key":
      return await handleRevokeOwnerControlKey(
        tx,
        command!,
        auth,
        ownerUserId,
        minClientVersion,
        ignoredIdentity,
        insertAudit,
      );
    case "bind_agent_thread":
      return await handleBindAgentThread(
        tx,
        command!,
        auth,
        ownerUserId,
        minClientVersion,
        ignoredIdentity,
        insertAudit,
      );
    case "reconcile_channel_wake_policy": {
      const c = command!;
      const ids = [c.binding_id, c.principal_id, c.workspace_id, c.device_id];
      if (!ids.every(id => typeof id === "string" && UUID_RE.test(id)) ||
          !isPositiveSafeInt(c.binding_epoch) || !isPositiveSafeInt(c.device_generation) ||
          !["inspect", "commit"].includes(String(c.action)) ||
          typeof c.engine_env_id !== "string" || typeof c.engine_project_id !== "string" ||
          !(c.engine_thread_id === null || typeof c.engine_thread_id === "string") ||
          (c.action === "commit" && !["workspace_untrusted", "owner_only"].includes(String(c.inbound_policy)))) {
        return { status: 400, body: { error: "invalid_request" } };
      }
      const [bindingId, principalId, workspaceId, deviceId] = ids as [string, string, string, string];
      const device = await verifyActiveHostDeviceOwned(tx, ownerUserId, deviceId, c.device_generation);
      if (!device.ok) return { status: device.status, body: { error: device.error } };
      const seat = await verifyActiveSeatAndWorkspaceOwned(tx, ownerUserId, principalId, workspaceId);
      if (!seat.ok) return { status: 403, body: { error: seat.reason } };
      const [placement] = await tx<{ inbound_policy: string; admitted: boolean }[]>`
        SELECT b.inbound_policy, EXISTS (
          SELECT 1 FROM swarm.channel_members AS m
          JOIN swarm.channels AS ch USING (workspace_id, channel_id)
          WHERE m.workspace_id = b.primary_workspace_id AND m.member_kind = 'agent'
            AND m.agent_principal_id = b.principal_id AND ch.archived_at IS NULL
            AND swarm.actor_can_access_channel(m.workspace_id, m.channel_id, 'agent', b.principal_id)
        ) AS admitted
        FROM swarm.agent_thread_bindings AS b
        WHERE b.binding_id = ${bindingId}::uuid AND b.principal_id = ${principalId}::uuid
          AND b.owner_user_id = ${ownerUserId}::uuid AND b.primary_workspace_id = ${workspaceId}::uuid
          AND b.device_id = ${deviceId}::uuid AND b.device_generation = ${c.device_generation}::bigint
          AND b.binding_epoch = ${c.binding_epoch}::bigint AND b.revoked_at IS NULL
          AND b.engine_env_id = ${c.engine_env_id} AND b.engine_project_id = ${c.engine_project_id}
          AND b.engine_thread_id IS NOT DISTINCT FROM ${c.engine_thread_id}::text
        FOR UPDATE OF b
      `;
      if (!placement) return { status: 409, body: { error: "binding_changed" } };
      let policy = placement.inbound_policy;
      if (c.action === "commit") {
        const desired = placement.admitted ? "workspace_untrusted" : "owner_only";
        if (desired !== c.inbound_policy) return { status: 409, body: { error: "channel_admission_changed" } };
        if (desired !== policy) {
          await tx`SELECT set_config('swarm.channel_wake_binding', ${bindingId}, true)`;
          await tx`UPDATE swarm.agent_thread_bindings SET inbound_policy = ${desired}
                   WHERE binding_id = ${bindingId}::uuid`;
          await insertAudit({ auth, commandKind: kind, workspaceId, outcome: "accepted", detail: ignoredIdentity });
          policy = desired;
        }
      }
      return { status: 200, body: { status: "accepted", ok: true, admitted: placement.admitted, inbound_policy: policy } };
    }
    case "move_agent_thread_binding":
      return await handleMoveAgentThreadBinding(
        tx,
        command!,
        auth,
        ownerUserId,
        minClientVersion,
        ignoredIdentity,
        insertAudit,
      );
    case "unbind_agent_thread":
      return await handleUnbindAgentThread(
        tx,
        command!,
        auth,
        ownerUserId,
        minClientVersion,
        ignoredIdentity,
        insertAudit,
      );
  }
}

async function handleEnrollHostDevice(
  tx: HostControlPlaneSql,
  command: Record<string, unknown>,
  auth: HostControlPlaneAuthContext,
  ownerUserId: string,
  minClientVersion: string,
  ignoredIdentity: string | null,
  insertAudit: (audit: HostControlPlaneAuditEntry) => Promise<void>,
  pqDsaBackend?: PqDsa65Backend,
  nowMs?: () => number,
): Promise<HostControlPlaneCommandResult> {
  const validShape = hasAllowedKeys(
    command,
    [
      "kind",
      "device_id",
      "label",
      "device_generation",
      "identity_pubkey_ed25519",
      "secret_box_pubkey_x25519",
      "secret_box_pubkey_sig",
    ],
    ["capabilities", "engine_version", "pq_v2", "auto_enroll"],
  );
  const autoEnroll = command.auto_enroll === true;
  const deviceId = parseUuid(command.device_id);
  const label = command.label;
  const deviceGeneration = command.device_generation;
  const identityPub = command.identity_pubkey_ed25519;
  const secretBoxPub = command.secret_box_pubkey_x25519;
  const secretBoxSig = command.secret_box_pubkey_sig;

  if (
    !validShape ||
    deviceId === null ||
    !boundedText(label, 80) ||
    !isPositiveSafeInt(deviceGeneration) ||
    typeof identityPub !== "string" ||
    typeof secretBoxPub !== "string" ||
    typeof secretBoxSig !== "string" ||
    (command.auto_enroll !== undefined && typeof command.auto_enroll !== "boolean")
  ) {
    await insertAudit({
      auth,
      commandKind: "enroll_host_device",
      outcome: "validation",
      reason: "invalid_request",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "invalid_request" } };
  }

  const refuseStaleAutoEnroll = async (): Promise<HostControlPlaneCommandResult> => {
    await insertAudit({
      auth,
      commandKind: "enroll_host_device",
      outcome: "authz",
      reason: "fresh_auth_required",
      detail: ignoredIdentity,
    });
    return { status: 401, body: { error: "fresh_auth_required" } };
  };
  const autoEnrollPrimaryAt = auth.primarySignInAtSeconds ?? null;
  // The database clock enforces the window inside the mutating statements unless a test injected
  // a clock. An explicit enrollment (no `auto_enroll: true`) never enforces it.
  const enforceAutoEnrollDbClock = autoEnroll && nowMs === undefined;
  const autoEnrollPrimaryAtParam =
    autoEnrollPrimaryAt !== null && Number.isFinite(autoEnrollPrimaryAt) ? autoEnrollPrimaryAt : 0;

  // Unattended enrollment gate. It runs before the attestation is examined and before any device
  // row is read, locked or written, so a refusal leaves every device exactly as it was. Only a
  // primary sign-in on the presented human session counts, and it must be at most 300 seconds
  // old: a refresh, a second factor, the token's own issue time and possession of the host key
  // are not evidence of one. Agent and hosted-seat credentials never reach this handler. An
  // explicit enrollment from Settings or the CLI does not set `auto_enroll` and is unchanged.
  if (autoEnroll && !hasFreshPrimarySignIn(autoEnrollPrimaryAt, nowMs ? nowMs() : Date.now())) {
    return await refuseStaleAutoEnroll();
  }

  const capsResult = validateAndMergeCapabilities(
    command.capabilities,
    command.engine_version,
  );
  if (!capsResult.ok) {
    await insertAudit({
      auth,
      commandKind: "enroll_host_device",
      outcome: "validation",
      reason: capsResult.reason,
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: capsResult.reason } };
  }

  // Verify Ed25519 attestation over (device_id, device_generation, secret_box_pubkey_x25519) BEFORE DB writes.
  const attestation = await verifyHostX25519AttestationServerSide({
    deviceId,
    deviceGeneration,
    identityPubkeyEd25519: identityPub,
    secretBoxPubkeyX25519: secretBoxPub,
    secretBoxPubkeySig: secretBoxSig,
  });
  if (!attestation.ok) {
    await insertAudit({
      auth,
      commandKind: "enroll_host_device",
      outcome: "validation",
      reason: attestation.reason,
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: attestation.reason } };
  }

  let verifiedPqV2: {
    suite: "ed25519+ml-dsa-65";
    identityMlDsa65Pk: string;
    kemXWingPk: string;
    hybridFingerprintSha384: string;
    rawAttestation: Record<string, unknown>;
  } | null = null;
  if (command.pq_v2 !== undefined) {
    const pqCheck = await verifyDeviceAttestationV2Edge({
      rawAttestation: command.pq_v2,
      expectedOwnerUserId: ownerUserId,
      expectedDeviceId: deviceId,
      expectedDeviceGeneration: deviceGeneration,
      expectedIdentityEd25519: identityPub,
      nowMs: nowMs ? nowMs() : Date.now(),
      pqDsaBackend,
    });
    if (!pqCheck.ok) {
      await insertAudit({
        auth,
        commandKind: "enroll_host_device",
        outcome: "validation",
        reason: pqCheck.reason,
        detail: ignoredIdentity,
      });
      return {
        status: pqCheck.reason === "pq_authority_unavailable" ? 503 : 400,
        body: { error: pqCheck.reason },
      };
    }
    verifiedPqV2 = {
      suite: pqCheck.suite,
      identityMlDsa65Pk: pqCheck.identityMlDsa65Pk,
      kemXWingPk: pqCheck.kemXWingPk,
      hybridFingerprintSha384: pqCheck.hybridFingerprintSha384,
      rawAttestation: command.pq_v2 as Record<string, unknown>,
    };
  }

  if (autoEnroll) {
    // Unattended enrollments of one owner run one at a time from here to commit, so two first
    // runs cannot interleave their checks and writes.
    await tx`
      SELECT pg_advisory_xact_lock(hashtextextended(${`host-auto-enroll:${ownerUserId}`}, 0))
    `;
  }

  const existingRows = verifiedPqV2 !== null
    ? await tx<(HostDeviceDbRow & { tombstoned: boolean })[]>`
      SELECT
        d.device_id,
        d.user_id,
        d.label,
        d.device_kind,
        d.device_generation,
        d.identity_pubkey_ed25519,
        d.secret_box_pubkey_x25519,
        d.secret_box_pubkey_sig,
        d.capabilities,
        d.control_key_epoch,
        d.created_at,
        d.last_seen_at,
        d.revoked_at,
        d.pq_protocol_floor,
        d.pq_suite,
        d.identity_pubkey_ml_dsa_65,
        d.kem_pubkey_xwing,
        d.pq_attestation_v2,
        d.pq_hybrid_fingerprint_sha384,
        EXISTS (
          SELECT 1
          FROM swarm.revocation_tombstones AS rt
          WHERE rt.kind = 'device'
            AND rt.target_id = d.device_id
        ) AS tombstoned
      FROM swarm.devices AS d
      WHERE d.device_id = ${deviceId}::uuid
      FOR UPDATE
    `
    : await tx<(HostDeviceDbRow & { tombstoned: boolean })[]>`
      SELECT
        d.device_id,
        d.user_id,
        d.label,
        d.device_kind,
        d.device_generation,
        d.identity_pubkey_ed25519,
        d.secret_box_pubkey_x25519,
        d.secret_box_pubkey_sig,
        d.capabilities,
        d.control_key_epoch,
        d.created_at,
        d.last_seen_at,
        d.revoked_at,
        EXISTS (
          SELECT 1
          FROM swarm.revocation_tombstones AS rt
          WHERE rt.kind = 'device'
            AND rt.target_id = d.device_id
        ) AS tombstoned
      FROM swarm.devices AS d
      WHERE d.device_id = ${deviceId}::uuid
      FOR UPDATE
    `;
  const existing = existingRows[0];

  // Every lock this request waits on is now held. Read a fresh server clock and check the primary
  // sign-in again before any ownership answer or write.
  if (autoEnroll && !hasFreshPrimarySignIn(autoEnrollPrimaryAt, await readCommitClockMs(tx, nowMs))) {
    return await refuseStaleAutoEnroll();
  }

  if (existing !== undefined) {
    if (existing.user_id.toLowerCase() !== ownerUserId) {
      await insertAudit({
        auth,
        commandKind: "enroll_host_device",
        outcome: "authz",
        reason: "forbidden",
        detail: ignoredIdentity,
      });
      return { status: 403, body: { error: "forbidden" } };
    }
    if (existing.device_kind !== "host") {
      await insertAudit({
        auth,
        commandKind: "enroll_host_device",
        outcome: "validation",
        reason: "device_kind_immutable",
        detail: ignoredIdentity,
      });
      return { status: 409, body: { error: "device_kind_immutable" } };
    }
    if (existing.revoked_at !== null || existing.tombstoned) {
      await insertAudit({
        auth,
        commandKind: "enroll_host_device",
        outcome: "authz",
        reason: "device_revoked",
        detail: ignoredIdentity,
      });
      return { status: 403, body: { error: "device_revoked" } };
    }

    const currentGeneration = parseDbBigInt(existing.device_generation);
    const pqKeysChanged = verifiedPqV2 !== null && (
      existing.pq_suite !== verifiedPqV2.suite ||
      existing.identity_pubkey_ml_dsa_65 !== verifiedPqV2.identityMlDsa65Pk ||
      existing.kem_pubkey_xwing !== verifiedPqV2.kemXWingPk ||
      existing.pq_hybrid_fingerprint_sha384 !== verifiedPqV2.hybridFingerprintSha384
    );
    const keysChanged =
      existing.identity_pubkey_ed25519 !== identityPub ||
      existing.secret_box_pubkey_x25519 !== secretBoxPub ||
      existing.secret_box_pubkey_sig !== secretBoxSig ||
      pqKeysChanged;

    if (deviceGeneration < currentGeneration) {
      await insertAudit({
        auth,
        commandKind: "enroll_host_device",
        outcome: "validation",
        reason: "stale_device_generation",
        detail: ignoredIdentity,
      });
      return {
        status: 409,
        body: {
          error: "stale_device_generation",
          current_device_generation: currentGeneration,
        },
      };
    }
    if (keysChanged && deviceGeneration <= currentGeneration) {
      await insertAudit({
        auth,
        commandKind: "enroll_host_device",
        outcome: "validation",
        reason: "device_generation_must_increment",
        detail: ignoredIdentity,
      });
      return {
        status: 409,
        body: {
          error: "device_generation_must_increment",
          current_device_generation: currentGeneration,
        },
      };
    }

    if (autoEnroll && nowMs && !hasFreshPrimarySignIn(autoEnrollPrimaryAt, nowMs())) {
      return await refuseStaleAutoEnroll();
    }
    let updated: HostDeviceDbRow | undefined;
    try {
      updated = await tx.savepoint(async (sp) => {
        if (verifiedPqV2 !== null) {
          const rows = await sp<HostDeviceDbRow[]>`
            UPDATE swarm.devices
            SET
              label = ${label},
              device_generation = ${deviceGeneration}::bigint,
              identity_pubkey_ed25519 = ${identityPub},
              secret_box_pubkey_x25519 = ${secretBoxPub},
              secret_box_pubkey_sig = ${secretBoxSig},
              capabilities = ${sp.json(capsResult.capabilities as postgres.JSONValue)}::jsonb,
              pq_protocol_floor = 2,
              pq_suite = ${verifiedPqV2.suite},
              identity_pubkey_ml_dsa_65 = ${verifiedPqV2.identityMlDsa65Pk},
              kem_pubkey_xwing = ${verifiedPqV2.kemXWingPk},
              pq_attestation_v2 = ${sp.json(verifiedPqV2.rawAttestation as postgres.JSONValue)}::jsonb,
              pq_hybrid_fingerprint_sha384 = ${verifiedPqV2.hybridFingerprintSha384},
              last_seen_at = statement_timestamp()
            WHERE device_id = ${deviceId}::uuid
              AND user_id = ${ownerUserId}::uuid
              AND device_kind = 'host'
              AND revoked_at IS NULL
              AND (
                NOT ${enforceAutoEnrollDbClock}::boolean
                OR (
                  extract(epoch FROM clock_timestamp()) - ${autoEnrollPrimaryAtParam}::float8 >= ${-FRESH_INTERACTIVE_AUTH_CLOCK_SKEW_SECONDS}
                  AND extract(epoch FROM clock_timestamp()) - ${autoEnrollPrimaryAtParam}::float8 <= ${FRESH_PRIMARY_SIGN_IN_SECONDS}
                )
              )
            RETURNING
              device_id, user_id, label, device_kind, device_generation,
              identity_pubkey_ed25519, secret_box_pubkey_x25519, secret_box_pubkey_sig,
              capabilities, control_key_epoch, created_at, last_seen_at, revoked_at,
              pq_protocol_floor, pq_suite, identity_pubkey_ml_dsa_65, kem_pubkey_xwing,
              pq_attestation_v2, pq_hybrid_fingerprint_sha384
          `;
          return rows[0];
        }
        const rows = await sp<HostDeviceDbRow[]>`
          UPDATE swarm.devices
          SET
            label = ${label},
            device_generation = ${deviceGeneration}::bigint,
            identity_pubkey_ed25519 = ${identityPub},
            secret_box_pubkey_x25519 = ${secretBoxPub},
            secret_box_pubkey_sig = ${secretBoxSig},
            capabilities = ${sp.json(capsResult.capabilities as postgres.JSONValue)}::jsonb,
            last_seen_at = statement_timestamp()
          WHERE device_id = ${deviceId}::uuid
            AND user_id = ${ownerUserId}::uuid
            AND device_kind = 'host'
              AND revoked_at IS NULL
            AND (
              NOT ${enforceAutoEnrollDbClock}::boolean
              OR (
                extract(epoch FROM clock_timestamp()) - ${autoEnrollPrimaryAtParam}::float8 >= ${-FRESH_INTERACTIVE_AUTH_CLOCK_SKEW_SECONDS}
                AND extract(epoch FROM clock_timestamp()) - ${autoEnrollPrimaryAtParam}::float8 <= ${FRESH_PRIMARY_SIGN_IN_SECONDS}
              )
            )
          RETURNING
            device_id, user_id, label, device_kind, device_generation,
            identity_pubkey_ed25519, secret_box_pubkey_x25519, secret_box_pubkey_sig,
            capabilities, control_key_epoch, created_at, last_seen_at, revoked_at
        `;
        return rows[0];
      });
    } catch (error) {
      const code = pgErrorCode(error);
      if (code === "23505") {
        await insertAudit({
          auth,
          commandKind: "enroll_host_device",
          outcome: "validation",
          reason: "identity_pubkey_conflict",
          detail: ignoredIdentity,
        });
        return { status: 409, body: { error: "identity_pubkey_conflict" } };
      }
      if (code === "23514") {
        await insertAudit({
          auth,
          commandKind: "enroll_host_device",
          outcome: "validation",
          reason: "capabilities_too_large",
          detail: ignoredIdentity,
        });
        return { status: 400, body: { error: "capabilities_too_large" } };
      }
      throw error;
    }

    if (!updated) {
      // The update matched no row. For an unattended enrollment the statement also carries the
      // sign-in window, so read the clock once more to tell an expired window from a lost row.
      if (autoEnroll && !hasFreshPrimarySignIn(autoEnrollPrimaryAt, await readCommitClockMs(tx, nowMs))) {
        return await refuseStaleAutoEnroll();
      }
      return { status: 403, body: { error: "forbidden" } };
    }

    const rotated = deviceGeneration > currentGeneration;
    await insertAudit({
      auth,
      commandKind: "enroll_host_device",
      outcome: "accepted",
      reason: autoEnroll ? (rotated ? "auto_rotated" : "auto_updated") : rotated ? "rotated" : "updated",
      detail: ignoredIdentity,
    });
    return {
      status: 200,
      body: {
        status: "accepted",
        ok: true,
        event_ids: [],
        device: serializeHostDevice(updated, attestation.identityFingerprintSha256),
        created: false,
        rotated,
        min_client_version: minClientVersion,
      },
    };
  }

  // Refuse enrolling any device_id that already has a revocation tombstone.
  const [tombstone] = await tx<{ target_id: string }[]>`
    SELECT target_id
    FROM swarm.revocation_tombstones
    WHERE kind = 'device'
      AND target_id = ${deviceId}::uuid
    LIMIT 1
  `;
  if (tombstone) {
    await insertAudit({
      auth,
      commandKind: "enroll_host_device",
      outcome: "authz",
      reason: "device_revoked",
      detail: ignoredIdentity,
    });
    return { status: 403, body: { error: "device_revoked" } };
  }

  // Immediately before the insert: the sign-in window is checked once more on a fresh clock.
  if (autoEnroll && !hasFreshPrimarySignIn(autoEnrollPrimaryAt, await readCommitClockMs(tx, nowMs))) {
    return await refuseStaleAutoEnroll();
  }

  // Runs inside the insert's savepoint, after the row is written and before the savepoint is
  // released. A window that expired by then throws, the savepoint rolls back and no device row
  // is recorded.
  const assertAutoEnrollStillFresh = async (sp: HostControlPlaneSql): Promise<void> => {
    if (!autoEnroll) return;
    if (!hasFreshPrimarySignIn(autoEnrollPrimaryAt, await readCommitClockMs(sp, nowMs))) {
      throw new AutoEnrollFreshAuthExpiredError();
    }
  };

  // Insert brand-new host device row.
  let inserted: HostDeviceDbRow | undefined;
  try {
    inserted = await tx.savepoint(async (sp) => {
      if (verifiedPqV2 !== null) {
        const rows = await sp<HostDeviceDbRow[]>`
          INSERT INTO swarm.devices (
            device_id,
            user_id,
            label,
            device_kind,
            device_generation,
            identity_pubkey_ed25519,
            secret_box_pubkey_x25519,
            secret_box_pubkey_sig,
            capabilities,
            pq_protocol_floor,
            pq_suite,
            identity_pubkey_ml_dsa_65,
            kem_pubkey_xwing,
            pq_attestation_v2,
            pq_hybrid_fingerprint_sha384,
            last_seen_at
          ) VALUES (
            ${deviceId}::uuid,
            ${ownerUserId}::uuid,
            ${label},
            'host',
            ${deviceGeneration}::bigint,
            ${identityPub},
            ${secretBoxPub},
            ${secretBoxSig},
            ${sp.json(capsResult.capabilities as postgres.JSONValue)}::jsonb,
            2,
            ${verifiedPqV2.suite},
            ${verifiedPqV2.identityMlDsa65Pk},
            ${verifiedPqV2.kemXWingPk},
            ${sp.json(verifiedPqV2.rawAttestation as postgres.JSONValue)}::jsonb,
            ${verifiedPqV2.hybridFingerprintSha384},
            statement_timestamp()
          )
          RETURNING
            device_id, user_id, label, device_kind, device_generation,
            identity_pubkey_ed25519, secret_box_pubkey_x25519, secret_box_pubkey_sig,
            capabilities, control_key_epoch, created_at, last_seen_at, revoked_at,
            pq_protocol_floor, pq_suite, identity_pubkey_ml_dsa_65, kem_pubkey_xwing,
            pq_attestation_v2, pq_hybrid_fingerprint_sha384
        `;
        await assertAutoEnrollStillFresh(sp);
        return rows[0];
      }
      const rows = await sp<HostDeviceDbRow[]>`
        INSERT INTO swarm.devices (
          device_id,
          user_id,
          label,
          device_kind,
          device_generation,
          identity_pubkey_ed25519,
          secret_box_pubkey_x25519,
          secret_box_pubkey_sig,
          capabilities,
          last_seen_at
        ) VALUES (
          ${deviceId}::uuid,
          ${ownerUserId}::uuid,
          ${label},
          'host',
          ${deviceGeneration}::bigint,
          ${identityPub},
          ${secretBoxPub},
          ${secretBoxSig},
          ${sp.json(capsResult.capabilities as postgres.JSONValue)}::jsonb,
          statement_timestamp()
        )
        RETURNING
          device_id, user_id, label, device_kind, device_generation,
          identity_pubkey_ed25519, secret_box_pubkey_x25519, secret_box_pubkey_sig,
          capabilities, control_key_epoch, created_at, last_seen_at, revoked_at
      `;
      await assertAutoEnrollStillFresh(sp);
      return rows[0];
    });
  } catch (error) {
    if (error instanceof AutoEnrollFreshAuthExpiredError) {
      return await refuseStaleAutoEnroll();
    }
    const code = pgErrorCode(error);
    if (code === "23505") {
      const constraint = pgConstraintName(error);
      const conflictError = constraint === "devices_host_identity_pubkey_unique"
        ? "identity_pubkey_conflict"
        : "device_conflict";
      await insertAudit({
        auth,
        commandKind: "enroll_host_device",
        outcome: "validation",
        reason: conflictError,
        detail: ignoredIdentity,
      });
      return { status: 409, body: { error: conflictError } };
    }
    if (code === "23514") {
      await insertAudit({
        auth,
        commandKind: "enroll_host_device",
        outcome: "validation",
        reason: "capabilities_too_large",
        detail: ignoredIdentity,
      });
      return { status: 400, body: { error: "capabilities_too_large" } };
    }
    throw error;
  }

  if (!inserted) {
    return { status: 500, body: { error: "internal_error" } };
  }

  await insertAudit({
    auth,
    commandKind: "enroll_host_device",
    outcome: "accepted",
    reason: autoEnroll ? "auto_created" : "created",
    detail: ignoredIdentity,
  });
  return {
    status: 200,
    body: {
      status: "accepted",
      ok: true,
      event_ids: [],
      device: serializeHostDevice(inserted, attestation.identityFingerprintSha256),
      created: true,
      rotated: false,
      min_client_version: minClientVersion,
    },
  };
}

async function handleRevokeHostDevice(
  tx: HostControlPlaneSql,
  command: Record<string, unknown>,
  auth: HostControlPlaneAuthContext,
  ownerUserId: string,
  minClientVersion: string,
  ignoredIdentity: string | null,
  insertAudit: (audit: HostControlPlaneAuditEntry) => Promise<void>,
): Promise<HostControlPlaneCommandResult> {
  const validShape = hasAllowedKeys(command, ["kind", "device_id"]);
  const deviceId = parseUuid(command.device_id);
  if (!validShape || deviceId === null) {
    await insertAudit({
      auth,
      commandKind: "revoke_host_device",
      outcome: "validation",
      reason: "invalid_request",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "invalid_request" } };
  }

  const rows = await tx<{
    device_id: string;
    user_id: string;
    device_kind: string;
    revoked_at: Date | string | null;
  }[]>`
    SELECT device_id, user_id, device_kind, revoked_at
    FROM swarm.devices
    WHERE device_id = ${deviceId}::uuid
    FOR UPDATE
  `;
  const existing = rows[0];
  // Zero cross-account existence oracle: nonexistent and other-owner devices return identical 404.
  if (!existing || existing.user_id.toLowerCase() !== ownerUserId) {
    await insertAudit({
      auth,
      commandKind: "revoke_host_device",
      outcome: "authz",
      reason: "not_found",
      detail: ignoredIdentity,
    });
    return { status: 404, body: { error: "not_found" } };
  }
  if (existing.device_kind !== "host") {
    await insertAudit({
      auth,
      commandKind: "revoke_host_device",
      outcome: "validation",
      reason: "not_host_device",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "not_host_device" } };
  }

  const alreadyRevoked = existing.revoked_at !== null;
  let revokedAt = toIsoString(existing.revoked_at);
  if (!alreadyRevoked) {
    const [updated] = await tx<{ revoked_at: Date | string }[]>`
      UPDATE swarm.devices
      SET revoked_at = statement_timestamp()
      WHERE device_id = ${deviceId}::uuid
        AND user_id = ${ownerUserId}::uuid
        AND device_kind = 'host'
        AND revoked_at IS NULL
      RETURNING revoked_at
    `;
    revokedAt = toIsoString(updated?.revoked_at);
  }

  await tx`
    INSERT INTO swarm.revocation_tombstones (
      kind, target_id, created_at, created_by
    ) VALUES (
      'device',
      ${deviceId}::uuid,
      statement_timestamp(),
      ${ownerUserId}::uuid
    )
    ON CONFLICT (kind, target_id) DO NOTHING
  `;

  // Atomically revoke all active agent_thread_bindings on this host inside the same transaction.
  const revokedBindings = await tx<{ binding_id: string; binding_epoch: string | number }[]>`
    UPDATE swarm.agent_thread_bindings
    SET
      revoked_at = statement_timestamp(),
      binding_epoch = binding_epoch + 1
    WHERE device_id = ${deviceId}::uuid
      AND owner_user_id = ${ownerUserId}::uuid
      AND revoked_at IS NULL
    RETURNING binding_id, binding_epoch
  `;

  await insertAudit({
    auth,
    commandKind: "revoke_host_device",
    outcome: "accepted",
    reason: alreadyRevoked ? "already_revoked" : "revoked",
    detail: ignoredIdentity,
  });
  return {
    status: 200,
    body: {
      status: "accepted",
      ok: true,
      event_ids: [],
      device_id: deviceId,
      revoked_at: revokedAt,
      already_revoked: alreadyRevoked,
      revoked_binding_ids: revokedBindings.map((r) => r.binding_id.toLowerCase()),
      min_client_version: minClientVersion,
    },
  };
}

/** Active (not revoked) control keys of one owner. Call only under the per-owner key lock. */
async function countActiveOwnerControlKeys(
  tx: HostControlPlaneSql,
  ownerUserId: string,
): Promise<number> {
  const rows = await tx<{ active: number | string }[]>`
    SELECT count(*)::int AS active
    FROM swarm.owner_control_keys
    WHERE user_id = ${ownerUserId}::uuid
      AND revoked_at IS NULL
  `;
  const active = Number(rows[0]?.active ?? 0);
  return Number.isFinite(active) ? active : Number.POSITIVE_INFINITY;
}

class AutoEnrollFreshAuthExpiredError extends Error {
  constructor() {
    super("unattended enrollment primary sign-in window expired before commit");
    this.name = "AutoEnrollFreshAuthExpiredError";
  }
}

class AccountTrustFreshAuthExpiredError extends Error {
  constructor() {
    super("account trust primary sign-in window expired before commit");
    this.name = "AccountTrustFreshAuthExpiredError";
  }
}

/**
 * Samples a fresh server clock for commit-time freshness enforcement after all
 * lock waits. Uses the injected clock in deterministic tests and Postgres
 * `clock_timestamp()` (live wall-clock, never frozen at transaction start) in
 * production. Fails closed (NaN) if the database clock row is missing.
 */
async function readCommitClockMs(
  tx: HostControlPlaneSql,
  nowMs?: () => number,
): Promise<number> {
  if (nowMs) return nowMs();
  const [clockRow] = await tx<{ now_ms: number | string }[]>`
    SELECT (extract(epoch FROM clock_timestamp()) * 1000)::float8 AS now_ms
  `;
  const dbNowMs = Number(clockRow?.now_ms);
  return Number.isFinite(dbNowMs) && dbNowMs > 0 ? dbNowMs : Number.NaN;
}

/**
 * The only statement that grants account trust. It matches a key only while it is active,
 * hybrid, owned by the caller and not yet trusted, so it can never touch a revoked key and never
 * rewrites an existing grant. When `enforceDbClock` is true (production path without an injected
 * test clock), the statement itself also enforces the primary sign-in freshness window against
 * live Postgres `clock_timestamp()` at the instant of mutation.
 */
async function grantAccountTrust(
  tx: HostControlPlaneSql,
  keyId: string,
  ownerUserId: string,
  freshness: {
    primarySignInAtSeconds: number | null;
    enforceDbClock: boolean;
  },
): Promise<
  | { ok: true; accountTrustedAt: Date | string }
  | { ok: false; reason: "fresh_auth_required" | "control_key_conflict" }
> {
  if (freshness.enforceDbClock) {
    const primaryAt = freshness.primarySignInAtSeconds;
    if (primaryAt === null || !Number.isFinite(primaryAt)) {
      return { ok: false, reason: "fresh_auth_required" };
    }
    const rows = await tx<{ account_trusted_at: Date | string | null }[]>`
      UPDATE swarm.owner_control_keys
      SET account_trusted_at = statement_timestamp()
      WHERE key_id = ${keyId}::uuid
        AND user_id = ${ownerUserId}::uuid
        AND revoked_at IS NULL
        AND account_trusted_at IS NULL
        AND pq_protocol_floor = 2
        AND extract(epoch FROM clock_timestamp()) - ${primaryAt}::float8 >= ${-FRESH_INTERACTIVE_AUTH_CLOCK_SKEW_SECONDS}
        AND extract(epoch FROM clock_timestamp()) - ${primaryAt}::float8 <= ${FRESH_PRIMARY_SIGN_IN_SECONDS}
      RETURNING account_trusted_at
    `;
    const granted = rows[0]?.account_trusted_at ?? null;
    if (granted !== null) {
      return { ok: true, accountTrustedAt: granted };
    }
    const dbNowMs = await readCommitClockMs(tx);
    if (!hasFreshPrimarySignIn(primaryAt, dbNowMs)) {
      return { ok: false, reason: "fresh_auth_required" };
    }
    return { ok: false, reason: "control_key_conflict" };
  }
  const rows = await tx<{ account_trusted_at: Date | string | null }[]>`
    UPDATE swarm.owner_control_keys
    SET account_trusted_at = statement_timestamp()
    WHERE key_id = ${keyId}::uuid
      AND user_id = ${ownerUserId}::uuid
      AND revoked_at IS NULL
      AND account_trusted_at IS NULL
      AND pq_protocol_floor = 2
    RETURNING account_trusted_at
  `;
  const granted = rows[0]?.account_trusted_at ?? null;
  return granted !== null
    ? { ok: true, accountTrustedAt: granted }
    : { ok: false, reason: "control_key_conflict" };
}

async function handleRegisterOwnerControlKey(
  tx: HostControlPlaneSql,
  command: Record<string, unknown>,
  auth: HostControlPlaneAuthContext,
  ownerUserId: string,
  minClientVersion: string,
  ignoredIdentity: string | null,
  insertAudit: (audit: HostControlPlaneAuditEntry) => Promise<void>,
  pqDsaBackend?: PqDsa65Backend,
  nowMs?: () => number,
): Promise<HostControlPlaneCommandResult> {
  const validShape = hasAllowedKeys(
    command,
    ["kind", "key_id", "client_kind", "label", "public_key_p256"],
    ["fingerprint_sha256", "pq_v2", "account_trust"],
  );
  const keyId = parseUuid(command.key_id);
  const clientKind = command.client_kind;
  const label = command.label;
  const publicKeyP256 = command.public_key_p256;
  const suppliedFingerprint = command.fingerprint_sha256;
  const accountTrust = command.account_trust === true;

  if (
    !validShape ||
    keyId === null ||
    typeof clientKind !== "string" ||
    !(HOST_CONTROL_KEY_CLIENT_KINDS as readonly string[]).includes(clientKind) ||
    !boundedText(label, 120) ||
    typeof publicKeyP256 !== "string" ||
    (suppliedFingerprint !== undefined &&
      (typeof suppliedFingerprint !== "string" || !SHA256_HEX_RE.test(suppliedFingerprint))) ||
    (command.account_trust !== undefined && typeof command.account_trust !== "boolean")
  ) {
    await insertAudit({
      auth,
      commandKind: "register_owner_control_key",
      outcome: "validation",
      reason: "invalid_request",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "invalid_request" } };
  }

  const requestNowMs = nowMs ? nowMs() : Date.now();

  // Account trust gate. It runs before the proof of possession is examined and before any key
  // row is read, locked or written, so a refusal leaves every key exactly as it was. Only a
  // primary sign-in on the presented human session counts, and it must be at most 300 seconds
  // old: a refresh, a second factor, the token's own issue time and possession of the candidate
  // key are not evidence of one. Agent and hosted-seat credentials never reach this handler.
  if (accountTrust) {
    if (!hasFreshPrimarySignIn(auth.primarySignInAtSeconds ?? null, requestNowMs)) {
      await insertAudit({
        auth,
        commandKind: "register_owner_control_key",
        outcome: "authz",
        reason: "fresh_auth_required",
        detail: ignoredIdentity,
      });
      return { status: 401, body: { error: "fresh_auth_required" } };
    }
    if (command.pq_v2 === undefined) {
      await insertAudit({
        auth,
        commandKind: "register_owner_control_key",
        outcome: "validation",
        reason: "account_trust_requires_pq_v2",
        detail: ignoredIdentity,
      });
      return { status: 400, body: { error: "account_trust_requires_pq_v2" } };
    }
  }

  // Always derive fingerprint_sha256 server-side from decoded P-256 public key bytes.
  const keyValidation = await validateAndFingerprintP256PublicKey(publicKeyP256);
  if (!keyValidation.ok) {
    await insertAudit({
      auth,
      commandKind: "register_owner_control_key",
      outcome: "validation",
      reason: keyValidation.reason,
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: keyValidation.reason } };
  }

  const computedFingerprint = keyValidation.fingerprintSha256;
  if (
    suppliedFingerprint !== undefined &&
    suppliedFingerprint !== computedFingerprint
  ) {
    await insertAudit({
      auth,
      commandKind: "register_owner_control_key",
      outcome: "validation",
      reason: "fingerprint_mismatch",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "fingerprint_mismatch" } };
  }

  let verifiedPqV2: {
    suite: "ecdsa-p256+ml-dsa-65";
    mlDsa65PublicKey: string;
    hybridFingerprintSha384: string;
  } | null = null;
  if (command.pq_v2 !== undefined) {
    const rawPq = command.pq_v2;
    if (
      !isPlainRecord(rawPq) ||
      !hasAllowedKeys(
        rawPq,
        ["suite", "ml_dsa_65_public_key", "enrollment_pop"],
        ["hybrid_fingerprint_sha384"],
      ) ||
      rawPq.suite !== "ecdsa-p256+ml-dsa-65" ||
      typeof rawPq.ml_dsa_65_public_key !== "string" ||
      (rawPq.hybrid_fingerprint_sha384 !== undefined &&
        (typeof rawPq.hybrid_fingerprint_sha384 !== "string" ||
          !SHA384_HEX_RE.test(rawPq.hybrid_fingerprint_sha384)))
    ) {
      await insertAudit({
        auth,
        commandKind: "register_owner_control_key",
        outcome: "validation",
        reason: "invalid_pq_control_key_request",
        detail: ignoredIdentity,
      });
      return { status: 400, body: { error: "invalid_pq_control_key_request" } };
    }
    const popCheck = await verifyOwnerControlKeyPopV2Edge({
      rawPop: rawPq.enrollment_pop,
      expectedOwnerUserId: ownerUserId,
      expectedKeyId: keyId,
      expectedPublicKeyP256: publicKeyP256,
      expectedMlDsa65PublicKey: rawPq.ml_dsa_65_public_key,
      // An account trust proof must name the caller's own account as its target. A proof made
      // for a host (the manual pairing flow) is never accepted as consent to account trust.
      ...(accountTrust ? { expectedTargetId: `account:${ownerUserId}` } : {}),
      nowMs: requestNowMs,
      pqDsaBackend,
    });
    if (!popCheck.ok) {
      await insertAudit({
        auth,
        commandKind: "register_owner_control_key",
        outcome: "validation",
        reason: popCheck.reason,
        detail: ignoredIdentity,
      });
      return {
        status: popCheck.reason === "pq_authority_unavailable" ? 503 : 400,
        body: { error: popCheck.reason },
      };
    }
    if (
      rawPq.hybrid_fingerprint_sha384 !== undefined &&
      rawPq.hybrid_fingerprint_sha384 !== popCheck.hybridFingerprintSha384
    ) {
      await insertAudit({
        auth,
        commandKind: "register_owner_control_key",
        outcome: "validation",
        reason: "hybrid_fingerprint_mismatch",
        detail: ignoredIdentity,
      });
      return { status: 400, body: { error: "hybrid_fingerprint_mismatch" } };
    }
    verifiedPqV2 = {
      suite: "ecdsa-p256+ml-dsa-65",
      mlDsa65PublicKey: rawPq.ml_dsa_65_public_key,
      hybridFingerprintSha384: popCheck.hybridFingerprintSha384,
    };
  }

  if (accountTrust && verifiedPqV2 === null) {
    // Unreachable: the gate above requires pq_v2 and the block above verified it. Fail closed.
    return { status: 400, body: { error: "account_trust_requires_pq_v2" } };
  }

  // Every registration for one owner runs one at a time from here to commit. The active key
  // count below is therefore exact, and two concurrent registrations cannot both pass it.
  await tx`
    SELECT pg_advisory_xact_lock(hashtextextended(${`owner-control-keys:${ownerUserId}`}, 0))
  `;

  const existingRows = verifiedPqV2 !== null
    ? await tx<OwnerControlKeyDbRow[]>`
      SELECT
        key_id, user_id, label, client_kind, public_key_p256, fingerprint_sha256,
        created_at, revoked_at, pq_protocol_floor, pq_suite, pq_pubkey_ml_dsa_65,
        pq_hybrid_fingerprint_sha384
      FROM swarm.owner_control_keys
      WHERE key_id = ${keyId}::uuid
      FOR UPDATE
    `
    : await tx<OwnerControlKeyDbRow[]>`
      SELECT key_id, user_id, label, client_kind, public_key_p256, fingerprint_sha256, created_at, revoked_at
      FROM swarm.owner_control_keys
      WHERE key_id = ${keyId}::uuid
      FOR UPDATE
    `;
  const existing = existingRows[0];
  if (existing !== undefined) {
    if (existing.user_id.toLowerCase() !== ownerUserId) {
      await insertAudit({
        auth,
        commandKind: "register_owner_control_key",
        outcome: "authz",
        reason: "forbidden",
        detail: ignoredIdentity,
      });
      return { status: 403, body: { error: "forbidden" } };
    }
    if (existing.revoked_at !== null) {
      await insertAudit({
        auth,
        commandKind: "register_owner_control_key",
        outcome: "validation",
        reason: "control_key_revoked",
        detail: ignoredIdentity,
      });
      return { status: 409, body: { error: "control_key_revoked" } };
    }
    const pqMismatch = verifiedPqV2 !== null && (
      existing.pq_protocol_floor !== 2 ||
      existing.pq_suite !== verifiedPqV2.suite ||
      existing.pq_pubkey_ml_dsa_65 !== verifiedPqV2.mlDsa65PublicKey ||
      existing.pq_hybrid_fingerprint_sha384 !== verifiedPqV2.hybridFingerprintSha384
    );
    if (
      existing.public_key_p256 !== publicKeyP256 ||
      existing.client_kind !== clientKind ||
      existing.fingerprint_sha256 !== computedFingerprint ||
      pqMismatch
    ) {
      await insertAudit({
        auth,
        commandKind: "register_owner_control_key",
        outcome: "validation",
        reason: "control_key_conflict",
        detail: ignoredIdentity,
      });
      return { status: 409, body: { error: "control_key_conflict" } };
    }
    // The row is active, owned by the caller, locked, and byte-identical to the request. A
    // revoked key never reaches this point, so a replay cannot reactivate or trust one.
    let accountTrustedAt: Date | string | null | undefined;
    let newlyAccountTrusted = false;
    if (accountTrust) {
      const [trustRow] = await tx<{ account_trusted_at: Date | string | null }[]>`
        SELECT account_trusted_at
        FROM swarm.owner_control_keys
        WHERE key_id = ${keyId}::uuid
          AND user_id = ${ownerUserId}::uuid
      `;
      accountTrustedAt = trustRow?.account_trusted_at ?? null;
      if (accountTrustedAt === null) {
        // Recheck primary sign-in freshness with a fresh server clock after all lock waits
        // immediately before checking limits or promoting the key.
        const commitNowMs = await readCommitClockMs(tx, nowMs);
        if (!hasFreshPrimarySignIn(auth.primarySignInAtSeconds ?? null, commitNowMs)) {
          await insertAudit({
            auth,
            commandKind: "register_owner_control_key",
            outcome: "authz",
            reason: "fresh_auth_required",
            detail: ignoredIdentity,
          });
          return { status: 401, body: { error: "fresh_auth_required" } };
        }
        if (await countActiveOwnerControlKeys(tx, ownerUserId) > MAX_ACTIVE_OWNER_CONTROL_KEYS) {
          await insertAudit({
            auth,
            commandKind: "register_owner_control_key",
            outcome: "validation",
            reason: "control_key_limit",
            detail: ignoredIdentity,
          });
          return { status: 409, body: { error: "control_key_limit" } };
        }
        if (nowMs && !hasFreshPrimarySignIn(auth.primarySignInAtSeconds ?? null, nowMs())) {
          await insertAudit({
            auth,
            commandKind: "register_owner_control_key",
            outcome: "authz",
            reason: "fresh_auth_required",
            detail: ignoredIdentity,
          });
          return { status: 401, body: { error: "fresh_auth_required" } };
        }
        const grant = await grantAccountTrust(tx, keyId, ownerUserId, {
          primarySignInAtSeconds: auth.primarySignInAtSeconds ?? null,
          enforceDbClock: nowMs === undefined,
        });
        if (!grant.ok) {
          if (grant.reason === "fresh_auth_required") {
            await insertAudit({
              auth,
              commandKind: "register_owner_control_key",
              outcome: "authz",
              reason: "fresh_auth_required",
              detail: ignoredIdentity,
            });
            return { status: 401, body: { error: "fresh_auth_required" } };
          }
          await insertAudit({
            auth,
            commandKind: "register_owner_control_key",
            outcome: "validation",
            reason: "control_key_conflict",
            detail: ignoredIdentity,
          });
          return { status: 409, body: { error: "control_key_conflict" } };
        }
        accountTrustedAt = grant.accountTrustedAt;
        newlyAccountTrusted = true;
      }
    }
    let currentRow = existing;
    if (existing.label !== label) {
      const [updated] = verifiedPqV2 !== null
        ? await tx<OwnerControlKeyDbRow[]>`
          UPDATE swarm.owner_control_keys
          SET label = ${label}
          WHERE key_id = ${keyId}::uuid
            AND user_id = ${ownerUserId}::uuid
            AND revoked_at IS NULL
          RETURNING
            key_id, user_id, label, client_kind, public_key_p256, fingerprint_sha256,
            created_at, revoked_at, pq_protocol_floor, pq_suite, pq_pubkey_ml_dsa_65,
            pq_hybrid_fingerprint_sha384
        `
        : await tx<OwnerControlKeyDbRow[]>`
          UPDATE swarm.owner_control_keys
          SET label = ${label}
          WHERE key_id = ${keyId}::uuid
            AND user_id = ${ownerUserId}::uuid
            AND revoked_at IS NULL
          RETURNING key_id, user_id, label, client_kind, public_key_p256, fingerprint_sha256, created_at, revoked_at
        `;
      if (updated) currentRow = updated;
    }
    await insertAudit({
      auth,
      commandKind: "register_owner_control_key",
      outcome: "accepted",
      reason: newlyAccountTrusted ? "account_trusted" : "idempotent",
      detail: ignoredIdentity,
    });
    return {
      status: 200,
      body: {
        status: "accepted",
        ok: true,
        event_ids: [],
        key: serializeOwnerControlKey(
          accountTrust ? { ...currentRow, account_trusted_at: accountTrustedAt ?? null } : currentRow,
        ),
        created: false,
        min_client_version: minClientVersion,
      },
    };
  }

  // A new key. When account trust is requested, recheck freshness with a fresh server clock
  // after acquiring the per-owner lock before checking limits or inserting any row.
  if (accountTrust) {
    const commitNowMs = await readCommitClockMs(tx, nowMs);
    if (!hasFreshPrimarySignIn(auth.primarySignInAtSeconds ?? null, commitNowMs)) {
      await insertAudit({
        auth,
        commandKind: "register_owner_control_key",
        outcome: "authz",
        reason: "fresh_auth_required",
        detail: ignoredIdentity,
      });
      return { status: 401, body: { error: "fresh_auth_required" } };
    }
  }

  // The cap counts every active key of the owner, account trusted or not.
  if (await countActiveOwnerControlKeys(tx, ownerUserId) >= MAX_ACTIVE_OWNER_CONTROL_KEYS) {
    await insertAudit({
      auth,
      commandKind: "register_owner_control_key",
      outcome: "validation",
      reason: "control_key_limit",
      detail: ignoredIdentity,
    });
    return { status: 409, body: { error: "control_key_limit" } };
  }

  let inserted: OwnerControlKeyDbRow | undefined;
  try {
    inserted = await tx.savepoint(async (sp) => {
      if (verifiedPqV2 !== null) {
        const rows = await sp<OwnerControlKeyDbRow[]>`
          INSERT INTO swarm.owner_control_keys (
            key_id,
            user_id,
            label,
            client_kind,
            public_key_p256,
            fingerprint_sha256,
            pq_protocol_floor,
            pq_suite,
            pq_pubkey_ml_dsa_65,
            pq_hybrid_fingerprint_sha384
          ) VALUES (
            ${keyId}::uuid,
            ${ownerUserId}::uuid,
            ${label},
            ${clientKind},
            ${publicKeyP256},
            ${computedFingerprint},
            2,
            ${verifiedPqV2.suite},
            ${verifiedPqV2.mlDsa65PublicKey},
            ${verifiedPqV2.hybridFingerprintSha384}
          )
          RETURNING
            key_id, user_id, label, client_kind, public_key_p256, fingerprint_sha256,
            created_at, revoked_at, pq_protocol_floor, pq_suite, pq_pubkey_ml_dsa_65,
            pq_hybrid_fingerprint_sha384
        `;
        const row = rows[0];
        if (row === undefined || !accountTrust) return row;
        if (nowMs && !hasFreshPrimarySignIn(auth.primarySignInAtSeconds ?? null, nowMs())) {
          throw new AccountTrustFreshAuthExpiredError();
        }
        // Same transaction and savepoint as the insert: the key is either created and trusted
        // within the freshness window, or the savepoint rolls back and neither is recorded.
        const grant = await grantAccountTrust(sp, keyId, ownerUserId, {
          primarySignInAtSeconds: auth.primarySignInAtSeconds ?? null,
          enforceDbClock: nowMs === undefined,
        });
        if (!grant.ok) {
          if (grant.reason === "fresh_auth_required") {
            throw new AccountTrustFreshAuthExpiredError();
          }
          throw new Error("account trust could not be recorded for a new control key");
        }
        return { ...row, account_trusted_at: grant.accountTrustedAt };
      }
      const rows = await sp<OwnerControlKeyDbRow[]>`
        INSERT INTO swarm.owner_control_keys (
          key_id,
          user_id,
          label,
          client_kind,
          public_key_p256,
          fingerprint_sha256
        ) VALUES (
          ${keyId}::uuid,
          ${ownerUserId}::uuid,
          ${label},
          ${clientKind},
          ${publicKeyP256},
          ${computedFingerprint}
        )
        RETURNING key_id, user_id, label, client_kind, public_key_p256, fingerprint_sha256, created_at, revoked_at
      `;
      return rows[0];
    });
  } catch (error) {
    if (error instanceof AccountTrustFreshAuthExpiredError) {
      await insertAudit({
        auth,
        commandKind: "register_owner_control_key",
        outcome: "authz",
        reason: "fresh_auth_required",
        detail: ignoredIdentity,
      });
      return { status: 401, body: { error: "fresh_auth_required" } };
    }
    if (pgErrorCode(error) === "23505") {
      await insertAudit({
        auth,
        commandKind: "register_owner_control_key",
        outcome: "validation",
        reason: "control_key_conflict",
        detail: ignoredIdentity,
      });
      return { status: 409, body: { error: "control_key_conflict" } };
    }
    throw error;
  }

  if (!inserted) {
    return { status: 500, body: { error: "internal_error" } };
  }

  await insertAudit({
    auth,
    commandKind: "register_owner_control_key",
    outcome: "accepted",
    reason: accountTrust ? "created_account_trusted" : "created",
    detail: ignoredIdentity,
  });
  return {
    status: 200,
    body: {
      status: "accepted",
      ok: true,
      event_ids: [],
      key: serializeOwnerControlKey(inserted),
      created: true,
      min_client_version: minClientVersion,
    },
  };
}

async function handleRevokeOwnerControlKey(
  tx: HostControlPlaneSql,
  command: Record<string, unknown>,
  auth: HostControlPlaneAuthContext,
  ownerUserId: string,
  minClientVersion: string,
  ignoredIdentity: string | null,
  insertAudit: (audit: HostControlPlaneAuditEntry) => Promise<void>,
): Promise<HostControlPlaneCommandResult> {
  const validShape = hasAllowedKeys(command, ["kind", "key_id"]);
  const keyId = parseUuid(command.key_id);
  if (!validShape || keyId === null) {
    await insertAudit({
      auth,
      commandKind: "revoke_owner_control_key",
      outcome: "validation",
      reason: "invalid_request",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "invalid_request" } };
  }

  const rows = await tx<OwnerControlKeyDbRow[]>`
    SELECT key_id, user_id, label, client_kind, public_key_p256, fingerprint_sha256, created_at, revoked_at
    FROM swarm.owner_control_keys
    WHERE key_id = ${keyId}::uuid
    FOR UPDATE
  `;
  const existing = rows[0];
  if (!existing || existing.user_id.toLowerCase() !== ownerUserId) {
    await insertAudit({
      auth,
      commandKind: "revoke_owner_control_key",
      outcome: "authz",
      reason: "not_found",
      detail: ignoredIdentity,
    });
    return { status: 404, body: { error: "not_found" } };
  }

  const alreadyRevoked = existing.revoked_at !== null;
  let revokedAt = toIsoString(existing.revoked_at);
  if (!alreadyRevoked) {
    // Trigger `owner_control_keys_bump_device_epoch` atomically increments `control_key_epoch`
    // across all active devices owned by `ownerUserId` in this same transaction.
    const [updated] = await tx<{ revoked_at: Date | string }[]>`
      UPDATE swarm.owner_control_keys
      SET revoked_at = statement_timestamp()
      WHERE key_id = ${keyId}::uuid
        AND user_id = ${ownerUserId}::uuid
        AND revoked_at IS NULL
      RETURNING revoked_at
    `;
    revokedAt = toIsoString(updated?.revoked_at);
  }

  const deviceEpochRows = await tx<{
    device_id: string;
    device_kind: string;
    control_key_epoch: string | number;
  }[]>`
    SELECT device_id, device_kind, control_key_epoch
    FROM swarm.devices
    WHERE user_id = ${ownerUserId}::uuid
      AND revoked_at IS NULL
    ORDER BY device_id
  `;

  const hostDeviceEpochs = deviceEpochRows
    .filter((row) => row.device_kind === "host")
    .map((row) => ({
      device_id: row.device_id.toLowerCase(),
      control_key_epoch: parseDbBigInt(row.control_key_epoch),
    }));
  const allEpochs = deviceEpochRows.map((row) => parseDbBigInt(row.control_key_epoch));
  const controlKeyEpoch = hostDeviceEpochs.length > 0
    ? Math.max(...hostDeviceEpochs.map((d) => d.control_key_epoch))
    : allEpochs.length > 0
    ? Math.max(...allEpochs)
    : 0;

  await insertAudit({
    auth,
    commandKind: "revoke_owner_control_key",
    outcome: "accepted",
    reason: alreadyRevoked ? "already_revoked" : "revoked",
    detail: ignoredIdentity,
  });
  return {
    status: 200,
    body: {
      status: "accepted",
      ok: true,
      event_ids: [],
      key_id: keyId,
      revoked_at: revokedAt,
      already_revoked: alreadyRevoked,
      control_key_epoch: controlKeyEpoch,
      device_epochs: hostDeviceEpochs,
      min_client_version: minClientVersion,
    },
  };
}

async function handleBindAgentThread(
  tx: HostControlPlaneSql,
  command: Record<string, unknown>,
  auth: HostControlPlaneAuthContext,
  ownerUserId: string,
  minClientVersion: string,
  ignoredIdentity: string | null,
  insertAudit: (audit: HostControlPlaneAuditEntry) => Promise<void>,
): Promise<HostControlPlaneCommandResult> {
  const validShape = hasAllowedKeys(
    command,
    [
      "kind",
      "principal_id",
      "primary_workspace_id",
      "device_id",
      "device_generation",
      "engine_env_id",
      "engine_project_id",
    ],
    [
      "engine_thread_id",
      "inbox_thread_id",
      "wake_thread_mode",
      "binding_id",
      "inbound_policy",
      "expected_binding_epoch",
    ],
  );
  const explicitBindingId = command.binding_id === undefined
    ? null
    : parseUuid(command.binding_id);
  const principalId = parseUuid(command.principal_id);
  const primaryWorkspaceId = parseUuid(command.primary_workspace_id);
  const deviceId = parseUuid(command.device_id);
  const deviceGeneration = command.device_generation;
  const engineEnvId = command.engine_env_id;
  const engineProjectId = command.engine_project_id;
  const wakeThreadMode = command.wake_thread_mode === undefined
    ? "inbox"
    : command.wake_thread_mode;
  const bothThreadFieldsDisagree =
    command.engine_thread_id !== undefined &&
    command.inbox_thread_id !== undefined &&
    command.engine_thread_id !== command.inbox_thread_id;
  const rawEngineThreadId = command.engine_thread_id !== undefined
    ? command.engine_thread_id
    : command.inbox_thread_id;
  const inboundPolicy = command.inbound_policy === undefined
    ? "owner_only"
    : command.inbound_policy;
  const expectedBindingEpoch = command.expected_binding_epoch;

  const wakeModeValid = typeof wakeThreadMode === "string" &&
    (HOST_BINDING_WAKE_THREAD_MODES as readonly string[]).includes(wakeThreadMode);
  const threadFieldValid = wakeThreadMode === "new_thread"
    ? rawEngineThreadId === undefined || rawEngineThreadId === null
    : boundedText(rawEngineThreadId, 128);

  if (
    !validShape ||
    bothThreadFieldsDisagree ||
    (command.binding_id !== undefined && explicitBindingId === null) ||
    principalId === null ||
    primaryWorkspaceId === null ||
    deviceId === null ||
    !isPositiveSafeInt(deviceGeneration) ||
    !boundedText(engineEnvId, 128) ||
    !boundedText(engineProjectId, 128) ||
    !wakeModeValid ||
    !threadFieldValid ||
    typeof inboundPolicy !== "string" ||
    !(HOST_BINDING_INBOUND_POLICIES as readonly string[]).includes(inboundPolicy) ||
    (expectedBindingEpoch !== undefined && !isPositiveSafeInt(expectedBindingEpoch))
  ) {
    await insertAudit({
      auth,
      commandKind: "bind_agent_thread",
      workspaceId: primaryWorkspaceId,
      outcome: "validation",
      reason: "invalid_request",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "invalid_request" } };
  }

  const normalizedWakeMode = wakeThreadMode as HostBindingWakeThreadMode;
  const engineThreadId = normalizedWakeMode === "inbox"
    ? (rawEngineThreadId as string)
    : null;

  const ownershipCheck = await verifyActiveSeatAndWorkspaceOwned(
    tx,
    ownerUserId,
    principalId,
    primaryWorkspaceId,
  );
  if (!ownershipCheck.ok) {
    await insertAudit({
      auth,
      commandKind: "bind_agent_thread",
      workspaceId: primaryWorkspaceId,
      outcome: "authz",
      reason: ownershipCheck.reason,
      detail: ignoredIdentity,
    });
    return { status: 403, body: { error: "forbidden" } };
  }

  const deviceCheck = await verifyActiveHostDeviceOwned(
    tx,
    ownerUserId,
    deviceId,
    deviceGeneration,
  );
  if (!deviceCheck.ok) {
    await insertAudit({
      auth,
      commandKind: "bind_agent_thread",
      workspaceId: primaryWorkspaceId,
      outcome: deviceCheck.status === 403 ? "authz" : "validation",
      reason: deviceCheck.reason,
      detail: ignoredIdentity,
    });
    return {
      status: deviceCheck.status,
      body: { error: deviceCheck.error, ...(deviceCheck.extra ?? {}) },
    };
  }

  const engineThreadIdSha256 = engineThreadId !== null
    ? await sha256HexText(`${engineEnvId}:${engineThreadId}`)
    : null;

  const matchesTarget = (row: AgentThreadBindingDbRow): boolean =>
    row.device_id.toLowerCase() === deviceId &&
    parseDbBigInt(row.device_generation) === deviceGeneration &&
    row.engine_env_id === engineEnvId &&
    row.engine_project_id === engineProjectId &&
    row.engine_thread_id === engineThreadId &&
    row.wake_thread_mode === normalizedWakeMode &&
    row.inbound_policy === inboundPolicy;

  const updateExistingBinding = async (
    existing: AgentThreadBindingDbRow,
    expectedEpoch: number,
  ): Promise<HostControlPlaneCommandResult> => {
    const currentEpoch = parseDbBigInt(existing.binding_epoch);
    if (currentEpoch !== expectedEpoch) {
      await insertAudit({
        auth,
        commandKind: "bind_agent_thread",
        workspaceId: primaryWorkspaceId,
        outcome: "validation",
        reason: "epoch_mismatch",
        detail: ignoredIdentity,
      });
      return {
        status: 409,
        body: {
          error: "epoch_mismatch",
          binding_id: existing.binding_id.toLowerCase(),
          current_binding_epoch: currentEpoch,
        },
      };
    }

    let updated: AgentThreadBindingDbRow | undefined;
    try {
      updated = await tx.savepoint(async (sp) => {
        const rows = await sp<AgentThreadBindingDbRow[]>`
          UPDATE swarm.agent_thread_bindings
          SET
            device_id = ${deviceId}::uuid,
            device_generation = ${deviceGeneration}::bigint,
            engine_env_id = ${engineEnvId},
            engine_project_id = ${engineProjectId},
            engine_thread_id = ${engineThreadId},
            engine_thread_id_sha256 = ${engineThreadIdSha256},
            wake_thread_mode = ${normalizedWakeMode},
            inbound_policy = ${inboundPolicy},
            binding_epoch = binding_epoch + 1
          WHERE binding_id = ${existing.binding_id}::uuid
            AND owner_user_id = ${ownerUserId}::uuid
            AND binding_epoch = ${expectedEpoch}::bigint
            AND revoked_at IS NULL
          RETURNING
            binding_id, principal_id, primary_workspace_id, owner_user_id,
            device_id, device_generation, engine_env_id, engine_project_id,
            engine_thread_id, inbox_thread_id, engine_thread_id_sha256,
            wake_thread_mode, binding_epoch, inbound_policy, created_at,
            updated_at, revoked_at
        `;
        return rows[0];
      });
    } catch (error) {
      if (pgErrorCode(error) === "23505") {
        const constraint = pgConstraintName(error);
        const conflictError = constraint === "agent_thread_bindings_live_placement" ||
            constraint === "agent_thread_bindings_live_seat"
          ? "seat_already_bound"
          : "thread_already_bound";
        await insertAudit({
          auth,
          commandKind: "bind_agent_thread",
          workspaceId: primaryWorkspaceId,
          outcome: "validation",
          reason: conflictError,
          detail: ignoredIdentity,
        });
        return { status: 409, body: { error: conflictError } };
      }
      throw error;
    }

    if (!updated) {
      return {
        status: 409,
        body: {
          error: "epoch_mismatch",
          binding_id: existing.binding_id.toLowerCase(),
          current_binding_epoch: currentEpoch,
        },
      };
    }

    await insertAudit({
      auth,
      commandKind: "bind_agent_thread",
      workspaceId: primaryWorkspaceId,
      outcome: "accepted",
      reason: "updated",
      detail: ignoredIdentity,
    });
    return {
      status: 200,
      body: {
        status: "accepted",
        ok: true,
        event_ids: [],
        binding: serializeAgentThreadBinding(updated),
        created: false,
        min_client_version: minClientVersion,
      },
    };
  };

  // Check explicit binding_id first for idempotent retry or CAS update.
  if (explicitBindingId !== null) {
    const byIdRows = await tx<AgentThreadBindingDbRow[]>`
      SELECT
        binding_id, principal_id, primary_workspace_id, owner_user_id,
        device_id, device_generation, engine_env_id, engine_project_id,
        engine_thread_id, inbox_thread_id, engine_thread_id_sha256,
        wake_thread_mode, binding_epoch, inbound_policy, created_at,
        updated_at, revoked_at
      FROM swarm.agent_thread_bindings
      WHERE binding_id = ${explicitBindingId}::uuid
      FOR UPDATE
    `;
    const byId = byIdRows[0];
    if (byId !== undefined) {
      if (byId.owner_user_id.toLowerCase() !== ownerUserId) {
        await insertAudit({
          auth,
          commandKind: "bind_agent_thread",
          workspaceId: primaryWorkspaceId,
          outcome: "authz",
          reason: "forbidden",
          detail: ignoredIdentity,
        });
        return { status: 403, body: { error: "forbidden" } };
      }
      if (byId.revoked_at !== null) {
        await insertAudit({
          auth,
          commandKind: "bind_agent_thread",
          workspaceId: primaryWorkspaceId,
          outcome: "validation",
          reason: "binding_revoked",
          detail: ignoredIdentity,
        });
        return {
          status: 409,
          body: {
            error: "binding_revoked",
            binding_id: byId.binding_id.toLowerCase(),
            current_binding_epoch: parseDbBigInt(byId.binding_epoch),
          },
        };
      }
      if (
        byId.principal_id.toLowerCase() !== principalId ||
        byId.primary_workspace_id.toLowerCase() !== primaryWorkspaceId
      ) {
        await insertAudit({
          auth,
          commandKind: "bind_agent_thread",
          workspaceId: primaryWorkspaceId,
          outcome: "validation",
          reason: "binding_conflict",
          detail: ignoredIdentity,
        });
        return { status: 409, body: { error: "binding_conflict" } };
      }
      const currentEpoch = parseDbBigInt(byId.binding_epoch);
      if (matchesTarget(byId)) {
        if (
          expectedBindingEpoch !== undefined &&
          expectedBindingEpoch !== currentEpoch
        ) {
          await insertAudit({
            auth,
            commandKind: "bind_agent_thread",
            workspaceId: primaryWorkspaceId,
            outcome: "validation",
            reason: "epoch_mismatch",
            detail: ignoredIdentity,
          });
          return {
            status: 409,
            body: {
              error: "epoch_mismatch",
              binding_id: byId.binding_id.toLowerCase(),
              current_binding_epoch: currentEpoch,
            },
          };
        }
        await insertAudit({
          auth,
          commandKind: "bind_agent_thread",
          workspaceId: primaryWorkspaceId,
          outcome: "accepted",
          reason: "idempotent",
          detail: ignoredIdentity,
        });
        return {
          status: 200,
          body: {
            status: "accepted",
            ok: true,
            event_ids: [],
            binding: serializeAgentThreadBinding(byId),
            created: false,
            min_client_version: minClientVersion,
          },
        };
      }
      if (expectedBindingEpoch !== undefined) {
        return await updateExistingBinding(byId, expectedBindingEpoch);
      }
      await insertAudit({
        auth,
        commandKind: "bind_agent_thread",
        workspaceId: primaryWorkspaceId,
        outcome: "validation",
        reason: "binding_conflict",
        detail: ignoredIdentity,
      });
      return {
        status: 409,
        body: {
          error: "binding_conflict",
          binding_id: byId.binding_id.toLowerCase(),
          current_binding_epoch: currentEpoch,
        },
      };
    }
  }

  // Check if this (principal_id, primary_workspace_id, device_id, engine_env_id, engine_project_id)
  // placement already has a live binding. Distinct host/project placements for the same seat are allowed.
  const seatRows = await tx<AgentThreadBindingDbRow[]>`
    SELECT
      binding_id, principal_id, primary_workspace_id, owner_user_id,
      device_id, device_generation, engine_env_id, engine_project_id,
      engine_thread_id, inbox_thread_id, engine_thread_id_sha256,
      wake_thread_mode, binding_epoch, inbound_policy, created_at,
      updated_at, revoked_at
    FROM swarm.agent_thread_bindings
    WHERE principal_id = ${principalId}::uuid
      AND primary_workspace_id = ${primaryWorkspaceId}::uuid
      AND device_id = ${deviceId}::uuid
      AND engine_env_id = ${engineEnvId}
      AND engine_project_id = ${engineProjectId}
      AND revoked_at IS NULL
    FOR UPDATE
  `;
  const existingSeat = seatRows[0];
  if (existingSeat !== undefined) {
    const currentEpoch = parseDbBigInt(existingSeat.binding_epoch);
    if (
      matchesTarget(existingSeat) &&
      (explicitBindingId === null || existingSeat.binding_id.toLowerCase() === explicitBindingId)
    ) {
      if (
        expectedBindingEpoch !== undefined &&
        expectedBindingEpoch !== currentEpoch
      ) {
        await insertAudit({
          auth,
          commandKind: "bind_agent_thread",
          workspaceId: primaryWorkspaceId,
          outcome: "validation",
          reason: "epoch_mismatch",
          detail: ignoredIdentity,
        });
        return {
          status: 409,
          body: {
            error: "epoch_mismatch",
            binding_id: existingSeat.binding_id.toLowerCase(),
            current_binding_epoch: currentEpoch,
          },
        };
      }
      await insertAudit({
        auth,
        commandKind: "bind_agent_thread",
        workspaceId: primaryWorkspaceId,
        outcome: "accepted",
        reason: "idempotent",
        detail: ignoredIdentity,
      });
      return {
        status: 200,
        body: {
          status: "accepted",
          ok: true,
          event_ids: [],
          binding: serializeAgentThreadBinding(existingSeat),
          created: false,
          min_client_version: minClientVersion,
        },
      };
    }
    if (expectedBindingEpoch !== undefined && explicitBindingId === null) {
      return await updateExistingBinding(existingSeat, expectedBindingEpoch);
    }
    await insertAudit({
      auth,
      commandKind: "bind_agent_thread",
      workspaceId: primaryWorkspaceId,
      outcome: "validation",
      reason: "seat_already_bound",
      detail: ignoredIdentity,
    });
    return {
      status: 409,
      body: {
        error: "seat_already_bound",
        binding_id: existingSeat.binding_id.toLowerCase(),
        current_binding_epoch: currentEpoch,
      },
    };
  }

  // Creating a new binding: if caller passed expected_binding_epoch > 1, fail closed.
  if (expectedBindingEpoch !== undefined) {
    await insertAudit({
      auth,
      commandKind: "bind_agent_thread",
      workspaceId: primaryWorkspaceId,
      outcome: "validation",
      reason: "epoch_mismatch",
      detail: ignoredIdentity,
    });
    return {
      status: 409,
      body: { error: "epoch_mismatch", current_binding_epoch: 0 },
    };
  }

  const newBindingId = explicitBindingId ?? crypto.randomUUID().toLowerCase();
  let inserted: AgentThreadBindingDbRow | undefined;
  try {
    inserted = await tx.savepoint(async (sp) => {
      const rows = await sp<AgentThreadBindingDbRow[]>`
        INSERT INTO swarm.agent_thread_bindings (
          binding_id,
          principal_id,
          primary_workspace_id,
          owner_user_id,
          device_id,
          device_generation,
          engine_env_id,
          engine_project_id,
          engine_thread_id,
          engine_thread_id_sha256,
          wake_thread_mode,
          binding_epoch,
          inbound_policy
        ) VALUES (
          ${newBindingId}::uuid,
          ${principalId}::uuid,
          ${primaryWorkspaceId}::uuid,
          ${ownerUserId}::uuid,
          ${deviceId}::uuid,
          ${deviceGeneration}::bigint,
          ${engineEnvId},
          ${engineProjectId},
          ${engineThreadId},
          ${engineThreadIdSha256},
          ${normalizedWakeMode},
          1,
          ${inboundPolicy}
        )
        RETURNING
          binding_id, principal_id, primary_workspace_id, owner_user_id,
          device_id, device_generation, engine_env_id, engine_project_id,
          engine_thread_id, inbox_thread_id, engine_thread_id_sha256,
          wake_thread_mode, binding_epoch, inbound_policy, created_at,
          updated_at, revoked_at
      `;
      return rows[0];
    });
  } catch (error) {
    if (pgErrorCode(error) === "23505") {
      const constraint = pgConstraintName(error);
      const conflictError = constraint === "agent_thread_bindings_live_thread"
        ? "thread_already_bound"
        : constraint === "agent_thread_bindings_live_seat" ||
            constraint === "agent_thread_bindings_live_placement"
        ? "seat_already_bound"
        : "binding_conflict";
      await insertAudit({
        auth,
        commandKind: "bind_agent_thread",
        workspaceId: primaryWorkspaceId,
        outcome: "validation",
        reason: conflictError,
        detail: ignoredIdentity,
      });
      return { status: 409, body: { error: conflictError } };
    }
    throw error;
  }

  if (!inserted) {
    return { status: 500, body: { error: "internal_error" } };
  }

  await insertAudit({
    auth,
    commandKind: "bind_agent_thread",
    workspaceId: primaryWorkspaceId,
    outcome: "accepted",
    reason: "created",
    detail: ignoredIdentity,
  });
  return {
    status: 200,
    body: {
      status: "accepted",
      ok: true,
      event_ids: [],
      binding: serializeAgentThreadBinding(inserted),
      created: true,
      min_client_version: minClientVersion,
    },
  };
}

async function handleMoveAgentThreadBinding(
  tx: HostControlPlaneSql,
  command: Record<string, unknown>,
  auth: HostControlPlaneAuthContext,
  ownerUserId: string,
  minClientVersion: string,
  ignoredIdentity: string | null,
  insertAudit: (audit: HostControlPlaneAuditEntry) => Promise<void>,
): Promise<HostControlPlaneCommandResult> {
  const validShape = hasAllowedKeys(
    command,
    [
      "kind",
      "binding_id",
      "expected_binding_epoch",
      "device_id",
      "device_generation",
      "engine_env_id",
      "engine_project_id",
    ],
    ["engine_thread_id", "inbox_thread_id", "wake_thread_mode", "inbound_policy"],
  );
  const bindingId = parseUuid(command.binding_id);
  const expectedBindingEpoch = command.expected_binding_epoch;
  const deviceId = parseUuid(command.device_id);
  const deviceGeneration = command.device_generation;
  const engineEnvId = command.engine_env_id;
  const engineProjectId = command.engine_project_id;
  const bothThreadFieldsDisagree =
    command.engine_thread_id !== undefined &&
    command.inbox_thread_id !== undefined &&
    command.engine_thread_id !== command.inbox_thread_id;
  const rawEngineThreadId = command.engine_thread_id !== undefined
    ? command.engine_thread_id
    : command.inbox_thread_id;
  const requestedWakeThreadMode = command.wake_thread_mode;
  const requestedInboundPolicy = command.inbound_policy;

  const rawThreadIdSyntacticallyValid =
    rawEngineThreadId === undefined ||
    rawEngineThreadId === null ||
    boundedText(rawEngineThreadId, 128);

  if (
    !validShape ||
    bothThreadFieldsDisagree ||
    bindingId === null ||
    !isPositiveSafeInt(expectedBindingEpoch) ||
    deviceId === null ||
    !isPositiveSafeInt(deviceGeneration) ||
    !boundedText(engineEnvId, 128) ||
    !boundedText(engineProjectId, 128) ||
    !rawThreadIdSyntacticallyValid ||
    (requestedWakeThreadMode !== undefined &&
      (typeof requestedWakeThreadMode !== "string" ||
        !(HOST_BINDING_WAKE_THREAD_MODES as readonly string[]).includes(
          requestedWakeThreadMode,
        ))) ||
    (requestedInboundPolicy !== undefined &&
      (typeof requestedInboundPolicy !== "string" ||
        !(HOST_BINDING_INBOUND_POLICIES as readonly string[]).includes(
          requestedInboundPolicy,
        )))
  ) {
    await insertAudit({
      auth,
      commandKind: "move_agent_thread_binding",
      outcome: "validation",
      reason: "invalid_request",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "invalid_request" } };
  }

  const rows = await tx<AgentThreadBindingDbRow[]>`
    SELECT
      binding_id, principal_id, primary_workspace_id, owner_user_id,
      device_id, device_generation, engine_env_id, engine_project_id,
      engine_thread_id, inbox_thread_id, engine_thread_id_sha256,
      wake_thread_mode, binding_epoch, inbound_policy, created_at,
      updated_at, revoked_at
    FROM swarm.agent_thread_bindings
    WHERE binding_id = ${bindingId}::uuid
    FOR UPDATE
  `;
  const existing = rows[0];
  if (!existing || existing.owner_user_id.toLowerCase() !== ownerUserId) {
    await insertAudit({
      auth,
      commandKind: "move_agent_thread_binding",
      outcome: "authz",
      reason: "not_found",
      detail: ignoredIdentity,
    });
    return { status: 404, body: { error: "not_found" } };
  }

  const nextWakeThreadMode: HostBindingWakeThreadMode =
    (requestedWakeThreadMode as HostBindingWakeThreadMode | undefined) ??
    (existing.wake_thread_mode === "new_thread" ? "new_thread" : "inbox");
  if (
    (nextWakeThreadMode === "new_thread" &&
      rawEngineThreadId !== undefined &&
      rawEngineThreadId !== null) ||
    (nextWakeThreadMode === "inbox" && !boundedText(rawEngineThreadId, 128))
  ) {
    await insertAudit({
      auth,
      commandKind: "move_agent_thread_binding",
      workspaceId: existing.primary_workspace_id.toLowerCase(),
      outcome: "validation",
      reason: "invalid_request",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "invalid_request" } };
  }
  const engineThreadId = nextWakeThreadMode === "inbox"
    ? (rawEngineThreadId as string)
    : null;

  const currentEpoch = parseDbBigInt(existing.binding_epoch);
  if (existing.revoked_at !== null) {
    const errorCode = currentEpoch !== expectedBindingEpoch
      ? "epoch_mismatch"
      : "binding_revoked";
    await insertAudit({
      auth,
      commandKind: "move_agent_thread_binding",
      workspaceId: existing.primary_workspace_id.toLowerCase(),
      outcome: "validation",
      reason: errorCode,
      detail: ignoredIdentity,
    });
    return {
      status: 409,
      body: {
        error: errorCode,
        binding_id: bindingId,
        current_binding_epoch: currentEpoch,
        revoked_at: toIsoString(existing.revoked_at),
      },
    };
  }

  if (currentEpoch !== expectedBindingEpoch) {
    await insertAudit({
      auth,
      commandKind: "move_agent_thread_binding",
      workspaceId: existing.primary_workspace_id.toLowerCase(),
      outcome: "validation",
      reason: "epoch_mismatch",
      detail: ignoredIdentity,
    });
    return {
      status: 409,
      body: {
        error: "epoch_mismatch",
        binding_id: bindingId,
        current_binding_epoch: currentEpoch,
      },
    };
  }

  const primaryWorkspaceId = existing.primary_workspace_id.toLowerCase();
  const principalId = existing.principal_id.toLowerCase();

  const ownershipCheck = await verifyActiveSeatAndWorkspaceOwned(
    tx,
    ownerUserId,
    principalId,
    primaryWorkspaceId,
  );
  if (!ownershipCheck.ok) {
    await insertAudit({
      auth,
      commandKind: "move_agent_thread_binding",
      workspaceId: primaryWorkspaceId,
      outcome: "authz",
      reason: ownershipCheck.reason,
      detail: ignoredIdentity,
    });
    return { status: 403, body: { error: "forbidden" } };
  }

  const deviceCheck = await verifyActiveHostDeviceOwned(
    tx,
    ownerUserId,
    deviceId,
    deviceGeneration,
  );
  if (!deviceCheck.ok) {
    await insertAudit({
      auth,
      commandKind: "move_agent_thread_binding",
      workspaceId: primaryWorkspaceId,
      outcome: deviceCheck.status === 403 ? "authz" : "validation",
      reason: deviceCheck.reason,
      detail: ignoredIdentity,
    });
    return {
      status: deviceCheck.status,
      body: { error: deviceCheck.error, ...(deviceCheck.extra ?? {}) },
    };
  }

  const nextInboundPolicy = (requestedInboundPolicy as HostBindingInboundPolicy | undefined) ??
    (existing.inbound_policy as HostBindingInboundPolicy);
  const engineThreadIdSha256 = engineThreadId !== null
    ? await sha256HexText(`${engineEnvId}:${engineThreadId}`)
    : null;

  let updated: AgentThreadBindingDbRow | undefined;
  try {
    updated = await tx.savepoint(async (sp) => {
      const moved = await sp<AgentThreadBindingDbRow[]>`
        UPDATE swarm.agent_thread_bindings
        SET
          device_id = ${deviceId}::uuid,
          device_generation = ${deviceGeneration}::bigint,
          engine_env_id = ${engineEnvId},
          engine_project_id = ${engineProjectId},
          engine_thread_id = ${engineThreadId},
          engine_thread_id_sha256 = ${engineThreadIdSha256},
          wake_thread_mode = ${nextWakeThreadMode},
          inbound_policy = ${nextInboundPolicy},
          binding_epoch = binding_epoch + 1
        WHERE binding_id = ${bindingId}::uuid
          AND owner_user_id = ${ownerUserId}::uuid
          AND binding_epoch = ${expectedBindingEpoch}::bigint
          AND revoked_at IS NULL
        RETURNING
          binding_id, principal_id, primary_workspace_id, owner_user_id,
          device_id, device_generation, engine_env_id, engine_project_id,
          engine_thread_id, inbox_thread_id, engine_thread_id_sha256,
          wake_thread_mode, binding_epoch, inbound_policy, created_at,
          updated_at, revoked_at
      `;
      return moved[0];
    });
  } catch (error) {
    if (pgErrorCode(error) === "23505") {
      const constraint = pgConstraintName(error);
      const conflictError = constraint === "agent_thread_bindings_live_placement" ||
          constraint === "agent_thread_bindings_live_seat"
        ? "seat_already_bound"
        : "thread_already_bound";
      await insertAudit({
        auth,
        commandKind: "move_agent_thread_binding",
        workspaceId: primaryWorkspaceId,
        outcome: "validation",
        reason: conflictError,
        detail: ignoredIdentity,
      });
      return { status: 409, body: { error: conflictError } };
    }
    throw error;
  }

  if (!updated) {
    return {
      status: 409,
      body: {
        error: "epoch_mismatch",
        binding_id: bindingId,
        current_binding_epoch: currentEpoch,
      },
    };
  }

  await insertAudit({
    auth,
    commandKind: "move_agent_thread_binding",
    workspaceId: primaryWorkspaceId,
    outcome: "accepted",
    reason: "moved",
    detail: ignoredIdentity,
  });
  return {
    status: 200,
    body: {
      status: "accepted",
      ok: true,
      event_ids: [],
      binding: serializeAgentThreadBinding(updated),
      previous_device_id: existing.device_id.toLowerCase(),
      previous_binding_epoch: currentEpoch,
      min_client_version: minClientVersion,
    },
  };
}

async function handleUnbindAgentThread(
  tx: HostControlPlaneSql,
  command: Record<string, unknown>,
  auth: HostControlPlaneAuthContext,
  ownerUserId: string,
  minClientVersion: string,
  ignoredIdentity: string | null,
  insertAudit: (audit: HostControlPlaneAuditEntry) => Promise<void>,
): Promise<HostControlPlaneCommandResult> {
  const validShape = hasAllowedKeys(command, [
    "kind",
    "binding_id",
    "expected_binding_epoch",
  ]);
  const bindingId = parseUuid(command.binding_id);
  const expectedBindingEpoch = command.expected_binding_epoch;

  if (!validShape || bindingId === null || !isPositiveSafeInt(expectedBindingEpoch)) {
    await insertAudit({
      auth,
      commandKind: "unbind_agent_thread",
      outcome: "validation",
      reason: "invalid_request",
      detail: ignoredIdentity,
    });
    return { status: 400, body: { error: "invalid_request" } };
  }

  const rows = await tx<AgentThreadBindingDbRow[]>`
    SELECT
      binding_id, principal_id, primary_workspace_id, owner_user_id,
      device_id, device_generation, engine_env_id, engine_project_id,
      engine_thread_id, inbox_thread_id, engine_thread_id_sha256,
      wake_thread_mode, binding_epoch, inbound_policy, created_at,
      updated_at, revoked_at
    FROM swarm.agent_thread_bindings
    WHERE binding_id = ${bindingId}::uuid
    FOR UPDATE
  `;
  const existing = rows[0];
  if (!existing || existing.owner_user_id.toLowerCase() !== ownerUserId) {
    await insertAudit({
      auth,
      commandKind: "unbind_agent_thread",
      outcome: "authz",
      reason: "not_found",
      detail: ignoredIdentity,
    });
    return { status: 404, body: { error: "not_found" } };
  }

  const currentEpoch = parseDbBigInt(existing.binding_epoch);
  const primaryWorkspaceId = existing.primary_workspace_id.toLowerCase();

  if (currentEpoch !== expectedBindingEpoch) {
    await insertAudit({
      auth,
      commandKind: "unbind_agent_thread",
      workspaceId: primaryWorkspaceId,
      outcome: "validation",
      reason: "epoch_mismatch",
      detail: ignoredIdentity,
    });
    return {
      status: 409,
      body: {
        error: "epoch_mismatch",
        binding_id: bindingId,
        current_binding_epoch: currentEpoch,
        ...(existing.revoked_at !== null
          ? { already_revoked: true, revoked_at: toIsoString(existing.revoked_at) }
          : {}),
      },
    };
  }

  if (existing.revoked_at !== null) {
    await insertAudit({
      auth,
      commandKind: "unbind_agent_thread",
      workspaceId: primaryWorkspaceId,
      outcome: "validation",
      reason: "binding_revoked",
      detail: ignoredIdentity,
    });
    return {
      status: 409,
      body: {
        error: "binding_revoked",
        binding_id: bindingId,
        current_binding_epoch: currentEpoch,
        already_revoked: true,
        revoked_at: toIsoString(existing.revoked_at),
      },
    };
  }

  const [updated] = await tx<AgentThreadBindingDbRow[]>`
    UPDATE swarm.agent_thread_bindings
    SET
      revoked_at = statement_timestamp(),
      binding_epoch = binding_epoch + 1
    WHERE binding_id = ${bindingId}::uuid
      AND owner_user_id = ${ownerUserId}::uuid
      AND binding_epoch = ${expectedBindingEpoch}::bigint
      AND revoked_at IS NULL
    RETURNING
      binding_id, principal_id, primary_workspace_id, owner_user_id,
      device_id, device_generation, engine_env_id, engine_project_id,
      engine_thread_id, inbox_thread_id, engine_thread_id_sha256,
      wake_thread_mode, binding_epoch, inbound_policy, created_at,
      updated_at, revoked_at
  `;
  if (!updated) {
    return {
      status: 409,
      body: {
        error: "epoch_mismatch",
        binding_id: bindingId,
        current_binding_epoch: currentEpoch,
      },
    };
  }

  await insertAudit({
    auth,
    commandKind: "unbind_agent_thread",
    workspaceId: primaryWorkspaceId,
    outcome: "accepted",
    reason: "unbound",
    detail: ignoredIdentity,
  });
  return {
    status: 200,
    body: {
      status: "accepted",
      ok: true,
      event_ids: [],
      binding: serializeAgentThreadBinding(updated),
      previous_binding_epoch: currentEpoch,
      min_client_version: minClientVersion,
    },
  };
}
