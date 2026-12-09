/**
 * Delegated Lead Host Orchestration — Broker Enforcement Helpers, Live Grant
 * Validation, Trusted Provenance Turn Labeling, and Append-Only Provenance Audit.
 *
 * Security invariants:
 * - Strictly excludes all owner-only actions (`runtimeRequest.respond`,
 *   `secretRequest.respond`, `schedule.run_now`, policy/key mutations,
 *   credential recovery, terminal PTY).
 * - Authorizes effective capability, provider (excluding mandatory owner-only
 *   `openclaw*`/`hermes*`), runtime mode (never `full-access`), canonical workspace
 *   root (`realpathSync` intersection of device policy ∩ local delegated key ∩
 *   live cloud grant), and existing resource/binding ownership on EVERY action and read.
 * - Labels delegated turns strictly from trusted Broker metadata (never caller-supplied).
 * - Persists append-only `0600` NDJSON audit provenance (`delegated_lead_audit.jsonl`)
 *   omitting all secrets, prompt text, and message bodies.
 */
import { createHash } from "node:crypto";
import { constants as fsConstants, closeSync, fstatSync, openSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const DELEGATED_SESSION_DEFAULT_LEASE_MS = 15_000;
export const DELEGATED_SESSION_MIN_LEASE_MS = 1_000;
export const DELEGATED_SESSION_MAX_LEASE_MS = 30_000;
import { type RuntimeMode, isRuntimeMode, minRuntimeMode } from "../engine-adapter/types.js";
import {
  type DelegatedLeadCapability,
  type DelegatedLeadRuntimeMode,
  type SignedHostGrantStatusRequest,
  isDelegatedLeadCapability,
  isDelegatedLeadRuntimeMode,
} from "./crypto.js";
import {
  isPqProtocolFloor,
  parsePqAuthorityAttestationV2Object,
  type PqAuthorityAttestationV2Carrier,
  type PqAuthorityRootPin,
  type PqProtocolFloor,
} from "./pq-crypto.js";
import {
  BrokerPolicyError,
  type HostPolicy,
  type SeatPolicy,
  type TrustedDelegatedLeadKeyRecord,
  ensureBrokerStateDir,
  isProviderMandatoryOwnerOnly,
  resolveIntersectionWorkspacePath,
} from "./policy.js";

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SHA384_HEX_RE = /^[0-9a-f]{96}$/;
const PROVIDER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const CONTROL_RE = /[\u0000-\u001f\u007f]/;
const ROOT_DOT_SEGMENT_RE = /(^|\/)(\.|\.\.)(\/|$)/;

/**
 * Owner-only host operations that MUST NEVER be dispatched by a delegated lead key,
 * regardless of cloud grant claims or local configuration.
 */
export const OWNER_ONLY_FORBIDDEN_DELEGATED_ACTIONS: ReadonlySet<string> = Object.freeze(
  new Set([
    "runtimeRequest.respond",
    "secretRequest.respond",
    "schedule.run_now",
    "schedule.create",
    "schedule.update",
    "schedule.delete",
    "update_policy",
    "approve_control_key",
    "revoke_control_key_locally",
    "approve_delegated_lead_key",
    "revoke_delegated_lead_key_locally",
    "prepare_host_identity_rotation",
    "commit_host_identity_rotation",
    "recover_agent_session",
    "terminal.open",
    "terminal.write",
    "terminal.exec",
    "provider.manage",
    "binding.bind",
    "binding.channel_wake",
  ]),
);

export interface LiveDelegatedGrantSnapshot {
  readonly grant_id: string;
  readonly grant_epoch: number;
  readonly workspace_id: string;
  readonly grantor_user_id: string;
  readonly lead_principal_id: string;
  readonly device_id: string;
  readonly device_generation: number;
  readonly delegated_key_id: string;
  readonly delegated_key_fingerprint_sha256: string;
  readonly pq_protocol_floor?: PqProtocolFloor;
  readonly delegated_key_pq_suite?: "ed25519+ml-dsa-65";
  readonly delegated_key_hybrid_fingerprint_sha384?: string;
  readonly capabilities: readonly DelegatedLeadCapability[];
  readonly allowed_providers: readonly string[];
  readonly max_runtime_mode: DelegatedLeadRuntimeMode;
  readonly allowed_workspace_roots: readonly string[];
  readonly grant_expires_at: string;
}

export type LiveDelegatedGrantStatus =
  | {
      readonly active: true;
      readonly device_id: string;
      readonly device_generation: number;
      readonly control_key_epoch: number;
      readonly checked_at: string;
      readonly grant: LiveDelegatedGrantSnapshot;
      readonly request_nonce?: string;
      readonly pq_authority?: PqAuthorityAttestationV2Carrier;
    }
  | {
      readonly active: false;
      readonly reason: string;
      readonly device_id?: string;
      readonly device_generation?: number;
      readonly control_key_epoch?: number;
      readonly checked_at?: string;
      readonly request_nonce?: string;
      readonly pq_authority?: PqAuthorityAttestationV2Carrier;
    };

export type LiveDelegatedGrantStatusChecker = (
  request: SignedHostGrantStatusRequest,
) => Promise<LiveDelegatedGrantStatus>;

export interface DelegatedLeadAuditEntry {
  readonly timestamp: string;
  readonly correlation_id: string;
  readonly grant_id: string;
  readonly grant_epoch: number | null;
  readonly key_id: string;
  readonly lead_principal_id: string;
  readonly workspace_id: string;
  readonly owner_user_id: string;
  readonly device_id: string;
  readonly device_generation: number;
  readonly session_id: string;
  readonly action: string;
  readonly target: string;
  readonly decision: "allow" | "deny";
  readonly reason: string;
}

export interface FenceDelegatedGrantEvent {
  readonly type: "fence_delegated_grant";
  readonly device_id: string;
  readonly device_generation: number;
  readonly grant_id: string;
  readonly session_ids: readonly string[];
  readonly reason: string;
  readonly fenced_at: string;
}

const DELEGATED_RELAY_IDS = [
  "device_id", "workspace_id", "grant_id", "lead_principal_id", "connection_id",
] as const;
const DELEGATED_RELAY_EPOCHS = ["device_generation", "grant_epoch", "control_key_epoch"] as const;
const DELEGATED_RELAY_UUID_RE = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u;

export type DelegatedRelaySession = Readonly<
  Record<(typeof DELEGATED_RELAY_IDS)[number] | "session_id", string> &
  Record<(typeof DELEGATED_RELAY_EPOCHS)[number], number>
>;

export function parseDelegatedRelaySession(raw: unknown): DelegatedRelaySession | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return;
  const obj = raw as Record<string, unknown>;
  const id = obj.session_id;
  if (typeof id !== "string" || !id || id.length > 128 || id !== id.trim() ||
      /[\u0000-\u001f\u007f]/u.test(id)) return;
  const ids = DELEGATED_RELAY_IDS.map((key) => [key, obj[key]] as const);
  const epochs = DELEGATED_RELAY_EPOCHS.map((key) => [key, obj[key]] as const);
  if (ids.some(([, value]) => typeof value !== "string" || !DELEGATED_RELAY_UUID_RE.test(value)) ||
      epochs.some(([, value]) => typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0)) return;
  return { ...Object.fromEntries([...ids, ...epochs]), session_id: id } as DelegatedRelaySession;
}

export function delegatedRelaySessionMatches(a: DelegatedRelaySession, b: DelegatedRelaySession): boolean {
  return a.session_id === b.session_id && DELEGATED_RELAY_IDS.every((key) => a[key] === b[key]) &&
    DELEGATED_RELAY_EPOCHS.every((key) => a[key] === b[key]);
}

/**
 * Outbound stream frame emitted on the dedicated `delegated_lead` lane.
 * Preserves full session and grant ownership through Broker -> IPC -> RelayBridge egress
 * so delegated delivery never shares the owner lane and is always lease-gated.
 */
export interface DelegatedLeadOutboundFrame {
  readonly type: "delegated_thread_item";
  readonly connection_id?: string;
  readonly control_key_epoch?: number;
  readonly session_id: string;
  readonly grant_id: string;
  readonly grant_epoch: number;
  readonly workspace_id: string;
  readonly lead_principal_id: string;
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly thread_id: string;
  readonly item: Record<string, unknown>;
  readonly emitted_at: string;
  /** Broker-issued bounded live-authority deadline (`epoch ms`) enforced through Bridge queues and final WS send. */
  readonly verified_until_ms: number;
}

export interface DelegatedTurnProvenance {
  readonly grant_id: string;
  readonly grant_epoch: number;
  readonly key_id: string;
  readonly lead_principal_id: string;
  readonly workspace_id: string;
  readonly correlation_id: string;
}

export interface DelegatedLeadSessionState {
  readonly session_id: string;
  readonly relay?: DelegatedRelaySession;
  readonly grant_id: string;
  readonly grant_epoch: number;
  readonly authority_digest: string;
  readonly grant_expires_at_ms: number;
  readonly key_id: string;
  readonly lead_principal_id: string;
  readonly workspace_id: string;
  readonly opened_at: string;
  last_verified_at: string;
  verified_until_ms: number;
  pq_authority_root_revision?: number;
  pq_authority_root_pin?: PqAuthorityRootPin | null;
  readonly subscriptions: Map<string, () => void | Promise<void>>;
  readonly onTerminate?: (reason: string) => void;
}

/**
 * Deterministic SHA-256 digest over a live grant's authority snapshot so any epoch
 * bump or narrowing change is detected and fences established sessions instead of
 * being silently adopted.
 */
export function computeDelegatedGrantAuthorityDigest(grant: LiveDelegatedGrantSnapshot): string {
  const canonical = JSON.stringify({
    grant_id: grant.grant_id,
    grant_epoch: grant.grant_epoch,
    workspace_id: grant.workspace_id,
    grantor_user_id: grant.grantor_user_id,
    lead_principal_id: grant.lead_principal_id,
    device_id: grant.device_id,
    device_generation: grant.device_generation,
    delegated_key_id: grant.delegated_key_id,
    delegated_key_fingerprint_sha256: grant.delegated_key_fingerprint_sha256,
    ...(grant.pq_protocol_floor !== undefined ? { pq_protocol_floor: grant.pq_protocol_floor } : {}),
    ...(grant.delegated_key_pq_suite !== undefined ? { delegated_key_pq_suite: grant.delegated_key_pq_suite } : {}),
    ...(grant.delegated_key_hybrid_fingerprint_sha384 !== undefined
      ? { delegated_key_hybrid_fingerprint_sha384: grant.delegated_key_hybrid_fingerprint_sha384 }
      : {}),
    capabilities: [...grant.capabilities].sort(),
    allowed_providers: [...grant.allowed_providers].sort(),
    max_runtime_mode: grant.max_runtime_mode,
    allowed_workspace_roots: [...grant.allowed_workspace_roots].sort(),
    grant_expires_at: grant.grant_expires_at,
  });
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Defensively validate a `POST /host/grant-status` response before Broker trusts it.
 * Returns `null` on any malformed shape or forbidden widening (causes fail-closed rejection).
 */
export function validateLiveDelegatedGrantStatus(
  raw: unknown,
  expected: {
    readonly deviceId: string;
    readonly deviceGeneration: number;
    readonly grantId: string;
  },
): LiveDelegatedGrantStatus | null {
  if (!isPlainRecord(raw) || typeof raw.active !== "boolean") return null;

  let pqAuthority: PqAuthorityAttestationV2Carrier | undefined;
  if (raw.pq_authority !== undefined && raw.pq_authority !== null) {
    try {
      parsePqAuthorityAttestationV2Object(raw.pq_authority);
      pqAuthority = raw.pq_authority as PqAuthorityAttestationV2Carrier;
    } catch {
      return null;
    }
  }
  const requestNonce =
    typeof raw.request_nonce === "string" && raw.request_nonce.length > 0 && raw.request_nonce.length <= 128
      ? raw.request_nonce
      : undefined;

  if (!raw.active) {
    return {
      active: false,
      reason: typeof raw.reason === "string" && raw.reason.length > 0 ? raw.reason : "grant_inactive",
      ...(typeof raw.device_id === "string" ? { device_id: raw.device_id.toLowerCase() } : {}),
      ...(typeof raw.device_generation === "number" ? { device_generation: raw.device_generation } : {}),
      ...(typeof raw.control_key_epoch === "number" ? { control_key_epoch: raw.control_key_epoch } : {}),
      ...(typeof raw.checked_at === "string" ? { checked_at: raw.checked_at } : {}),
      ...(requestNonce !== undefined ? { request_nonce: requestNonce } : {}),
      ...(pqAuthority !== undefined ? { pq_authority: pqAuthority } : {}),
    };
  }

  if (
    typeof raw.device_id !== "string" ||
    raw.device_id.toLowerCase() !== expected.deviceId.toLowerCase() ||
    raw.device_generation !== expected.deviceGeneration ||
    typeof raw.control_key_epoch !== "number" ||
    !Number.isSafeInteger(raw.control_key_epoch) ||
    raw.control_key_epoch < 1 ||
    typeof raw.checked_at !== "string" ||
    !isPlainRecord(raw.grant)
  ) {
    return null;
  }

  const g = raw.grant;
  if (
    typeof g.grant_id !== "string" ||
    g.grant_id.toLowerCase() !== expected.grantId.toLowerCase() ||
    typeof g.grant_epoch !== "number" ||
    !Number.isSafeInteger(g.grant_epoch) ||
    g.grant_epoch < 1 ||
    typeof g.workspace_id !== "string" ||
    !UUID_RE.test(g.workspace_id) ||
    typeof g.grantor_user_id !== "string" ||
    !UUID_RE.test(g.grantor_user_id) ||
    typeof g.lead_principal_id !== "string" ||
    !UUID_RE.test(g.lead_principal_id) ||
    typeof g.device_id !== "string" ||
    g.device_id.toLowerCase() !== expected.deviceId.toLowerCase() ||
    g.device_generation !== expected.deviceGeneration ||
    typeof g.delegated_key_id !== "string" ||
    !UUID_RE.test(g.delegated_key_id) ||
    typeof g.delegated_key_fingerprint_sha256 !== "string" ||
    !SHA256_HEX_RE.test(g.delegated_key_fingerprint_sha256) ||
    !isDelegatedLeadRuntimeMode(g.max_runtime_mode) ||
    typeof g.grant_expires_at !== "string" ||
    !Number.isFinite(Date.parse(g.grant_expires_at))
  ) {
    return null;
  }

  if (!Array.isArray(g.capabilities) || g.capabilities.length < 1 || g.capabilities.length > 9) {
    return null;
  }
  const caps: DelegatedLeadCapability[] = [];
  const capSeen = new Set<string>();
  for (const c of g.capabilities) {
    if (!isDelegatedLeadCapability(c) || capSeen.has(c)) return null;
    capSeen.add(c);
    caps.push(c);
  }

  if (!Array.isArray(g.allowed_providers) || g.allowed_providers.length < 1 || g.allowed_providers.length > 16) {
    return null;
  }
  const providers: string[] = [];
  const provSeen = new Set<string>();
  for (const p of g.allowed_providers) {
    if (typeof p !== "string" || !PROVIDER_RE.test(p) || isProviderMandatoryOwnerOnly(p)) return null;
    const lower = p.toLowerCase();
    if (provSeen.has(lower)) return null;
    provSeen.add(lower);
    providers.push(p);
  }

  if (
    !Array.isArray(g.allowed_workspace_roots) ||
    g.allowed_workspace_roots.length < 1 ||
    g.allowed_workspace_roots.length > 16
  ) {
    return null;
  }
  const roots: string[] = [];
  const rootSeen = new Set<string>();
  for (const r of g.allowed_workspace_roots) {
    if (
      typeof r !== "string" ||
      r.length < 2 ||
      r.length > 512 ||
      !r.startsWith("/") ||
      r.endsWith("/") ||
      r.includes("//") ||
      CONTROL_RE.test(r) ||
      ROOT_DOT_SEGMENT_RE.test(r) ||
      rootSeen.has(r)
    ) {
      return null;
    }
    rootSeen.add(r);
    roots.push(r);
  }

  // Optional dark PQ grant pinning fields (all-or-nothing when v2 PQ material is present).
  let pqFloor: PqProtocolFloor | undefined;
  if (g.pq_protocol_floor !== undefined && g.pq_protocol_floor !== null) {
    if (!isPqProtocolFloor(g.pq_protocol_floor)) return null;
    pqFloor = g.pq_protocol_floor;
  }
  const hasPqFields =
    (g.delegated_key_pq_suite !== undefined && g.delegated_key_pq_suite !== null) ||
    (g.delegated_key_hybrid_fingerprint_sha384 !== undefined && g.delegated_key_hybrid_fingerprint_sha384 !== null) ||
    pqFloor === 2;
  let pqSuite: "ed25519+ml-dsa-65" | undefined;
  let pqHybridFp: string | undefined;
  if (hasPqFields) {
    if (g.delegated_key_pq_suite !== "ed25519+ml-dsa-65") return null;
    if (
      typeof g.delegated_key_hybrid_fingerprint_sha384 !== "string" ||
      !SHA384_HEX_RE.test(g.delegated_key_hybrid_fingerprint_sha384.toLowerCase())
    ) {
      return null;
    }
    pqSuite = "ed25519+ml-dsa-65";
    pqHybridFp = g.delegated_key_hybrid_fingerprint_sha384.toLowerCase();
    if (pqFloor === 1) return null;
    pqFloor = 2;
  }

  return {
    active: true,
    device_id: raw.device_id.toLowerCase(),
    device_generation: raw.device_generation,
    control_key_epoch: raw.control_key_epoch,
    checked_at: raw.checked_at,
    ...(requestNonce !== undefined ? { request_nonce: requestNonce } : {}),
    ...(pqAuthority !== undefined ? { pq_authority: pqAuthority } : {}),
    grant: {
      grant_id: g.grant_id.toLowerCase(),
      grant_epoch: g.grant_epoch,
      workspace_id: g.workspace_id.toLowerCase(),
      grantor_user_id: g.grantor_user_id.toLowerCase(),
      lead_principal_id: g.lead_principal_id.toLowerCase(),
      device_id: g.device_id.toLowerCase(),
      device_generation: g.device_generation,
      delegated_key_id: g.delegated_key_id.toLowerCase(),
      delegated_key_fingerprint_sha256: g.delegated_key_fingerprint_sha256.toLowerCase(),
      ...(pqFloor !== undefined ? { pq_protocol_floor: pqFloor } : {}),
      ...(pqSuite !== undefined ? { delegated_key_pq_suite: pqSuite } : {}),
      ...(pqHybridFp !== undefined ? { delegated_key_hybrid_fingerprint_sha384: pqHybridFp } : {}),
      capabilities: caps.sort(),
      allowed_providers: providers.sort(),
      max_runtime_mode: g.max_runtime_mode,
      allowed_workspace_roots: roots.sort(),
      grant_expires_at: g.grant_expires_at,
    },
  };
}

/**
 * Authorize effective provider across device policy ∩ local delegated key ∩ live cloud grant,
 * unconditionally banning mandatory owner-only providers (`openclaw*`, `hermes*`).
 */
export function authorizeDelegatedProvider(params: {
  readonly provider: string;
  readonly devicePolicy: HostPolicy;
  readonly localKey: TrustedDelegatedLeadKeyRecord;
  readonly liveGrant: LiveDelegatedGrantSnapshot;
}): string {
  const provider = typeof params.provider === "string" ? params.provider.trim() : "";
  if (!provider || !PROVIDER_RE.test(provider)) {
    throw new BrokerPolicyError("invalid_provider", "Provider identifier is required.", 400);
  }
  if (isProviderMandatoryOwnerOnly(provider)) {
    throw new BrokerPolicyError(
      "mandatory_owner_only_provider_forbidden",
      `Provider "${provider}" is restricted to host owner only.`,
      403,
    );
  }
  const norm = provider.toLowerCase();
  const matches = (list: readonly string[]) => list.some((p) => p.toLowerCase() === norm);
  if (!matches(params.devicePolicy.allowed_providers)) {
    throw new BrokerPolicyError("provider_denied_by_host_policy", `Provider "${provider}" is not allowed by host policy.json.`, 403);
  }
  if (!matches(params.localKey.allowed_providers)) {
    throw new BrokerPolicyError("provider_denied_by_local_key", `Provider "${provider}" is not allowed by local delegated key.`, 403);
  }
  if (!matches(params.liveGrant.allowed_providers)) {
    throw new BrokerPolicyError("provider_denied_by_grant", `Provider "${provider}" is not allowed by live delegated grant.`, 403);
  }
  return provider;
}

/**
 * Clamp runtime mode across device policy ∩ local delegated key ∩ live cloud grant ∩ optional seat policy,
 * strictly capped below `full-access`.
 */
export function clampDelegatedRuntimeMode(params: {
  readonly requestedMode?: unknown;
  readonly devicePolicy: HostPolicy;
  readonly localKey: TrustedDelegatedLeadKeyRecord;
  readonly liveGrant: LiveDelegatedGrantSnapshot;
  readonly seatPolicy?: SeatPolicy;
}): DelegatedLeadRuntimeMode {
  if (params.requestedMode !== undefined && !isRuntimeMode(params.requestedMode)) {
    throw new BrokerPolicyError("invalid_runtime_mode", `Invalid runtime mode "${String(params.requestedMode)}".`, 400);
  }
  if (params.requestedMode === "full-access") {
    throw new BrokerPolicyError(
      "delegated_full_access_forbidden",
      'Delegated lead orchestration never permits "full-access" runtime mode.',
      403,
    );
  }
  const ceilings: RuntimeMode[] = [
    params.devicePolicy.max_runtime_mode,
    params.localKey.max_runtime_mode,
    params.liveGrant.max_runtime_mode,
    "auto",
  ];
  if (params.seatPolicy) {
    ceilings.push(params.seatPolicy.max_runtime_mode);
  }
  if (params.requestedMode !== undefined) {
    ceilings.push(params.requestedMode);
  }
  let effective: RuntimeMode = ceilings[0]!;
  for (let i = 1; i < ceilings.length; i += 1) {
    effective = minRuntimeMode(effective, ceilings[i]!);
  }
  if (!isDelegatedLeadRuntimeMode(effective)) {
    return "approval-required";
  }
  return effective;
}

/**
 * Authorize canonical workspace path across device policy ∩ local delegated key ∩ live cloud grant
 * (and optional seat policy roots).
 */
export function authorizeDelegatedWorkspaceRoot(params: {
  readonly candidatePath: string;
  readonly devicePolicy: HostPolicy;
  readonly localKey: TrustedDelegatedLeadKeyRecord;
  readonly liveGrant: LiveDelegatedGrantSnapshot;
  readonly seatPolicy?: SeatPolicy;
}): string {
  const rootSets: (readonly string[])[] = [
    params.devicePolicy.allowed_workspace_roots,
    params.localKey.allowed_workspace_roots,
    params.liveGrant.allowed_workspace_roots,
  ];
  if (params.seatPolicy && params.seatPolicy.allowed_workspace_roots.length > 0) {
    rootSets.push(params.seatPolicy.allowed_workspace_roots);
  }
  return resolveIntersectionWorkspacePath({
    candidatePath: params.candidatePath,
    rootSets,
  });
}

/**
 * Format an immutable turn provenance banner strictly from trusted Broker metadata.
 * Never accepts or interpolates caller-supplied labels.
 */
export function formatDelegatedTurnLabel(provenance: DelegatedTurnProvenance): string {
  const safe = (id: string) => id.replace(/[^a-zA-Z0-9-]/g, "");
  return `[DELEGATED_LEAD grant_id="${safe(provenance.grant_id)}" grant_epoch="${provenance.grant_epoch}" lead_principal_id="${safe(provenance.lead_principal_id)}" workspace_id="${safe(provenance.workspace_id)}" correlation_id="${safe(provenance.correlation_id)}"]`;
}

/**
 * Append one sanitized provenance audit line to `0600` `delegated_lead_audit.jsonl`.
 * Explicitly projects ONLY the fixed non-secret provenance keys (omits prompts, payloads, and secrets).
 */
export function appendDelegatedLeadAuditLine(stateDir: string, entry: DelegatedLeadAuditEntry): void {
  const canonicalDir = ensureBrokerStateDir(stateDir);
  const auditPath = join(canonicalDir, "delegated_lead_audit.jsonl");
  const safeLine =
    JSON.stringify({
      timestamp: entry.timestamp,
      correlation_id: entry.correlation_id,
      grant_id: entry.grant_id,
      grant_epoch: entry.grant_epoch,
      key_id: entry.key_id,
      lead_principal_id: entry.lead_principal_id,
      workspace_id: entry.workspace_id,
      owner_user_id: entry.owner_user_id,
      device_id: entry.device_id,
      device_generation: entry.device_generation,
      session_id: entry.session_id,
      action: entry.action,
      target: entry.target,
      decision: entry.decision,
      reason: entry.reason,
    }) + "\n";

  const flags =
    fsConstants.O_CREAT | fsConstants.O_APPEND | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0);
  const fd = openSync(auditPath, flags, 0o600);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new BrokerPolicyError("invalid_audit_file", "delegated_lead_audit.jsonl must be a regular file.", 403);
    }
    if (process.getuid && st.uid !== process.getuid()) {
      throw new BrokerPolicyError("untrusted_audit_file_owner", "delegated_lead_audit.jsonl must be owned by Broker UID.", 403);
    }
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
      throw new BrokerPolicyError("insecure_audit_file_mode", "delegated_lead_audit.jsonl must have 0600 permissions.", 403);
    }
    writeFileSync(fd, safeLine, "utf8");
  } finally {
    closeSync(fd);
  }
}
