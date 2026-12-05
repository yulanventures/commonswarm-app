/**
 * Host-local non-cloud-widenable ceilings (`0600` `policy.json`), local binding store
 * (`0600` `bindings.json`), and local trusted control keys (`0600` `trusted_control_keys.json`).
 *
 * Security invariants:
 * - Fresh-device safe defaults: `max_runtime_mode = "approval-required"`, `allow_accept_always = false`,
 *   `allow_remote_launch = false`, `allow_remote_provider_manage = false`, `allow_remote_terminal = false`,
 *   `allowed_workspace_roots = []`, default seat `inbound_policy = "owner_only"`.
 * - Mandatory `owner_only` providers (`openclaw`, `openclaw-t3-acp`, `hermes`, `hermes-t3-acp`)
 *   are unconditionally barred from non-owner turns regardless of `policy.json` or Bridge claims.
 * - `VERIFIED_UNTRUSTED_PROVIDERS` defaults fail-closed (empty) until promoted by a passing
 *   real-engine P4 downgrade & non-reuse witness per provider family.
 * - Canonical workspace root confinement via `realpathSync` blocks symlink and parent escapes.
 */
import { constants as fsConstants, chmodSync, lstatSync, mkdirSync, openSync, readSync, closeSync, realpathSync, renameSync, unlinkSync, writeFileSync, fsyncSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { dirname, isAbsolute, join, relative } from "node:path";
import {
  type EngineScope,
  type InboundPolicy,
  type RuntimeMode,
  isInboundPolicy,
  isRuntimeMode,
} from "../engine-adapter/types.js";
import {
  type ControlKeyAlgorithm,
  type DelegatedLeadCapability,
  type DelegatedLeadRuntimeMode,
  computeEngineThreadIdSha256,
  computeKeyFingerprints,
  decodeRawEd25519PublicKey,
  decodeRawP256PublicKey,
  isDelegatedLeadCapability,
  isDelegatedLeadRuntimeMode,
} from "./crypto.js";

export const DEFAULT_MAX_DM_IMAGE_BYTES = 10_485_760; // 10 MiB

/**
 * Providers unconditionally restricted to `owner_only` inbound turns (never eligible for
 * `workspace_untrusted` teammate turns even if local policy or Bridge requests otherwise).
 */
export const MANDATORY_OWNER_ONLY_PROVIDERS: ReadonlySet<string> = Object.freeze(
  new Set(["openclaw", "openclaw-t3-acp", "hermes", "hermes-t3-acp"]),
);

/**
 * Hardcoded allowlist of provider families that have passed a real-engine P4 session-downgrade
 * and prior-approval non-reuse witness. Fails closed (empty) by default until verified on host.
 */
export const VERIFIED_UNTRUSTED_PROVIDERS: ReadonlySet<string> = Object.freeze(new Set<string>());

export const DEFAULT_ALLOWED_PROVIDERS: readonly string[] = Object.freeze([
  "antigravity",
  "codex",
  "claudeAgent",
  "grok",
  "muse",
]);

export class BrokerPolicyError extends Error {
  readonly code: string;
  readonly httpStatus: number;

  constructor(code: string, message: string, httpStatus = 403) {
    super(message);
    this.name = "BrokerPolicyError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export interface SeatPolicy {
  readonly inbound_policy: InboundPolicy;
  readonly max_runtime_mode: RuntimeMode;
  readonly allowed_workspace_roots: readonly string[];
}

export interface HostPolicy {
  readonly version: 1;
  readonly max_runtime_mode: RuntimeMode;
  readonly allowed_workspace_roots: readonly string[];
  readonly allowed_providers: readonly string[];
  readonly allow_accept_always: boolean;
  readonly allow_remote_launch: boolean;
  readonly allow_remote_provider_manage: boolean;
  readonly allow_remote_terminal: boolean;
  readonly allow_delegated_lead_orchestration?: boolean;
  readonly max_dm_image_bytes: number;
  readonly seat_policies: Readonly<Record<string, SeatPolicy>>;
}

export type LocalBindingWakeThreadMode = "inbox" | "new_thread";

export interface LocalBindingRecord {
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly workspace_id: string;
  readonly principal_id: string;
  readonly engine_env_id: string;
  readonly engine_project_id: string;
  readonly engine_thread_id: string | null;
  readonly wake_thread_mode?: LocalBindingWakeThreadMode;
  /** Seat default for owner commands, authorized by the signed host launch. */
  readonly owner_launch_runtime_mode?: RuntimeMode;
  readonly workspace_root?: string;
  readonly provider: string;
  readonly inbound_policy: InboundPolicy;
}

export function resolveLocalBindingWakeThreadMode(
  binding: Pick<LocalBindingRecord, "wake_thread_mode" | "engine_thread_id">,
): LocalBindingWakeThreadMode {
  if (binding.wake_thread_mode === "new_thread" || binding.engine_thread_id === null) {
    return "new_thread";
  }
  return "inbox";
}

export function validateLocalBindingRecord(binding: LocalBindingRecord): LocalBindingRecord {
  if (binding.owner_launch_runtime_mode !== undefined && !isRuntimeMode(binding.owner_launch_runtime_mode)) {
    throw new BrokerPolicyError("invalid_binding_runtime_mode", "Invalid owner launch runtime mode.", 400);
  }
  const wakeMode: LocalBindingWakeThreadMode =
    binding.wake_thread_mode === "new_thread"
      ? "new_thread"
      : binding.wake_thread_mode === "inbox" || binding.wake_thread_mode === undefined
        ? "inbox"
        : (() => {
            throw new BrokerPolicyError(
              "invalid_binding_wake_mode",
              `Unsupported wake_thread_mode "${String(binding.wake_thread_mode)}".`,
              400,
            );
          })();
  if (wakeMode === "inbox") {
    if (typeof binding.engine_thread_id !== "string" || binding.engine_thread_id.trim().length === 0) {
      throw new BrokerPolicyError(
        "invalid_binding_thread_id",
        'Local binding with wake_thread_mode="inbox" requires a non-empty engine_thread_id.',
        400,
      );
    }
  } else if (binding.engine_thread_id !== null) {
    throw new BrokerPolicyError(
      "invalid_binding_thread_id",
      'Local binding with wake_thread_mode="new_thread" must have engine_thread_id = null.',
      400,
    );
  }
  return {
    ...binding,
    wake_thread_mode: wakeMode,
    engine_thread_id: wakeMode === "inbox" ? binding.engine_thread_id!.trim() : null,
  };
}

export interface TrustedControlKeyRecord {
  readonly key_id: string;
  readonly key_role?: "owner";
  readonly algorithm: ControlKeyAlgorithm;
  readonly public_key: string;
  readonly fingerprint_sha256: string;
  readonly label: string;
  readonly approved_at: string;
  readonly revoked_at?: string | null;
}

export interface TrustedDelegatedLeadKeyRecord {
  readonly key_id: string;
  readonly key_role: "delegated_lead";
  readonly grant_id: string;
  readonly workspace_id: string;
  readonly lead_principal_id: string;
  readonly algorithm: ControlKeyAlgorithm;
  readonly public_key: string;
  readonly fingerprint_sha256: string;
  readonly label: string;
  readonly max_capabilities: readonly DelegatedLeadCapability[];
  readonly allowed_providers: readonly string[];
  readonly max_runtime_mode: DelegatedLeadRuntimeMode;
  readonly allowed_workspace_roots: readonly string[];
  readonly approved_at: string;
  readonly revoked_at?: string | null;
}

const DELEGATED_KEY_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const DELEGATED_KEY_PROVIDER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const DELEGATED_KEY_CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/;

export function validateTrustedDelegatedLeadKeyInput(
  raw: unknown,
): Omit<TrustedDelegatedLeadKeyRecord, "approved_at" | "revoked_at"> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new BrokerPolicyError("invalid_delegated_key", "Delegated lead key record must be an object.", 400);
  }
  const obj = raw as Record<string, unknown>;
  if (obj.key_role !== "delegated_lead") {
    throw new BrokerPolicyError(
      "invalid_delegated_key_role",
      'Delegated lead keys must declare key_role="delegated_lead".',
      400,
    );
  }
  const uuidField = (field: string): string => {
    const value = obj[field];
    if (typeof value !== "string" || !DELEGATED_KEY_UUID_RE.test(value)) {
      throw new BrokerPolicyError("invalid_delegated_key", `${field} must be a valid UUID.`, 400);
    }
    return value.toLowerCase();
  };
  const key_id = uuidField("key_id");
  const grant_id = uuidField("grant_id");
  const workspace_id = uuidField("workspace_id");
  const lead_principal_id = uuidField("lead_principal_id");

  const algorithm = obj.algorithm;
  if (algorithm !== "ecdsa-p256" && algorithm !== "ed25519") {
    throw new BrokerPolicyError("invalid_delegated_key", "algorithm must be ecdsa-p256 or ed25519.", 400);
  }
  const public_key = obj.public_key;
  if (typeof public_key !== "string" || public_key.length === 0) {
    throw new BrokerPolicyError("invalid_delegated_key", "public_key is required.", 400);
  }
  // Cryptographically validate key material and derive canonical SHA-256 fingerprint.
  try {
    if (algorithm === "ecdsa-p256") {
      decodeRawP256PublicKey(public_key);
    } else {
      decodeRawEd25519PublicKey(public_key);
    }
  } catch {
    throw new BrokerPolicyError("invalid_delegated_key", "public_key is malformed for the declared algorithm.", 400);
  }
  const computedFingerprint = computeKeyFingerprints(Buffer.from(public_key, "base64url")).fingerprintSha256;
  if (
    typeof obj.fingerprint_sha256 !== "string" ||
    obj.fingerprint_sha256.toLowerCase() !== computedFingerprint
  ) {
    throw new BrokerPolicyError(
      "delegated_key_fingerprint_mismatch",
      "fingerprint_sha256 does not match the decoded public_key bytes.",
      400,
    );
  }

  const label = typeof obj.label === "string" ? obj.label.trim() : "";
  if (label.length < 1 || label.length > 120 || DELEGATED_KEY_CONTROL_RE.test(label)) {
    throw new BrokerPolicyError("invalid_delegated_key", "label must be 1..120 clean characters.", 400);
  }

  if (
    !Array.isArray(obj.max_capabilities) ||
    obj.max_capabilities.length < 1 ||
    obj.max_capabilities.length > 9
  ) {
    throw new BrokerPolicyError("invalid_delegated_key", "max_capabilities must be a non-empty allowlist.", 400);
  }
  const caps = new Set<DelegatedLeadCapability>();
  for (const item of obj.max_capabilities) {
    if (!isDelegatedLeadCapability(item)) {
      throw new BrokerPolicyError(
        "forbidden_delegated_capability",
        `Capability "${String(item)}" is not permitted on delegated lead keys.`,
        403,
      );
    }
    caps.add(item);
  }

  if (
    !Array.isArray(obj.allowed_providers) ||
    obj.allowed_providers.length < 1 ||
    obj.allowed_providers.length > 16
  ) {
    throw new BrokerPolicyError("invalid_delegated_key", "allowed_providers must be a non-empty array.", 400);
  }
  const providersSeen = new Set<string>();
  const providers: string[] = [];
  for (const item of obj.allowed_providers) {
    if (typeof item !== "string" || !DELEGATED_KEY_PROVIDER_RE.test(item)) {
      throw new BrokerPolicyError("invalid_delegated_key", "allowed_providers contains an invalid provider.", 400);
    }
    if (isProviderMandatoryOwnerOnly(item)) {
      throw new BrokerPolicyError(
        "mandatory_owner_only_provider_forbidden",
        `Mandatory owner-only provider "${item}" is forbidden on delegated lead keys.`,
        403,
      );
    }
    const lower = item.toLowerCase();
    if (!providersSeen.has(lower)) {
      providersSeen.add(lower);
      providers.push(item);
    }
  }

  if (!isDelegatedLeadRuntimeMode(obj.max_runtime_mode)) {
    throw new BrokerPolicyError(
      "forbidden_delegated_runtime_mode",
      'max_runtime_mode must be "approval-required", "auto-accept-edits", or "auto" (never "full-access").',
      403,
    );
  }

  if (
    !Array.isArray(obj.allowed_workspace_roots) ||
    obj.allowed_workspace_roots.length < 1 ||
    obj.allowed_workspace_roots.length > 16
  ) {
    throw new BrokerPolicyError("invalid_delegated_key", "allowed_workspace_roots must be a non-empty array.", 400);
  }
  const rootsSeen = new Set<string>();
  const roots: string[] = [];
  for (const item of obj.allowed_workspace_roots) {
    if (
      typeof item !== "string" ||
      item.length < 2 ||
      item.length > 512 ||
      !isAbsolute(item) ||
      item.endsWith("/") ||
      item.includes("//") ||
      DELEGATED_KEY_CONTROL_RE.test(item) ||
      /(^|\/)(\.|\.\.)(\/|$)/.test(item)
    ) {
      throw new BrokerPolicyError(
        "invalid_delegated_key",
        "allowed_workspace_roots must contain canonical non-root absolute paths.",
        400,
      );
    }
    if (!rootsSeen.has(item)) {
      rootsSeen.add(item);
      roots.push(item);
    }
  }

  return {
    key_id,
    key_role: "delegated_lead",
    grant_id,
    workspace_id,
    lead_principal_id,
    algorithm,
    public_key,
    fingerprint_sha256: computedFingerprint,
    label,
    max_capabilities: [...caps].sort(),
    allowed_providers: providers.sort(),
    max_runtime_mode: obj.max_runtime_mode,
    allowed_workspace_roots: roots.sort(),
  };
}

export function createDefaultHostPolicy(): HostPolicy {
  return {
    version: 1,
    max_runtime_mode: "approval-required",
    allowed_workspace_roots: [],
    allowed_providers: [...DEFAULT_ALLOWED_PROVIDERS],
    allow_accept_always: false,
    allow_remote_launch: false,
    allow_remote_provider_manage: false,
    allow_remote_terminal: false,
    allow_delegated_lead_orchestration: false,
    max_dm_image_bytes: DEFAULT_MAX_DM_IMAGE_BYTES,
    seat_policies: {},
  };
}

/** Standalone worktrees are authorized only inside explicitly configured host roots. */
export function brokerEngineScopes(policy: HostPolicy): EngineScope[] {
  const scopes: EngineScope[] = ["orchestration:read", "orchestration:operate"];
  if (policy.allowed_workspace_roots.length) scopes.push("source-control:write");
  return scopes;
}

export function validateHostPolicy(raw: unknown): HostPolicy {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new BrokerPolicyError("invalid_policy", "Host policy must be a JSON object.", 400);
  }
  const obj = raw as Record<string, unknown>;
  if (obj.version !== 1) {
    throw new BrokerPolicyError("invalid_policy_version", "Host policy version must be 1.", 400);
  }
  if (!isRuntimeMode(obj.max_runtime_mode)) {
    throw new BrokerPolicyError("invalid_policy", "Invalid max_runtime_mode in policy.json.", 400);
  }
  if (!Array.isArray(obj.allowed_workspace_roots) || !obj.allowed_workspace_roots.every((r) => typeof r === "string")) {
    throw new BrokerPolicyError("invalid_policy", "allowed_workspace_roots must be a string array.", 400);
  }
  if (!Array.isArray(obj.allowed_providers) || !obj.allowed_providers.every((p) => typeof p === "string" && p.length > 0)) {
    throw new BrokerPolicyError("invalid_policy", "allowed_providers must be a non-empty string array.", 400);
  }
  const maxDmImageBytes =
    typeof obj.max_dm_image_bytes === "number" && Number.isInteger(obj.max_dm_image_bytes) && obj.max_dm_image_bytes > 0
      ? Math.min(obj.max_dm_image_bytes, DEFAULT_MAX_DM_IMAGE_BYTES)
      : DEFAULT_MAX_DM_IMAGE_BYTES;

  const rawSeats = obj.seat_policies ?? {};
  if (!rawSeats || typeof rawSeats !== "object" || Array.isArray(rawSeats)) {
    throw new BrokerPolicyError("invalid_policy", "seat_policies must be a map.", 400);
  }
  const seatPolicies: Record<string, SeatPolicy> = {};
  for (const [principalId, entry] of Object.entries(rawSeats as Record<string, unknown>)) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      throw new BrokerPolicyError("invalid_policy", `Invalid seat_policy for ${principalId}.`, 400);
    }
    const seat = entry as Record<string, unknown>;
    const inbound = seat.inbound_policy ?? "owner_only";
    const maxMode = seat.max_runtime_mode ?? "approval-required";
    const roots = seat.allowed_workspace_roots ?? [];
    if (!isInboundPolicy(inbound) || !isRuntimeMode(maxMode)) {
      throw new BrokerPolicyError("invalid_policy", `Invalid seat policy mode/inbound for ${principalId}.`, 400);
    }
    if (!Array.isArray(roots) || !roots.every((r) => typeof r === "string")) {
      throw new BrokerPolicyError("invalid_policy", `Invalid allowed_workspace_roots for ${principalId}.`, 400);
    }
    seatPolicies[principalId] = {
      inbound_policy: inbound,
      max_runtime_mode: maxMode,
      allowed_workspace_roots: [...roots],
    };
  }

  return {
    version: 1,
    max_runtime_mode: obj.max_runtime_mode,
    allowed_workspace_roots: [...obj.allowed_workspace_roots],
    allowed_providers: [...obj.allowed_providers],
    allow_accept_always: obj.allow_accept_always === true,
    allow_remote_launch: obj.allow_remote_launch === true,
    allow_remote_provider_manage: obj.allow_remote_provider_manage === true,
    // Interactive PTY terminal remains unconditionally disabled in Phase 0-3.
    allow_remote_terminal: false,
    allow_delegated_lead_orchestration: obj.allow_delegated_lead_orchestration === true,
    max_dm_image_bytes: maxDmImageBytes,
    seat_policies: seatPolicies,
  };
}

export function getEffectiveSeatPolicy(policy: HostPolicy, principalId: string): SeatPolicy {
  const configured = policy.seat_policies[principalId];
  if (configured) return configured;
  return {
    inbound_policy: "owner_only",
    max_runtime_mode: "approval-required",
    allowed_workspace_roots: [],
  };
}

export function isProviderMandatoryOwnerOnly(provider: string): boolean {
  const norm = provider.trim().toLowerCase();
  if (MANDATORY_OWNER_ONLY_PROVIDERS.has(norm)) return true;
  return (
    norm.startsWith("hermes-") ||
    norm.startsWith("hermes_") ||
    norm.startsWith("openclaw-") ||
    norm.startsWith("openclaw_")
  );
}

export function computeLocalBindingThreadSha256(
  binding: Pick<LocalBindingRecord, "engine_env_id" | "engine_thread_id">,
): string | null {
  if (typeof binding.engine_thread_id !== "string" || binding.engine_thread_id.length === 0) {
    return null;
  }
  return computeEngineThreadIdSha256(binding.engine_env_id, binding.engine_thread_id);
}

function isConfinedInside(canonicalChild: string, canonicalRoot: string): boolean {
  const rel = relative(canonicalRoot, canonicalChild);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

/**
 * Canonicalize `candidatePath` with `realpathSync` (blocking symlinks and non-existent parent
 * escapes) and enforce strict containment inside allowed canonical roots.
 *
 * When a seat specifies non-empty `allowed_workspace_roots`, the effective set is the
 * intersection of canonical seat roots and canonical device roots.
 */
export function resolveAllowedWorkspacePath(params: {
  readonly candidatePath: string;
  readonly devicePolicy: HostPolicy;
  readonly seatPolicy?: SeatPolicy;
}): string {
  const { candidatePath, devicePolicy, seatPolicy } = params;
  if (typeof candidatePath !== "string" || !isAbsolute(candidatePath) || /[\x00-\x1f\x7f]/.test(candidatePath)) {
    throw new BrokerPolicyError("workspace_path_denied", "Workspace path must be a clean absolute path.", 403);
  }
  if (devicePolicy.allowed_workspace_roots.length === 0) {
    throw new BrokerPolicyError("no_allowed_workspace_roots", "Host policy defines no allowed_workspace_roots.", 403);
  }

  let canonicalTarget: string;
  try {
    canonicalTarget = realpathSync(candidatePath);
  } catch {
    throw new BrokerPolicyError("workspace_path_not_found", "Target workspace path does not exist.", 403);
  }
  const targetStat = lstatSync(canonicalTarget);
  if (!targetStat.isDirectory()) {
    throw new BrokerPolicyError("workspace_path_not_directory", "Target workspace path must be a directory.", 403);
  }

  const canonicalDeviceRoots: string[] = [];
  for (const root of devicePolicy.allowed_workspace_roots) {
    try {
      canonicalDeviceRoots.push(realpathSync(root));
    } catch {
      // Ignore non-existent configured root rather than widening access.
    }
  }
  if (canonicalDeviceRoots.length === 0) {
    throw new BrokerPolicyError("no_allowed_workspace_roots", "No valid canonical device workspace roots exist.", 403);
  }

  const matchesDeviceRoot = canonicalDeviceRoots.some((root) => isConfinedInside(canonicalTarget, root));
  if (!matchesDeviceRoot) {
    throw new BrokerPolicyError(
      "workspace_path_outside_roots",
      "Target workspace path escapes policy.json allowed_workspace_roots.",
      403,
    );
  }

  if (seatPolicy && seatPolicy.allowed_workspace_roots.length > 0) {
    const canonicalSeatRoots: string[] = [];
    for (const root of seatPolicy.allowed_workspace_roots) {
      try {
        canonicalSeatRoots.push(realpathSync(root));
      } catch {
        // Ignore non-existent seat root.
      }
    }
    const matchesSeatRoot = canonicalSeatRoots.some((root) => isConfinedInside(canonicalTarget, root));
    if (!matchesSeatRoot) {
      throw new BrokerPolicyError(
        "workspace_path_outside_seat_roots",
        "Target workspace path escapes seat_policy.allowed_workspace_roots.",
        403,
      );
    }
  }

  return canonicalTarget;
}

/**
 * Canonicalize `candidatePath` via `realpathSync` and verify strict containment inside
 * EVERY provided root set (e.g. device policy ∩ local delegated key ∩ live cloud grant).
 */
export function resolveIntersectionWorkspacePath(params: {
  readonly candidatePath: string;
  readonly rootSets: readonly (readonly string[])[];
}): string {
  const { candidatePath, rootSets } = params;
  if (typeof candidatePath !== "string" || !isAbsolute(candidatePath) || /[\x00-\x1f\x7f]/.test(candidatePath)) {
    throw new BrokerPolicyError("workspace_path_denied", "Workspace path must be a clean absolute path.", 403);
  }
  if (rootSets.length === 0) {
    throw new BrokerPolicyError("no_allowed_workspace_roots", "At least one workspace root ceiling is required.", 403);
  }
  let canonicalTarget: string;
  try {
    canonicalTarget = realpathSync(candidatePath);
  } catch {
    throw new BrokerPolicyError("workspace_path_not_found", "Target workspace path does not exist.", 403);
  }
  const targetStat = lstatSync(canonicalTarget);
  if (!targetStat.isDirectory()) {
    throw new BrokerPolicyError("workspace_path_not_directory", "Target workspace path must be a directory.", 403);
  }

  for (const roots of rootSets) {
    if (roots.length === 0) {
      throw new BrokerPolicyError("no_allowed_workspace_roots", "Effective allowed_workspace_roots is empty.", 403);
    }
    const canonicalRoots: string[] = [];
    for (const root of roots) {
      try {
        canonicalRoots.push(realpathSync(root));
      } catch {
        // Ignore missing root rather than widening access.
      }
    }
    if (canonicalRoots.length === 0 || !canonicalRoots.some((root) => isConfinedInside(canonicalTarget, root))) {
      throw new BrokerPolicyError(
        "workspace_path_outside_roots",
        "Target workspace path escapes effective delegated allowed_workspace_roots.",
        403,
      );
    }
  }
  return canonicalTarget;
}

/* ---------------- Strict `0700` state dir & `0600` JSON file I/O (O_NOFOLLOW) ---------------- */

export function ensureBrokerStateDir(stateDir: string): string {
  if (!isAbsolute(stateDir) || /[\x00-\x1f\x7f]/.test(stateDir)) {
    throw new BrokerPolicyError("invalid_state_dir", "Broker state dir must be a clean absolute path.", 400);
  }
  let st = null;
  try {
    st = lstatSync(stateDir);
  } catch {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    if (process.platform !== "win32") chmodSync(stateDir, 0o700);
    st = lstatSync(stateDir);
  }
  if (!st.isDirectory() || st.isSymbolicLink()) {
    throw new BrokerPolicyError("invalid_state_dir", "Broker state dir must be a non-symlink directory.", 403);
  }
  if (process.getuid && st.uid !== process.getuid()) {
    throw new BrokerPolicyError("untrusted_state_dir_owner", "Broker state dir must be owned by Broker UID.", 403);
  }
  if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
    throw new BrokerPolicyError("insecure_state_dir_mode", "Broker state dir must be 0700.", 403);
  }
  return realpathSync(stateDir);
}

export function writePrivateBrokerJsonSync(filePath: string, data: unknown): void {
  const dir = dirname(filePath);
  ensureBrokerStateDir(dir);
  const content = JSON.stringify(data, null, 2) + "\n";
  const tmpPath = join(dir, `.tmp.${process.pid}.${randomUUID()}`);
  const flags =
    fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = openSync(tmpPath, flags, 0o600);
    writeFileSync(fd, content, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = null;
    if (process.platform !== "win32") chmodSync(tmpPath, 0o600);
    renameSync(tmpPath, filePath);
  } catch (err) {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    throw err;
  }
}

export function readPrivateBrokerJsonSync<T>(filePath: string, maxBytes = 262_144): T | null {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = openSync(filePath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return null;
    if (code === "ELOOP") {
      throw new BrokerPolicyError("symlink_refused", `Refusing symlink at ${filePath}.`, 403);
    }
    throw new BrokerPolicyError("private_file_unreadable", `Could not open ${filePath}.`, 403);
  }
  try {
    const st = lstatSync(filePath);
    if (!st.isFile() || st.isSymbolicLink()) {
      throw new BrokerPolicyError("invalid_private_file", `${filePath} must be a regular file.`, 403);
    }
    if (process.getuid && st.uid !== process.getuid()) {
      throw new BrokerPolicyError("untrusted_file_owner", `${filePath} must be owned by Broker UID.`, 403);
    }
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
      throw new BrokerPolicyError("insecure_file_mode", `${filePath} must have 0600 permissions.`, 403);
    }
    if (st.size > maxBytes) {
      throw new BrokerPolicyError("private_file_too_large", `${filePath} exceeds maximum byte cap.`, 403);
    }
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < st.size) {
      const read = readSync(fd, buf, offset, st.size - offset, offset);
      if (read === 0) break;
      offset += read;
    }
    return JSON.parse(buf.subarray(0, offset).toString("utf8")) as T;
  } finally {
    closeSync(fd);
  }
}
