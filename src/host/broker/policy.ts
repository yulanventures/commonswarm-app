/**
 * Host-local non-cloud-widenable ceilings (`0600` `policy.json`), local binding store
 * (`0600` `bindings.json`), and local trusted control keys (`0600` `trusted_control_keys.json`).
 *
 * Security invariants:
 * - Fresh-device defaults: `max_runtime_mode = "auto"` (for newly created `policy.json` only;
 *   existing hosts retain their saved limit on upgrade, and `full-access` still requires explicit opt-in),
 *   `allow_accept_always = false`,
 *   `allow_remote_launch = false`, `allow_remote_provider_manage = false`, `allow_remote_terminal = false`,
 *   `allowed_workspace_roots = []`, default seat `inbound_policy = "owner_only"`.
 * - Mandatory `owner_only` providers (`openclaw`, `openclaw-t3-acp`, `hermes`, `hermes-t3-acp`)
 *   are unconditionally barred from non-owner turns regardless of `policy.json` or Bridge claims.
 * - `VERIFIED_UNTRUSTED_PROVIDERS` defaults fail-closed (empty) until promoted by a passing
 *   real-engine P4 downgrade & non-reuse witness per provider family.
 * - Canonical workspace root confinement via `realpathSync` blocks symlink and parent escapes.
 */
import { constants as fsConstants, chmodSync, linkSync, lstatSync, mkdirSync, openSync, readSync, closeSync, realpathSync, renameSync, unlinkSync, writeFileSync, fsyncSync } from "node:fs";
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
import {
  PQ_ED25519_PUBLIC_KEY_BYTES,
  PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
  PQ_P256_PUBLIC_KEY_BYTES,
  isPqProtocolFloor,
  isPqSigSuiteAllowedForRolePolicy,
  pqComputeHybridKeyFingerprint,
  pqConstantTimeEqual,
  pqDecodeBase64Url,
  pqUtf8Encode,
  type PqProtocolFloor,
  type PqSigSuiteV2,
} from "./pq-crypto.js";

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

// Recorded by the real Codex P4 witness on the pinned Desktop engine build.
export const CODEX_CHANNEL_WAKE_OVERLAY = "7e0c8695cae507c8dbaa6cf315f31bb7300d7656597dfaaa746a9fde64efee16";
export const CODEX_CHANNEL_WAKE_ENGINE = "2a3ba0c7b76c95857715f72f166f24ba1d4ea13b";

export const DEFAULT_ALLOWED_PROVIDERS: readonly string[] = Object.freeze([
  "antigravity",
  "codex",
  "claudeAgent",
  "cursor",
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
  /**
   * Explicit local opt-in permitting cryptographically attested same-owner inbox wakes
   * (DMs, asks, and channel mentions from the seat's owner or same-owner sibling seats)
   * without widening untrusted-teammate access. Defaults fail-closed (false).
   */
  readonly same_owner_wake?: boolean;
  /** Opt in to attested inbox wakes from the owner user alone on owner-only seats. */
  readonly owner_wake?: boolean;
}

export interface HostPolicy {
  readonly version: 1;
  readonly max_runtime_mode: RuntimeMode;
  readonly allowed_workspace_roots: readonly string[];
  readonly allowed_providers: readonly string[];
  /**
   * ACP registry agents the local owner may install, sign in to and configure from the stock
   * Providers page. Omitted or empty refuses every ACP install, sign-in and provider write: these
   * run downloaded code on this machine.
   */
  readonly allowed_acp_agents?: readonly string[];
  readonly allow_accept_always: boolean;
  readonly allow_remote_launch: boolean;
  readonly allow_remote_provider_manage: boolean;
  readonly allow_remote_terminal: boolean;
  /**
   * Explicit host-wide local opt-in permitting owner-signed `host.update` commands to run
   * verified `cswarm update` and restart a managed host service. Defaults fail-closed (false)
   * and is unconditionally refused on hardened and embedded hosts.
   */
  readonly allow_host_update?: boolean;
  /**
   * Explicit host-wide local opt-in permitting cryptographically attested same-owner inbox
   * wakes across eligible non-mandatory-owner-only seats. Defaults fail-closed (false).
   */
  readonly allow_same_owner_wake?: boolean;
  readonly allow_delegated_lead_orchestration?: boolean;
  /** Dark PQC Slice C monotonic floor override (1 = legacy compatibility, 2 = hybrid-PQ v2 required). */
  readonly pq_protocol_floor?: PqProtocolFloor;
  /** Kept false by default: Delegated Lead v2 production stays disabled until PQ authority path is verified. */
  readonly allow_delegated_lead_v2_production?: boolean;
  readonly max_dm_image_bytes: number;
  readonly seat_policies: Readonly<Record<string, SeatPolicy>>;
  /**
   * How this host admits a client control key. `manual_sas` admits only keys approved on the host.
   * `account_auto` also admits keys the account trusts, as pinned in a fresh producer ticket.
   * Omitted means the host profile decides (see `resolveEffectivePairingMode`). It changes only
   * through the local owner socket or the local CLI.
   */
  readonly pairing_mode?: HostPairingMode;
  /**
   * Whether the local engine checks for provider CLI updates and refreshes the
   * CommonSwarm-hosted model manifest. Omitted means the host profile decides
   * (see `resolveEffectiveProviderUpdateChecks`). On hardened hosts this stays locked false.
   */
  readonly enable_provider_update_checks?: boolean;
}

export const HOST_PAIRING_MODES = ["account_auto", "manual_sas"] as const;
export type HostPairingMode = (typeof HOST_PAIRING_MODES)[number];

export function isHostPairingMode(value: unknown): value is HostPairingMode {
  return value === "account_auto" || value === "manual_sas";
}

/**
 * How the host runtime was started. Only the runtime entry point that started the broker may name
 * a profile; a broker that was not told its profile has none.
 */
export const HOST_PROFILES = ["standard", "embedded", "hardened"] as const;
export type HostProfile = (typeof HOST_PROFILES)[number];

/**
 * The pairing mode in force. An explicit `pairing_mode` always wins. Without one, only a host
 * positively identified as standard or embedded uses `account_auto`. A hardened install, a missing
 * profile and any value this build does not know all fall back to `manual_sas`.
 */
export function resolveEffectivePairingMode(
  policy: Pick<HostPolicy, "pairing_mode">,
  profile: unknown,
): HostPairingMode {
  if (isHostPairingMode(policy.pairing_mode)) return policy.pairing_mode;
  return profile === "standard" || profile === "embedded" ? "account_auto" : "manual_sas";
}

export interface EffectiveProviderUpdateChecksPolicy {
  readonly enableProviderUpdateChecks: boolean;
  readonly locked: boolean;
}

/**
 * Effective engine `enableProviderUpdateChecks` setting and runtime lock state.
 * - `hardened`: always `false` and locked immutable regardless of `policy.json`.
 * - `embedded` (Desktop): defaults to `true`; explicit `enable_provider_update_checks: false`
 *   disables and locks it off.
 * - `standard` (non-hardened headless): defaults to `false` and locked; explicit
 *   `enable_provider_update_checks: true` opts in.
 * - Unknown or omitted profile: fails closed to `false` and locked.
 */
export function resolveEffectiveProviderUpdateChecks(
  policy: Pick<HostPolicy, "enable_provider_update_checks"> | null | undefined,
  profile: unknown,
): EffectiveProviderUpdateChecksPolicy {
  if (profile === "hardened") {
    return { enableProviderUpdateChecks: false, locked: true };
  }
  if (profile === "embedded") {
    const enabled =
      typeof policy?.enable_provider_update_checks === "boolean"
        ? policy.enable_provider_update_checks
        : true;
    return { enableProviderUpdateChecks: enabled, locked: !enabled };
  }
  if (profile === "standard") {
    const enabled = policy?.enable_provider_update_checks === true;
    return { enableProviderUpdateChecks: enabled, locked: !enabled };
  }
  return { enableProviderUpdateChecks: false, locked: true };
}

export type LocalBindingWakeThreadMode = "inbox" | "new_thread";

export interface LocalBindingRecord {
  readonly channel_wake_only?: boolean;
  readonly channel_exposed?: boolean;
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
  const { channel_wake_only, channel_exposed, ...rest } = binding;
  for (const flag of [channel_wake_only, channel_exposed]) {
    if (flag !== undefined && typeof flag !== "boolean") {
      throw new BrokerPolicyError("invalid_binding_channel_flag", "Channel flags must be boolean.", 400);
    }
  }
  return {
    ...rest,
    ...(channel_wake_only ? { channel_wake_only } : {}),
    ...(channel_exposed ? { channel_exposed } : {}),
    wake_thread_mode: wakeMode,
    engine_thread_id: wakeMode === "inbox" ? binding.engine_thread_id!.trim() : null,
  };
}

export interface TrustedHybridKeyPinV2 {
  readonly v: 2;
  readonly role: "owner" | "delegated";
  readonly suite: PqSigSuiteV2;
  readonly classical_public_key: string;
  readonly ml_dsa_65_public_key: string;
  readonly hybrid_fingerprint_sha384: string;
  readonly hybrid_sas_fingerprint: string;
  readonly existing_ed25519_owner_profile?: boolean;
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
  readonly protocol_floor?: PqProtocolFloor;
  readonly legacy_pin?: boolean;
  readonly pq_v2?: TrustedHybridKeyPinV2;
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
  readonly protocol_floor?: PqProtocolFloor;
  readonly legacy_pin?: boolean;
  readonly pq_v2?: TrustedHybridKeyPinV2;
}

const SHA384_HEX_RE = /^[0-9a-f]{96}$/;
const HYBRID_SAS_RE = /^[0-9a-f]{4}(?::[0-9a-f]{4}){7}$/;

/**
 * Synchronously validate the structural invariants of a `TrustedHybridKeyPinV2` tuple.
 * Rejects wrong role/suite combinations, mismatched classical key, bad ML-DSA-65 length,
 * and malformed fingerprint/SAS strings.
 */
export function validateTrustedHybridKeyPinV2Shape(
  raw: unknown,
  expected: {
    readonly role: "owner" | "delegated";
    readonly classicalAlgorithm: ControlKeyAlgorithm;
    readonly classicalPublicKey: string;
    readonly allowExistingEd25519OwnerProfile?: boolean;
  },
): TrustedHybridKeyPinV2 {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new BrokerPolicyError("invalid_pq_v2_pin", "pq_v2 pin must be an object.", 400);
  }
  const obj = raw as Record<string, unknown>;
  if (obj.v !== 2) {
    throw new BrokerPolicyError("invalid_pq_v2_pin", "pq_v2 pin must set v=2.", 400);
  }
  if (obj.role !== expected.role) {
    throw new BrokerPolicyError(
      "invalid_pq_role",
      `pq_v2 pin role must be "${expected.role}" (got "${String(obj.role)}").`,
      403,
    );
  }
  const allowExisting =
    expected.allowExistingEd25519OwnerProfile === true ||
    (expected.role === "owner" &&
      expected.classicalAlgorithm === "ed25519" &&
      obj.existing_ed25519_owner_profile === true);
  if (!isPqSigSuiteAllowedForRolePolicy(expected.role, obj.suite, { allowExistingEd25519OwnerProfile: allowExisting })) {
    throw new BrokerPolicyError(
      "invalid_pq_suite",
      `Suite "${String(obj.suite)}" is not permitted for role "${expected.role}".`,
      403,
    );
  }
  const expectedSuite: PqSigSuiteV2 =
    expected.classicalAlgorithm === "ecdsa-p256" ? "ecdsa-p256+ml-dsa-65" : "ed25519+ml-dsa-65";
  if (obj.suite !== expectedSuite) {
    throw new BrokerPolicyError(
      "invalid_pq_suite",
      `pq_v2 suite "${obj.suite}" disagrees with classical algorithm "${expected.classicalAlgorithm}".`,
      400,
    );
  }
  if (obj.classical_public_key !== expected.classicalPublicKey) {
    throw new BrokerPolicyError(
      "pq_classical_key_mismatch",
      "pq_v2 classical_public_key must match the enrolled classical public_key.",
      400,
    );
  }
  try {
    pqDecodeBase64Url(obj.classical_public_key, {
      exactBytes: expected.classicalAlgorithm === "ecdsa-p256" ? PQ_P256_PUBLIC_KEY_BYTES : PQ_ED25519_PUBLIC_KEY_BYTES,
      fieldName: "classical_public_key",
    });
    pqDecodeBase64Url(obj.ml_dsa_65_public_key, {
      exactBytes: PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
      fieldName: "ml_dsa_65_public_key",
    });
  } catch {
    throw new BrokerPolicyError("invalid_pq_v2_pin", "pq_v2 public key encoding or length is invalid.", 400);
  }
  if (typeof obj.hybrid_fingerprint_sha384 !== "string" || !SHA384_HEX_RE.test(obj.hybrid_fingerprint_sha384.toLowerCase())) {
    throw new BrokerPolicyError("invalid_pq_v2_pin", "hybrid_fingerprint_sha384 must be 96 hex chars.", 400);
  }
  if (typeof obj.hybrid_sas_fingerprint !== "string" || !HYBRID_SAS_RE.test(obj.hybrid_sas_fingerprint.toLowerCase())) {
    throw new BrokerPolicyError("invalid_pq_v2_pin", "hybrid_sas_fingerprint must be 8 colon-separated hex groups.", 400);
  }
  return {
    v: 2,
    role: expected.role,
    suite: obj.suite,
    classical_public_key: expected.classicalPublicKey,
    ml_dsa_65_public_key: obj.ml_dsa_65_public_key as string,
    hybrid_fingerprint_sha384: obj.hybrid_fingerprint_sha384.toLowerCase(),
    hybrid_sas_fingerprint: obj.hybrid_sas_fingerprint.toLowerCase(),
    ...(obj.existing_ed25519_owner_profile === true ? { existing_ed25519_owner_profile: true } : {}),
  };
}

/**
 * Cryptographically verify a `TrustedHybridKeyPinV2` including recomputing the role-specific
 * SHA-384 hybrid fingerprint and SAS from raw classical + ML-DSA-65 public key bytes.
 */
export async function validateTrustedHybridKeyPinV2(
  raw: unknown,
  expected: {
    readonly role: "owner" | "delegated";
    readonly classicalAlgorithm: ControlKeyAlgorithm;
    readonly classicalPublicKey: string;
    readonly allowExistingEd25519OwnerProfile?: boolean;
  },
): Promise<TrustedHybridKeyPinV2> {
  const shaped = validateTrustedHybridKeyPinV2Shape(raw, expected);
  const classicalBytes = pqDecodeBase64Url(shaped.classical_public_key, {
    exactBytes: expected.classicalAlgorithm === "ecdsa-p256" ? PQ_P256_PUBLIC_KEY_BYTES : PQ_ED25519_PUBLIC_KEY_BYTES,
    fieldName: "classical_public_key",
  });
  const mlDsaBytes = pqDecodeBase64Url(shaped.ml_dsa_65_public_key, {
    exactBytes: PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
    fieldName: "ml_dsa_65_public_key",
  });
  const derived = await pqComputeHybridKeyFingerprint({
    role: expected.role,
    suite: shaped.suite,
    classicalPublicKey: classicalBytes,
    mlDsa65PublicKey: mlDsaBytes,
  });
  if (
    !pqConstantTimeEqual(pqUtf8Encode(derived.fingerprintSha384), pqUtf8Encode(shaped.hybrid_fingerprint_sha384)) ||
    !pqConstantTimeEqual(pqUtf8Encode(derived.sasFingerprint), pqUtf8Encode(shaped.hybrid_sas_fingerprint))
  ) {
    throw new BrokerPolicyError(
      "pq_hybrid_fingerprint_mismatch",
      "pq_v2 hybrid_fingerprint_sha384 or hybrid_sas_fingerprint does not match raw component public keys.",
      400,
    );
  }
  return shaped;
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

  let validatedPqV2: TrustedHybridKeyPinV2 | undefined;
  let protocolFloor: PqProtocolFloor | undefined;
  if (obj.protocol_floor !== undefined) {
    if (!isPqProtocolFloor(obj.protocol_floor)) {
      throw new BrokerPolicyError("invalid_delegated_key", "protocol_floor must be 1 or 2.", 400);
    }
    protocolFloor = obj.protocol_floor;
  }
  if (obj.pq_v2 !== undefined) {
    validatedPqV2 = validateTrustedHybridKeyPinV2Shape(obj.pq_v2, {
      role: "delegated",
      classicalAlgorithm: algorithm,
      classicalPublicKey: public_key,
    });
    if (protocolFloor === 1) {
      throw new BrokerPolicyError("invalid_delegated_key", "Delegated key with pq_v2 cannot declare protocol_floor=1.", 400);
    }
    protocolFloor = 2;
  } else if (protocolFloor === 2) {
    throw new BrokerPolicyError("invalid_delegated_key", "Delegated key with protocol_floor=2 requires pq_v2 material.", 400);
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
    ...(protocolFloor !== undefined ? { protocol_floor: protocolFloor, legacy_pin: protocolFloor === 1 } : {}),
    ...(validatedPqV2 !== undefined ? { pq_v2: validatedPqV2 } : {}),
  };
}

/** Default runtime ceiling for explicitly fresh host enrollments (`policy.json`).
 * Existing enrolled hosts always keep their saved limit on upgrade and fail closed if policy.json is missing. */
export const DEFAULT_NEW_HOST_MAX_RUNTIME_MODE: RuntimeMode = "auto";

export function createDefaultHostPolicy(options?: { readonly pairing_mode?: HostPairingMode }): HostPolicy {
  return {
    ...(options?.pairing_mode !== undefined ? { pairing_mode: options.pairing_mode } : {}),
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

/** Policy initialized strictly for an explicit fresh host enrollment (no prior identity/enrollment). */
export function createFreshEnrollmentHostPolicy(): HostPolicy {
  return {
    ...createDefaultHostPolicy(),
    max_runtime_mode: DEFAULT_NEW_HOST_MAX_RUNTIME_MODE,
  };
}

function canonicalWorkspaceDirectory(path: string): string {
  if (typeof path !== "string" || !isAbsolute(path) || /[\x00-\x1f\x7f]/.test(path)) {
    throw new BrokerPolicyError("workspace_path_denied", "Workspace path must be a clean absolute path.", 403);
  }
  let canonical: string;
  try {
    canonical = realpathSync(path);
  } catch {
    throw new BrokerPolicyError("workspace_path_not_found", "Target workspace path does not exist.", 403);
  }
  if (!lstatSync(canonical).isDirectory()) {
    throw new BrokerPolicyError("workspace_path_not_directory", "Target workspace path must be a directory.", 403);
  }
  return canonical;
}

/**
 * Configured roots may be aliases. Only a host that prepared a managed
 * workspace may supply it, and that directory must never be redirected.
 * An explicit list, even if every entry is stale, disables the fallback.
 */
export function effectiveWorkspaceRoots(
  policy: Pick<HostPolicy, "allowed_workspace_roots">, managedWorkspace: string | undefined,
): string[] {
  const configured = policy.allowed_workspace_roots;
  const roots = configured.length ? configured : managedWorkspace ? [managedWorkspace] : [];
  const live: string[] = [];
  for (const root of roots) {
    try {
      if (!configured.length && !lstatSync(root).isDirectory()) continue;
      const canonical = canonicalWorkspaceDirectory(root);
      if (configured.length || canonical === root) live.push(canonical);
    } catch {
      // A missing or inaccessible directory grants no scope.
    }
  }
  return live;
}

/** The stock bridge narrows this bearer again for each authorized binding. */
export function brokerEngineScopes(policy: HostPolicy, managedWorkspace: string | undefined): EngineScope[] {
  const scopes: EngineScope[] = ["orchestration:read", "orchestration:operate"];
  if (effectiveWorkspaceRoots(policy, managedWorkspace).length) {
    scopes.push("source-control:write", "filesystem:read", "terminal:read", "terminal:operate");
  }
  return scopes;
}

/** The command adapter never inherits the stock bridge's file or terminal access. */
export function brokerAdapterScopes(lease: readonly EngineScope[]): EngineScope[] {
  return lease.filter(scope => scope === "orchestration:read" || scope === "orchestration:operate" ||
    scope === "source-control:write");
}

/** The ACP registry's own agent id shape; ids outside it never reach the engine. */
const ACP_AGENT_ID = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const MAX_ACP_AGENTS = 64;

/** The ACP registry agents the host policy admits; empty when the policy names none. */
export function hostPolicyAllowedAcpAgents(policy: HostPolicy): readonly string[] {
  return policy.allowed_acp_agents ?? [];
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
  if (obj.allowed_acp_agents !== undefined && (
    !Array.isArray(obj.allowed_acp_agents) || obj.allowed_acp_agents.length > MAX_ACP_AGENTS ||
    !obj.allowed_acp_agents.every((agent) => typeof agent === "string" && ACP_AGENT_ID.test(agent))
  )) {
    throw new BrokerPolicyError("invalid_policy", "allowed_acp_agents must be an array of ACP registry agent ids.", 400);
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
    if (seat.same_owner_wake !== undefined && typeof seat.same_owner_wake !== "boolean") {
      throw new BrokerPolicyError("invalid_policy", `Invalid same_owner_wake for ${principalId}.`, 400);
    }
    if (seat.owner_wake !== undefined && typeof seat.owner_wake !== "boolean") {
      throw new BrokerPolicyError("invalid_policy", `Invalid owner_wake for ${principalId}.`, 400);
    }
    seatPolicies[principalId] = {
      inbound_policy: inbound,
      max_runtime_mode: maxMode,
      allowed_workspace_roots: [...roots],
      ...(seat.same_owner_wake === true ? { same_owner_wake: true } : {}),
      ...(seat.owner_wake === true ? { owner_wake: true } : {}),
    };
  }

  if (obj.allow_host_update !== undefined && typeof obj.allow_host_update !== "boolean") {
    throw new BrokerPolicyError("invalid_policy", "allow_host_update must be a boolean.", 400);
  }
  if (obj.allow_same_owner_wake !== undefined && typeof obj.allow_same_owner_wake !== "boolean") {
    throw new BrokerPolicyError("invalid_policy", "allow_same_owner_wake must be a boolean.", 400);
  }
  if (obj.pq_protocol_floor !== undefined && !isPqProtocolFloor(obj.pq_protocol_floor)) {
    throw new BrokerPolicyError("invalid_policy", "pq_protocol_floor must be 1 or 2.", 400);
  }
  // An unreadable pairing mode never falls back to the profile default: the file is refused.
  if (obj.pairing_mode !== undefined && !isHostPairingMode(obj.pairing_mode)) {
    throw new BrokerPolicyError("invalid_policy", 'pairing_mode must be "account_auto" or "manual_sas".', 400);
  }
  if (
    obj.enable_provider_update_checks !== undefined &&
    typeof obj.enable_provider_update_checks !== "boolean"
  ) {
    throw new BrokerPolicyError("invalid_policy", "enable_provider_update_checks must be a boolean.", 400);
  }

  return {
    version: 1,
    max_runtime_mode: obj.max_runtime_mode,
    allowed_workspace_roots: [...obj.allowed_workspace_roots],
    allowed_providers: [...obj.allowed_providers],
    ...(Array.isArray(obj.allowed_acp_agents) ? { allowed_acp_agents: [...new Set(obj.allowed_acp_agents as string[])].sort() } : {}),
    allow_accept_always: obj.allow_accept_always === true,
    allow_remote_launch: obj.allow_remote_launch === true,
    allow_remote_provider_manage: obj.allow_remote_provider_manage === true,
    // Interactive PTY terminal remains unconditionally disabled in Phase 0-3.
    allow_remote_terminal: false,
    ...(obj.allow_host_update === true ? { allow_host_update: true } : {}),
    ...(obj.allow_same_owner_wake === true ? { allow_same_owner_wake: true } : {}),
    allow_delegated_lead_orchestration: obj.allow_delegated_lead_orchestration === true,
    ...(obj.pq_protocol_floor !== undefined ? { pq_protocol_floor: obj.pq_protocol_floor } : {}),
    ...(obj.allow_delegated_lead_v2_production === true ? { allow_delegated_lead_v2_production: true } : {}),
    max_dm_image_bytes: maxDmImageBytes,
    seat_policies: seatPolicies,
    ...(obj.pairing_mode !== undefined ? { pairing_mode: obj.pairing_mode } : {}),
    ...(obj.enable_provider_update_checks !== undefined
      ? { enable_provider_update_checks: obj.enable_provider_update_checks }
      : {}),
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
  if (devicePolicy.allowed_workspace_roots.length === 0) {
    throw new BrokerPolicyError("no_allowed_workspace_roots", "Host policy defines no allowed_workspace_roots.", 403);
  }
  const canonicalTarget = canonicalWorkspaceDirectory(candidatePath);
  const canonicalDeviceRoots = effectiveWorkspaceRoots(devicePolicy, undefined);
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
    const canonicalSeatRoots = effectiveWorkspaceRoots(seatPolicy, undefined);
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

/**
 * Atomically publishes a complete, fsync'd `0600` JSON file ONLY if `filePath` does not already exist.
 * Returns `true` when this call created `filePath`, or `false` if `filePath` already existed (`EEXIST`),
 * leaving any existing file completely untouched.
 */
export function writePrivateBrokerJsonExclusiveSync(filePath: string, data: unknown): boolean {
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
    try {
      linkSync(tmpPath, filePath);
      return true;
    } catch (linkErr) {
      const code = (linkErr as NodeJS.ErrnoException).code;
      if (code === "EEXIST") {
        return false;
      }
      if (code === "ENOTSUP" || code === "ENOSYS" || code === "EPERM" || code === "EXDEV") {
        let destFd: number | null = null;
        try {
          destFd = openSync(filePath, flags, 0o600);
          writeFileSync(destFd, content, "utf8");
          fsyncSync(destFd);
          closeSync(destFd);
          destFd = null;
          if (process.platform !== "win32") chmodSync(filePath, 0o600);
          return true;
        } catch (openErr) {
          if (destFd !== null) {
            try {
              closeSync(destFd);
            } catch {
              // ignore
            }
          }
          if ((openErr as NodeJS.ErrnoException).code === "EEXIST") {
            return false;
          }
          throw openErr;
        }
      }
      throw linkErr;
    }
  } finally {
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
  }
}

export function readPrivateBrokerJsonEntrySync<T>(
  filePath: string,
  maxBytes = 262_144,
): { readonly exists: true; readonly value: T } | { readonly exists: false } {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = openSync(filePath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return { exists: false };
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
    return {
      exists: true,
      value: JSON.parse(buf.subarray(0, offset).toString("utf8")) as T,
    };
  } finally {
    closeSync(fd);
  }
}

export function readPrivateBrokerJsonSync<T>(filePath: string, maxBytes = 262_144): T | null {
  const entry = readPrivateBrokerJsonEntrySync<T>(filePath, maxBytes);
  return entry.exists ? entry.value : null;
}
