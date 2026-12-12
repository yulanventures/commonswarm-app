/**
 * Unattended enrollment and start of the embedded host, strictly in the Electron main process.
 *
 * What may happen without a prompt:
 *
 * - A clean, positively identified embedded install is enrolled for the account that just
 *   completed an interactive primary sign-in in this app. The server checks the same sign-in
 *   again (`auto_enroll: true`), so main's own record of the sign-in is never the only gate.
 * - An install already enrolled for the signed-in account is started under its saved policy.
 * - An enrollment this Mac journaled, and the cloud directory already lists for the same owner,
 *   device id, generation and identity key, is finished locally. Nothing is sent to the cloud for
 *   that: the server accepted the enrollment under a fresh sign-in before the acknowledgement was
 *   lost.
 *
 * Everything else is left exactly as found: another account's host, state that cannot be read or
 * does not add up, a hardened or external host, and any install the owner stopped or the server
 * removed.
 *
 * Crash safety. The candidate identity and a stable operation id are written to a private journal
 * before the cloud call. Local host files are published only after the cloud answered, inside the
 * commit boundary, and only after the pinned account context and the live install state were both
 * checked again. A crash or a lost acknowledgement at any point leaves a journal that resolves to
 * the same owner, device id and key.
 *
 * Single flight. One in-process queue per state directory, plus an OS exclusive lock held on a
 * SQLite handle in the state directory. The kernel releases the lock when the handle closes or
 * the process dies. No timestamp heuristics and no lock file removal. `cswarm host enroll` takes
 * the same lock, and first publication of every host file is an atomic no-replace create.
 *
 * One cloud. A journal is bound to the origin it was written for. It is resumed, published or
 * started from only under that exact origin.
 *
 * Whole keys. A journal's private keys must derive the public keys it stores, and the cloud's row
 * must match the owner, device id, generation, signing key and signed encryption key exactly.
 */
import { createPrivateKey, createPublicKey, randomUUID } from "node:crypto";
import { lstatSync, readdirSync, unlinkSync } from "node:fs";
import { join, resolve } from "node:path";
import type { HostDeviceIdentity } from "../../../../src/host/broker/crypto.js";
import { generateHostDeviceIdentity, verifyX25519Attestation } from "../../../../src/host/broker/crypto.js";
import {
  createDefaultHostPolicy,
  readPrivateBrokerJsonEntrySync,
  validateHostPolicy,
  writePrivateBrokerJsonExclusiveSync,
  writePrivateBrokerJsonSync,
  type HostPolicy,
} from "../../../../src/host/broker/policy.js";
import {
  HOST_AUTO_ENROLL_JOURNAL_FILE,
  HOST_ENROLLMENT_LOCK_DB,
  InstallationBusyError,
  canonicalHostStateDirKey,
  withHostEnrollmentLock,
} from "../../../../src/host/cli/enrollment-lock.js";
import { deriveHostIdentityFingerprints } from "../../../../src/host/cli/fingerprints.js";
import type { BrokerOwnerStatusResult } from "../../../../src/host/cli/owner-ipc.js";
import {
  createHostEnrollmentFileExclusive,
  createHostIdentityFileExclusive,
  ensureHostStateDir,
  hostIdentityKeyTupleEquals,
  readHostEnrollmentFile,
  readHostIdentityFile,
  resolveHostStatePaths,
  type HostEnrollmentMetadata,
} from "../../../../src/host/cli/state.js";
import type { DesktopLocalHostMode, DesktopLocalHostStatus } from "./embedded-host.ts";
import { deriveDefaultRelayUrl } from "./embedded-relay.js";
import {
  HOSTING_CHOICE_FILE,
  canonicalCloudOrigin,
  grantColdStartClearance,
  hasColdStartClearance,
  hostingBlockFor,
  recordHostRevocation,
  readEffectiveHostingChoice,
  resolveHostingBlock,
  type ConfirmedHostIdentity,
  type HostingBlock,
  type HostingChoiceRead,
} from "./hosting-choice.ts";

export const AUTO_ENROLL_JOURNAL_FILE = HOST_AUTO_ENROLL_JOURNAL_FILE;
export const AUTO_ENROLL_LOCK_DB = HOST_ENROLLMENT_LOCK_DB;
export const NOTIFIED_ACCOUNT_DEVICES_FILE = "notified_account_devices.json";

/** How long main treats a completed interactive sign-in as enrollment authority. */
export const AUTO_ENROLL_AUTHORITY_TTL_MS = 300_000;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/* ------------------------------------------------------------------ */
/* Installation lock                                                   */
/* ------------------------------------------------------------------ */

/**
 * The installation lock is the shared host enrollment lock in `src/host/cli/enrollment-lock.ts`.
 * `cswarm host enroll` takes the same lock on the same file, so the app and the CLI can never
 * both publish a first identity or enrollment into one state directory.
 */
export { InstallationBusyError, withHostEnrollmentLock as withInstallationLock };

/* ------------------------------------------------------------------ */
/* Journal                                                             */
/* ------------------------------------------------------------------ */

export interface AutoEnrollJournal {
  readonly version: 1;
  /** Stable id of this enrollment. Reused as the cloud command id on every retry. */
  readonly operation_id: string;
  readonly owner_user_id: string;
  readonly api_url: string;
  readonly label: string;
  readonly created_at: string;
  /** The one candidate identity this operation may ever publish. */
  readonly identity: HostDeviceIdentity;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export { canonicalCloudOrigin };

/** PKCS#8 headers for a raw 32 byte private key (RFC 8410). The key bytes follow directly. */
const PKCS8_PREFIX = {
  Ed25519: Buffer.from("302e020100300506032b657004220420", "hex"),
  X25519: Buffer.from("302e020100300506032b656e04220420", "hex"),
} as const;

/**
 * The raw public key a private OKP JWK derives, from its private scalar alone. The key is rebuilt
 * from the bytes of `d`, so the `x` the file claims plays no part in the answer and no runtime's
 * JWK import rules are relied on.
 */
function derivePublicFromPrivateJwk(jwk: unknown, curve: "Ed25519" | "X25519"): string | null {
  if (!isPlainRecord(jwk) || jwk.kty !== "OKP" || jwk.crv !== curve) return null;
  if (typeof jwk.d !== "string" || typeof jwk.x !== "string") return null;
  try {
    const scalar = Buffer.from(jwk.d, "base64url");
    if (scalar.length !== 32 || scalar.toString("base64url") !== jwk.d) return null;
    const priv = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX[curve], scalar]), format: "der", type: "pkcs8" });
    if (priv.asymmetricKeyType !== curve.toLowerCase()) return null;
    const derived = createPublicKey(priv).export({ format: "jwk" }) as { readonly x?: unknown };
    return typeof derived.x === "string" ? derived.x : null;
  } catch {
    return null;
  }
}

/**
 * True when the identity is cryptographically whole: each private key is a valid key on its
 * curve and derives exactly the stored public key, and the stored signature binds the X25519
 * key to this device id and generation under the Ed25519 key.
 */
export function hostIdentityKeypairsAreValid(identity: {
  readonly deviceId: unknown;
  readonly deviceGeneration: unknown;
  readonly identityPubEd25519: unknown;
  readonly identityPrivEd25519Jwk: unknown;
  readonly secretBoxPubX25519: unknown;
  readonly secretBoxPrivX25519Jwk: unknown;
  readonly secretBoxPubSig: unknown;
}): boolean {
  if (
    typeof identity.deviceId !== "string" ||
    typeof identity.deviceGeneration !== "number" ||
    typeof identity.identityPubEd25519 !== "string" ||
    typeof identity.secretBoxPubX25519 !== "string" ||
    typeof identity.secretBoxPubSig !== "string"
  ) {
    return false;
  }
  const edPub = derivePublicFromPrivateJwk(identity.identityPrivEd25519Jwk, "Ed25519");
  const xPub = derivePublicFromPrivateJwk(identity.secretBoxPrivX25519Jwk, "X25519");
  if (edPub === null || xPub === null) return false;
  if (edPub !== identity.identityPubEd25519 || xPub !== identity.secretBoxPubX25519) return false;
  if ((identity.identityPrivEd25519Jwk as { x?: unknown }).x !== identity.identityPubEd25519) return false;
  if ((identity.secretBoxPrivX25519Jwk as { x?: unknown }).x !== identity.secretBoxPubX25519) return false;
  return verifyX25519Attestation({
    identityPubEd25519: identity.identityPubEd25519,
    deviceId: identity.deviceId,
    deviceGeneration: identity.deviceGeneration,
    secretBoxPubX25519: identity.secretBoxPubX25519,
    secretBoxPubSig: identity.secretBoxPubSig,
  });
}

function parseJournal(raw: unknown): AutoEnrollJournal | null {
  if (!isPlainRecord(raw)) return null;
  if (Object.keys(raw).sort().join(",") !== "api_url,created_at,identity,label,operation_id,owner_user_id,version") {
    return null;
  }
  const identity = raw.identity;
  if (
    raw.version !== 1 ||
    typeof raw.operation_id !== "string" || !UUID_RE.test(raw.operation_id) ||
    typeof raw.owner_user_id !== "string" || !UUID_RE.test(raw.owner_user_id) ||
    typeof raw.api_url !== "string" || raw.api_url.length === 0 || raw.api_url.length > 2048 ||
    typeof raw.label !== "string" || raw.label.length === 0 || raw.label.length > 80 ||
    typeof raw.created_at !== "string" || raw.created_at.length > 64 ||
    !isPlainRecord(identity) ||
    typeof identity.deviceId !== "string" || !UUID_RE.test(identity.deviceId) ||
    identity.deviceGeneration !== 1 ||
    typeof identity.identityPubEd25519 !== "string" ||
    typeof identity.secretBoxPubX25519 !== "string" ||
    typeof identity.secretBoxPubSig !== "string" ||
    !isPlainRecord(identity.identityPrivEd25519Jwk) ||
    !isPlainRecord(identity.secretBoxPrivX25519Jwk)
  ) {
    return null;
  }
  if (canonicalCloudOrigin(raw.api_url) === null) return null;
  // Fail closed on a corrupt or mismatched keypair before the journal can reach any cloud call
  // or any file. The attestation is checked against the lower case id the journal is used under.
  if (!hostIdentityKeypairsAreValid({
    deviceId: identity.deviceId.toLowerCase(),
    deviceGeneration: identity.deviceGeneration,
    identityPubEd25519: identity.identityPubEd25519,
    identityPrivEd25519Jwk: identity.identityPrivEd25519Jwk,
    secretBoxPubX25519: identity.secretBoxPubX25519,
    secretBoxPrivX25519Jwk: identity.secretBoxPrivX25519Jwk,
    secretBoxPubSig: identity.secretBoxPubSig,
  })) {
    return null;
  }
  let derived: ReturnType<typeof deriveHostIdentityFingerprints>;
  try {
    derived = deriveHostIdentityFingerprints(identity.identityPubEd25519);
  } catch {
    return null;
  }
  return {
    version: 1,
    operation_id: raw.operation_id.toLowerCase(),
    owner_user_id: raw.owner_user_id.toLowerCase(),
    api_url: raw.api_url,
    label: raw.label,
    created_at: raw.created_at,
    identity: {
      deviceId: identity.deviceId.toLowerCase(),
      deviceGeneration: 1,
      identityPubEd25519: identity.identityPubEd25519,
      identityPrivEd25519Jwk: identity.identityPrivEd25519Jwk as JsonWebKey,
      secretBoxPubX25519: identity.secretBoxPubX25519,
      secretBoxPrivX25519Jwk: identity.secretBoxPrivX25519Jwk as JsonWebKey,
      secretBoxPubSig: identity.secretBoxPubSig,
      identityFingerprintSha256: derived.fingerprintSha256,
      identitySasFingerprint: derived.sasFingerprint,
    },
  };
}

type JournalRead =
  | { readonly kind: "none" }
  | { readonly kind: "journal"; readonly journal: AutoEnrollJournal }
  | { readonly kind: "unreadable" };

function pathExistsStrict(filePath: string): boolean {
  try {
    lstatSync(filePath);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== "ENOENT";
  }
}

function readJournal(stateDir: string): JournalRead {
  const filePath = join(stateDir, AUTO_ENROLL_JOURNAL_FILE);
  if (!pathExistsStrict(filePath)) return { kind: "none" };
  try {
    const entry = readPrivateBrokerJsonEntrySync<unknown>(filePath, 32_768);
    if (!entry.exists) return { kind: "none" };
    const journal = parseJournal(entry.value);
    return journal ? { kind: "journal", journal } : { kind: "unreadable" };
  } catch {
    return { kind: "unreadable" };
  }
}

function removeJournal(stateDir: string): void {
  try {
    unlinkSync(join(stateDir, AUTO_ENROLL_JOURNAL_FILE));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
}

/** Drop a journal an explicit local setup has superseded. Call only under the installation lock. */
export function discardAutoEnrollJournal(stateDir: string): void {
  removeJournal(stateDir);
}

/* ------------------------------------------------------------------ */
/* Classification                                                      */
/* ------------------------------------------------------------------ */

export type LocalInstallAmbiguity =
  | "state_dir_unreadable"
  | "unexpected_entries"
  | "journal_unreadable"
  | "journal_conflict"
  | "identity_unreadable"
  | "enrollment_unreadable"
  | "policy_unreadable"
  | "partial_state"
  | "hosting_choice_unreadable";

export type LocalInstallState =
  /** No host state at all, and nothing unexplained in the state directory. */
  | { readonly kind: "fresh" }
  /** Only this module's journal (and files it published from that journal) exist. */
  | {
      readonly kind: "pending";
      readonly journal: AutoEnrollJournal;
      readonly ownerUserId: string;
    }
  /** A complete, self-consistent enrollment. */
  | {
      readonly kind: "returning";
      readonly ownerUserId: string;
      readonly identity: HostDeviceIdentity;
      readonly enrollment: HostEnrollmentMetadata;
      readonly policy: HostPolicy;
      /** A leftover journal for this same enrollment, to be removed under the lock. */
      readonly staleJournal: boolean;
      /** That leftover journal, so its cloud origin can be checked before anything is started. */
      readonly journal: AutoEnrollJournal | null;
    }
  | { readonly kind: "ambiguous"; readonly reason: LocalInstallAmbiguity };

export interface LocalInstallSnapshot {
  readonly state: LocalInstallState;
  readonly choice: HostingChoiceRead;
  readonly block: HostingBlock;
}

/**
 * Names this module and the durable choice file may leave in an otherwise empty state directory.
 * Anything else means the directory was used for something this code did not do, so the install
 * is not clean.
 */
const BENIGN_ENTRIES: ReadonlySet<string> = new Set([
  AUTO_ENROLL_JOURNAL_FILE,
  AUTO_ENROLL_LOCK_DB,
  `${AUTO_ENROLL_LOCK_DB}-journal`,
  `${AUTO_ENROLL_LOCK_DB}-wal`,
  `${AUTO_ENROLL_LOCK_DB}-shm`,
  HOSTING_CHOICE_FILE,
  ".DS_Store",
]);

function defaultPolicyFingerprint(): string {
  return JSON.stringify(validateHostPolicy(createDefaultHostPolicy()));
}

function parseEnrollment(raw: HostEnrollmentMetadata | null): HostEnrollmentMetadata | null {
  if (!isPlainRecord(raw)) return null;
  if (
    raw.version !== 1 ||
    typeof raw.device_id !== "string" || !UUID_RE.test(raw.device_id) ||
    typeof raw.owner_user_id !== "string" || !UUID_RE.test(raw.owner_user_id) ||
    typeof raw.device_generation !== "number" || !Number.isSafeInteger(raw.device_generation) ||
    raw.device_generation < 1 ||
    typeof raw.label !== "string" ||
    typeof raw.cloud_url !== "string"
  ) {
    return null;
  }
  return raw as unknown as HostEnrollmentMetadata;
}

function classifyHostState(stateDir: string): LocalInstallState {
  const root = resolve(stateDir);
  let entries: string[];
  try {
    const st = lstatSync(root);
    if (st.isSymbolicLink() || !st.isDirectory()) return { kind: "ambiguous", reason: "state_dir_unreadable" };
    entries = readdirSync(root);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return { kind: "fresh" };
    return { kind: "ambiguous", reason: "state_dir_unreadable" };
  }
  const paths = resolveHostStatePaths(root);
  const hostFiles = new Set(["device_identity.json", "host_enrollment.json", "policy.json"]);
  const hasIdentity = entries.includes("device_identity.json");
  const hasEnrollment = entries.includes("host_enrollment.json");
  const hasPolicy = entries.includes("policy.json");
  // Interrupted atomic writes leave `.tmp.<pid>.<uuid>` files; they hold no state of their own.
  const others = entries.filter((name) => !BENIGN_ENTRIES.has(name) && !hostFiles.has(name) && !name.startsWith(".tmp."));
  const journalRead = readJournal(root);
  if (journalRead.kind === "unreadable") return { kind: "ambiguous", reason: "journal_unreadable" };
  const journal = journalRead.kind === "journal" ? journalRead.journal : null;

  if (hasIdentity && hasEnrollment && hasPolicy) {
    let identity: HostDeviceIdentity | null;
    try {
      identity = readHostIdentityFile(paths);
    } catch {
      identity = null;
    }
    if (!identity || typeof identity.deviceId !== "string" || !UUID_RE.test(identity.deviceId) ||
        !Number.isSafeInteger(identity.deviceGeneration) || identity.deviceGeneration < 1 ||
        !hostIdentityKeypairsAreValid(identity)) {
      return { kind: "ambiguous", reason: "identity_unreadable" };
    }
    let enrollment: HostEnrollmentMetadata | null;
    try {
      enrollment = parseEnrollment(readHostEnrollmentFile(paths));
    } catch {
      enrollment = null;
    }
    if (!enrollment) return { kind: "ambiguous", reason: "enrollment_unreadable" };
    let policy: HostPolicy;
    try {
      const entry = readPrivateBrokerJsonEntrySync<unknown>(paths.policyPath);
      if (!entry.exists) return { kind: "ambiguous", reason: "policy_unreadable" };
      policy = validateHostPolicy(entry.value);
    } catch {
      return { kind: "ambiguous", reason: "policy_unreadable" };
    }
    if (
      enrollment.device_id.toLowerCase() !== identity.deviceId.toLowerCase() ||
      enrollment.device_generation !== identity.deviceGeneration
    ) {
      return { kind: "ambiguous", reason: "partial_state" };
    }
    if (journal && (
      !hostIdentityKeyTupleEquals(journal.identity, identity) ||
      journal.owner_user_id !== enrollment.owner_user_id.toLowerCase()
    )) {
      return { kind: "ambiguous", reason: "journal_conflict" };
    }
    return {
      kind: "returning",
      ownerUserId: enrollment.owner_user_id.toLowerCase(),
      identity,
      enrollment,
      policy,
      staleJournal: journal !== null,
      journal,
    };
  }

  if (others.length > 0) return { kind: "ambiguous", reason: "unexpected_entries" };
  if (!hasIdentity && !hasEnrollment && !hasPolicy) {
    return journal ? { kind: "pending", journal, ownerUserId: journal.owner_user_id } : { kind: "fresh" };
  }
  // Some host files exist without a complete enrollment. That is this module's own interrupted
  // publication only when a journal explains every file present; otherwise it is legacy or
  // damaged state and is never repaired here.
  if (!journal || hasEnrollment) return { kind: "ambiguous", reason: "partial_state" };
  if (hasPolicy) {
    try {
      const entry = readPrivateBrokerJsonEntrySync<unknown>(paths.policyPath);
      if (!entry.exists || JSON.stringify(validateHostPolicy(entry.value)) !== defaultPolicyFingerprint()) {
        return { kind: "ambiguous", reason: "partial_state" };
      }
    } catch {
      return { kind: "ambiguous", reason: "policy_unreadable" };
    }
  }
  if (hasIdentity) {
    if (!hasPolicy) return { kind: "ambiguous", reason: "partial_state" };
    let identity: HostDeviceIdentity | null;
    try {
      identity = readHostIdentityFile(paths);
    } catch {
      identity = null;
    }
    if (!identity) return { kind: "ambiguous", reason: "identity_unreadable" };
    if (!hostIdentityKeyTupleEquals(identity, journal.identity)) {
      return { kind: "ambiguous", reason: "journal_conflict" };
    }
  }
  return { kind: "pending", journal, ownerUserId: journal.owner_user_id };
}

/** Read-only classification of this Mac's host installation. Never creates or repairs anything. */
export function classifyLocalInstall(stateDir: string): LocalInstallSnapshot {
  const root = resolve(stateDir);
  // A removal the server confirmed counts from the moment it is fenced, written or not.
  const choice: HostingChoiceRead = pathExistsStrict(root) ? readEffectiveHostingChoice(root) : { kind: "none" };
  const state = classifyHostState(root);
  const localDeviceId = state.kind === "returning" ? state.identity.deviceId : null;
  return { state, choice, block: resolveHostingBlock(choice, localDeviceId) };
}

/* ------------------------------------------------------------------ */
/* Unattended enrollment                                               */
/* ------------------------------------------------------------------ */

export type AutoEnrollSkipReason =
  | "not_embedded"
  | "stale_context"
  | "stopped_by_owner"
  | "revoked"
  | "foreign_owner"
  | "ambiguous_state"
  | "no_authority"
  | "enrollment_unconfirmed"
  | "sign_in_required"
  | "cloud_refused"
  | "cloud_unavailable"
  | "busy"
  | "start_failed"
  | "identity_mismatch"
  | "cloud_origin_mismatch"
  | "revocation_unconfirmed";

export type AutoEnrollOutcome =
  | {
      readonly kind: "resumed" | "enrolled" | "reconciled";
      readonly deviceId: string;
      readonly deviceGeneration: number;
      /** False when the account context changed after publication, so the host was not started. */
      readonly started: boolean;
    }
  | { readonly kind: "skipped"; readonly reason: AutoEnrollSkipReason };

export interface AutoEnrollTransport {
  command(input: {
    readonly commandId: string;
    readonly workspaceId: string;
    readonly scope?: "workspace" | "account";
    readonly command: Readonly<Record<string, unknown>>;
  }): Promise<Record<string, unknown>>;
  read(input: { readonly resource: string }): Promise<Record<string, unknown>>;
}

export interface AutoEnrollHostPort {
  /** `isCurrent` fences the queued start to the context that asked for it. */
  start(options?: { readonly isCurrent?: () => boolean }): Promise<DesktopLocalHostStatus>;
  stop(): Promise<unknown>;
  /** Stop the run a `start` answer named, and only while it is still the run that is up. */
  stopRun?(runGeneration: number): Promise<unknown>;
  getVerifiedOwnerSocketPath(): string | null;
}

export interface RunAutoEnrollOptions {
  readonly stateDir: string;
  /** Freshly resolved host mode. Only `embedded` qualifies. */
  readonly mode: DesktopLocalHostMode;
  readonly appVersion: string;
  readonly apiUrl: string;
  readonly defaultRelayUrl?: string | null;
  /** The account the initiating context belongs to. */
  readonly userId: string;
  /** True while the pinned `(loginId, userId, workspaceId, viewGeneration)` is still current. */
  readonly isCurrent: () => boolean;
  /**
   * True while main holds an unexpired record of a completed interactive primary sign-in for
   * this exact login. Only that permits a new enrollment or a cloud enroll call.
   */
  readonly hasAuthority: () => boolean;
  readonly transport: AutoEnrollTransport;
  readonly host: AutoEnrollHostPort;
  readonly getBrokerStatus: (socketPath: string) => Promise<BrokerOwnerStatusResult>;
  readonly resolveLabel: () => string;
  readonly nowMs?: () => number;
  readonly lockTimeoutMs?: number;
}

class StaleContextError extends Error {}

function errorCode(err: unknown): string {
  const rec = (err ?? {}) as { readonly code?: unknown; readonly serverCode?: unknown };
  if (typeof rec.serverCode === "string") return rec.serverCode;
  return typeof rec.code === "string" ? rec.code : "";
}

function errorStatus(err: unknown): number | null {
  const status = (err as { readonly status?: unknown } | null)?.status;
  return typeof status === "number" ? status : null;
}

type PublicHostIdentity = Omit<ConfirmedHostIdentity, "ownerUserId" | "cloudOrigin">;

interface CloudDevice {
  readonly deviceGeneration: number;
  readonly label: string;
}

/**
 * The cloud's view of the candidate. Accepted only when the row says outright that it is an
 * active host (a row that leaves `device_kind` or `revoked_at` out is not one), and only on an
 * exact match of the whole tuple: owner, device id, generation, Ed25519 signing key, and the
 * X25519 encryption key with the signature that binds it.
 */
function matchCloudDevice(
  raw: unknown,
  journal: { readonly identity: PublicHostIdentity; readonly label: string },
  userId: string,
): CloudDevice | null {
  if (!isPlainRecord(raw)) return null;
  if (raw.device_kind !== "host") return null;
  if (!Object.hasOwn(raw, "revoked_at") || raw.revoked_at !== null) return null;
  if (Object.hasOwn(raw, "revoked") && raw.revoked !== false) return null;
  if (
    typeof raw.device_id !== "string" || raw.device_id.toLowerCase() !== journal.identity.deviceId ||
    typeof raw.owner_user_id !== "string" || raw.owner_user_id.toLowerCase() !== userId ||
    raw.device_generation !== journal.identity.deviceGeneration ||
    raw.identity_pubkey_ed25519 !== journal.identity.identityPubEd25519 ||
    raw.secret_box_pubkey_x25519 !== journal.identity.secretBoxPubX25519 ||
    raw.secret_box_pubkey_sig !== journal.identity.secretBoxPubSig
  ) {
    return null;
  }
  const label = typeof raw.label === "string" && raw.label.trim() ? raw.label.trim().slice(0, 80) : journal.label;
  return { deviceGeneration: raw.device_generation, label };
}

/**
 * `active`: the cloud lists exactly this identity as a host of this account, not removed.
 * `revoked`: the cloud lists this device as removed.
 * `unconfirmed`: the cloud answered and does not vouch for this identity.
 * `unavailable`: the cloud did not answer.
 */
export type HostActiveConfirmation = "active" | "revoked" | "unconfirmed" | "unavailable";

/** Classify the answer without changing clearance or recording a removal for a possibly stale run. */
export function hostDirectoryConfirmation(
  rows: readonly unknown[],
  identity: PublicHostIdentity,
  userId: string,
): Exclude<HostActiveConfirmation, "unavailable"> {
  const deviceId = identity.deviceId.toLowerCase();
  const own = rows.filter((row): row is Record<string, unknown> =>
    isPlainRecord(row) && typeof row.device_id === "string" && row.device_id.toLowerCase() === deviceId);
  const removed = own.some((row) =>
    typeof row.owner_user_id === "string" && row.owner_user_id.toLowerCase() === userId &&
    ((Object.hasOwn(row, "revoked_at") && row.revoked_at !== null) || row.revoked === true));
  if (removed) return "revoked";
  return own.some((row) => matchCloudDevice(row, { identity: { ...identity, deviceId }, label: "" }, userId) !== null)
    ? "active" : "unconfirmed";
}

export interface ConfirmHostActiveOptions {
  readonly stateDir: string;
  /** The cloud being asked. The clearance is bound to its origin. */
  readonly apiUrl: string;
  readonly userId: string;
  readonly read: AutoEnrollTransport["read"];
  readonly isCurrent: () => boolean;
  readonly nowMs?: () => number;
}

/**
 * Ask the cloud, now, whether the host identity on this Mac is an active host of `userId`. The
 * only source of a cold start clearance for an identity found on disk: no saved file stands in
 * for this answer. A removed device is recorded as removed before this returns.
 */
export async function confirmHostActiveWithCloud(options: ConfirmHostActiveOptions): Promise<HostActiveConfirmation> {
  const userId = options.userId.toLowerCase();
  const paths = resolveHostStatePaths(canonicalHostStateDirKey(options.stateDir));
  const readLocal = () => {
    const identity = readHostIdentityFile(paths);
    const enrollment = readHostEnrollmentFile(paths);
    if (!identity || !enrollment) return null;
    if (enrollment.owner_user_id.toLowerCase() !== userId) return null;
    if (enrollment.device_id.toLowerCase() !== identity.deviceId.toLowerCase()) return null;
    return identity;
  };
  let before: HostDeviceIdentity | null;
  try {
    before = readLocal();
  } catch {
    return "unconfirmed";
  }
  if (!before || !options.isCurrent()) return "unconfirmed";
  let rows: readonly unknown[];
  try {
    const directory = await options.read({ resource: "my_host_devices" });
    if (!Array.isArray(directory.devices)) return "unconfirmed";
    rows = directory.devices;
  } catch {
    return "unavailable";
  }
  if (!options.isCurrent()) return "unconfirmed";
  const deviceId = before.deviceId.toLowerCase();
  const answer = hostDirectoryConfirmation(rows, before, userId);
  if (answer === "revoked") {
    recordHostRevocation(paths.stateDir, { ownerUserId: userId, deviceId, nowMs: (options.nowMs ?? Date.now)() });
  }
  if (answer !== "active") return answer;
  // The answer is for the identity read before the call. One that changed since is not covered.
  let after: HostDeviceIdentity | null;
  try {
    after = readLocal();
  } catch {
    return "unconfirmed";
  }
  if (!after || !hostIdentityKeyTupleEquals(after, before)) return "unconfirmed";
  // Kept as confirmed: the tuple the cloud's row was matched against, for this owner and cloud.
  grantColdStartClearance(paths.stateDir, {
    apiUrl: options.apiUrl,
    ownerUserId: userId,
    deviceId,
    deviceGeneration: before.deviceGeneration,
    identityPubEd25519: before.identityPubEd25519,
    secretBoxPubX25519: before.secretBoxPubX25519,
    secretBoxPubSig: before.secretBoxPubSig,
  });
  if (hasColdStartClearance(paths.stateDir, options.apiUrl)) return "active";
  return hostingBlockFor(paths.stateDir, deviceId).blocked ? "revoked" : "unconfirmed";
}

function blockReason(block: HostingBlock): AutoEnrollSkipReason | null {
  if (!block.blocked) return null;
  if (block.code === "stopped_by_owner") return "stopped_by_owner";
  if (block.code === "host_revoked") return "revoked";
  return "ambiguous_state";
}

/**
 * Before the installation lock is taken: when this looks like the signed in account's own host
 * and nothing in this process vouches for it yet, ask the cloud. The lock is never held across
 * this call, so the CLI, Stop and Resume do not wait on a slow network. Everything is decided
 * again under the lock; this only produces the clearance, or the reason there is none.
 */
async function confirmReturningHostBeforeLock(options: RunAutoEnrollOptions): Promise<HostActiveConfirmation | null> {
  try {
    const userId = options.userId.toLowerCase();
    const cloudOrigin = canonicalCloudOrigin(options.apiUrl);
    if (cloudOrigin === null || !options.isCurrent()) return null;
    const stateDir = canonicalHostStateDirKey(options.stateDir);
    const glance = classifyLocalInstall(stateDir);
    if (glance.block.blocked || glance.state.kind !== "returning" || glance.state.ownerUserId !== userId) return null;
    if (glance.state.journal && canonicalCloudOrigin(glance.state.journal.api_url) !== cloudOrigin) return null;
    if (hasColdStartClearance(stateDir, options.apiUrl)) return null;
    return await confirmHostActiveWithCloud({
      stateDir,
      apiUrl: options.apiUrl,
      userId,
      read: (input) => options.transport.read(input),
      isCurrent: options.isCurrent,
      ...(options.nowMs ? { nowMs: options.nowMs } : {}),
    });
  } catch {
    return null;
  }
}

async function runUnderLock(
  options: RunAutoEnrollOptions,
  confirmation: HostActiveConfirmation | null,
): Promise<AutoEnrollOutcome> {
  const userId = options.userId.toLowerCase();
  const nowMs = options.nowMs ?? (() => Date.now());
  const assertCurrent = () => {
    if (!options.isCurrent()) throw new StaleContextError();
  };
  const skip = (reason: AutoEnrollSkipReason): AutoEnrollOutcome => ({ kind: "skipped", reason });

  if (options.mode !== "embedded") return skip("not_embedded");
  assertCurrent();
  const cloudOrigin = canonicalCloudOrigin(options.apiUrl);
  if (cloudOrigin === null) return skip("cloud_origin_mismatch");
  /** A journal belongs to this run only when it was written for exactly this cloud origin. */
  const journalIsForThisCloud = (candidate: AutoEnrollJournal) =>
    canonicalCloudOrigin(candidate.api_url) === cloudOrigin;

  const paths = resolveHostStatePaths(canonicalHostStateDirKey(options.stateDir));
  const first = classifyLocalInstall(paths.stateDir);
  const blocked = blockReason(first.block);
  if (blocked) return skip(blocked);
  if (first.state.kind === "ambiguous") return skip("ambiguous_state");

  /**
   * Start the host for this operation's context and check the broker that came up is the host
   * this operation means. `fenced` means the context went away: nothing counts as started, and a
   * run this call spawned is stopped by its own run generation, so a newer run is never touched.
   */
  const startAndVerify = async (
    expected: { readonly deviceId: string; readonly deviceGeneration: number; readonly identityPubEd25519: string },
    ceiling: HostPolicy["max_runtime_mode"] | null,
  ): Promise<"started" | "failed" | "fenced"> => {
    const status = await options.host.start({ isCurrent: options.isCurrent });
    const ownRun = typeof status.startedRunGeneration === "number" ? status.startedRunGeneration : null;
    const stopOwnRun = async () => {
      if (ownRun !== null && options.host.stopRun) await options.host.stopRun(ownRun);
    };
    if (status.startFenced === true) return "fenced";
    if (!options.isCurrent()) {
      await stopOwnRun();
      return "fenced";
    }
    if (status.state !== "running") return "failed";
    const socket = options.host.getVerifiedOwnerSocketPath();
    if (!socket) return "failed";
    let broker: BrokerOwnerStatusResult;
    try {
      broker = await options.getBrokerStatus(socket);
    } catch {
      // The run could not be verified. One this call spawned is not left up unverified.
      await stopOwnRun();
      return options.isCurrent() ? "failed" : "fenced";
    }
    if (!options.isCurrent()) {
      await stopOwnRun();
      return "fenced";
    }
    const matches =
      typeof broker.device_id === "string" && broker.device_id.toLowerCase() === expected.deviceId.toLowerCase() &&
      broker.device_generation === expected.deviceGeneration &&
      (broker.owner_user_id ?? "").toLowerCase() === userId &&
      broker.identity_pubkey_ed25519 === expected.identityPubEd25519 &&
      (ceiling === null || broker.policy?.max_runtime_mode === ceiling);
    if (!matches) {
      // The running broker is not the host this operation enrolled. Never leave it serving.
      if (ownRun !== null && options.host.stopRun) await options.host.stopRun(ownRun);
      else await options.host.stop();
      return "failed";
    }
    return "started";
  };

  if (first.state.kind === "returning") {
    if (first.state.ownerUserId !== userId) return skip("foreign_owner");
    if (first.state.journal) {
      // A leftover journal for another cloud origin is not this run's to remove or start from.
      if (!journalIsForThisCloud(first.state.journal)) return skip("cloud_origin_mismatch");
      removeJournal(paths.stateDir);
    }
    // Saved policy, identity and pins are used as they are. The cloud was only asked, before the
    // lock and once per process, whether this identity is still an active host: the disk cannot
    // rule out a removal an earlier process heard and could not record.
    if (!hasColdStartClearance(paths.stateDir, options.apiUrl)) {
      if (confirmation === "unavailable") return skip("cloud_unavailable");
      if (confirmation === "revoked") return skip("revoked");
      return skip("revocation_unconfirmed");
    }
    const started = await startAndVerify(first.state.identity, null);
    if (started === "fenced") return skip("stale_context");
    if (started !== "started") return skip("start_failed");
    return {
      kind: "resumed",
      deviceId: first.state.identity.deviceId.toLowerCase(),
      deviceGeneration: first.state.identity.deviceGeneration,
      started: true,
    };
  }

  let journal: AutoEnrollJournal;
  if (first.state.kind === "pending") {
    if (first.state.ownerUserId !== userId) return skip("foreign_owner");
    journal = first.state.journal;
    // Before any read, enroll call, publication or start from a journal found on disk.
    if (!journalIsForThisCloud(journal)) return skip("cloud_origin_mismatch");
  } else {
    // A clean install. Only a completed interactive sign-in for this login may create anything.
    if (!options.hasAuthority()) return skip("no_authority");
    const candidate: AutoEnrollJournal = {
      version: 1,
      operation_id: randomUUID(),
      owner_user_id: userId,
      api_url: options.apiUrl,
      label: options.resolveLabel().slice(0, 80) || "This Mac",
      created_at: new Date(nowMs()).toISOString(),
      identity: generateHostDeviceIdentity({ deviceGeneration: 1 }),
    };
    ensureHostStateDir(paths.stateDir);
    if (!writePrivateBrokerJsonExclusiveSync(join(paths.stateDir, AUTO_ENROLL_JOURNAL_FILE), candidate)) {
      return skip("ambiguous_state");
    }
    const written = readJournal(paths.stateDir);
    if (written.kind !== "journal" || written.journal.operation_id !== candidate.operation_id) {
      return skip("ambiguous_state");
    }
    journal = written.journal;
    if (!journalIsForThisCloud(journal)) return skip("cloud_origin_mismatch");
  }

  // 1. Did the cloud already commit this exact candidate? A read only; nothing is created by it.
  let cloud: CloudDevice | null = null;
  let kind: "enrolled" | "reconciled" = "reconciled";
  if (first.state.kind === "pending") {
    try {
      const directory = await options.transport.read({ resource: "my_host_devices" });
      const rows = Array.isArray(directory.devices) ? directory.devices : [];
      for (const row of rows) {
        cloud = matchCloudDevice(row, journal, userId);
        if (cloud) break;
      }
    } catch {
      return skip("cloud_unavailable");
    }
    assertCurrent();
  }

  // 2. Otherwise enroll the journaled candidate. The server enforces the fresh primary sign-in.
  if (!cloud) {
    if (!options.hasAuthority()) return skip("enrollment_unconfirmed");
    let response: Record<string, unknown>;
    try {
      response = await options.transport.command({
        commandId: journal.operation_id,
        workspaceId: "account",
        scope: "account",
        command: {
          kind: "enroll_host_device",
          device_id: journal.identity.deviceId,
          label: journal.label,
          device_generation: journal.identity.deviceGeneration,
          identity_pubkey_ed25519: journal.identity.identityPubEd25519,
          secret_box_pubkey_x25519: journal.identity.secretBoxPubX25519,
          secret_box_pubkey_sig: journal.identity.secretBoxPubSig,
          engine_version: options.appVersion,
          auto_enroll: true,
        },
      });
    } catch (err) {
      const code = errorCode(err);
      if (code === "fresh_auth_required") return skip("sign_in_required");
      if (code === "device_revoked") return skip("revoked");
      const status = errorStatus(err);
      return skip(status !== null && status >= 400 && status < 500 ? "cloud_refused" : "cloud_unavailable");
    }
    cloud = matchCloudDevice(response.device, journal, userId);
    if (!cloud) return skip("identity_mismatch");
    kind = "enrolled";
  }

  // 3. Commit boundary. The cloud holds the enrollment. Before any host file is published, the
  //    initiating account context and the live install state must both still be what this
  //    operation started from. A stale context publishes nothing: the journal stays and resolves
  //    to the same owner and identity later.
  assertCurrent();
  const live = classifyLocalInstall(paths.stateDir);
  const liveBlocked = blockReason(live.block);
  if (liveBlocked) return skip(liveBlocked);
  if (
    live.state.kind !== "pending" ||
    live.state.journal.operation_id !== journal.operation_id ||
    live.state.ownerUserId !== userId ||
    !hostIdentityKeyTupleEquals(live.state.journal.identity, journal.identity)
  ) {
    return skip("ambiguous_state");
  }
  if (!journalIsForThisCloud(live.state.journal)) return skip("cloud_origin_mismatch");

  const initialPolicy = validateHostPolicy(createDefaultHostPolicy());
  if (!writePrivateBrokerJsonExclusiveSync(paths.policyPath, initialPolicy)) {
    // Only this operation's own earlier, identical publication may already be there.
    const existing = readPrivateBrokerJsonEntrySync<unknown>(paths.policyPath);
    if (!existing.exists || JSON.stringify(validateHostPolicy(existing.value)) !== JSON.stringify(initialPolicy)) {
      return skip("ambiguous_state");
    }
  }
  // Every first publication is an atomic no-replace create, made under the installation lock
  // every other writer takes. A file that is already there is read back and must be this
  // operation's own, whole key tuple included. It is never replaced.
  let publishedIdentity = readHostIdentityFile(paths);
  if (!publishedIdentity) {
    createHostIdentityFileExclusive(paths, journal.identity);
    publishedIdentity = readHostIdentityFile(paths);
  }
  if (!publishedIdentity || !hostIdentityKeyTupleEquals(publishedIdentity, journal.identity)) {
    return skip("ambiguous_state");
  }
  const nowIso = new Date(nowMs()).toISOString();
  const enrollmentCreated = createHostEnrollmentFileExclusive(paths, {
    version: 1,
    device_id: journal.identity.deviceId,
    device_generation: cloud.deviceGeneration,
    owner_user_id: userId,
    label: cloud.label,
    label_source: "auto",
    cloud_url: options.apiUrl,
    relay_url: options.defaultRelayUrl ?? deriveDefaultRelayUrl(options.apiUrl),
    engine_version: options.appVersion,
    enrolled_at: nowIso,
    updated_at: nowIso,
  });
  // An enrollment that appeared since the check above is another writer's. The owner it names
  // stands; this operation publishes nothing over it.
  if (!enrollmentCreated) return skip("ambiguous_state");
  removeJournal(paths.stateDir);

  // 4. Before start. The published state belongs to the initiating owner whatever happens next.
  //    If the account changed in the meantime the host is simply not started by this operation.
  const result = {
    kind,
    deviceId: journal.identity.deviceId,
    deviceGeneration: cloud.deviceGeneration,
  } as const;
  if (!options.isCurrent()) return { ...result, started: false };
  if (hostingBlockFor(paths.stateDir, journal.identity.deviceId).blocked) return { ...result, started: false };
  // The cloud answered for exactly this identity in this run: `cloud` is its active device row.
  grantColdStartClearance(paths.stateDir, {
    apiUrl: options.apiUrl,
    ownerUserId: userId,
    deviceId: journal.identity.deviceId,
    deviceGeneration: cloud.deviceGeneration,
    identityPubEd25519: journal.identity.identityPubEd25519,
    secretBoxPubX25519: journal.identity.secretBoxPubX25519,
    secretBoxPubSig: journal.identity.secretBoxPubSig,
  });
  const started = await startAndVerify(journal.identity, initialPolicy.max_runtime_mode);
  return { ...result, started: started === "started" };
}

/**
 * Enroll and start, resume, or finish a journaled enrollment, as the install state allows. Never
 * throws for an expected refusal: the outcome names what happened.
 */
export async function runAutoEnroll(options: RunAutoEnrollOptions): Promise<AutoEnrollOutcome> {
  if (options.mode !== "embedded") return { kind: "skipped", reason: "not_embedded" };
  try {
    const confirmation = await confirmReturningHostBeforeLock(options);
    return await withHostEnrollmentLock(options.stateDir, () => runUnderLock(options, confirmation), {
      ...(options.lockTimeoutMs !== undefined ? { timeoutMs: options.lockTimeoutMs } : {}),
    });
  } catch (err) {
    if (err instanceof StaleContextError) return { kind: "skipped", reason: "stale_context" };
    if (err instanceof InstallationBusyError) return { kind: "skipped", reason: "busy" };
    return { kind: "skipped", reason: "ambiguous_state" };
  }
}

/* ------------------------------------------------------------------ */
/* New device notification                                             */
/* ------------------------------------------------------------------ */

const MAX_NOTIFIED_KEY_IDS = 256;

interface NotifiedDevicesRecord {
  readonly version: 1;
  readonly device_id: string;
  readonly key_ids: readonly string[];
}

function readNotified(stateDir: string, deviceId: string): Set<string> | null {
  try {
    const entry = readPrivateBrokerJsonEntrySync<NotifiedDevicesRecord>(join(stateDir, NOTIFIED_ACCOUNT_DEVICES_FILE), 65_536);
    if (!entry.exists) return new Set();
    const value = entry.value as unknown;
    if (!isPlainRecord(value) || value.version !== 1 || !Array.isArray(value.key_ids)) return null;
    // A record for an earlier identity of this Mac says nothing about the current one.
    if (value.device_id !== deviceId) return new Set();
    return new Set(value.key_ids.filter((id): id is string => typeof id === "string" && UUID_RE.test(id)));
  } catch {
    return null;
  }
}

/**
 * Report account trusted client keys the embedded host has taken in and the owner was not told
 * about yet. `admittedKeyIds` are the keys whose public bytes the broker verified against a signed
 * ticket pin. Each key id is reported once per host identity, across restarts.
 *
 * Returns how many keys are new. The caller shows one notification that names no key, account,
 * path or error. A record that cannot be read reports nothing rather than everything.
 */
export function takeNewlyAdmittedAccountDevices(
  stateDir: string,
  deviceId: string,
  admittedKeyIds: readonly string[],
): number {
  const normalizedDevice = deviceId.toLowerCase();
  const notified = readNotified(stateDir, normalizedDevice);
  if (notified === null) return 0;
  const fresh = [...new Set(admittedKeyIds.map((id) => id.toLowerCase()))]
    .filter((id) => UUID_RE.test(id) && !notified.has(id));
  if (fresh.length === 0) return 0;
  const next = [...notified, ...fresh].slice(-MAX_NOTIFIED_KEY_IDS);
  writePrivateBrokerJsonSync(join(stateDir, NOTIFIED_ACCOUNT_DEVICES_FILE), {
    version: 1,
    device_id: normalizedDevice,
    key_ids: next,
  } satisfies NotifiedDevicesRecord);
  return fresh.length;
}
