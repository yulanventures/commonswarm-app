/**
 * Durable local owner choices about hosting on this Mac.
 *
 * One private `0600` file in the host state directory records that the owner stopped hosting, or
 * that the server removed this Mac's host. The embedded supervisor reads it before every start,
 * and unattended enrollment reads it before every step, so the choice holds across app restarts,
 * crash recovery and later sign-ins until the owner changes it on this Mac.
 *
 * - `stopped_by_owner` applies to the whole installation and is cleared only by an explicit local
 *   resume.
 * - `revoked` is bound to one device id. It stops that identity for good; setting this Mac up
 *   again creates a new identity, which the record no longer matches.
 *
 * `revoked` dominates `stopped_by_owner`. A removal the server confirmed replaces a recorded stop,
 * a stop is never written over a removal, and a resume never clears one.
 *
 * A confirmed removal is fenced in memory before anything is written. If the record cannot be
 * written (a full disk, a read-only directory), the fence still blocks every start and resume in
 * this process, and the write is tried again on later checks until it lands.
 *
 * The fence dies with the process, so the disk alone is never enough to start: see the cold
 * start clearance below.
 *
 * A file that exists but cannot be read as a choice blocks hosting: the app can no longer tell
 * what the owner decided.
 */
import { lstatSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import {
  readPrivateBrokerJsonEntrySync,
  writePrivateBrokerJsonSync,
} from "../../../../src/host/broker/policy.js";
import { canonicalHostStateDirKey } from "../../../../src/host/cli/enrollment-lock.js";
import { hostIdentityKeyTupleEquals, readHostEnrollmentFile, readHostIdentityFile, resolveHostStatePaths } from "../../../../src/host/cli/state.js";

export const HOSTING_CHOICE_FILE = "hosting_choice.json";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;

export type HostingChoiceKind = "stopped_by_owner" | "revoked";

export interface HostingChoiceRecord {
  readonly version: 1;
  readonly choice: HostingChoiceKind;
  /** The account that made the choice, lower case. */
  readonly owner_user_id: string;
  /** The host identity the choice was made for, or null when this Mac had none yet. */
  readonly device_id: string | null;
  readonly decided_at: string;
}

export type HostingChoiceRead =
  | { readonly kind: "none" }
  | { readonly kind: "choice"; readonly record: HostingChoiceRecord }
  | { readonly kind: "unreadable" };

function parseHostingChoice(raw: unknown): HostingChoiceRecord | null {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const keys = Object.keys(obj).sort().join(",");
  if (keys !== "choice,decided_at,device_id,owner_user_id,version") return null;
  if (obj.version !== 1) return null;
  if (obj.choice !== "stopped_by_owner" && obj.choice !== "revoked") return null;
  if (typeof obj.owner_user_id !== "string" || !UUID_RE.test(obj.owner_user_id)) return null;
  if (obj.device_id !== null && (typeof obj.device_id !== "string" || !UUID_RE.test(obj.device_id))) return null;
  if (obj.choice === "revoked" && obj.device_id === null) return null;
  if (typeof obj.decided_at !== "string" || !ISO_RE.test(obj.decided_at)) return null;
  return {
    version: 1,
    choice: obj.choice,
    owner_user_id: obj.owner_user_id.toLowerCase(),
    device_id: obj.device_id === null ? null : obj.device_id.toLowerCase(),
    decided_at: obj.decided_at,
  };
}

function pathExistsStrict(filePath: string): boolean {
  try {
    lstatSync(filePath);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== "ENOENT";
  }
}

export function readHostingChoice(stateDir: string): HostingChoiceRead {
  const filePath = join(stateDir, HOSTING_CHOICE_FILE);
  if (!pathExistsStrict(filePath)) return { kind: "none" };
  try {
    const entry = readPrivateBrokerJsonEntrySync<unknown>(filePath, 4096);
    if (!entry.exists) return { kind: "none" };
    const record = parseHostingChoice(entry.value);
    return record ? { kind: "choice", record } : { kind: "unreadable" };
  } catch {
    return { kind: "unreadable" };
  }
}

export class HostingChoiceDominatedError extends Error {
  readonly code = "host_revoked" as const;
  constructor() {
    super("The server removed this Mac's host. That outranks a local stop or resume.");
    this.name = "HostingChoiceDominatedError";
  }
}

/* ------------------------------------------------------------------ */
/* Cold start clearance                                                */
/* ------------------------------------------------------------------ */

/**
 * A removal whose record could not be written is known only to the process that heard it. A
 * later process cannot tell from the disk that nothing of the kind happened, so no process trusts
 * the disk alone: an identity starts only when the cloud said, in this same process, that exactly
 * this identity is an active host. Until then every start is refused.
 *
 * What is kept is what the cloud confirmed, whole: the owner, the cloud origin that answered, the
 * device, its generation and every public key. A clearance is never looked up by device id. Each
 * check reads the identity installed at that moment and compares all of it, so an identity that
 * changed since the answer (a key rotation keeps the device id) has no clearance and needs a new
 * answer.
 *
 * One identity per state directory. Held in memory only, on purpose: it must not outlive the
 * process that asked the cloud.
 */
export interface ConfirmedHostIdentity {
  readonly ownerUserId: string;
  /** Canonical origin of the cloud that gave the answer. */
  readonly cloudOrigin: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly identityPubEd25519: string;
  readonly secretBoxPubX25519: string;
  readonly secretBoxPubSig: string;
}

const coldStartClearances = new Map<string, ConfirmedHostIdentity>();

/** One spelling per cloud. Null for anything that is not a plain http(s) origin. */
export function canonicalCloudOrigin(raw: unknown): string | null {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 2048) return null;
  try {
    const url = new URL(raw);
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    if (url.username !== "" || url.password !== "") return null;
    return url.origin === "null" ? null : url.origin;
  } catch {
    return null;
  }
}

function normalizeConfirmed(value: {
  readonly ownerUserId: unknown;
  readonly apiUrl: unknown;
  readonly deviceId: unknown;
  readonly deviceGeneration: unknown;
  readonly identityPubEd25519: unknown;
  readonly secretBoxPubX25519: unknown;
  readonly secretBoxPubSig: unknown;
}): ConfirmedHostIdentity | null {
  const cloudOrigin = canonicalCloudOrigin(value.apiUrl);
  if (
    cloudOrigin === null ||
    typeof value.ownerUserId !== "string" || value.ownerUserId.length === 0 ||
    typeof value.deviceId !== "string" || value.deviceId.length === 0 ||
    typeof value.deviceGeneration !== "number" || !Number.isSafeInteger(value.deviceGeneration) ||
    typeof value.identityPubEd25519 !== "string" || value.identityPubEd25519.length === 0 ||
    typeof value.secretBoxPubX25519 !== "string" || value.secretBoxPubX25519.length === 0 ||
    typeof value.secretBoxPubSig !== "string" || value.secretBoxPubSig.length === 0
  ) {
    return null;
  }
  return {
    ownerUserId: value.ownerUserId.toLowerCase(),
    cloudOrigin,
    deviceId: value.deviceId.toLowerCase(),
    deviceGeneration: value.deviceGeneration,
    identityPubEd25519: value.identityPubEd25519,
    secretBoxPubX25519: value.secretBoxPubX25519,
    secretBoxPubSig: value.secretBoxPubSig,
  };
}

/** The identity installed in `stateDir` right now, as it would be confirmed against `apiUrl`. */
function readInstalledForClearance(stateDir: string, apiUrl: unknown): ConfirmedHostIdentity | null {
  try {
    const paths = resolveHostStatePaths(canonicalHostStateDirKey(stateDir));
    const identity = readHostIdentityFile(paths);
    const enrollment = readHostEnrollmentFile(paths);
    if (!identity || !enrollment) return null;
    if (enrollment.device_id.toLowerCase() !== identity.deviceId.toLowerCase() ||
        enrollment.device_generation !== identity.deviceGeneration) return null;
    return normalizeConfirmed({
      ownerUserId: enrollment.owner_user_id,
      apiUrl,
      deviceId: identity.deviceId,
      deviceGeneration: identity.deviceGeneration,
      identityPubEd25519: identity.identityPubEd25519,
      secretBoxPubX25519: identity.secretBoxPubX25519,
      secretBoxPubSig: identity.secretBoxPubSig,
    });
  } catch {
    return null;
  }
}

function sameConfirmedIdentity(a: ConfirmedHostIdentity, b: ConfirmedHostIdentity): boolean {
  return (
    a.ownerUserId === b.ownerUserId &&
    a.cloudOrigin === b.cloudOrigin &&
    hostIdentityKeyTupleEquals(a, b)
  );
}

/**
 * Record what the cloud at `apiUrl` confirmed, in this process, as an active, not removed, host:
 * the values of its own answer, never values read back from disk. Anything incomplete records
 * nothing.
 */
export function grantColdStartClearance(
  stateDir: string,
  confirmed: {
    readonly apiUrl: unknown;
    readonly ownerUserId: unknown;
    readonly deviceId: unknown;
    readonly deviceGeneration: unknown;
    readonly identityPubEd25519: unknown;
    readonly secretBoxPubX25519: unknown;
    readonly secretBoxPubSig: unknown;
  },
): void {
  const record = normalizeConfirmed(confirmed);
  if (!record) return;
  const key = canonicalHostStateDirKey(stateDir);
  // Never for an identity this process or the disk knows as removed.
  const block = resolveHostingBlock(readEffectiveHostingChoice(stateDir), record.deviceId);
  if (block.blocked && block.code !== "stopped_by_owner") return;
  coldStartClearances.set(key, Object.freeze(record));
}

/** The public tuple cleared in this process, only while it is still installed. */
export function getColdStartClearance(stateDir: string, apiUrl: unknown): ConfirmedHostIdentity | null {
  if (coldStartClearances.size === 0) return null;
  try {
    const confirmed = coldStartClearances.get(canonicalHostStateDirKey(stateDir));
    if (!confirmed) return null;
    const installed = readInstalledForClearance(stateDir, apiUrl);
    return installed && sameConfirmedIdentity(confirmed, installed) ? confirmed : null;
  } catch {
    return null;
  }
}

/** A running host must still match its own clearance even if a replacement has been cleared. */
export function hasColdStartClearance(stateDir: string, apiUrl: unknown, expected?: ConfirmedHostIdentity): boolean {
  const confirmed = getColdStartClearance(stateDir, apiUrl);
  return confirmed !== null && (!expected || sameConfirmedIdentity(confirmed, expected));
}

/**
 * Forget the clearance for exactly this tuple, in this process only. The cloud no longer vouches
 * for it, but that is not a removal: a key rotation registers its new generation in the cloud
 * before it rewrites the disk, so a durable record here would block the rotated identity too.
 */
export function dropColdStartClearance(stateDir: string, expected: ConfirmedHostIdentity): void {
  const key = canonicalHostStateDirKey(stateDir);
  const confirmed = coldStartClearances.get(key);
  if (confirmed && sameConfirmedIdentity(confirmed, expected)) coldStartClearances.delete(key);
}

/* ------------------------------------------------------------------ */
/* In-memory revocation fence                                          */
/* ------------------------------------------------------------------ */

/**
 * Confirmed removals whose durable record is not on disk yet, one per state directory. An entry
 * is dropped only when its record was written, or when the owner set this Mac up with a fresh
 * identity. It is not scoped to a login: a removed identity stays removed whoever is signed in.
 */
const pendingRevocations = new Map<string, HostingChoiceRecord>();

function pendingRevocationFor(stateDir: string): HostingChoiceRecord | null {
  if (pendingRevocations.size === 0) return null;
  return pendingRevocations.get(canonicalHostStateDirKey(stateDir)) ?? null;
}

/**
 * Write the pending removal record for this state directory, if there is one. Returns true when
 * nothing is pending any more. Never throws.
 */
export function retryPendingHostRevocation(stateDir: string): boolean {
  if (pendingRevocations.size === 0) return true;
  let key: string;
  try {
    key = canonicalHostStateDirKey(stateDir);
  } catch {
    return false;
  }
  const pending = pendingRevocations.get(key);
  if (!pending) return true;
  try {
    writePrivateBrokerJsonSync(join(stateDir, HOSTING_CHOICE_FILE), pending);
  } catch {
    return false;
  }
  if (pendingRevocations.get(key) === pending) pendingRevocations.delete(key);
  return true;
}

/**
 * Record a removal the server confirmed for `deviceId`. The identity is fenced in memory first,
 * so it is blocked from this call on whatever the disk does. Replaces a recorded
 * `stopped_by_owner`. A failed write does not throw: `persisted` says whether the durable record
 * was written. It throws only for input that is not a hosting choice at all (a malformed id) or
 * a state directory that cannot be named, before anything is fenced; callers that must act on
 * the removal regardless do so in a `finally`.
 */
export function recordHostRevocation(
  stateDir: string,
  input: { readonly ownerUserId: string; readonly deviceId: string; readonly nowMs: number },
): { readonly persisted: boolean } {
  const record = parseHostingChoice({
    version: 1,
    choice: "revoked",
    owner_user_id: input.ownerUserId,
    device_id: input.deviceId,
    decided_at: new Date(input.nowMs).toISOString(),
  });
  if (!record) throw new Error("Invalid hosting choice.");
  const key = canonicalHostStateDirKey(stateDir);
  pendingRevocations.set(key, record);
  if (coldStartClearances.get(key)?.deviceId === record.device_id) coldStartClearances.delete(key);
  return { persisted: retryPendingHostRevocation(stateDir) };
}

/**
 * The choice in force: the pending removal when one is fenced, otherwise what the file says.
 * Reads only; never writes.
 */
export function readEffectiveHostingChoice(stateDir: string): HostingChoiceRead {
  const pending = pendingRevocationFor(stateDir);
  if (pending) return { kind: "choice", record: pending };
  return readHostingChoice(stateDir);
}

/** Throws when a removal is in force for `deviceId`, the identity a stop is being recorded for. */
function assertNotRevoked(stateDir: string, deviceId: string | null): void {
  const block = resolveHostingBlock(readEffectiveHostingChoice(stateDir), deviceId);
  if (block.blocked && block.code === "host_revoked") throw new HostingChoiceDominatedError();
}

export function writeHostingChoice(
  stateDir: string,
  input: {
    readonly choice: HostingChoiceKind;
    readonly ownerUserId: string;
    readonly deviceId: string | null;
    readonly nowMs: number;
  },
): HostingChoiceRecord {
  if (input.choice === "revoked") {
    if (input.deviceId === null) throw new Error("Invalid hosting choice.");
    const recorded = recordHostRevocation(stateDir, {
      ownerUserId: input.ownerUserId,
      deviceId: input.deviceId,
      nowMs: input.nowMs,
    });
    const record = readEffectiveHostingChoice(stateDir);
    if (!recorded.persisted || record.kind !== "choice") throw new Error("The hosting choice could not be written.");
    return record.record;
  }
  const record = parseHostingChoice({
    version: 1,
    choice: input.choice,
    owner_user_id: input.ownerUserId,
    device_id: input.deviceId,
    decided_at: new Date(input.nowMs).toISOString(),
  });
  if (!record) throw new Error("Invalid hosting choice.");
  // A stop never replaces a removal of the identity it is recorded for. A removal of an
  // earlier identity of this Mac says nothing about the one installed now.
  assertNotRevoked(stateDir, record.device_id);
  const key = canonicalHostStateDirKey(stateDir);
  const pending = pendingRevocations.get(key);
  writePrivateBrokerJsonSync(join(stateDir, HOSTING_CHOICE_FILE), record);
  // A removal of an earlier identity that never reached the disk must not shadow this choice,
  // nor be written over it later.
  if (pending && pendingRevocations.get(key) === pending) pendingRevocations.delete(key);
  return record;
}

function removeChoiceFile(stateDir: string): void {
  try {
    unlinkSync(join(stateDir, HOSTING_CHOICE_FILE));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
}

/**
 * The owner resumed hosting on this Mac: remove a recorded stop. Refuses, and removes nothing,
 * when the identity was removed by the server or the record cannot be read.
 */
export function clearStoppedByOwnerChoice(stateDir: string): void {
  const read = readEffectiveHostingChoice(stateDir);
  if (read.kind === "none") return;
  if (read.kind !== "choice" || read.record.choice !== "stopped_by_owner") throw new HostingChoiceDominatedError();
  removeChoiceFile(stateDir);
}

/**
 * The owner set this Mac up again with a fresh identity: the record and the fence for the old
 * identity no longer apply. Only the explicit fresh setup calls this, under the installation lock.
 */
export function clearHostingChoiceForFreshIdentity(stateDir: string): void {
  removeChoiceFile(stateDir);
  pendingRevocations.delete(canonicalHostStateDirKey(stateDir));
}

export type HostingBlock =
  | { readonly blocked: false }
  | {
      readonly blocked: true;
      readonly code: "stopped_by_owner" | "host_revoked" | "hosting_choice_unreadable";
      readonly record: HostingChoiceRecord | null;
    };

/**
 * Whether the recorded choice forbids hosting for the identity this Mac holds now.
 * `localDeviceId` is the device id in `device_identity.json`, or null when there is none.
 */
export function resolveHostingBlock(read: HostingChoiceRead, localDeviceId: string | null): HostingBlock {
  if (read.kind === "none") return { blocked: false };
  if (read.kind === "unreadable") return { blocked: true, code: "hosting_choice_unreadable", record: null };
  const { record } = read;
  if (record.choice === "stopped_by_owner") return { blocked: true, code: "stopped_by_owner", record };
  // A revoked record stops the identity it names. With no local identity left to compare, it
  // still blocks: nothing on disk shows the owner set this Mac up again.
  if (localDeviceId === null || localDeviceId.toLowerCase() === record.device_id) {
    return { blocked: true, code: "host_revoked", record };
  }
  return { blocked: false };
}

/**
 * The block in force for the identity this Mac holds now, including a fenced removal. Every start
 * path asks here, so this is also where a removal record that could not be written is tried again.
 */
export function hostingBlockFor(stateDir: string, localDeviceId: string | null): HostingBlock {
  retryPendingHostRevocation(stateDir);
  return resolveHostingBlock(readEffectiveHostingChoice(stateDir), localDeviceId);
}
