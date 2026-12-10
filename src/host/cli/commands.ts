/**
 * High-level command implementations for `cswarm host`:
 * - `enroll`: generate/load `0600` Ed25519 + attested X25519 identity in `0700` state dir,
 *   write fail-closed `0600` `policy.json`, register via cloud `enroll_host_device`.
 * - `pair` / `keys` / `keys revoke` / `keys rotate`: two-way SAS pairing with byte-derived
 *   host Ed25519 & client P-256 fingerprints, local Broker `owner.sock` approval/revocation.
 * - `bind` / `move` / `unbind`: coordinated cloud expected-epoch CAS + local Broker socket
 *   confirmation with persisted `pending_reconciliations.json` recovery.
 * - `status`: distinct Engine readiness, Broker IPC readiness, Relay authenticated readiness,
 *   approved control keys, bound seats, and byte-derived host SAS fingerprint.
 */
import { randomUUID } from "node:crypto";
import { accessSync, constants as fsConstants, lstatSync } from "node:fs";
import { hostname, homedir } from "node:os";
import { defaultCliHostLabel } from "./host-label.js";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";
import {
  type CloudAgentThreadBindingRecord,
  type CloudHostDeviceRecord,
  type CloudOwnerControlKeyRecord,
  type HostControlPlaneClient,
  HostControlPlaneError,
} from "../../cloud/host-control-plane.js";
import type { SeatDrainReceipt } from "../bridge/wake-router.js";
import type { BindingProviderStopReceipt } from "../broker/broker.js";
import {
  type HostDeviceIdentity,
  generateHostDeviceIdentity,
  generateOwnerControlKeyP256,
} from "../broker/crypto.js";
import {
  type LocalBindingRecord,
  type LocalBindingWakeThreadMode,
  type TrustedControlKeyRecord,
  ensureBrokerStateDir,
  writePrivateBrokerJsonSync,
} from "../broker/policy.js";
import {
  EngineAdapter,
  type EngineTransport,
  LoopbackWsEffectRpcTransport,
} from "../engine-adapter/client.js";
import type { InboundPolicy } from "../engine-adapter/types.js";
import {
  deriveHostIdentityFingerprints,
  deriveP256ControlKeyFingerprints,
  formatTwoWaySasComparison,
  sasFingerprintsEqual,
  verifyCloudControlKeyFingerprint,
} from "./fingerprints.js";
import {
  type BrokerOwnerStatusResult,
  addOrUpdateBindingViaBroker,
  approveControlKeyViaBroker,
  commitHostIdentityRotationViaBroker,
  getBrokerOwnerStatus,
  isBrokerUnavailableError,
  prepareHostIdentityRotationViaBroker,
  removeBindingViaBroker,
  revokeControlKeyViaBroker,
} from "./owner-ipc.js";
import {
  ControlKeyAuthorityBusyError,
  addDeniedControlKeyTombstoneDetailedSync,
  normalizeControlKeyId,
  withControlKeyStateLockSync,
} from "../broker/control-key-authority.js";
import { readPrivateEngineTokenFile } from "./runtime.js";
import { HOST_AUTO_ENROLL_JOURNAL_FILE, withHostEnrollmentLock } from "./enrollment-lock.js";
import {
  type HostEnrollmentMetadata,
  type PendingBindingReconciliation,
  clearPendingReconciliation,
  createHostEnrollmentFileExclusive,
  createHostIdentityFileExclusive,
  ensureHostStateDir,
  ensureInitialHostPolicyFile,
  hasExistingHostIdentityOrEnrollment,
  hostIdentityKeyTupleEquals,
  readBridgeStatusFile,
  readHostEnrollmentFile,
  readHostIdentityFile,
  readLocalBindingsFile,
  readPendingReconciliations,
  readPersistedRuntimeStatus,
  readRequiredHostPolicyFile,
  readTrustedControlKeysFile,
  resolveHostStatePaths,
  upsertPendingReconciliation,
  writeHostEnrollmentFile,
  writeHostIdentityFile,
  writeTrustedControlKeysFile,
} from "./state.js";

export class HostReconciliationPendingError extends Error {
  readonly code = "reconciliation_pending";
  readonly pending: PendingBindingReconciliation;

  constructor(pending: PendingBindingReconciliation, message: string) {
    super(message);
    this.name = "HostReconciliationPendingError";
    this.pending = pending;
  }
}

export interface EnrollHostOptions {
  readonly client: HostControlPlaneClient;
  readonly stateDir?: string;
  readonly label?: string;
  readonly deviceId?: string;
  readonly relayUrl?: string;
  readonly engineVersion?: string;
  readonly capabilities?: Readonly<Record<string, unknown>>;
  readonly nowMs?: () => number;
  /** How long to wait for another writer of this installation before giving up. */
  readonly lockTimeoutMs?: number;
}

export interface EnrollHostResult {
  readonly stateDir: string;
  readonly policyCreated: boolean;
  readonly identityCreated: boolean;
  readonly created: boolean;
  readonly rotated: boolean;
  readonly device: CloudHostDeviceRecord;
  readonly identityFingerprintSha256: string;
  readonly identitySasFingerprint: string;
}

/** Another writer changed, or is changing, this host installation. Nothing was overwritten. */
export class HostEnrollmentConflictError extends Error {
  readonly code: "enrollment_in_progress" | "enrollment_conflict";

  constructor(code: "enrollment_in_progress" | "enrollment_conflict", message: string) {
    super(message);
    this.name = "HostEnrollmentConflictError";
    this.code = code;
  }
}

function pathExistsNoFollow(filePath: string): boolean {
  try {
    lstatSync(filePath);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== "ENOENT";
  }
}

export async function enrollHost(options: EnrollHostOptions): Promise<EnrollHostResult> {
  const nowIso = new Date((options.nowMs ?? Date.now)()).toISOString();
  const lockOptions = options.lockTimeoutMs !== undefined ? { timeoutMs: options.lockTimeoutMs } : {};

  // 1. Check and first-time create, as the only writer of this installation. Identity and policy
  //    are published with atomic no-replace creates, so nothing that exists is ever replaced.
  const prepared = await withHostEnrollmentLock(options.stateDir, async () => {
    const paths = ensureHostStateDir(options.stateDir);
    if (
      pathExistsNoFollow(join(paths.stateDir, HOST_AUTO_ENROLL_JOURNAL_FILE)) &&
      !pathExistsNoFollow(paths.enrollmentPath)
    ) {
      throw new HostEnrollmentConflictError(
        "enrollment_in_progress",
        `The desktop app has an unfinished host enrollment in ${paths.stateDir}. Finish or reset it in the app first.`,
      );
    }
    const existingHostState = hasExistingHostIdentityOrEnrollment(paths);
    let policyCreated = false;
    if (existingHostState) {
      // Re-enrolling an existing host requires its persisted policy.json; never synthesize defaults.
      readRequiredHostPolicyFile(paths);
    } else {
      // Explicit fresh host enrollment initializes policy.json with the new-host default (auto)
      // unless a valid policy.json was already staged by the owner.
      policyCreated = ensureInitialHostPolicyFile(paths, { freshEnrollment: true }).created;
    }

    let identity = readHostIdentityFile(paths);
    let identityCreated = false;
    if (!identity) {
      const candidate = generateHostDeviceIdentity({
        ...(options.deviceId ? { deviceId: options.deviceId.toLowerCase() } : {}),
        deviceGeneration: 1,
      });
      const created = createHostIdentityFileExclusive(paths, candidate);
      identity = readHostIdentityFile(paths);
      if (!created || !identity || !hostIdentityKeyTupleEquals(identity, candidate)) {
        throw new HostEnrollmentConflictError(
          "enrollment_conflict",
          `Another writer published a host identity in ${paths.stateDir}; nothing was overwritten. Run the command again.`,
        );
      }
      identityCreated = true;
    } else if (options.deviceId && options.deviceId.toLowerCase() !== identity.deviceId.toLowerCase()) {
      throw new Error(
        `State directory ${paths.stateDir} already belongs to device ${identity.deviceId}; refusing mismatched --device-id ${options.deviceId}.`,
      );
    }
    return { paths, identity, identityCreated, policyCreated, existingEnrollment: readHostEnrollmentFile(paths) };
  }, lockOptions);
  const { paths, identity, identityCreated, policyCreated } = prepared;

  const hostFingerprints = deriveHostIdentityFingerprints(identity.identityPubEd25519);
  const label = (options.label ?? prepared.existingEnrollment?.label ?? defaultCliHostLabel())
    .trim()
    .slice(0, 80);

  // 2. The cloud call runs without the lock, so a slow network never holds other writers out.
  const cloudResult = await options.client.enrollHostDevice({
    device_id: identity.deviceId,
    label,
    device_generation: identity.deviceGeneration,
    identity_pubkey_ed25519: identity.identityPubEd25519,
    secret_box_pubkey_x25519: identity.secretBoxPubX25519,
    secret_box_pubkey_sig: identity.secretBoxPubSig,
    ...(options.capabilities !== undefined ? { capabilities: options.capabilities } : {}),
    ...(options.engineVersion !== undefined ? { engine_version: options.engineVersion } : {}),
  });

  // Never blindly trust cloud response key bytes: verify it matches our local Ed25519 identity.
  const returnedFingerprints = deriveHostIdentityFingerprints(
    cloudResult.device.identity_pubkey_ed25519,
  );
  if (returnedFingerprints.fingerprintSha256 !== hostFingerprints.fingerprintSha256) {
    throw new Error("Cloud enrollment response public key does not match local host Ed25519 identity.");
  }

  // 3. Commit under the lock again, after reading the installation again. The identity must
  //    still be the one the cloud just enrolled, and an enrollment that appeared in the meantime
  //    is only ever updated for the same device and the same owner.
  await withHostEnrollmentLock(paths.stateDir, async () => {
    const liveIdentity = readHostIdentityFile(paths);
    if (!liveIdentity || !hostIdentityKeyTupleEquals(liveIdentity, identity)) {
      throw new HostEnrollmentConflictError(
        "enrollment_conflict",
        `The host identity in ${paths.stateDir} changed during enrollment; nothing was overwritten.`,
      );
    }
    const liveEnrollment = readHostEnrollmentFile(paths);
    const enrollment: HostEnrollmentMetadata = {
      version: 1,
      device_id: identity.deviceId,
      device_generation: cloudResult.device.device_generation,
      owner_user_id: cloudResult.device.owner_user_id,
      label: cloudResult.device.label,
      label_source:
        options.label !== undefined ? "user" : (liveEnrollment?.label_source ?? (liveEnrollment ? undefined : "auto")),
      cloud_url: options.client.target.url,
      relay_url: options.relayUrl ?? liveEnrollment?.relay_url ?? null,
      engine_version: options.engineVersion ?? liveEnrollment?.engine_version ?? null,
      enrolled_at: liveEnrollment?.enrolled_at ?? nowIso,
      updated_at: nowIso,
    };
    if (liveEnrollment) {
      if (
        String(liveEnrollment.device_id).toLowerCase() !== identity.deviceId.toLowerCase() ||
        String(liveEnrollment.owner_user_id).toLowerCase() !== String(cloudResult.device.owner_user_id).toLowerCase()
      ) {
        throw new HostEnrollmentConflictError(
          "enrollment_conflict",
          `The host in ${paths.stateDir} is enrolled for another device or owner; nothing was overwritten.`,
        );
      }
      writeHostEnrollmentFile(paths, enrollment);
    } else if (!createHostEnrollmentFileExclusive(paths, enrollment)) {
      throw new HostEnrollmentConflictError(
        "enrollment_conflict",
        `Another writer published a host enrollment in ${paths.stateDir}; nothing was overwritten. Run the command again.`,
      );
    }
  }, lockOptions);

  return {
    stateDir: paths.stateDir,
    policyCreated,
    identityCreated,
    created: cloudResult.created,
    rotated: cloudResult.rotated,
    device: cloudResult.device,
    identityFingerprintSha256: hostFingerprints.fingerprintSha256,
    identitySasFingerprint: hostFingerprints.sasFingerprint,
  };
}

/* ---------------- Two-Way SAS Pairing & Control Key Management ---------------- */

export interface HostControlKeyView {
  readonly key_id: string;
  readonly label: string;
  readonly client_kind: string;
  readonly public_key_p256: string;
  readonly fingerprint_sha256: string;
  readonly sas_fingerprint: string;
  readonly cloud_status: "active" | "revoked" | "local_only";
  readonly approved_locally: boolean;
  readonly created_at: string | null;
  readonly revoked_at: string | null;
}

export interface HostPairOptions {
  readonly client: HostControlPlaneClient;
  readonly stateDir?: string;
  readonly ownerSocketPath?: string;
  readonly keyId?: string;
  readonly confirmSas?: string;
  readonly listOnly?: boolean;
  readonly confirmPrompt?: (comparisonText: string, candidate: HostControlKeyView) => Promise<boolean>;
}

export interface HostPairResult {
  readonly host: {
    readonly device_id: string;
    readonly device_generation: number;
    readonly label: string;
    readonly identity_fingerprint_sha256: string;
    readonly identity_sas_fingerprint: string;
  };
  readonly keys: readonly HostControlKeyView[];
  readonly approved: TrustedControlKeyRecord | null;
  readonly comparisonText: string | null;
}

function defaultOwnerAdminStateDir(): string {
  const override = process.env.CS_HOST_ADMIN_STATE_DIR?.trim();
  return override || join(homedir(), ".commonswarm", "host-admin");
}

function resolveEffectiveOwnerSocketPath(options: {
  readonly ownerSocketPath?: string;
  readonly stateDir?: string;
}): string {
  const explicit = options.ownerSocketPath?.trim();
  if (explicit) return explicit;
  const fromEnv =
    process.env.CS_HOST_OWNER_SOCKET?.trim() ||
    process.env.COMMONSWARM_HOST_OWNER_SOCKET?.trim();
  if (fromEnv) return fromEnv;
  return resolveHostStatePaths(options.stateDir).ownerSocketPath;
}

function isInaccessibleBrokerStateError(error: unknown): boolean {
  const code = (error as { code?: unknown } | null)?.code;
  return (
    code === "EACCES" ||
    code === "EPERM" ||
    code === "untrusted_state_dir_owner" ||
    code === "untrusted_file_owner" ||
    code === "private_file_unreadable"
  );
}

/**
 * Resolve host-admin pending reconciliation paths. In 3-UID hardened mode (`--owner-socket`
 * targeting `_cs_broker`), Broker's `0700` state directory is unreadable by the owner UID,
 * so the owner's own `~/.commonswarm/host-admin` (`0700`) stores pending reconciliation state.
 */
function ensurePendingReconciliationPaths(options: {
  readonly stateDir?: string;
  readonly ownerSocketPath?: string;
}): ReturnType<typeof resolveHostStatePaths> {
  const hasExplicitSocket = Boolean(
    options.ownerSocketPath?.trim() ||
      process.env.CS_HOST_OWNER_SOCKET?.trim() ||
      process.env.COMMONSWARM_HOST_OWNER_SOCKET?.trim(),
  );
  if (hasExplicitSocket && !options.stateDir) {
    return ensureHostStateDir(defaultOwnerAdminStateDir());
  }
  try {
    const paths = ensureHostStateDir(options.stateDir);
    if (hasExplicitSocket) {
      accessSync(paths.stateDir, fsConstants.R_OK | fsConstants.W_OK | fsConstants.X_OK);
    }
    return paths;
  } catch (error) {
    if (hasExplicitSocket && isInaccessibleBrokerStateError(error)) {
      return ensureHostStateDir(defaultOwnerAdminStateDir());
    }
    throw error;
  }
}

interface HostAdminPublicContext {
  readonly paths: ReturnType<typeof resolveHostStatePaths>;
  readonly ownerSocketPath: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly ownerUserId: string | null;
  readonly label: string;
  readonly hostSha256: string;
  readonly hostSas: string;
  readonly brokerStatus: BrokerOwnerStatusResult | null;
  readonly viaBrokerIpc: boolean;
}

async function loadRequiredHostAdminContext(options: {
  readonly stateDir?: string;
  readonly ownerSocketPath?: string;
}): Promise<HostAdminPublicContext> {
  const paths = resolveHostStatePaths(options.stateDir);
  const ownerSocketPath = resolveEffectiveOwnerSocketPath(options);
  const explicitSocket = Boolean(
    options.ownerSocketPath?.trim() ||
      process.env.CS_HOST_OWNER_SOCKET?.trim() ||
      process.env.COMMONSWARM_HOST_OWNER_SOCKET?.trim(),
  );

  // When an explicit hardened `owner.sock` is targeted, query Broker's owner-authenticated
  // `status` IPC directly without attempting to open `_cs_broker`'s private 0700 stateDir.
  if (explicitSocket) {
    const brokerStatus = await getBrokerOwnerStatus(ownerSocketPath);
    const derived = brokerStatus.identity_pubkey_ed25519
      ? deriveHostIdentityFingerprints(brokerStatus.identity_pubkey_ed25519)
      : null;
    const hostSha256 = brokerStatus.identity_fingerprint_sha256 ?? derived?.fingerprintSha256 ?? "";
    const hostSas = brokerStatus.identity_sas || derived?.sasFingerprint || "";
    return {
      paths,
      ownerSocketPath,
      deviceId: brokerStatus.device_id,
      deviceGeneration: brokerStatus.device_generation,
      ownerUserId: brokerStatus.owner_user_id ?? null,
      label: hostname() ?? brokerStatus.device_id,
      hostSha256,
      hostSas,
      brokerStatus,
      viaBrokerIpc: true,
    };
  }

  try {
    const identity = readHostIdentityFile(paths);
    if (!identity) {
      throw new Error(
        `Host identity not found in ${paths.stateDir}. Run "cswarm host enroll" first (or pass --owner-socket <path> for a hardened host).`,
      );
    }
    const derived = deriveHostIdentityFingerprints(identity.identityPubEd25519);
    const enrollment = readHostEnrollmentFile(paths);
    return {
      paths,
      ownerSocketPath,
      deviceId: identity.deviceId,
      deviceGeneration: identity.deviceGeneration,
      ownerUserId: enrollment?.owner_user_id ?? null,
      label: enrollment?.label ?? hostname() ?? identity.deviceId,
      hostSha256: derived.fingerprintSha256,
      hostSas: derived.sasFingerprint,
      brokerStatus: null,
      viaBrokerIpc: false,
    };
  } catch (error) {
    if (isInaccessibleBrokerStateError(error)) {
      const brokerStatus = await getBrokerOwnerStatus(ownerSocketPath);
      const derived = brokerStatus.identity_pubkey_ed25519
        ? deriveHostIdentityFingerprints(brokerStatus.identity_pubkey_ed25519)
        : null;
      return {
        paths,
        ownerSocketPath,
        deviceId: brokerStatus.device_id,
        deviceGeneration: brokerStatus.device_generation,
        ownerUserId: brokerStatus.owner_user_id ?? null,
        label: hostname() ?? brokerStatus.device_id,
        hostSha256: brokerStatus.identity_fingerprint_sha256 ?? derived?.fingerprintSha256 ?? "",
        hostSas: brokerStatus.identity_sas || derived?.sasFingerprint || "",
        brokerStatus,
        viaBrokerIpc: true,
      };
    }
    throw error;
  }
}

async function readLocalApprovedKeysBestEffort(
  ownerSocketPath: string,
  stateDir?: string,
  preloadedStatus?: BrokerOwnerStatusResult | null,
): Promise<{
  readonly keys: readonly TrustedControlKeyRecord[];
  readonly brokerReachable: boolean;
}> {
  if (preloadedStatus) {
    return { keys: preloadedStatus.trusted_control_keys, brokerReachable: true };
  }
  try {
    const status = await getBrokerOwnerStatus(ownerSocketPath);
    return { keys: status.trusted_control_keys, brokerReachable: true };
  } catch (error) {
    if (isBrokerUnavailableError(error)) {
      const paths = resolveHostStatePaths(stateDir);
      return { keys: readTrustedControlKeysFile(paths), brokerReachable: false };
    }
    throw error;
  }
}

async function defaultInteractiveSasPrompt(
  comparisonText: string,
  candidate: HostControlKeyView,
): Promise<boolean> {
  if (!process.stdin.isTTY) {
    throw new Error(
      `Explicit owner confirmation is required to approve control key ${candidate.key_id}.\n` +
        `${comparisonText}\n` +
        `Re-run with --key-id ${candidate.key_id} --confirm-sas ${candidate.sas_fingerprint} after confirming both SAS fingerprints match.`,
    );
  }
  process.stdout.write(`${comparisonText}\n`);
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const answer = (
      await rl.question(
        `Approve control key "${candidate.label}" (${candidate.key_id})? Type "yes" or the client SAS to confirm: `,
      )
    ).trim();
    return answer.toLowerCase() === "yes" || sasFingerprintsEqual(answer, candidate.sas_fingerprint);
  } finally {
    rl.close();
  }
}

export async function pairHostControlKeys(options: HostPairOptions): Promise<HostPairResult> {
  const ctx = await loadRequiredHostAdminContext({
    stateDir: options.stateDir,
    ownerSocketPath: options.ownerSocketPath,
  });
  const hostLabel = ctx.label;

  const [cloudKeys, localState] = await Promise.all([
    options.client.listMyOwnerControlKeys(),
    readLocalApprovedKeysBestEffort(ctx.ownerSocketPath, ctx.paths.stateDir, ctx.brokerStatus),
  ]);

  const localApprovedMap = new Map<string, TrustedControlKeyRecord>();
  for (const localKey of localState.keys) {
    if (!localKey.revoked_at) {
      localApprovedMap.set(localKey.key_id.toLowerCase(), localKey);
    }
  }

  const keyViews: HostControlKeyView[] = [];
  for (const cloudKey of cloudKeys) {
    // Re-derive SHA-256 and SAS strictly from raw P-256 key bytes; fail closed on mismatch.
    const verified = verifyCloudControlKeyFingerprint(cloudKey);
    const localApproved = localApprovedMap.get(cloudKey.key_id);
    const approvedLocally =
      localApproved !== undefined &&
      localApproved.fingerprint_sha256.toLowerCase() === verified.fingerprintSha256;
    keyViews.push({
      key_id: cloudKey.key_id,
      label: cloudKey.label,
      client_kind: cloudKey.client_kind,
      public_key_p256: verified.canonicalPublicKey,
      fingerprint_sha256: verified.fingerprintSha256,
      sas_fingerprint: verified.sasFingerprint,
      cloud_status: cloudKey.revoked_at ? "revoked" : "active",
      approved_locally: approvedLocally,
      created_at: cloudKey.created_at,
      revoked_at: cloudKey.revoked_at,
    });
  }

  const activeKeys = keyViews.filter((k) => k.cloud_status === "active");
  const hostSummary = {
    device_id: ctx.deviceId,
    device_generation: ctx.deviceGeneration,
    label: hostLabel,
    identity_fingerprint_sha256: ctx.hostSha256,
    identity_sas_fingerprint: ctx.hostSas,
  };

  if (options.listOnly || (!options.keyId && !options.confirmSas && !options.confirmPrompt)) {
    const pending = activeKeys.filter((k) => !k.approved_locally);
    const comparisonText = pending.length > 0
      ? pending
        .map((candidate) =>
          formatTwoWaySasComparison({
            hostLabel,
            hostDeviceId: ctx.deviceId,
            hostSas: ctx.hostSas,
            hostSha256: ctx.hostSha256,
            keyLabel: candidate.label,
            keyId: candidate.key_id,
            clientKind: candidate.client_kind,
            clientSas: candidate.sas_fingerprint,
            clientSha256: candidate.fingerprint_sha256,
          })
        )
        .join("\n\n")
      : null;
    return {
      host: hostSummary,
      keys: keyViews,
      approved: null,
      comparisonText,
    };
  }

  let candidate: HostControlKeyView | undefined;
  if (options.keyId) {
    const requestedId = options.keyId.toLowerCase();
    candidate = keyViews.find((k) => k.key_id === requestedId);
    if (!candidate) {
      throw new Error(`Control key ${options.keyId} was not found in your cloud owner_control_keys.`);
    }
    if (candidate.cloud_status !== "active") {
      throw new Error(`Control key ${candidate.key_id} is revoked in the cloud and cannot be approved.`);
    }
  } else {
    const pending = activeKeys.filter((k) => !k.approved_locally);
    if (pending.length === 0) {
      return { host: hostSummary, keys: keyViews, approved: null, comparisonText: null };
    }
    if (pending.length > 1) {
      throw new Error(
        `Multiple pending control keys exist (${pending.map((k) => k.key_id).join(", ")}). Specify --key-id <uuid>.`,
      );
    }
    candidate = pending[0];
  }

  const comparisonText = formatTwoWaySasComparison({
    hostLabel,
    hostDeviceId: ctx.deviceId,
    hostSas: ctx.hostSas,
    hostSha256: ctx.hostSha256,
    keyLabel: candidate!.label,
    keyId: candidate!.key_id,
    clientKind: candidate!.client_kind,
    clientSas: candidate!.sas_fingerprint,
    clientSha256: candidate!.fingerprint_sha256,
  });

  if (options.confirmSas !== undefined) {
    if (!sasFingerprintsEqual(options.confirmSas, candidate!.sas_fingerprint)) {
      throw new Error(
        `SAS verification failed: provided "${options.confirmSas}" does not match byte-derived client SAS "${candidate!.sas_fingerprint}". Approval refused.`,
      );
    }
  } else {
    const promptFn = options.confirmPrompt ?? defaultInteractiveSasPrompt;
    const confirmed = await promptFn(comparisonText, candidate!);
    if (!confirmed) {
      throw new Error(`Owner did not confirm pairing for control key ${candidate!.key_id}. Nothing changed.`);
    }
  }

  // Approve strictly through the live Host Broker owner socket (`owner.sock`).
  const approved = await approveControlKeyViaBroker(ctx.ownerSocketPath, {
    key_id: candidate!.key_id,
    algorithm: "ecdsa-p256",
    public_key: candidate!.public_key_p256,
    fingerprint_sha256: candidate!.fingerprint_sha256,
    label: candidate!.label,
  });

  const updatedKeys = keyViews.map((k) =>
    k.key_id === candidate!.key_id ? { ...k, approved_locally: true } : k
  );

  return {
    host: hostSummary,
    keys: updatedKeys,
    approved,
    comparisonText,
  };
}

export async function listHostKeys(options: {
  readonly client?: HostControlPlaneClient;
  readonly stateDir?: string;
  readonly ownerSocketPath?: string;
}): Promise<{
  readonly host: {
    readonly device_id: string;
    readonly device_generation: number;
    readonly label: string;
    readonly identity_fingerprint_sha256: string;
    readonly identity_sas_fingerprint: string;
  };
  readonly brokerReachable: boolean;
  readonly keys: readonly HostControlKeyView[];
}> {
  const ctx = await loadRequiredHostAdminContext({
    stateDir: options.stateDir,
    ownerSocketPath: options.ownerSocketPath,
  });
  const hostLabel = ctx.label;
  const localState = await readLocalApprovedKeysBestEffort(
    ctx.ownerSocketPath,
    ctx.paths.stateDir,
    ctx.brokerStatus,
  );
  const cloudKeys: readonly CloudOwnerControlKeyRecord[] = options.client
    ? await options.client.listMyOwnerControlKeys()
    : [];

  const localMap = new Map<string, TrustedControlKeyRecord>();
  for (const key of localState.keys) {
    if (!key.revoked_at) localMap.set(key.key_id.toLowerCase(), key);
  }

  const seen = new Set<string>();
  const views: HostControlKeyView[] = [];
  for (const cloudKey of cloudKeys) {
    const verified = verifyCloudControlKeyFingerprint(cloudKey);
    const localApproved = localMap.get(cloudKey.key_id);
    seen.add(cloudKey.key_id);
    views.push({
      key_id: cloudKey.key_id,
      label: cloudKey.label,
      client_kind: cloudKey.client_kind,
      public_key_p256: verified.canonicalPublicKey,
      fingerprint_sha256: verified.fingerprintSha256,
      sas_fingerprint: verified.sasFingerprint,
      cloud_status: cloudKey.revoked_at ? "revoked" : "active",
      approved_locally:
        localApproved !== undefined &&
        localApproved.fingerprint_sha256.toLowerCase() === verified.fingerprintSha256,
      created_at: cloudKey.created_at,
      revoked_at: cloudKey.revoked_at,
    });
  }

  for (const localKey of localState.keys) {
    const id = localKey.key_id.toLowerCase();
    if (seen.has(id)) continue;
    const derived = localKey.algorithm === "ecdsa-p256"
      ? deriveP256ControlKeyFingerprints(localKey.public_key)
      : deriveHostIdentityFingerprints(localKey.public_key);
    views.push({
      key_id: id,
      label: localKey.label,
      client_kind: "local",
      public_key_p256: derived.canonicalPublicKey,
      fingerprint_sha256: derived.fingerprintSha256,
      sas_fingerprint: derived.sasFingerprint,
      cloud_status: "local_only",
      approved_locally: !localKey.revoked_at,
      created_at: localKey.approved_at,
      revoked_at: localKey.revoked_at ?? null,
    });
  }

  return {
    host: {
      device_id: ctx.deviceId,
      device_generation: ctx.deviceGeneration,
      label: hostLabel,
      identity_fingerprint_sha256: ctx.hostSha256,
      identity_sas_fingerprint: ctx.hostSas,
    },
    brokerReachable: localState.brokerReachable,
    keys: views,
  };
}

export interface RevokeHostControlKeyResult {
  readonly key_id: string;
  readonly revoked_at: string | null;
  readonly already_revoked: boolean;
  readonly control_key_epoch: number | null;
  readonly device_epochs: ReadonlyArray<{ readonly device_id: string; readonly control_key_epoch: number }>;
  readonly local_revoked: boolean;
  readonly local_source: "broker_ipc" | "offline_file";
  readonly cloud_revoked: boolean;
  readonly cloud_status: "revoked" | "pending_offline";
  readonly cloud_error: string | null;
}

function summarizeCloudRevokeError(error: unknown): string {
  if (error instanceof HostControlPlaneError) {
    return `${error.code} (HTTP ${error.status})`;
  }
  if (error instanceof Error) {
    const code = (error as NodeJS.ErrnoException).code;
    return code ? `${code}: ${error.message}` : error.message;
  }
  return "cloud_revocation_failed";
}

export async function revokeHostControlKey(options: {
  readonly client?: HostControlPlaneClient;
  readonly cloudInitError?: string;
  readonly keyId: string;
  readonly stateDir?: string;
  readonly ownerSocketPath?: string;
  /** Maximum time (ms) to wait for a starting broker to bind owner IPC when it holds the authority lock. */
  readonly brokerStartupWaitMs?: number;
}): Promise<RevokeHostControlKeyResult> {
  const paths = resolveHostStatePaths(options.stateDir);
  const effectiveOwnerSocket = resolveEffectiveOwnerSocketPath(options);
  const keyId = normalizeControlKeyId(options.keyId);
  if (keyId === null) {
    throw new Error("keyId must be a valid UUID.");
  }

  // 1. Local-first durable denial coordinated with broker writer ownership:
  //    - If the broker's owner IPC is reachable, hand off revocation to the running broker.
  //    - If IPC is unavailable, attempt to acquire the OS exclusive control-key lock.
  //      - If acquired, no broker is running or starting: persist durable tombstone + trusted key
  //        removal atomically before any broker startup can read those files.
  //      - If busy (`ControlKeyAuthorityBusyError`), a broker is starting (in the gap before IPC
  //        binds) or running: never silently write behind it; retry owner IPC until the broker
  //        positively acknowledges the revocation or fail closed on timeout.
  const waitBudgetMs = Math.max(
    50,
    options.brokerStartupWaitMs !== undefined && Number.isFinite(options.brokerStartupWaitMs)
      ? Math.floor(options.brokerStartupWaitMs)
      : 5_000,
  );
  const handoffDeadline = Date.now() + waitBudgetMs;
  let localRevoked = false;
  let localSource: "broker_ipc" | "offline_file" = "broker_ipc";

  while (true) {
    try {
      const res = await revokeControlKeyViaBroker(effectiveOwnerSocket, keyId);
      localRevoked = res.revoked;
      localSource = "broker_ipc";
      break;
    } catch (error) {
      if (!isBrokerUnavailableError(error) || options.ownerSocketPath?.trim()) throw error;
    }

    try {
      withControlKeyStateLockSync(
        paths.stateDir,
        () => {
          let tombstoneAdded = false;
          if (readHostIdentityFile(paths) !== null) {
            const tombstoneResult = addDeniedControlKeyTombstoneDetailedSync(
              paths.stateDir,
              keyId,
              new Date().toISOString(),
            );
            if (!tombstoneResult.ok) {
              throw new Error(
                `Control key ${keyId} could not be denied locally in ${paths.stateDir} (${tombstoneResult.reason ?? "write_failed"}). Repair denied_control_keys.json and revoke again.`,
              );
            }
            tombstoneAdded = tombstoneResult.added;
          }
          const existing = readTrustedControlKeysFile(paths);
          const filtered = existing.filter((k) => k.key_id.toLowerCase() !== keyId);
          const trustedRemoved = filtered.length !== existing.length;
          if (trustedRemoved) {
            writeTrustedControlKeysFile(paths, filtered);
          }
          localRevoked = trustedRemoved || tombstoneAdded;
        },
        { timeoutMs: 50 },
      );
      localSource = "offline_file";
      break;
    } catch (lockErr) {
      if (!(lockErr instanceof ControlKeyAuthorityBusyError)) throw lockErr;
      if (Date.now() >= handoffDeadline) {
        throw new ControlKeyAuthorityBusyError(
          `A HostBroker holds control-key authority ownership in ${paths.stateDir}, but owner IPC did not become reachable within ${waitBudgetMs}ms; refusing unacknowledged offline revocation.`,
        );
      }
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  }

  // 2. Cloud irreversible revocation (best-effort after local denial; outcome reported separately).
  if (!options.client) {
    return {
      key_id: keyId,
      revoked_at: null,
      already_revoked: false,
      control_key_epoch: null,
      device_epochs: [],
      local_revoked: localRevoked,
      local_source: localSource,
      cloud_revoked: false,
      cloud_status: "pending_offline",
      cloud_error: options.cloudInitError ?? "cloud_client_unavailable",
    };
  }

  try {
    const cloudResult = await options.client.revokeOwnerControlKey({ key_id: keyId });
    return {
      key_id: cloudResult.key_id,
      revoked_at: cloudResult.revoked_at,
      already_revoked: cloudResult.already_revoked,
      control_key_epoch: cloudResult.control_key_epoch,
      device_epochs: cloudResult.device_epochs,
      local_revoked: localRevoked,
      local_source: localSource,
      cloud_revoked: true,
      cloud_status: "revoked",
      cloud_error: null,
    };
  } catch (error) {
    return {
      key_id: keyId,
      revoked_at: null,
      already_revoked: false,
      control_key_epoch: null,
      device_epochs: [],
      local_revoked: localRevoked,
      local_source: localSource,
      cloud_revoked: false,
      cloud_status: "pending_offline",
      cloud_error: summarizeCloudRevokeError(error),
    };
  }
}

export type RotateHostKeysResult =
  | {
    readonly mode: "host-identity";
    readonly device_id: string;
    readonly previous_device_generation: number;
    readonly device_generation: number;
    readonly previous_identity_sas: string;
    readonly identity_sas: string;
    readonly identity_fingerprint_sha256: string;
    readonly device: CloudHostDeviceRecord;
  }
  | {
    readonly mode: "control-key";
    readonly new_key: {
      readonly key_id: string;
      readonly label: string;
      readonly client_kind: "cli";
      readonly public_key_p256: string;
      readonly fingerprint_sha256: string;
      readonly sas_fingerprint: string;
      readonly key_file: string;
      readonly approved_locally: boolean;
    };
    readonly revoked_key: RevokeHostControlKeyResult | null;
  };

export async function rotateHostKeys(options: {
  readonly client: HostControlPlaneClient;
  readonly stateDir?: string;
  readonly ownerSocketPath?: string;
  readonly mode?: "host-identity" | "control-key";
  readonly revokeKeyId?: string;
  readonly label?: string;
  readonly nowMs?: () => number;
}): Promise<RotateHostKeysResult> {
  const nowIso = new Date((options.nowMs ?? Date.now)()).toISOString();
  const mode = options.mode ?? (options.revokeKeyId ? "control-key" : "host-identity");
  const effectiveOwnerSocket = resolveEffectiveOwnerSocketPath(options);

  if (mode === "control-key") {
    const paths = ensurePendingReconciliationPaths({
      stateDir: options.stateDir,
      ownerSocketPath: options.ownerSocketPath,
    });
    const pair = generateOwnerControlKeyP256();
    const derived = deriveP256ControlKeyFingerprints(pair.publicKey);
    const label = (options.label ?? `CLI control key (${hostname()})`).trim().slice(0, 120);

    ensureBrokerStateDir(paths.cliControlKeysDir);
    const keyFile = join(paths.cliControlKeysDir, `${pair.keyId}.json`);
    writePrivateBrokerJsonSync(keyFile, {
      version: 1,
      key_id: pair.keyId,
      algorithm: "ecdsa-p256",
      client_kind: "cli",
      label,
      public_key_p256: derived.canonicalPublicKey,
      private_key_jwk: pair.privateKeyJwk,
      fingerprint_sha256: derived.fingerprintSha256,
      sas_fingerprint: derived.sasFingerprint,
      created_at: nowIso,
    });

    await options.client.registerOwnerControlKey({
      key_id: pair.keyId,
      client_kind: "cli",
      label,
      public_key_p256: derived.canonicalPublicKey,
      fingerprint_sha256: derived.fingerprintSha256,
    });

    let approvedLocally = false;
    try {
      await approveControlKeyViaBroker(effectiveOwnerSocket, {
        key_id: pair.keyId,
        algorithm: "ecdsa-p256",
        public_key: derived.canonicalPublicKey,
        fingerprint_sha256: derived.fingerprintSha256,
        label,
      });
      approvedLocally = true;
    } catch (error) {
      if (!isBrokerUnavailableError(error)) throw error;
    }

    const revoked = options.revokeKeyId
      ? await revokeHostControlKey({
        client: options.client,
        keyId: options.revokeKeyId,
        stateDir: options.stateDir,
        ownerSocketPath: options.ownerSocketPath,
      })
      : null;

    return {
      mode: "control-key",
      new_key: {
        key_id: pair.keyId,
        label,
        client_kind: "cli",
        public_key_p256: derived.canonicalPublicKey,
        fingerprint_sha256: derived.fingerprintSha256,
        sas_fingerprint: derived.sasFingerprint,
        key_file: keyFile,
        approved_locally: approvedLocally,
      },
      revoked_key: revoked,
    };
  }

  // In hardened 3-UID mode (--owner-socket provided or Broker 0700 stateDir inaccessible),
  // perform 2-phase host-identity rotation strictly over `owner.sock` (zero private keys leave Broker).
  let directStatePaths: ReturnType<typeof ensureHostStateDir> | null = null;
  if (!options.ownerSocketPath) {
    try {
      directStatePaths = ensureHostStateDir(options.stateDir);
    } catch (err) {
      if (!isInaccessibleBrokerStateError(err)) throw err;
    }
  }
  if (!directStatePaths) {
    const prepared = await prepareHostIdentityRotationViaBroker(effectiveOwnerSocket);
    const previousFp = deriveHostIdentityFingerprints(prepared.previous_identity_pubkey_ed25519);
    const nextFp = deriveHostIdentityFingerprints(prepared.identity_pubkey_ed25519);
    const label = (options.label ?? defaultCliHostLabel()).trim().slice(0, 80);

    const cloudResult = await options.client.enrollHostDevice({
      device_id: prepared.device_id,
      label,
      device_generation: prepared.device_generation,
      identity_pubkey_ed25519: prepared.identity_pubkey_ed25519,
      secret_box_pubkey_x25519: prepared.secret_box_pubkey_x25519,
      secret_box_pubkey_sig: prepared.secret_box_pubkey_sig,
    });

    await commitHostIdentityRotationViaBroker(
      effectiveOwnerSocket,
      prepared.device_generation,
      prepared.identity_fingerprint_sha256,
    );

    return {
      mode: "host-identity",
      device_id: prepared.device_id,
      previous_device_generation: prepared.previous_device_generation,
      device_generation: prepared.device_generation,
      previous_identity_sas: previousFp.sasFingerprint,
      identity_sas: nextFp.sasFingerprint,
      identity_fingerprint_sha256: nextFp.fingerprintSha256,
      device: cloudResult.device,
    };
  }

  const paths = directStatePaths;
  // Host identity key rotation: monotonic device_generation + 1, fresh Ed25519 + attested X25519.
  const current = readHostIdentityFile(paths);
  if (!current) {
    throw new Error(`Host identity not found in ${paths.stateDir}. Run "cswarm host enroll" first.`);
  }
  const previousFp = deriveHostIdentityFingerprints(current.identityPubEd25519);
  const enrollment = readHostEnrollmentFile(paths);
  const nextGeneration = current.deviceGeneration + 1;
  const nextIdentity = generateHostDeviceIdentity({
    deviceId: current.deviceId,
    deviceGeneration: nextGeneration,
  });
  const nextFp = deriveHostIdentityFingerprints(nextIdentity.identityPubEd25519);
  const label = (options.label ?? enrollment?.label ?? defaultCliHostLabel())
    .trim()
    .slice(0, 80);

  // Register rotated generation in cloud BEFORE overwriting local 0600 device_identity.json.
  const cloudResult = await options.client.enrollHostDevice({
    device_id: nextIdentity.deviceId,
    label,
    device_generation: nextIdentity.deviceGeneration,
    identity_pubkey_ed25519: nextIdentity.identityPubEd25519,
    secret_box_pubkey_x25519: nextIdentity.secretBoxPubX25519,
    secret_box_pubkey_sig: nextIdentity.secretBoxPubSig,
    ...(enrollment?.engine_version ? { engine_version: enrollment.engine_version } : {}),
  });

  // The rotation replaces this installation's own identity. It commits under the enrollment lock
  // and only when the identity on disk is still the one the rotation started from.
  await withHostEnrollmentLock(paths.stateDir, async () => {
    const live = readHostIdentityFile(paths);
    if (!live || !hostIdentityKeyTupleEquals(live, current)) {
      throw new HostEnrollmentConflictError(
        "enrollment_conflict",
        `The host identity in ${paths.stateDir} changed during rotation; nothing was overwritten.`,
      );
    }
    writeHostIdentityFile(paths, nextIdentity);
    writeHostEnrollmentFile(paths, {
      version: 1,
      device_id: nextIdentity.deviceId,
      device_generation: cloudResult.device.device_generation,
      owner_user_id: cloudResult.device.owner_user_id,
      label: cloudResult.device.label,
      cloud_url: options.client.target.url,
      relay_url: enrollment?.relay_url ?? null,
      engine_version: enrollment?.engine_version ?? null,
      enrolled_at: enrollment?.enrolled_at ?? nowIso,
      updated_at: nowIso,
    });
  });

  return {
    mode: "host-identity",
    device_id: nextIdentity.deviceId,
    previous_device_generation: current.deviceGeneration,
    device_generation: nextIdentity.deviceGeneration,
    previous_identity_sas: previousFp.sasFingerprint,
    identity_sas: nextFp.sasFingerprint,
    identity_fingerprint_sha256: nextFp.fingerprintSha256,
    device: cloudResult.device,
  };
}

/* ---------------- Coordinated Recoverable Bind / Move / Unbind ---------------- */

function toLocalBindingRecord(
  cloud: CloudAgentThreadBindingRecord,
  provider: string,
  workspaceRoot?: string,
): LocalBindingRecord {
  const wakeMode: LocalBindingWakeThreadMode =
    cloud.wake_thread_mode === "new_thread" ||
    (cloud.engine_thread_id === null && (cloud.inbox_thread_id ?? null) === null)
      ? "new_thread"
      : "inbox";
  const threadId = wakeMode === "new_thread" ? null : (cloud.engine_thread_id ?? cloud.inbox_thread_id ?? null);
  if (wakeMode === "inbox" && !threadId) {
    throw new Error(
      `Binding ${cloud.binding_id} uses wake_thread_mode="inbox" but has no pinned inbox thread_id.`,
    );
  }
  return {
    binding_id: cloud.binding_id,
    binding_epoch: cloud.binding_epoch,
    workspace_id: cloud.primary_workspace_id,
    principal_id: cloud.principal_id,
    engine_env_id: cloud.engine_env_id,
    engine_project_id: cloud.engine_project_id,
    engine_thread_id: threadId,
    wake_thread_mode: wakeMode,
    ...(workspaceRoot ? { workspace_root: workspaceRoot } : {}),
    provider,
    inbound_policy: cloud.inbound_policy,
  };
}

function isDeterministicClientRefusal(error: unknown): boolean {
  return (
    error instanceof HostControlPlaneError &&
    error.status >= 400 &&
    error.status < 500 &&
    error.status !== 408 &&
    error.status !== 429
  );
}

export interface CoordinatedBindOptions {
  readonly client: HostControlPlaneClient;
  readonly stateDir?: string;
  readonly ownerSocketPath?: string;
  readonly bindingId?: string;
  readonly principalId: string;
  readonly primaryWorkspaceId: string;
  readonly engineEnvId: string;
  readonly engineProjectId: string;
  readonly engineThreadId?: string | null;
  readonly wakeThreadMode?: LocalBindingWakeThreadMode;
  readonly workspaceRoot?: string;
  readonly provider?: string;
  readonly inboundPolicy?: InboundPolicy;
  readonly expectedBindingEpoch?: number;
  readonly nowMs?: () => number;
}

export interface CoordinatedBindResult {
  readonly binding: CloudAgentThreadBindingRecord | null;
  readonly local_binding: LocalBindingRecord;
  readonly reconciled: boolean;
}

export async function bindHostAgentThread(
  options: CoordinatedBindOptions,
): Promise<CoordinatedBindResult> {
  const nowIso = new Date((options.nowMs ?? Date.now)()).toISOString();
  const ctx = await loadRequiredHostAdminContext({
    stateDir: options.stateDir,
    ownerSocketPath: options.ownerSocketPath,
  });
  const paths = ensurePendingReconciliationPaths({
    stateDir: options.stateDir,
    ownerSocketPath: options.ownerSocketPath,
  });
  const identity = { deviceId: ctx.deviceId, deviceGeneration: ctx.deviceGeneration };
  const effectiveOwnerSocket = ctx.ownerSocketPath;

  const principalId = options.principalId.toLowerCase();
  const primaryWorkspaceId = options.primaryWorkspaceId.toLowerCase();
  const provider = options.provider ?? "codex";
  const inboundPolicy: InboundPolicy = options.inboundPolicy ?? "owner_only";
  const wakeThreadMode: LocalBindingWakeThreadMode = options.wakeThreadMode ?? "inbox";
  const engineThreadId =
    wakeThreadMode === "new_thread"
      ? null
      : typeof options.engineThreadId === "string" && options.engineThreadId.trim().length > 0
        ? options.engineThreadId.trim()
        : null;
  if (wakeThreadMode === "inbox" && !engineThreadId) {
    throw new Error('Binding with wake_thread_mode="inbox" requires --engine-thread-id <id>.');
  }
  if (wakeThreadMode === "new_thread" && options.engineThreadId !== undefined && options.engineThreadId !== null) {
    throw new Error('Binding with wake_thread_mode="new_thread" must not specify --engine-thread-id.');
  }
  const workspaceRoot =
    typeof options.workspaceRoot === "string" && options.workspaceRoot.trim().length > 0
      ? options.workspaceRoot.trim()
      : undefined;

  const pendingList = readPendingReconciliations(paths);
  const existingPending = pendingList.find(
    (entry) =>
      entry.action === "bind" &&
      ((options.bindingId && entry.binding_id === options.bindingId.toLowerCase()) ||
        (entry.principal_id === principalId && entry.primary_workspace_id === primaryWorkspaceId)),
  );

  // Resume local-pending phase without repeating cloud write.
  if (
    existingPending &&
    existingPending.phase === "cloud_committed_local_pending" &&
    existingPending.device_id === identity.deviceId &&
    existingPending.device_generation === identity.deviceGeneration &&
    existingPending.engine_env_id === options.engineEnvId &&
    existingPending.engine_project_id === options.engineProjectId &&
    (existingPending.engine_thread_id ?? null) === engineThreadId &&
    (existingPending.wake_thread_mode ?? "inbox") === wakeThreadMode &&
    existingPending.cloud_binding_epoch !== undefined
  ) {
    const localRecord: LocalBindingRecord = {
      binding_id: existingPending.binding_id,
      binding_epoch: existingPending.cloud_binding_epoch,
      workspace_id: primaryWorkspaceId,
      principal_id: principalId,
      engine_env_id: options.engineEnvId,
      engine_project_id: options.engineProjectId,
      engine_thread_id: engineThreadId,
      wake_thread_mode: wakeThreadMode,
      ...(existingPending.workspace_root ?? workspaceRoot
        ? { workspace_root: existingPending.workspace_root ?? workspaceRoot }
        : {}),
      provider: existingPending.provider ?? provider,
      inbound_policy: existingPending.inbound_policy ?? inboundPolicy,
    };
    try {
      const confirmed = await addOrUpdateBindingViaBroker(effectiveOwnerSocket, localRecord);
      clearPendingReconciliation(paths, existingPending.binding_id, "bind");
      return { binding: null, local_binding: confirmed, reconciled: true };
    } catch (error) {
      const updated: PendingBindingReconciliation = {
        ...existingPending,
        updated_at: nowIso,
        last_error: error instanceof Error ? error.message : String(error),
      };
      upsertPendingReconciliation(paths, updated);
      throw new HostReconciliationPendingError(
        updated,
        `Cloud binding ${updated.binding_id} (epoch ${updated.cloud_binding_epoch}) is committed, but local Broker confirmation failed: ${updated.last_error}. Re-run "cswarm host bind" once Host Broker is reachable to finish reconciling.`,
      );
    }
  }

  // Recover from ambiguous cloud transport failure on a prior CAS-update intent by checking cloud truth first.
  if (
    existingPending &&
    existingPending.phase === "intent" &&
    existingPending.expected_binding_epoch !== undefined &&
    existingPending.expected_binding_epoch === options.expectedBindingEpoch
  ) {
    const cloudBindings = await options.client.listMyAgentThreadBindings();
    const live = cloudBindings.find(
      (b) =>
        b.binding_id === existingPending.binding_id &&
        b.revoked_at === null &&
        b.binding_epoch === options.expectedBindingEpoch! + 1 &&
        b.device_id === identity.deviceId &&
        b.device_generation === identity.deviceGeneration &&
        b.engine_env_id === options.engineEnvId &&
        b.engine_project_id === options.engineProjectId &&
        (b.engine_thread_id ?? null) === engineThreadId &&
        (b.wake_thread_mode ?? "inbox") === wakeThreadMode,
    );
    if (live) {
      const promoted: PendingBindingReconciliation = {
        ...existingPending,
        phase: "cloud_committed_local_pending",
        cloud_binding_epoch: live.binding_epoch,
        inbound_policy: live.inbound_policy,
        updated_at: nowIso,
        last_error: undefined,
      };
      upsertPendingReconciliation(paths, promoted);
      const localRecord = toLocalBindingRecord(
        live,
        existingPending.provider ?? provider,
        existingPending.workspace_root ?? workspaceRoot,
      );
      try {
        const confirmed = await addOrUpdateBindingViaBroker(effectiveOwnerSocket, localRecord);
        clearPendingReconciliation(paths, live.binding_id, "bind");
        return { binding: live, local_binding: confirmed, reconciled: true };
      } catch (error) {
        const failedPending: PendingBindingReconciliation = {
          ...promoted,
          updated_at: nowIso,
          last_error: error instanceof Error ? error.message : String(error),
        };
        upsertPendingReconciliation(paths, failedPending);
        throw new HostReconciliationPendingError(
          failedPending,
          `Cloud binding ${live.binding_id} (epoch ${live.binding_epoch}) is committed, but local Broker confirmation failed: ${failedPending.last_error}. Re-run "cswarm host bind" once Host Broker is reachable to finish reconciling.`,
        );
      }
    }
  }

  const bindingId = (options.bindingId ?? existingPending?.binding_id ?? randomUUID()).toLowerCase();
  const intent: PendingBindingReconciliation = {
    action: "bind",
    phase: "intent",
    binding_id: bindingId,
    principal_id: principalId,
    primary_workspace_id: primaryWorkspaceId,
    device_id: identity.deviceId,
    device_generation: identity.deviceGeneration,
    expected_binding_epoch: options.expectedBindingEpoch,
    engine_env_id: options.engineEnvId,
    engine_project_id: options.engineProjectId,
    engine_thread_id: engineThreadId,
    wake_thread_mode: wakeThreadMode,
    ...(workspaceRoot ? { workspace_root: workspaceRoot } : {}),
    provider,
    inbound_policy: inboundPolicy,
    local_action: "add_or_update",
    updated_at: nowIso,
  };
  upsertPendingReconciliation(paths, intent);

  let cloudBinding: CloudAgentThreadBindingRecord;
  try {
    const result = await options.client.bindAgentThread({
      binding_id: bindingId,
      principal_id: principalId,
      primary_workspace_id: primaryWorkspaceId,
      device_id: identity.deviceId,
      device_generation: identity.deviceGeneration,
      engine_env_id: options.engineEnvId,
      engine_project_id: options.engineProjectId,
      ...(wakeThreadMode === "new_thread"
        ? { wake_thread_mode: "new_thread" as const, engine_thread_id: null }
        : { wake_thread_mode: "inbox" as const, engine_thread_id: engineThreadId }),
      inbound_policy: inboundPolicy,
      ...(options.expectedBindingEpoch !== undefined
        ? { expected_binding_epoch: options.expectedBindingEpoch }
        : {}),
    });
    cloudBinding = result.binding;
  } catch (error) {
    if (isDeterministicClientRefusal(error)) {
      clearPendingReconciliation(paths, bindingId, "bind");
    } else {
      upsertPendingReconciliation(paths, {
        ...intent,
        updated_at: nowIso,
        last_error: error instanceof Error ? error.message : String(error),
      });
    }
    throw error;
  }

  const localPending: PendingBindingReconciliation = {
    ...intent,
    phase: "cloud_committed_local_pending",
    binding_id: cloudBinding.binding_id,
    cloud_binding_epoch: cloudBinding.binding_epoch,
    inbound_policy: cloudBinding.inbound_policy,
    updated_at: nowIso,
    last_error: undefined,
  };
  upsertPendingReconciliation(paths, localPending);

  const localRecord = toLocalBindingRecord(cloudBinding, provider, workspaceRoot);
  try {
    const confirmed = await addOrUpdateBindingViaBroker(effectiveOwnerSocket, localRecord);
    clearPendingReconciliation(paths, cloudBinding.binding_id, "bind");
    return {
      binding: cloudBinding,
      local_binding: confirmed,
      reconciled: existingPending !== undefined,
    };
  } catch (error) {
    const failedPending: PendingBindingReconciliation = {
      ...localPending,
      updated_at: nowIso,
      last_error: error instanceof Error ? error.message : String(error),
    };
    upsertPendingReconciliation(paths, failedPending);
    throw new HostReconciliationPendingError(
      failedPending,
      `Cloud binding ${cloudBinding.binding_id} succeeded at epoch ${cloudBinding.binding_epoch}, but local Broker confirmation failed: ${failedPending.last_error}. Pending state persisted; re-run the same command to reconcile cleanly.`,
    );
  }
}

export interface CoordinatedMoveOptions {
  readonly client: HostControlPlaneClient;
  readonly stateDir?: string;
  readonly ownerSocketPath?: string;
  readonly bindingId: string;
  readonly expectedBindingEpoch: number;
  readonly deviceId?: string;
  readonly deviceGeneration?: number;
  readonly engineEnvId: string;
  readonly engineProjectId: string;
  readonly engineThreadId?: string | null;
  readonly wakeThreadMode?: LocalBindingWakeThreadMode;
  readonly workspaceRoot?: string;
  readonly provider?: string;
  readonly inboundPolicy?: InboundPolicy;
  readonly nowMs?: () => number;
}

export interface CoordinatedMoveResult {
  readonly binding: CloudAgentThreadBindingRecord | null;
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly local_action: "add_or_update" | "remove";
  readonly reconciled: boolean;
}

export async function moveHostAgentThreadBinding(
  options: CoordinatedMoveOptions,
): Promise<CoordinatedMoveResult> {
  const nowIso = new Date((options.nowMs ?? Date.now)()).toISOString();
  const ctx = await loadRequiredHostAdminContext({
    stateDir: options.stateDir,
    ownerSocketPath: options.ownerSocketPath,
  });
  const paths = ensurePendingReconciliationPaths({
    stateDir: options.stateDir,
    ownerSocketPath: options.ownerSocketPath,
  });
  const identity = { deviceId: ctx.deviceId, deviceGeneration: ctx.deviceGeneration };
  const effectiveOwnerSocket = ctx.ownerSocketPath;

  const bindingId = options.bindingId.toLowerCase();
  const targetDeviceId = (options.deviceId ?? identity.deviceId).toLowerCase();
  const targetDeviceGeneration = options.deviceGeneration ?? identity.deviceGeneration;
  const provider = options.provider ?? "codex";
  const wakeThreadMode: LocalBindingWakeThreadMode = options.wakeThreadMode ?? "inbox";
  const engineThreadId =
    wakeThreadMode === "new_thread"
      ? null
      : typeof options.engineThreadId === "string" && options.engineThreadId.trim().length > 0
        ? options.engineThreadId.trim()
        : null;
  if (wakeThreadMode === "inbox" && !engineThreadId) {
    throw new Error('Move with wake_thread_mode="inbox" requires --engine-thread-id <id>.');
  }
  if (wakeThreadMode === "new_thread" && options.engineThreadId !== undefined && options.engineThreadId !== null) {
    throw new Error('Move with wake_thread_mode="new_thread" must not specify --engine-thread-id.');
  }
  const workspaceRoot =
    typeof options.workspaceRoot === "string" && options.workspaceRoot.trim().length > 0
      ? options.workspaceRoot.trim()
      : undefined;
  const localAction: "add_or_update" | "remove" =
    targetDeviceId === identity.deviceId ? "add_or_update" : "remove";

  const applyLocalMove = async (
    pending: PendingBindingReconciliation,
    cloudBinding: CloudAgentThreadBindingRecord | null,
    reconciled: boolean,
  ): Promise<CoordinatedMoveResult> => {
    try {
      if (localAction === "add_or_update") {
        const localRecord: LocalBindingRecord = cloudBinding
          ? toLocalBindingRecord(
              cloudBinding,
              pending.provider ?? provider,
              pending.workspace_root ?? workspaceRoot,
            )
          : {
              binding_id: bindingId,
              binding_epoch: pending.cloud_binding_epoch!,
              workspace_id: pending.primary_workspace_id!,
              principal_id: pending.principal_id!,
              engine_env_id: options.engineEnvId,
              engine_project_id: options.engineProjectId,
              engine_thread_id: engineThreadId,
              wake_thread_mode: wakeThreadMode,
              ...(pending.workspace_root ?? workspaceRoot
                ? { workspace_root: pending.workspace_root ?? workspaceRoot }
                : {}),
              provider: pending.provider ?? provider,
              inbound_policy: pending.inbound_policy ?? options.inboundPolicy ?? "owner_only",
            };
        await addOrUpdateBindingViaBroker(effectiveOwnerSocket, localRecord);
      } else {
        await removeBindingViaBroker(effectiveOwnerSocket, bindingId, "epoch_bump");
      }
      clearPendingReconciliation(paths, bindingId, "move");
      return {
        binding: cloudBinding,
        binding_id: bindingId,
        binding_epoch: cloudBinding?.binding_epoch ?? pending.cloud_binding_epoch!,
        local_action: localAction,
        reconciled,
      };
    } catch (error) {
      const failedPending: PendingBindingReconciliation = {
        ...pending,
        updated_at: nowIso,
        last_error: error instanceof Error ? error.message : String(error),
      };
      upsertPendingReconciliation(paths, failedPending);
      throw new HostReconciliationPendingError(
        failedPending,
        `Cloud move for binding ${bindingId} committed at epoch ${failedPending.cloud_binding_epoch}, but local Broker confirmation failed: ${failedPending.last_error}. Pending state persisted; re-run the same command to reconcile cleanly.`,
      );
    }
  };

  const existingPending = readPendingReconciliations(paths).find(
    (entry) => entry.action === "move" && entry.binding_id === bindingId,
  );

  // Resume local confirmation directly if cloud move already committed in a prior attempt.
  if (
    existingPending &&
    existingPending.phase === "cloud_committed_local_pending" &&
    existingPending.device_id === targetDeviceId &&
    existingPending.device_generation === targetDeviceGeneration &&
    existingPending.engine_env_id === options.engineEnvId &&
    existingPending.engine_project_id === options.engineProjectId &&
    (existingPending.engine_thread_id ?? null) === engineThreadId &&
    (existingPending.wake_thread_mode ?? "inbox") === wakeThreadMode &&
    existingPending.cloud_binding_epoch !== undefined &&
    (existingPending.expected_binding_epoch === options.expectedBindingEpoch ||
      existingPending.cloud_binding_epoch === options.expectedBindingEpoch)
  ) {
    return await applyLocalMove(existingPending, null, true);
  }

  // Recover from ambiguous cloud transport failure on a prior intent by inspecting cloud truth first.
  if (
    existingPending &&
    existingPending.phase === "intent" &&
    existingPending.expected_binding_epoch === options.expectedBindingEpoch
  ) {
    const cloudBindings = await options.client.listMyAgentThreadBindings();
    const live = cloudBindings.find((b) => b.binding_id === bindingId);
    if (
      live &&
      live.revoked_at === null &&
      live.binding_epoch === options.expectedBindingEpoch + 1 &&
      live.device_id === targetDeviceId &&
      live.device_generation === targetDeviceGeneration &&
      live.engine_env_id === options.engineEnvId &&
      live.engine_project_id === options.engineProjectId &&
      (live.engine_thread_id ?? null) === engineThreadId &&
      (live.wake_thread_mode ?? "inbox") === wakeThreadMode
    ) {
      const promoted: PendingBindingReconciliation = {
        ...existingPending,
        phase: "cloud_committed_local_pending",
        principal_id: live.principal_id,
        primary_workspace_id: live.primary_workspace_id,
        cloud_binding_epoch: live.binding_epoch,
        inbound_policy: live.inbound_policy,
        local_action: localAction,
        updated_at: nowIso,
        last_error: undefined,
      };
      upsertPendingReconciliation(paths, promoted);
      return await applyLocalMove(promoted, live, true);
    }
  }

  const intent: PendingBindingReconciliation = {
    action: "move",
    phase: "intent",
    binding_id: bindingId,
    device_id: targetDeviceId,
    device_generation: targetDeviceGeneration,
    expected_binding_epoch: options.expectedBindingEpoch,
    engine_env_id: options.engineEnvId,
    engine_project_id: options.engineProjectId,
    engine_thread_id: engineThreadId,
    wake_thread_mode: wakeThreadMode,
    ...(workspaceRoot ? { workspace_root: workspaceRoot } : {}),
    provider,
    inbound_policy: options.inboundPolicy,
    local_action: localAction,
    updated_at: nowIso,
  };
  upsertPendingReconciliation(paths, intent);

  let cloudBinding: CloudAgentThreadBindingRecord;
  try {
    const result = await options.client.moveAgentThreadBinding({
      binding_id: bindingId,
      expected_binding_epoch: options.expectedBindingEpoch,
      device_id: targetDeviceId,
      device_generation: targetDeviceGeneration,
      engine_env_id: options.engineEnvId,
      engine_project_id: options.engineProjectId,
      ...(wakeThreadMode === "new_thread"
        ? { wake_thread_mode: "new_thread" as const, engine_thread_id: null }
        : { wake_thread_mode: "inbox" as const, engine_thread_id: engineThreadId }),
      ...(options.inboundPolicy !== undefined ? { inbound_policy: options.inboundPolicy } : {}),
    });
    cloudBinding = result.binding;
  } catch (error) {
    if (isDeterministicClientRefusal(error)) {
      clearPendingReconciliation(paths, bindingId, "move");
    } else {
      upsertPendingReconciliation(paths, {
        ...intent,
        updated_at: nowIso,
        last_error: error instanceof Error ? error.message : String(error),
      });
    }
    throw error;
  }

  const localPending: PendingBindingReconciliation = {
    ...intent,
    phase: "cloud_committed_local_pending",
    principal_id: cloudBinding.principal_id,
    primary_workspace_id: cloudBinding.primary_workspace_id,
    cloud_binding_epoch: cloudBinding.binding_epoch,
    inbound_policy: cloudBinding.inbound_policy,
    updated_at: nowIso,
    last_error: undefined,
  };
  upsertPendingReconciliation(paths, localPending);

  return await applyLocalMove(localPending, cloudBinding, false);
}

export interface CoordinatedUnbindOptions {
  readonly client: HostControlPlaneClient;
  readonly stateDir?: string;
  readonly ownerSocketPath?: string;
  readonly bridgeStatusPath?: string;
  readonly force?: boolean;
  readonly wakeDrainTimeoutMs?: number;
  readonly bindingId: string;
  readonly expectedBindingEpoch: number;
  readonly nowMs?: () => number;
}

export interface CoordinatedUnbindResult {
  readonly binding: CloudAgentThreadBindingRecord | null;
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly local_removed: boolean;
  readonly provider_drained: boolean;
  readonly provider_stops: readonly BindingProviderStopReceipt[];
  readonly wake_lease_drained: boolean;
  readonly wake_drain_receipt: SeatDrainReceipt | null;
  readonly reconciled: boolean;
}

function readAndValidateBridgeStatus(
  bridgeStatusPath: string,
  nowMs: number,
):
  | { readonly ok: true; readonly status: NonNullable<ReturnType<typeof readBridgeStatusFile>> }
  | { readonly ok: false; readonly error: string } {
  let bridgeStatus: ReturnType<typeof readBridgeStatusFile>;
  try {
    bridgeStatus = readBridgeStatusFile(bridgeStatusPath);
  } catch (err) {
    return {
      ok: false,
      error: `Unable to read bridge status file ${bridgeStatusPath}: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  if (!bridgeStatus) {
    return {
      ok: false,
      error: `Bridge status file ${bridgeStatusPath} does not exist; cannot verify wake-lease drain.`,
    };
  }
  const updatedMs = typeof bridgeStatus.updated_at === "string" ? Date.parse(bridgeStatus.updated_at) : Number.NaN;
  if (!Number.isFinite(updatedMs) || nowMs - updatedMs > 60_000 || updatedMs - nowMs > 60_000) {
    return {
      ok: false,
      error: `Bridge status file ${bridgeStatusPath} is stale, future-dated, or invalid (state=${String(bridgeStatus.state)}, updated_at=${String(bridgeStatus.updated_at)}); cannot verify wake-lease drain.`,
    };
  }
  const rawWake = bridgeStatus.wake_router as unknown;
  if (!rawWake || typeof rawWake !== "object" || Array.isArray(rawWake)) {
    return {
      ok: false,
      error: `Bridge status file ${bridgeStatusPath} has missing or malformed wake_router state; cannot verify wake-lease drain.`,
    };
  }
  const wakeObj = rawWake as Record<string, unknown>;
  if (!Array.isArray(wakeObj.seats)) {
    return {
      ok: false,
      error: `Bridge status file ${bridgeStatusPath} has missing or malformed wake_router.seats array; cannot verify wake-lease drain.`,
    };
  }
  for (const rawSeat of wakeObj.seats) {
    if (!rawSeat || typeof rawSeat !== "object" || Array.isArray(rawSeat)) {
      return {
        ok: false,
        error: `Bridge status file ${bridgeStatusPath} contains a non-object entry in wake_router.seats; cannot verify wake-lease drain.`,
      };
    }
    const seat = rawSeat as Record<string, unknown>;
    if (
      typeof seat.binding_id !== "string" ||
      seat.binding_id.trim().length === 0 ||
      typeof seat.state !== "string" ||
      seat.state.trim().length === 0 ||
      (seat.lease_generation !== null &&
        seat.lease_generation !== undefined &&
        (typeof seat.lease_generation !== "number" || !Number.isFinite(seat.lease_generation)))
    ) {
      return {
        ok: false,
        error: `Bridge status file ${bridgeStatusPath} contains a malformed seat entry in wake_router.seats; cannot verify wake-lease drain.`,
      };
    }
  }
  if (wakeObj.drained_bindings !== undefined) {
    if (!wakeObj.drained_bindings || typeof wakeObj.drained_bindings !== "object" || Array.isArray(wakeObj.drained_bindings)) {
      return {
        ok: false,
        error: `Bridge status file ${bridgeStatusPath} has malformed wake_router.drained_bindings; cannot verify wake-lease drain.`,
      };
    }
    for (const [mapKey, rawReceipt] of Object.entries(wakeObj.drained_bindings as Record<string, unknown>)) {
      if (!rawReceipt || typeof rawReceipt !== "object" || Array.isArray(rawReceipt)) {
        return {
          ok: false,
          error: `Bridge status file ${bridgeStatusPath} contains a non-object drain receipt in wake_router.drained_bindings; cannot verify wake-lease drain.`,
        };
      }
      const rec = rawReceipt as Record<string, unknown>;
      const drainedAtMs = typeof rec.drained_at === "string" ? Date.parse(rec.drained_at) : Number.NaN;
      if (
        typeof rec.binding_id !== "string" ||
        rec.binding_id.trim().length === 0 ||
        mapKey !== rec.binding_id.toLowerCase() ||
        typeof rec.lease_released !== "boolean" ||
        (rec.lease_expires_at_ms !== null &&
          (typeof rec.lease_expires_at_ms !== "number" || !Number.isFinite(rec.lease_expires_at_ms))) ||
        !Number.isFinite(drainedAtMs) ||
        (rec.error !== null && typeof rec.error !== "string")
      ) {
        return {
          ok: false,
          error: `Bridge status file ${bridgeStatusPath} contains a malformed drain receipt for key "${mapKey}" in wake_router.drained_bindings; cannot verify wake-lease drain.`,
        };
      }
    }
  }
  return { ok: true, status: bridgeStatus };
}

function readBridgeWakeDrainStatus(
  bridgeStatusPath: string,
  bindingId: string,
  nowMs: number,
): {
  readonly enrolled: boolean;
  readonly drained: boolean;
  readonly receipt: SeatDrainReceipt | null;
  readonly error: string | null;
} {
  const validated = readAndValidateBridgeStatus(bridgeStatusPath, nowMs);
  if (!validated.ok) {
    return {
      enrolled: true,
      drained: false,
      receipt: null,
      error: validated.error,
    };
  }
  const bridgeStatus = validated.status;
  const wakeRouter = bridgeStatus.wake_router!;
  const key = bindingId.toLowerCase();
  const receipt = wakeRouter.drained_bindings?.[key] ?? null;
  const seat = wakeRouter.seats.find((s) => s.binding_id.toLowerCase() === key);
  if (receipt) {
    if (receipt.lease_released) {
      return { enrolled: true, drained: true, receipt, error: null };
    }
    if (typeof receipt.lease_expires_at_ms === "number" && nowMs >= receipt.lease_expires_at_ms) {
      return { enrolled: true, drained: true, receipt, error: null };
    }
    return {
      enrolled: true,
      drained: false,
      receipt,
      error:
        receipt.error ??
        `Wake lease for binding ${bindingId} did not release cleanly (lease expires at ${
          receipt.lease_expires_at_ms ? new Date(receipt.lease_expires_at_ms).toISOString() : "unknown"
        }).`,
    };
  }
  if (!seat) {
    return { enrolled: false, drained: true, receipt: null, error: null };
  }
  if (
    (seat.state === "stopped" || seat.state === "lease_lost" || seat.state === "credential_stopped") &&
    seat.lease_generation === null
  ) {
    return { enrolled: true, drained: true, receipt: null, error: null };
  }
  return {
    enrolled: true,
    drained: false,
    receipt: null,
    error: `Bridge wake worker for binding ${bindingId} is still in state "${seat.state}" (waiting for fence_binding drain).`,
  };
}

function validateBridgeStatusFileBeforeRemove(
  bridgeStatusPath: string,
  nowMs: number,
): string | null {
  const validated = readAndValidateBridgeStatus(bridgeStatusPath, nowMs);
  return validated.ok ? null : validated.error;
}

export async function unbindHostAgentThread(
  options: CoordinatedUnbindOptions,
): Promise<CoordinatedUnbindResult> {
  const nowFn = options.nowMs ?? Date.now;
  const nowIso = new Date(nowFn()).toISOString();
  const effectiveOwnerSocket = resolveEffectiveOwnerSocketPath(options);
  const paths = ensurePendingReconciliationPaths({
    stateDir: options.stateDir,
    ownerSocketPath: options.ownerSocketPath,
  });
  const bindingId = options.bindingId.toLowerCase();

  const applyLocalUnbind = async (
    pending: PendingBindingReconciliation,
    cloudBinding: CloudAgentThreadBindingRecord | null,
    reconciled: boolean,
  ): Promise<CoordinatedUnbindResult> => {
    let requiresWakeDrain: boolean | undefined = pending.requires_wake_drain;
    if (cloudBinding?.inbound_policy === "workspace_untrusted") {
      requiresWakeDrain = true;
    }
    try {
      // Inspect and validate the entire Broker `bindings` list BEFORE removal when not forcing so a
      // transient `status` failure, malformed row, duplicate entry, or unverified policy can NEVER
      // bypass wake-drain verification and proceed to `remove_local_binding`.
      if (options.force !== true) {
        let preStatus: Awaited<ReturnType<typeof getBrokerOwnerStatus>>;
        try {
          preStatus = await getBrokerOwnerStatus(effectiveOwnerSocket, 2_000);
        } catch (statusErr) {
          const msg = statusErr instanceof Error ? statusErr.message : String(statusErr);
          throw new Error(
            `Cannot establish binding policy for ${bindingId} before local removal (Broker status RPC failed: ${msg}). Retry "cswarm host unbind" once Broker status succeeds (or pass --force).`,
          );
        }
        if (!preStatus || !Array.isArray(preStatus.bindings)) {
          throw new Error(
            `Cannot establish binding policy for ${bindingId} before local removal (Broker status RPC returned malformed bindings list).`,
          );
        }
        const seenBindingIds = new Set<string>();
        const matches: Array<{ readonly binding_id: string; readonly inbound_policy: string }> = [];
        for (const rawEntry of preStatus.bindings as unknown[]) {
          if (!rawEntry || typeof rawEntry !== "object" || Array.isArray(rawEntry)) {
            throw new Error(
              `Cannot establish binding policy for ${bindingId} before local removal (Broker status RPC returned a non-object binding entry).`,
            );
          }
          const rec = rawEntry as Record<string, unknown>;
          if (typeof rec.binding_id !== "string" || rec.binding_id.trim().length === 0) {
            throw new Error(
              `Cannot establish binding policy for ${bindingId} before local removal (Broker status RPC returned a binding entry missing binding_id).`,
            );
          }
          if (rec.inbound_policy !== "owner_only" && rec.inbound_policy !== "workspace_untrusted") {
            throw new Error(
              `Cannot establish binding policy for ${bindingId} before local removal (Broker status RPC returned unknown inbound_policy "${String(rec.inbound_policy)}" for binding ${rec.binding_id}).`,
            );
          }
          const normalizedRowId = rec.binding_id.toLowerCase();
          if (seenBindingIds.has(normalizedRowId)) {
            throw new Error(
              `Cannot establish binding policy for ${bindingId} before local removal (Broker status RPC returned duplicate entries for binding ${rec.binding_id}).`,
            );
          }
          seenBindingIds.add(normalizedRowId);
          if (normalizedRowId === bindingId) {
            matches.push({ binding_id: rec.binding_id, inbound_policy: rec.inbound_policy });
          }
        }
        const match = matches[0];
        if (match) {
          if (match.inbound_policy === "workspace_untrusted") {
            requiresWakeDrain = true;
          } else if (match.inbound_policy === "owner_only" && requiresWakeDrain !== true) {
            requiresWakeDrain = false;
          }
        } else if (requiresWakeDrain === undefined) {
          if (cloudBinding?.inbound_policy === "owner_only") {
            requiresWakeDrain = false;
          } else {
            requiresWakeDrain = true;
          }
        }
      }

      if (requiresWakeDrain !== false && options.force !== true) {
        if (!options.bridgeStatusPath) {
          throw new Error(
            `Binding ${bindingId} requires wake-lease drain verification; pass --bridge-status-file <path> before unbinding (or pass --force).`,
          );
        }
        // Validate that --bridge-status-file is present, valid, has wake_router state, and is
        // fresh BEFORE calling remove_local_binding so a broken/stale path never removes the binding first.
        const preBridgeErr = validateBridgeStatusFileBeforeRemove(options.bridgeStatusPath, nowFn());
        if (preBridgeErr) {
          throw new Error(preBridgeErr);
        }
      }

      // Durably record `requires_wake_drain` BEFORE invoking `remove_local_binding` so an
      // interruption after local removal cannot leave a retry without the drain requirement.
      if (requiresWakeDrain !== undefined && pending.requires_wake_drain !== requiresWakeDrain) {
        upsertPendingReconciliation(paths, {
          ...pending,
          requires_wake_drain: requiresWakeDrain,
          updated_at: nowIso,
        });
      }

      const res = await removeBindingViaBroker(effectiveOwnerSocket, bindingId, "local_unbind", 5_000, {
        force: options.force === true,
      });
      const providerDrained = res.provider_drained === true;
      if (!providerDrained && options.force !== true) {
        const failedThreads = (res.provider_stops ?? [])
          .filter((s) => !s.stopped)
          .map((s) => `${s.thread_id} (${s.outcome}${s.error ? `: ${s.error}` : ""})`)
          .join(", ");
        throw new Error(
          `Exclusive unbind drain incomplete: provider teardown not confirmed for [${failedThreads || bindingId}]. Binding remains fenced; retry "cswarm host unbind" until provider exits.`,
        );
      }

      let wakeLeaseDrained = false;
      let wakeDrainReceipt: SeatDrainReceipt | null = null;
      if (options.bridgeStatusPath) {
        const deadline = nowFn() + Math.max(0, options.wakeDrainTimeoutMs ?? 3_000);
        let check = readBridgeWakeDrainStatus(options.bridgeStatusPath, bindingId, nowFn());
        while (!check.drained && nowFn() < deadline) {
          await new Promise((r) => setTimeout(r, 100));
          check = readBridgeWakeDrainStatus(options.bridgeStatusPath, bindingId, nowFn());
        }
        wakeLeaseDrained = check.drained;
        wakeDrainReceipt = check.receipt;
        if (!wakeLeaseDrained && options.force !== true) {
          throw new Error(
            check.error ??
              `Wake lease for binding ${bindingId} has not been released or expired in ${options.bridgeStatusPath}.`,
          );
        }
      }

      clearPendingReconciliation(paths, bindingId, "unbind");
      return {
        binding: cloudBinding,
        binding_id: bindingId,
        binding_epoch: cloudBinding?.binding_epoch ?? pending.cloud_binding_epoch ?? options.expectedBindingEpoch + 1,
        local_removed: res.removed,
        provider_drained: providerDrained,
        provider_stops: res.provider_stops ?? [],
        wake_lease_drained: wakeLeaseDrained,
        wake_drain_receipt: wakeDrainReceipt,
        reconciled,
      };
    } catch (error) {
      const failedPending: PendingBindingReconciliation = {
        ...pending,
        ...(requiresWakeDrain !== undefined ? { requires_wake_drain: requiresWakeDrain } : {}),
        updated_at: nowIso,
        last_error: error instanceof Error ? error.message : String(error),
      };
      upsertPendingReconciliation(paths, failedPending);
      throw new HostReconciliationPendingError(
        failedPending,
        `Cloud unbind for binding ${bindingId} succeeded at epoch ${failedPending.cloud_binding_epoch}, but local Broker/Bridge drain failed: ${failedPending.last_error}. Pending state persisted; re-run "cswarm host unbind" to reconcile cleanly.`,
      );
    }
  };

  const existingPending = readPendingReconciliations(paths).find(
    (entry) => entry.action === "unbind" && entry.binding_id === bindingId,
  );

  if (existingPending && existingPending.phase === "cloud_committed_local_pending") {
    return await applyLocalUnbind(existingPending, null, true);
  }

  if (
    existingPending &&
    existingPending.phase === "intent" &&
    existingPending.expected_binding_epoch === options.expectedBindingEpoch
  ) {
    const cloudBindings = await options.client.listMyAgentThreadBindings();
    const target = cloudBindings.find((b) => b.binding_id === bindingId);
    if (target && target.revoked_at !== null) {
      const promoted: PendingBindingReconciliation = {
        ...existingPending,
        phase: "cloud_committed_local_pending",
        cloud_binding_epoch: target.binding_epoch,
        local_action: "remove",
        updated_at: nowIso,
        last_error: undefined,
      };
      upsertPendingReconciliation(paths, promoted);
      return await applyLocalUnbind(promoted, target, true);
    }
  }

  const intent: PendingBindingReconciliation = {
    action: "unbind",
    phase: "intent",
    binding_id: bindingId,
    expected_binding_epoch: options.expectedBindingEpoch,
    local_action: "remove",
    updated_at: nowIso,
  };
  upsertPendingReconciliation(paths, intent);

  let cloudBinding: CloudAgentThreadBindingRecord;
  try {
    const result = await options.client.unbindAgentThread({
      binding_id: bindingId,
      expected_binding_epoch: options.expectedBindingEpoch,
    });
    cloudBinding = result.binding;
  } catch (error) {
    if (isDeterministicClientRefusal(error)) {
      clearPendingReconciliation(paths, bindingId, "unbind");
    } else {
      upsertPendingReconciliation(paths, {
        ...intent,
        updated_at: nowIso,
        last_error: error instanceof Error ? error.message : String(error),
      });
    }
    throw error;
  }

  const localPending: PendingBindingReconciliation = {
    ...intent,
    phase: "cloud_committed_local_pending",
    cloud_binding_epoch: cloudBinding.binding_epoch,
    updated_at: nowIso,
    last_error: undefined,
  };
  upsertPendingReconciliation(paths, localPending);

  return await applyLocalUnbind(localPending, cloudBinding, false);
}

/* ---------------- Host Status Inspection ---------------- */

export interface HostStatusReport {
  readonly enrolled: boolean;
  readonly state_dir: string;
  readonly host: {
    readonly device_id: string;
    readonly device_generation: number;
    readonly owner_user_id: string | null;
    readonly label: string | null;
    readonly identity_fingerprint_sha256: string;
    readonly identity_sas_fingerprint: string;
    readonly cloud_url: string | null;
  } | null;
  readonly readiness: {
    readonly engine: {
      readonly ready: boolean;
      readonly endpoint: string | null;
      readonly error: string | null;
    };
    readonly broker_ipc: {
      readonly ready: boolean;
      readonly owner_socket: string;
      readonly bridge_socket: string;
      readonly restart_count: number;
      readonly error: string | null;
    };
    readonly relay: {
      readonly ready: boolean;
      readonly authenticated: boolean;
      readonly state: string;
      readonly relay_url: string | null;
      readonly ticket_expires_at: string | null;
      readonly ticket_expires_at_sec: number | null;
      readonly active_binding_count: number;
      readonly last_connected_at: string | null;
      readonly last_error: string | null;
    };
  };
  readonly approved_control_keys: ReadonlyArray<{
    readonly key_id: string;
    readonly label: string;
    readonly algorithm: string;
    readonly fingerprint_sha256: string;
    readonly sas_fingerprint: string;
    readonly approved_at: string;
  }>;
  readonly bound_seats: readonly LocalBindingRecord[];
  readonly pending_reconciliations: readonly PendingBindingReconciliation[];
}

function isPidAlive(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException)?.code === "EPERM";
  }
}

export interface InspectHostStatusOptions {
  readonly stateDir?: string;
  readonly ownerSocketPath?: string;
  readonly bridgeStatusPath?: string;
  readonly engineUrl?: string;
  readonly engineToken?: string;
  readonly engineTokenFile?: string;
  readonly engineTransport?: EngineTransport;
  readonly fetcher?: typeof fetch;
  readonly nowMs?: () => number;
}

export async function inspectHostStatus(
  options: InspectHostStatusOptions = {},
): Promise<HostStatusReport> {
  const nowSec = Math.floor((options.nowMs ?? Date.now)() / 1000);
  const paths = resolveHostStatePaths(options.stateDir);
  const safeRead = <T>(fn: () => T, fallback: T): T => {
    try {
      return fn();
    } catch (error) {
      if (isInaccessibleBrokerStateError(error)) return fallback;
      throw error;
    }
  };
  const explicitOwnerSocket =
    options.ownerSocketPath?.trim() ||
    process.env.CS_HOST_OWNER_SOCKET?.trim() ||
    process.env.COMMONSWARM_HOST_OWNER_SOCKET?.trim() ||
    undefined;
  const identity = safeRead(() => readHostIdentityFile(paths), null);
  const enrollment = safeRead(() => readHostEnrollmentFile(paths), null);
  const persistedRuntime = safeRead(() => readPersistedRuntimeStatus(paths), null);
  const persistedBridge = options.bridgeStatusPath
    ? readBridgeStatusFile(options.bridgeStatusPath)
    : null;
  const adminPendingPaths =
    explicitOwnerSocket && identity === null
      ? resolveHostStatePaths(defaultOwnerAdminStateDir())
      : paths;
  const pendingReconciliations = safeRead(() => readPendingReconciliations(adminPendingPaths), []);
  const effectiveOwnerSocket = explicitOwnerSocket ?? persistedRuntime?.broker.owner_socket ?? paths.ownerSocketPath;
  const effectiveBridgeSocket = persistedBridge?.bridge_socket ?? persistedRuntime?.broker.bridge_socket ?? paths.bridgeSocketPath;

  const hasDirectEngineProbe = Boolean(
    options.engineTransport || (options.engineUrl && (options.engineToken || options.engineTokenFile)),
  );
  const supervisorAlivePrecheck =
    persistedRuntime !== null &&
    persistedRuntime.state === "running" &&
    isPidAlive(persistedRuntime.pid);
  const shouldProbeEngineViaBroker =
    !hasDirectEngineProbe && (Boolean(explicitOwnerSocket) || !supervisorAlivePrecheck);

  // 1. Live Broker IPC readiness probe via owner.sock (and live Broker-side Engine probe in 3-UID mode).
  let brokerStatus: BrokerOwnerStatusResult | null = null;
  let brokerError: string | null = null;
  try {
    brokerStatus = await getBrokerOwnerStatus(effectiveOwnerSocket, 2_500, {
      probeEngine: shouldProbeEngineViaBroker,
    });
  } catch (error) {
    brokerError = error instanceof Error ? error.message : String(error);
  }
  const brokerReady = brokerStatus !== null;

  const hostInfo = identity
    ? (() => {
      const fp = deriveHostIdentityFingerprints(identity.identityPubEd25519);
      return {
        device_id: identity.deviceId,
        device_generation: identity.deviceGeneration,
        owner_user_id: enrollment?.owner_user_id ?? persistedRuntime?.owner_user_id ?? brokerStatus?.owner_user_id ?? null,
        label: enrollment?.label ?? null,
        identity_fingerprint_sha256: fp.fingerprintSha256,
        identity_sas_fingerprint: fp.sasFingerprint,
        cloud_url: enrollment?.cloud_url ?? null,
      };
    })()
    : brokerStatus
    ? (() => {
      const derived = brokerStatus.identity_pubkey_ed25519
        ? deriveHostIdentityFingerprints(brokerStatus.identity_pubkey_ed25519)
        : null;
      return {
        device_id: brokerStatus.device_id,
        device_generation: brokerStatus.device_generation,
        owner_user_id: brokerStatus.owner_user_id ?? null,
        label: hostname() ?? null,
        identity_fingerprint_sha256: brokerStatus.identity_fingerprint_sha256 ?? derived?.fingerprintSha256 ?? "",
        identity_sas_fingerprint: brokerStatus.identity_sas || derived?.sasFingerprint || "",
        cloud_url: null,
      };
    })()
    : null;

  // 2. Engine readiness: active loopback WS Effect RPC `server.probe` when configured, else live runtime snapshot.
  const supervisorAlive =
    persistedRuntime !== null &&
    persistedRuntime.state === "running" &&
    isPidAlive(persistedRuntime.pid);
  const bridgeProcessAlive =
    persistedBridge !== null &&
    persistedBridge.state === "running" &&
    isPidAlive(persistedBridge.pid);

  let engineReady = false;
  let engineEndpoint = options.engineUrl ?? persistedRuntime?.engine.endpoint ?? null;
  let engineError: string | null = null;

  if (options.engineTransport || (options.engineUrl && (options.engineToken || options.engineTokenFile))) {
    let ownedTransport: LoopbackWsEffectRpcTransport | null = null;
    try {
      const transport = options.engineTransport ?? (() => {
        ownedTransport = new LoopbackWsEffectRpcTransport({
          endpointUrl: options.engineUrl!,
          sessionToken: options.engineToken ?? readPrivateEngineTokenFile(options.engineTokenFile!),
          grantedScopes: ["orchestration:read", "orchestration:operate"],
        });
        return ownedTransport;
      })();
      const adapter = new EngineAdapter({
        transport,
        grantedScopes: ["orchestration:read", "orchestration:operate"],
      });
      await adapter.invokeRpc("server.probe", {});
      engineReady = true;
    } catch (error) {
      engineReady = false;
      engineError = error instanceof Error ? error.message : String(error);
    } finally {
      await ownedTransport?.close().catch(() => undefined);
    }
  } else if (brokerReady && brokerStatus?.engine !== undefined) {
    engineReady = brokerStatus.engine.ready;
    engineError = brokerStatus.engine.error;
  } else if (explicitOwnerSocket) {
    // When an explicit --owner-socket was targeted, never fall back to unrelated local stateDir
    // supervisor snapshots if the selected Broker could not provide a live Engine health probe.
    engineReady = false;
    engineError = brokerError ?? "Selected Broker did not return a live Engine health probe.";
  } else if (supervisorAlive && persistedRuntime) {
    engineReady = persistedRuntime.engine.ready;
    engineError = persistedRuntime.engine.last_error;
  } else if (persistedRuntime) {
    engineReady = false;
    engineError = persistedRuntime.state === "stopped"
      ? "Host runtime is stopped."
      : "Host runtime supervisor process is not running.";
  } else {
    engineReady = false;
    engineError = "No active engine probe or running host supervisor found.";
  }

  // 3. Relay authenticated readiness (strictly requires live broker IPC + live bridge/supervisor + unexpired ticket).
  const activeRelaySource = bridgeProcessAlive && persistedBridge
    ? persistedBridge.relay
    : supervisorAlive && persistedRuntime && persistedRuntime.role !== "broker"
    ? persistedRuntime.relay
    : null;
  const ticketExpSec = brokerReady && activeRelaySource
    ? activeRelaySource.ticket_expires_at_sec ?? null
    : null;
  const relayAuthenticated =
    brokerReady &&
    activeRelaySource !== null &&
    activeRelaySource.state === "connected" &&
    ticketExpSec !== null &&
    ticketExpSec > nowSec;
  const activeBindingCount = brokerReady
    ? brokerStatus?.active_binding_ids?.length ??
      (supervisorAlive && persistedRuntime ? persistedRuntime.broker.active_binding_ids.length : brokerStatus?.bindings.length ?? 0)
    : 0;

  const rawApprovedKeys = brokerStatus?.trusted_control_keys ?? safeRead(() => readTrustedControlKeysFile(paths), []);
  const approvedControlKeys = rawApprovedKeys
    .filter((k) => !k.revoked_at)
    .map((k) => {
      const fp = k.algorithm === "ecdsa-p256"
        ? deriveP256ControlKeyFingerprints(k.public_key)
        : deriveHostIdentityFingerprints(k.public_key);
      return {
        key_id: k.key_id,
        label: k.label,
        algorithm: k.algorithm,
        fingerprint_sha256: fp.fingerprintSha256,
        sas_fingerprint: fp.sasFingerprint,
        approved_at: k.approved_at,
      };
    });

  const boundSeats = brokerStatus?.bindings ?? safeRead(() => readLocalBindingsFile(paths), []);

  return {
    enrolled: hostInfo !== null,
    state_dir: paths.stateDir,
    host: hostInfo,
    readiness: {
      engine: {
        ready: engineReady,
        endpoint: engineEndpoint,
        error: engineError,
      },
      broker_ipc: {
        ready: brokerReady,
        owner_socket: effectiveOwnerSocket,
        bridge_socket: effectiveBridgeSocket,
        restart_count: supervisorAlive ? persistedRuntime?.broker.restart_count ?? 0 : 0,
        error: brokerError,
      },
      relay: {
        ready: relayAuthenticated,
        authenticated: relayAuthenticated,
        state: activeRelaySource ? activeRelaySource.state : "offline",
        relay_url: activeRelaySource?.relay_url ?? persistedRuntime?.relay.relay_url ?? enrollment?.relay_url ?? null,
        ticket_expires_at: ticketExpSec !== null ? new Date(ticketExpSec * 1000).toISOString() : null,
        ticket_expires_at_sec: ticketExpSec,
        active_binding_count: activeBindingCount,
        last_connected_at: activeRelaySource?.last_connected_at ?? persistedRuntime?.relay.last_connected_at ?? null,
        last_error: activeRelaySource
          ? activeRelaySource.last_error ?? null
          : brokerReady
          ? "Relay Bridge status unavailable (pass --bridge-status-file when running split processes)."
          : "Host runtime is not running.",
      },
    },
    approved_control_keys: approvedControlKeys,
    bound_seats: boundSeats,
    pending_reconciliations: pendingReconciliations,
  };
}

export function formatHostStatusText(report: HostStatusReport): string {
  const lines: string[] = [];
  if (!report.enrolled || !report.host) {
    lines.push(`Host status: not enrolled (${report.state_dir})`);
    lines.push('Run "cswarm host enroll" to initialize host identity and policy.');
    return lines.join("\n");
  }

  lines.push(
    `Host: ${report.host.label ?? report.host.device_id} (${report.host.device_id}, gen ${report.host.device_generation})`,
  );
  lines.push(`Host SAS: ${report.host.identity_sas_fingerprint}`);
  lines.push(`Host SHA256: ${report.host.identity_fingerprint_sha256}`);
  lines.push("");
  lines.push("Readiness:");
  lines.push(
    `  Engine:     ${report.readiness.engine.ready ? "ready" : "not ready"}${
      report.readiness.engine.endpoint ? ` (${report.readiness.engine.endpoint})` : ""
    }${report.readiness.engine.error ? ` — ${report.readiness.engine.error}` : ""}`,
  );
  lines.push(
    `  Broker IPC: ${report.readiness.broker_ipc.ready ? "ready" : "not ready"} (${report.readiness.broker_ipc.owner_socket})${
      report.readiness.broker_ipc.error ? ` — ${report.readiness.broker_ipc.error}` : ""
    }`,
  );
  lines.push(
    `  Relay:      ${report.readiness.relay.authenticated ? "authenticated" : report.readiness.relay.state}${
      report.readiness.relay.relay_url ? ` (${report.readiness.relay.relay_url})` : ""
    }${
      report.readiness.relay.ticket_expires_at
        ? `, ticket expires ${report.readiness.relay.ticket_expires_at}, active bindings ${report.readiness.relay.active_binding_count}`
        : ""
    }${report.readiness.relay.last_error ? ` — ${report.readiness.relay.last_error}` : ""}`,
  );
  lines.push("");
  lines.push(`Approved control keys (${report.approved_control_keys.length}):`);
  if (report.approved_control_keys.length === 0) {
    lines.push("  (none)");
  } else {
    for (const key of report.approved_control_keys) {
      lines.push(`  - ${key.label} (${key.key_id}) SAS ${key.sas_fingerprint}`);
    }
  }
  lines.push("");
  lines.push(`Bound seats (${report.bound_seats.length}):`);
  if (report.bound_seats.length === 0) {
    lines.push("  (none)");
  } else {
    for (const binding of report.bound_seats) {
      lines.push(
        `  - binding ${binding.binding_id} (epoch ${binding.binding_epoch}) seat ${binding.principal_id} ws ${binding.workspace_id} -> ${binding.engine_env_id}:${binding.engine_thread_id} [${binding.provider}, ${binding.inbound_policy}]`,
      );
    }
  }
  if (report.pending_reconciliations.length > 0) {
    lines.push("");
    lines.push(`Pending reconciliations (${report.pending_reconciliations.length}):`);
    for (const pending of report.pending_reconciliations) {
      lines.push(
        `  - ${pending.action} ${pending.binding_id} (${pending.phase})${
          pending.last_error ? `: ${pending.last_error}` : ""
        }`,
      );
    }
  }
  return lines.join("\n");
}
