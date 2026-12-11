/**
 * Isolated `0700` host state directory management, `0600` private metadata files,
 * and durable pending-reconciliation journal for coordinated bind/move/unbind.
 */
import { randomUUID } from "node:crypto";
import {
  constants as fsConstants,
  chmodSync,
  closeSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  readSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import type { HostDeviceIdentity } from "../broker/crypto.js";
import {
  BrokerPolicyError,
  type HostPolicy,
  type LocalBindingRecord,
  type LocalBindingWakeThreadMode,
  type TrustedControlKeyRecord,
  createDefaultHostPolicy,
  createFreshEnrollmentHostPolicy,
  ensureBrokerStateDir,
  readPrivateBrokerJsonEntrySync,
  readPrivateBrokerJsonSync,
  validateHostPolicy,
  writePrivateBrokerJsonExclusiveSync,
  writePrivateBrokerJsonSync,
} from "../broker/policy.js";
import type { BridgeConnectionState } from "../bridge/relay-bridge.js";
import type { HostWakeRouterStatus } from "../bridge/wake-router.js";
import type { InboundPolicy } from "../engine-adapter/types.js";
import { deriveHostIdentityFingerprints } from "./fingerprints.js";

export function defaultHostStateDir(): string {
  return join(homedir(), ".commonswarm", "host");
}

export interface HostStatePaths {
  readonly stateDir: string;
  readonly identityPath: string;
  readonly policyPath: string;
  readonly bindingsPath: string;
  readonly trustedControlKeysPath: string;
  readonly enrollmentPath: string;
  readonly pendingReconciliationsPath: string;
  readonly runtimeStatusPath: string;
  readonly ownerSocketPath: string;
  readonly bridgeSocketPath: string;
  readonly engineHomeDir: string;
  readonly cliControlKeysDir: string;
}

export function resolveHostStatePaths(stateDir?: string): HostStatePaths {
  const root = resolve(stateDir ?? defaultHostStateDir());
  return {
    stateDir: root,
    identityPath: join(root, "device_identity.json"),
    policyPath: join(root, "policy.json"),
    bindingsPath: join(root, "bindings.json"),
    trustedControlKeysPath: join(root, "trusted_control_keys.json"),
    enrollmentPath: join(root, "host_enrollment.json"),
    pendingReconciliationsPath: join(root, "pending_reconciliations.json"),
    runtimeStatusPath: join(root, "runtime_status.json"),
    ownerSocketPath: join(root, "owner.sock"),
    bridgeSocketPath: join(root, "bridge.sock"),
    engineHomeDir: join(root, "engine"),
    cliControlKeysDir: join(root, "cli_control_keys"),
  };
}

export interface HostEnrollmentMetadata {
  readonly version: 1;
  readonly device_id: string;
  readonly device_generation: number;
  readonly owner_user_id: string;
  readonly label: string;
  /** Where `label` came from: `auto` follows the computer name, `user` was set by a person. Absent before 0.3.21. */
  readonly label_source?: "auto" | "user";
  readonly cloud_url: string;
  readonly relay_url: string | null;
  readonly engine_version: string | null;
  readonly enrolled_at: string;
  readonly updated_at: string;
}

export type PendingReconciliationAction = "bind" | "move" | "unbind";

export type PendingReconciliationPhase =
  | "intent"
  | "cloud_committed_local_pending"
  | "local_committed_cloud_pending";

export interface PendingBindingReconciliation {
  readonly action: PendingReconciliationAction;
  readonly phase: PendingReconciliationPhase;
  readonly binding_id: string;
  readonly principal_id?: string;
  readonly primary_workspace_id?: string;
  readonly device_id?: string;
  readonly device_generation?: number;
  readonly expected_binding_epoch?: number;
  readonly cloud_binding_epoch?: number;
  readonly engine_env_id?: string;
  readonly engine_project_id?: string;
  readonly engine_thread_id?: string | null;
  readonly wake_thread_mode?: LocalBindingWakeThreadMode;
  readonly workspace_root?: string;
  readonly provider?: string;
  readonly inbound_policy?: InboundPolicy;
  readonly requires_wake_drain?: boolean;
  readonly local_action?: "add_or_update" | "remove";
  readonly updated_at: string;
  readonly last_error?: string;
}

export interface PersistedHostRuntimeStatus {
  readonly version: 1;
  readonly pid: number;
  readonly role?: "all" | "broker";
  readonly uid?: number | null;
  readonly hardened?: boolean;
  readonly device_id: string;
  readonly device_generation: number;
  readonly owner_user_id: string;
  readonly state: "starting" | "running" | "stopped";
  readonly started_at: string;
  readonly updated_at: string;
  readonly engine: {
    readonly ready: boolean;
    readonly endpoint: string;
    readonly managed: boolean;
    readonly engine_home?: string;
    readonly engine_home_dev?: number;
    readonly engine_home_ino?: number;
    readonly last_error: string | null;
  };
  readonly broker: {
    readonly ready: boolean;
    readonly owner_socket: string;
    readonly bridge_socket: string;
    readonly restart_count: number;
    readonly active_binding_ids: readonly string[];
  };
  readonly relay: {
    readonly ready: boolean;
    readonly authenticated: boolean;
    readonly state: BridgeConnectionState;
    readonly relay_url: string;
    readonly ticket_expires_at_sec: number | null;
    readonly last_connected_at: string | null;
    readonly last_error: string | null;
  };
  readonly wake_router?: HostWakeRouterStatus;
  readonly last_wake_reload_at?: string | null;
  readonly last_wake_reload_error?: string | null;
}

export interface PersistedBridgeRuntimeStatus {
  readonly version: 1;
  readonly pid: number;
  readonly uid: number | null;
  readonly hardened: boolean;
  readonly bridge_socket: string;
  readonly state: "starting" | "running" | "stopped";
  readonly started_at: string;
  readonly updated_at: string;
  readonly relay: {
    readonly ready: boolean;
    readonly authenticated: boolean;
    readonly state: BridgeConnectionState;
    readonly relay_url: string;
    readonly ticket_expires_at_sec: number | null;
    readonly last_connected_at: string | null;
    readonly last_error: string | null;
  };
  readonly wake_router?: HostWakeRouterStatus;
  readonly last_wake_reload_at?: string | null;
  readonly last_wake_reload_error?: string | null;
}

export function ensureHostStateDir(stateDir?: string): HostStatePaths {
  const paths = resolveHostStatePaths(stateDir);
  const canonical = ensureBrokerStateDir(paths.stateDir);
  if (canonical === paths.stateDir) return paths;
  return resolveHostStatePaths(canonical);
}

export function readHostIdentityFile(paths: HostStatePaths): HostDeviceIdentity | null {
  const identity = readPrivateBrokerJsonSync<HostDeviceIdentity>(paths.identityPath);
  if (!identity) return null;
  // Re-verify Ed25519 bytes and derive fresh byte-based fingerprints rather than trusting stored strings.
  const derived = deriveHostIdentityFingerprints(identity.identityPubEd25519);
  return {
    ...identity,
    identityFingerprintSha256: derived.fingerprintSha256,
    identitySasFingerprint: derived.sasFingerprint,
  };
}

export function writeHostIdentityFile(paths: HostStatePaths, identity: HostDeviceIdentity): void {
  writePrivateBrokerJsonSync(paths.identityPath, identity);
}

/**
 * First publication of `device_identity.json`: an atomic no-replace create. Returns false and
 * leaves the file untouched when an identity is already there, whoever wrote it.
 */
export function createHostIdentityFileExclusive(paths: HostStatePaths, identity: HostDeviceIdentity): boolean {
  return writePrivateBrokerJsonExclusiveSync(paths.identityPath, identity);
}

/** True when both records name the same device, generation, signing key and signed encryption key. */
export function hostIdentityKeyTupleEquals(
  a: Pick<HostDeviceIdentity, "deviceId" | "deviceGeneration" | "identityPubEd25519" | "secretBoxPubX25519" | "secretBoxPubSig">,
  b: Pick<HostDeviceIdentity, "deviceId" | "deviceGeneration" | "identityPubEd25519" | "secretBoxPubX25519" | "secretBoxPubSig">,
): boolean {
  return (
    typeof a.deviceId === "string" && typeof b.deviceId === "string" &&
    a.deviceId.toLowerCase() === b.deviceId.toLowerCase() &&
    a.deviceGeneration === b.deviceGeneration &&
    a.identityPubEd25519 === b.identityPubEd25519 &&
    a.secretBoxPubX25519 === b.secretBoxPubX25519 &&
    a.secretBoxPubSig === b.secretBoxPubSig
  );
}

function pathExistsStrict(filePath: string): boolean {
  try {
    lstatSync(filePath);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== "ENOENT";
  }
}

export function hasExistingHostIdentityOrEnrollment(paths: HostStatePaths): boolean {
  return pathExistsStrict(paths.identityPath) || pathExistsStrict(paths.enrollmentPath);
}

function readHostPolicyEntryStrict(
  policyPath: string,
): { readonly exists: true; readonly value: unknown } | { readonly exists: false } {
  try {
    return readPrivateBrokerJsonEntrySync<unknown>(policyPath);
  } catch (err) {
    if (err instanceof BrokerPolicyError) throw err;
    throw new BrokerPolicyError(
      "invalid_policy",
      `Host policy at ${policyPath} is unreadable or invalid JSON. Restore policy.json or recover host policy explicitly.`,
      400,
    );
  }
}

/**
 * Reads and validates an enrolled host's persisted `policy.json`.
 * Never synthesizes defaults on missing or invalid policy files.
 */
export function readRequiredHostPolicyFile(paths: HostStatePaths): HostPolicy {
  const entry = readHostPolicyEntryStrict(paths.policyPath);
  if (!entry.exists) {
    throw new BrokerPolicyError(
      "missing_policy",
      `Host policy is missing at ${paths.policyPath}. Restore policy.json or recover host policy explicitly.`,
      400,
    );
  }
  return validateHostPolicy(entry.value);
}

export function ensureInitialHostPolicyFile(
  paths: HostStatePaths,
  options?: { readonly freshEnrollment?: boolean },
): {
  readonly policy: HostPolicy;
  readonly created: boolean;
} {
  const entry = readHostPolicyEntryStrict(paths.policyPath);
  if (entry.exists) {
    return { policy: validateHostPolicy(entry.value), created: false };
  }
  if (hasExistingHostIdentityOrEnrollment(paths)) {
    throw new BrokerPolicyError(
      "missing_policy",
      `Host policy is missing for an existing host at ${paths.policyPath}. Restore policy.json or recover host policy explicitly.`,
      400,
    );
  }
  const initial =
    options?.freshEnrollment === true
      ? createFreshEnrollmentHostPolicy()
      : createDefaultHostPolicy();
  const created = writePrivateBrokerJsonExclusiveSync(paths.policyPath, initial);
  if (created) {
    return { policy: initial, created: true };
  }
  // A concurrent writer published policy.json first; preserve and validate it without overwriting.
  return { policy: readRequiredHostPolicyFile(paths), created: false };
}

export function readHostEnrollmentFile(paths: HostStatePaths): HostEnrollmentMetadata | null {
  return readPrivateBrokerJsonSync<HostEnrollmentMetadata>(paths.enrollmentPath);
}

export function writeHostEnrollmentFile(paths: HostStatePaths, meta: HostEnrollmentMetadata): void {
  writePrivateBrokerJsonSync(paths.enrollmentPath, meta);
}

/**
 * First publication of `host_enrollment.json`: an atomic no-replace create. Returns false and
 * leaves the file untouched when an enrollment is already there, so an owner is never replaced.
 */
export function createHostEnrollmentFileExclusive(paths: HostStatePaths, meta: HostEnrollmentMetadata): boolean {
  return writePrivateBrokerJsonExclusiveSync(paths.enrollmentPath, meta);
}

export function readLocalBindingsFile(paths: HostStatePaths): readonly LocalBindingRecord[] {
  const rows = readPrivateBrokerJsonSync<LocalBindingRecord[]>(paths.bindingsPath);
  return Array.isArray(rows) ? rows : [];
}

export function readTrustedControlKeysFile(paths: HostStatePaths): readonly TrustedControlKeyRecord[] {
  const rows = readPrivateBrokerJsonSync<TrustedControlKeyRecord[]>(paths.trustedControlKeysPath);
  return Array.isArray(rows) ? rows : [];
}

export function writeTrustedControlKeysFile(
  paths: HostStatePaths,
  keys: readonly TrustedControlKeyRecord[],
): void {
  writePrivateBrokerJsonSync(paths.trustedControlKeysPath, [...keys]);
}

export function readPendingReconciliations(
  paths: HostStatePaths,
): readonly PendingBindingReconciliation[] {
  const rows = readPrivateBrokerJsonSync<PendingBindingReconciliation[]>(
    paths.pendingReconciliationsPath,
  );
  return Array.isArray(rows) ? rows : [];
}

export function upsertPendingReconciliation(
  paths: HostStatePaths,
  entry: PendingBindingReconciliation,
): void {
  const current = readPendingReconciliations(paths).filter(
    (item) => !(item.binding_id === entry.binding_id && item.action === entry.action),
  );
  current.push(entry);
  writePrivateBrokerJsonSync(paths.pendingReconciliationsPath, current);
}

export function clearPendingReconciliation(
  paths: HostStatePaths,
  bindingId: string,
  action?: PendingReconciliationAction,
): void {
  const current = readPendingReconciliations(paths);
  const next = current.filter((item) => {
    if (item.binding_id !== bindingId) return true;
    if (action !== undefined && item.action !== action) return true;
    return false;
  });
  if (next.length !== current.length) {
    writePrivateBrokerJsonSync(paths.pendingReconciliationsPath, next);
  }
}

export function readPersistedRuntimeStatus(
  paths: HostStatePaths,
): PersistedHostRuntimeStatus | null {
  return readPrivateBrokerJsonSync<PersistedHostRuntimeStatus>(paths.runtimeStatusPath);
}

export function writePersistedRuntimeStatus(
  paths: HostStatePaths,
  status: PersistedHostRuntimeStatus,
): void {
  writePrivateBrokerJsonSync(paths.runtimeStatusPath, status);
}

export function writeBridgeStatusFile(
  filePath: string,
  status: PersistedBridgeRuntimeStatus,
): void {
  if (!isAbsolute(filePath) || /[\x00-\x1f\x7f]/.test(filePath)) {
    throw new Error(`Bridge status path must be a clean absolute path: ${filePath}`);
  }
  const dir = dirname(filePath);
  const dirStat = lstatSync(dir);
  if (!dirStat.isDirectory() || dirStat.isSymbolicLink()) {
    throw new Error(`Bridge status directory must be a non-symlink directory: ${dir}`);
  }
  if (process.platform !== "win32" && (dirStat.mode & 0o007) !== 0) {
    throw new Error(`Bridge status directory must not grant world permissions: ${dir}`);
  }
  const content = `${JSON.stringify(status, null, 2)}\n`;
  const tmpPath = join(dir, `.tmp.bridge.${process.pid}.${randomUUID()}`);
  const flags =
    fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = openSync(tmpPath, flags, 0o640);
    writeFileSync(fd, content, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = null;
    if (process.platform !== "win32") chmodSync(tmpPath, 0o640);
    renameSync(tmpPath, filePath);
  } catch (error) {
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
    throw error;
  }
}

export function readBridgeStatusFile(
  filePath: string,
  maxBytes = 65_536,
): PersistedBridgeRuntimeStatus | null {
  if (!isAbsolute(filePath) || /[\x00-\x1f\x7f]/.test(filePath)) {
    return null;
  }
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = openSync(filePath, flags);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size <= 0 || st.size > maxBytes) {
      throw new Error(`Invalid bridge status file: ${filePath}`);
    }
    if (process.platform !== "win32" && (st.mode & 0o022) !== 0) {
      throw new Error(`Bridge status file must not be group- or world-writable: ${filePath}`);
    }
    const buf = Buffer.alloc(maxBytes + 1);
    let offset = 0;
    while (offset < buf.length) {
      const n = readSync(fd, buf, offset, buf.length - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    if (offset === 0 || offset > maxBytes) {
      throw new Error(`Bridge status file size is out of bounds: ${filePath}`);
    }
    return JSON.parse(buf.subarray(0, offset).toString("utf8")) as PersistedBridgeRuntimeStatus;
  } finally {
    closeSync(fd);
  }
}
