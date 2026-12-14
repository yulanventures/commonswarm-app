/**
 * Zero-sudo embedded host runtime supervisor for CommonSwarm Desktop (v0.3.0).
 *
 * Security invariants:
 * - Fail-closed mode resolution: if an explicit socket env var (`CS_HOST_OWNER_SOCKET`,
 *   `COMMONSWARM_HOST_OWNER_SOCKET`, `CS_HOST_BROKER_SOCKET`, `CS_HOST_STATE_DIR`) OR a
 *   hardened `/opt/commonswarm` install is detected and cannot be verified, fails closed
 *   without ever downgrading to embedded mode. Embedded mode runs ONLY on genuine absence.
 * - Per-state-directory exclusive atomic lock (`.supervisor.lock`, `0600`, `O_NOFOLLOW`)
 *   serializes startup, handles stale-PID recovery, and coordinates clean version-upgrade
 *   replacement and orphan cleanup (`.managed-pids.json`).
 * - Spawns three separated child OS processes under `ELECTRON_RUN_AS_NODE=1` with scrubbed
 *   environments:
 *   1. Pinned bundled engine (loopback `127.0.0.1:<port>`, FD-3 bootstrap, cryptographic
 *      HMAC readiness proof with `redirect: "error"`, RFC 8693 least-privilege token
 *      exchange for broker scopes and local preview).
 *   2. Separate `broker` worker (`owner.sock` + `bridge.sock` `0600` inside `0700` state
 *      dir, per-boot protocol-level `ownerAuthToken` + `bridgeAuthToken` delivered via
 *      private stdin pipe).
 *   3. Separate `bridge` worker (receives ONLY `bridgeSocketPath`, `bridgeAuthToken`, and
 *      public cloud/relay endpoints; never engine tokens, `ownerAuthToken`, or state dir).
 * - Sanitized `DesktopLocalHostStatus` never leaks tokens, keys, or secret material to
 *   the sandboxed renderer.
 */
import { classifyVersionSkew } from "../../web/src/company/background-host-model.js";
import { isLegacyOwnerMethodRefusal } from "./host-drain.js";
import { speaksHostProtocol, type HostVersions } from "../../../../src/host/version-contract.js";
import { captureHostVersions, parseHostVersions } from "../../../../src/host/versions.js";
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { ensurePrivateBridgeDir, writePrivateBridgeJsonSync } from "../../../../src/host/bridge/wake-journal.js";
import {
  brokerEngineScopes,
  effectiveWorkspaceRoots,
  CODEX_CHANNEL_WAKE_OVERLAY,
  CODEX_CHANNEL_WAKE_ENGINE,
  resolveEffectiveProviderUpdateChecks,
} from "../../../../src/host/broker/policy.js";
import {
  STOCK_ENGINE_IDENTITY_DRIFT, invalidateStockEngineLease, isStockEngineEnvironmentId, stockEngineLeaseSignal,
  type StockEngineLease,
} from "../../../../src/host/broker/stock-engine-lease.js";
import { requestStockEngine } from "../../../../src/host/broker/stock-engine-transport.js";
import { stockRecord } from "../../../../src/host/broker/stock-scope.js";
import { openLocalOwnerSession } from "../../../../src/host/engine-adapter/local-owner-session.js";
import type { EngineTransport } from "../../../../src/host/engine-adapter/client.js";
import { homedir } from "node:os";
import { repairLegacyRelayUrl } from "./embedded-relay.js";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import {
  allocateLoopbackPort,
  exchangeDesktopBootstrapForScopedToken,
  readBoundedResponseText,
  spawnBundledEngine,
  verifyBundledEngineDirectory,
  verifyEngineReadinessChallenge,
  verifyReadinessAndExchangeOnSingleConnection,
  type ProviderMcpIssuancePipeConfig,
  type VerifiedEngineManifest,
} from "../../../../src/host/engine-adapter/embedded-launcher.js";
import {
  BrokerIpcClient,
  type LocalOwnerEngineAttachPayload,
} from "../../../../src/host/broker/ipc.js";
import type { BrokerOwnerStatusResult } from "../../../../src/host/cli/owner-ipc.js";
import {
  canonicalAttachCloudOrigin,
  hasOwnerAttachFile,
  readLaunchdAgentMarker,
  SUPERVISOR_LOCK_FILENAME,
  verifyLocalOwnerAttachFile,
  type LocalOwnerAttachRecord,
  type VerifiedLocalOwnerAttach,
} from "../../../../src/host/cli/owner-attach.js";
import {
  ensureHostStateDir,
  hostIdentityKeyTupleEquals,
  readHostEnrollmentFile,
  readHostIdentityFile,
  readRequiredHostPolicyFile,
  resolveHostStatePaths,
} from "../../../../src/host/cli/state.js";
import {
  buildScrubbedBridgeEnv,
  buildScrubbedBrokerEnv,
} from "../../../../src/host/parity-env.js";
import {
  HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH,
  readInstalledBrokerUid,
  resolveSecureLocalBrokerSocketPath,
  resolveTrustedLocalBrokerUid,
  type ResolveSecureLocalBrokerSocketOptions,
} from "./session-transport.ts";
import type { HostActiveConfirmation } from "./auto-enroll.ts";
import {
  dropColdStartClearance,
  getColdStartClearance,
  hasColdStartClearance,
  hostingBlockFor,
  recordHostRevocation,
  type ConfirmedHostIdentity,
} from "./hosting-choice.ts";

export type DesktopLocalHostMode = "embedded" | "hardened" | "external";

export type DesktopLocalHostState =
  | "idle"
  | "starting"
  | "running"
  | "needs_setup"
  | "stopping"
  | "stopped"
  | "error";

export interface DesktopLocalHostStatus {
  readonly installationKey?: import("../../../packages/session-client/src/types.js").OwnerControlKeyMetadata | null;
  readonly mode: DesktopLocalHostMode;
  readonly state: DesktopLocalHostState;
  readonly engineBundled: boolean;
  readonly bundledEngineSha256: string | null;
  readonly runningVersions: HostVersions | null;
  readonly versionSkew: ReturnType<typeof classifyVersionSkew> | null;
  readonly appVersion: string;
  readonly deviceId: string | null;
  readonly deviceGeneration: number | null;
  readonly ownerUserId: string | null;
  readonly engineReady: boolean;
  readonly brokerReady: boolean;
  readonly relayReady: boolean;
  readonly upgradeApplied: boolean;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
  /** Account-fenced read-only pairing fields populated strictly on authenticated `host:getStatus` calls. */
  readonly identityPubEd25519?: string | null;
  readonly identitySasFingerprint?: string | null;
  readonly approvedControlKeyIds?: readonly string[];
  readonly maxRuntimeMode?: import("../../../../src/host/engine-adapter/types.js").RuntimeMode | null;
  /** True when the server no longer recognizes this Mac's enrolled host identity. */
  readonly enrollmentRevoked?: boolean;
  /** Hosting state for the calling account. Present only on authenticated `host:getStatus` calls. */
  readonly hosting?: DesktopLocalHostingStatus;
  /** Only on the answer to a fenced `start`: the initiating context was gone, nothing was started. */
  readonly startFenced?: true;
  /** Only on the answer to the `start` call that spawned the run: the run to pass to `stopRun`. */
  readonly startedRunGeneration?: number;
}

export type DesktopLocalHostingState =
  | "running"
  | "stopped"
  | "stopped_by_owner"
  | "revoked"
  | "uninitialized"
  | "foreign_owner"
  | "ambiguous_state";

/** Closed shape: a state and, for the verified owner of a running host, its pairing mode. */
export interface DesktopLocalHostingStatus {
  readonly state: DesktopLocalHostingState;
  readonly hostProfile: "embedded" | "hardened" | "external";
  /** False for another account's host, which is otherwise described by nothing but its state. */
  readonly ownedByThisAccount: boolean;
  readonly deviceId: string | null;
  readonly deviceGeneration: number | null;
  readonly pairingMode: "account_auto" | "manual_sas" | null;
  readonly pairingModeExplicit: boolean | null;
}

export interface ResolvedDesktopHostMode {
  readonly mode: DesktopLocalHostMode;
  readonly verifiedSocketPath: string | null;
  readonly externalStateDir?: string | null;
  readonly externalAttach?: VerifiedLocalOwnerAttach | null;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
}

export interface ResolveDesktopHostModeOptions {
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly platform?: NodeJS.Platform;
  readonly stateDir?: string;
  readonly expectedApiUrl?: string;
  readonly existsFn?: (path: string) => boolean;
  readonly readInstalledBrokerUidFn?: () => number | null;
  readonly resolveSecureSocketFn?: (
    socketPath: string,
    opts?: ResolveSecureLocalBrokerSocketOptions,
  ) => string | null;
  readonly isPidAliveFn?: (pid: number) => boolean;
  readonly readBootIdFn?: () => string | null;
  readonly readProcessIdentityFn?: (pid: number) => ProcessIdentity | null;
}

/**
 * Determine Desktop host attachment mode with strict fail-closed semantics:
 * - Explicit socket/state-dir env var -> `external` (fail closed if unverified; never downgrade).
 * - Detected hardened `/opt/commonswarm` install -> `hardened` (fail closed if unverified;
 *   never downgrade).
 * - Live verified external daemon or installed LaunchAgent in `stateDir` -> `external`
 *   (fail closed if unavailable; never spawn a competing embedded host).
 * - Genuine absence of all -> `embedded`.
 */
export function resolveDesktopHostMode(
  options: ResolveDesktopHostModeOptions = {},
): ResolvedDesktopHostMode {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const existsFn = options.existsFn ?? existsSync;
  const readInstalledUid = options.readInstalledBrokerUidFn ?? readInstalledBrokerUid;
  const resolveSocket = options.resolveSecureSocketFn ?? resolveSecureLocalBrokerSocketPath;

  const explicitSocket =
    env.CS_HOST_OWNER_SOCKET?.trim() ||
    env.COMMONSWARM_HOST_OWNER_SOCKET?.trim() ||
    env.CS_HOST_BROKER_SOCKET?.trim() ||
    "";
  const explicitStateDir = env.CS_HOST_STATE_DIR?.trim() || "";
  if (explicitSocket || explicitStateDir) {
    const candidate = explicitSocket || join(explicitStateDir, "owner.sock");
    const verified = resolveSocket(candidate);
    if (!verified) {
      return {
        mode: "external",
        verifiedSocketPath: null,
        externalStateDir: explicitStateDir ? resolve(explicitStateDir) : null,
        externalAttach: null,
        errorCode: "external_socket_unverified",
        errorMessage: "Configured host broker socket could not be verified; refusing embedded fallback.",
      };
    }
    return {
      mode: "external",
      verifiedSocketPath: verified,
      externalStateDir: explicitStateDir ? resolve(explicitStateDir) : dirname(verified),
      externalAttach: null,
      errorCode: null,
      errorMessage: null,
    };
  }

  const explicitBrokerUid = resolveTrustedLocalBrokerUid(env);
  const installedBrokerUid = platform === "darwin" ? readInstalledUid() : null;
  const hardenedSocketPresent = existsFn(HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH);
  if (explicitBrokerUid !== null || installedBrokerUid !== null || hardenedSocketPresent) {
    const trustedUid = explicitBrokerUid ?? installedBrokerUid;
    const verified =
      trustedUid !== null
        ? resolveSocket(HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH, { trustedBrokerUid: trustedUid })
        : null;
    if (!verified) {
      return {
        mode: "hardened",
        verifiedSocketPath: null,
        externalStateDir: null,
        externalAttach: null,
        errorCode: "hardened_host_unverified",
        errorMessage: "Hardened host installation detected but owner socket could not be verified; refusing embedded fallback.",
      };
    }
    return {
      mode: "hardened",
      verifiedSocketPath: verified,
      externalStateDir: null,
      externalAttach: null,
      errorCode: null,
      errorMessage: null,
    };
  }

  if (options.stateDir && isAbsolute(options.stateDir)) {
    const attachBaseOptions = {
      platform,
      isPidAliveFn: options.isPidAliveFn,
      readBootIdFn: options.readBootIdFn,
      readProcessIdentityFn: options.readProcessIdentityFn,
      resolveSecureSocketFn: (sock: string) => resolveSocket(sock, { trustedBrokerUid: null }),
    };
    const attach = verifyLocalOwnerAttachFile(options.stateDir, {
      ...attachBaseOptions,
      ...(options.expectedApiUrl !== undefined ? { expectedApiUrl: options.expectedApiUrl } : {}),
    });
    if (attach) {
      return {
        mode: "external",
        verifiedSocketPath: attach.verifiedSocketPath,
        externalStateDir: attach.stateDir,
        externalAttach: attach,
        errorCode: null,
        errorMessage: null,
      };
    }
    // Fail closed if an active external attach exists for a different cloud origin.
    if (options.expectedApiUrl !== undefined && hasOwnerAttachFile(options.stateDir)) {
      const originAgnosticAttach = verifyLocalOwnerAttachFile(options.stateDir, attachBaseOptions);
      if (originAgnosticAttach) {
        return {
          mode: "external",
          verifiedSocketPath: null,
          externalStateDir: originAgnosticAttach.stateDir,
          externalAttach: null,
          errorCode: "external_owner_origin_mismatch",
          errorMessage: "External host daemon is bound to a different cloud origin; refusing attach and embedded fallback.",
        };
      }
    }
    // Fail closed if a per-user LaunchAgent or live external daemon owns this stateDir.
    const marker = readLaunchdAgentMarker(options.stateDir);
    let liveExternalLock = false;
    try {
      const lock = readPrivateJsonNoFollow<SupervisorLockRecord>(join(options.stateDir, SUPERVISOR_LOCK_FILENAME));
      if (lock && lock.kind === "external_daemon" && typeof lock.pid === "number" && lock.pid > 1) {
        const isAlive = options.isPidAliveFn ?? defaultIsPidAlive;
        const currentBootId = (options.readBootIdFn ?? (() => defaultReadBootId(platform)))();
        liveExternalLock =
          isAlive(lock.pid) && (!lock.bootId || !currentBootId || lock.bootId === currentBootId);
      }
    } catch {
      liveExternalLock = false;
    }
    if (marker || liveExternalLock) {
      return {
        mode: "external",
        verifiedSocketPath: null,
        externalStateDir: resolve(options.stateDir),
        externalAttach: null,
        errorCode: "external_daemon_unavailable",
        errorMessage: "External host daemon is installed for this state directory but is not ready; refusing embedded fallback.",
      };
    }
  }

  return {
    mode: "embedded",
    verifiedSocketPath: null,
    externalStateDir: null,
    externalAttach: null,
    errorCode: null,
    errorMessage: null,
  };
}

export interface ProcessIdentity {
  readonly pid: number;
  readonly startTime: string;
  readonly command: string;
}

interface VerifiableProcessTarget {
  readonly pid: number;
  readonly bootId?: string | null;
  readonly processStartTime?: string | null;
  readonly commandHint?: string | null;
}

interface SupervisorLockRecord {
  readonly version: 1;
  readonly kind?: "embedded" | "external_daemon";
  readonly pid: number;
  readonly instanceId: string;
  readonly startedAt: string;
  readonly appVersion: string;
  readonly engineSha256: string | null;
  readonly bootId?: string | null;
  readonly processStartTime?: string | null;
  readonly commandHint?: string | null;
}

interface ManagedPidEntry {
  readonly role: "engine" | "broker" | "bridge";
  readonly pid: number;
  readonly startedAtMs: number;
  readonly bootId?: string | null;
  readonly processStartTime?: string | null;
  readonly commandHint?: string | null;
}

interface ManagedPidsRecord {
  readonly version: 1;
  readonly supervisorPid: number;
  readonly instanceId: string;
  readonly bootId?: string | null;
  readonly children: readonly ManagedPidEntry[];
}

interface RuntimeVersionRecord {
  readonly version: 1;
  readonly appVersion: string;
  readonly engineSha256: string | null;
  readonly pinnedCommit: string | null;
  readonly updatedAt: string;
}

export function defaultReadBootId(platform: NodeJS.Platform = process.platform): string | null {
  try {
    if (platform === "darwin") {
      const sysctlBin = existsSync("/usr/sbin/sysctl") ? "/usr/sbin/sysctl" : "sysctl";
      const out = execFileSync(sysctlBin, ["-n", "kern.boottime"], {
        encoding: "utf8",
        timeout: 1_500,
        stdio: ["ignore", "pipe", "ignore"],
      });
      const match = out.match(/\bsec\s*=\s*(\d+)/);
      return match ? `darwin:${match[1]}` : null;
    }
    if (platform === "linux") {
      const raw = readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
      return raw.length > 0 ? `linux:${raw}` : null;
    }
    return null;
  } catch {
    return null;
  }
}

export function defaultReadProcessIdentity(
  pid: number,
  platform: NodeJS.Platform = process.platform,
): ProcessIdentity | null {
  if (!Number.isSafeInteger(pid) || pid <= 1) return null;
  if (platform !== "darwin" && platform !== "linux") return null;
  try {
    const psBin = existsSync("/bin/ps") ? "/bin/ps" : "ps";
    const out = execFileSync(psBin, ["-ww", "-o", "lstart=,command=", "-p", String(pid)], {
      encoding: "utf8",
      timeout: 1_500,
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    if (!out) return null;
    const firstLine = out.split(/\r?\n/, 1)[0]?.trim() ?? "";
    // POSIX `lstart` outputs 5 whitespace-separated tokens: `Day Mon DD HH:MM:SS YYYY <command...>`
    const match = firstLine.match(/^(\S+\s+\S+\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+(.+)$/);
    if (!match) return null;
    return {
      pid,
      startTime: match[1].trim(),
      command: match[2].trim(),
    };
  } catch {
    return null;
  }
}

/**
 * Verify a persisted PID still refers to the exact same OS process on the exact same host boot
 * before sending any signal. Returns `false` (skipping the signal) whenever boot ID, start time,
 * or command identity is missing, unreadable, or mismatched.
 */
export function verifyPersistedProcessMatches(
  target: VerifiableProcessTarget,
  currentBootId: string | null,
  readIdentity: (pid: number) => ProcessIdentity | null,
): boolean {
  if (!Number.isSafeInteger(target.pid) || target.pid <= 1 || target.pid === process.pid) {
    return false;
  }
  if (!currentBootId || !target.bootId || target.bootId !== currentBootId) {
    return false;
  }
  if (typeof target.processStartTime !== "string" || target.processStartTime.trim().length === 0) {
    return false;
  }
  if (typeof target.commandHint !== "string" || target.commandHint.trim().length === 0) {
    return false;
  }
  const live = readIdentity(target.pid);
  if (!live || live.pid !== target.pid) {
    return false;
  }
  if (live.startTime !== target.processStartTime) {
    return false;
  }
  return live.command.includes(target.commandHint);
}

function defaultIsPidAlive(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid <= 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return code === "EPERM";
  }
}

function defaultKillPid(pid: number, signal: NodeJS.Signals): void {
  if (!Number.isSafeInteger(pid) || pid <= 1 || pid === process.pid) return;
  try {
    process.kill(pid, signal);
  } catch {
    // Process already exited.
  }
}

function readPrivateJsonNoFollow<T>(filePath: string, maxBytes = 65_536): T | null {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = openSync(filePath, flags);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return null;
    throw err;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size <= 0 || st.size > maxBytes) return null;
    if (process.getuid && st.uid !== process.getuid()) {
      throw new Error(`Untrusted file owner for ${filePath}`);
    }
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = readSync(fd, buf, offset, st.size - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    return JSON.parse(buf.subarray(0, offset).toString("utf8")) as T;
  } finally {
    closeSync(fd);
  }
}

function atomicWritePrivateJson0600(filePath: string, data: unknown): void {
  const dir = dirname(filePath);
  const tmpPath = join(dir, `.tmp.${process.pid}.${randomBytes(6).toString("hex")}`);
  const flags =
    fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = openSync(tmpPath, flags, 0o600);
    writeFileSync(fd, `${JSON.stringify(data, null, 2)}\n`, "utf8");
    closeSync(fd);
    fd = null;
    if (process.platform !== "win32") {
      chmodSync(tmpPath, 0o600);
    }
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

function assertClean0700Dir(dirPath: string): string {
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  const st = lstatSync(dirPath);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Embedded host state dir must be a real non-symlink directory: ${dirPath}`);
  }
  if (process.platform !== "win32") {
    chmodSync(dirPath, 0o700);
  }
  return realpathSync(dirPath);
}

interface WorkerReadyPayload {
  readonly status: "running";
  readonly role: "broker" | "bridge";
  readonly pid: number;
  readonly ownerSocketPath?: string;
  readonly bridgeSocketPath?: string;
  readonly deviceId?: string;
  readonly deviceGeneration?: number;
  readonly ownerUserId?: string;
  readonly engineReady?: boolean;
  readonly brokerReady?: boolean;
  readonly relayReady?: boolean;
}

async function waitForWorkerReady(
  child: ChildProcess,
  role: "broker" | "bridge",
  timeoutMs: number,
): Promise<WorkerReadyPayload> {
  return await new Promise<WorkerReadyPayload>((resolveReady, rejectReady) => {
    let settled = false;
    let stdoutBuf = "";
    let stderrBuf = "";

    const cleanup = () => {
      clearTimeout(timer);
      child.stdout?.off("data", onStdout);
      child.stderr?.off("data", onStderr);
      child.off("error", onError);
      child.off("exit", onExit);
    };

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      rejectReady(err);
    };

    const succeed = (payload: WorkerReadyPayload) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolveReady(payload);
    };

    const onStderr = (chunk: Buffer | string) => {
      stderrBuf = `${stderrBuf}${typeof chunk === "string" ? chunk : chunk.toString("utf8")}`.slice(-2048);
    };

    const onStdout = (chunk: Buffer | string) => {
      stdoutBuf += typeof chunk === "string" ? chunk : chunk.toString("utf8");
      let idx = stdoutBuf.indexOf("\n");
      while (idx !== -1) {
        const line = stdoutBuf.slice(0, idx).trim();
        stdoutBuf = stdoutBuf.slice(idx + 1);
        idx = stdoutBuf.indexOf("\n");
        if (!line) continue;
        try {
          const parsed = JSON.parse(line) as Partial<WorkerReadyPayload>;
          if (parsed.status === "running" && parsed.role === role && typeof parsed.pid === "number") {
            succeed(parsed as WorkerReadyPayload);
            return;
          }
        } catch {
          // Ignore non-JSON log lines before ready line.
        }
      }
    };

    const onError = (err: Error) => fail(new Error(`Failed to spawn ${role} worker: ${err.message}`));
    const onExit = (code: number | null, signal: NodeJS.Signals | null) => {
      fail(
        new Error(
          `Embedded ${role} worker exited before ready (code=${code}, signal=${signal})${
            stderrBuf.trim() ? `: ${stderrBuf.trim()}` : ""
          }`,
        ),
      );
    };

    const timer = setTimeout(() => {
      fail(new Error(`Timed out waiting for embedded ${role} worker after ${timeoutMs}ms.`));
    }, timeoutMs);
    timer.unref?.();

    child.stdout?.on("data", onStdout);
    child.stderr?.on("data", onStderr);
    child.on("error", onError);
    child.on("exit", onExit);
  });
}

async function terminateManagedChild(
  child: ChildProcess | null,
  graceMs = 2_000,
): Promise<void> {
  if (!child) return;
  if (child.exitCode !== null || child.signalCode !== null) return;
  try {
    child.kill("SIGTERM");
  } catch {
    return;
  }
  await Promise.race([
    new Promise<void>((resolveExit) => child.once("close", () => resolveExit())),
    delay(graceMs).then(() => {
      if (child.exitCode === null && child.signalCode === null) {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore
        }
      }
    }),
  ]);
}

export interface EmbeddedHostSupervisorOptions {
  readonly stateDir: string;
  readonly appVersion: string;
  readonly apiUrl: string;
  readonly anonKey?: string;
  readonly defaultRelayUrl?: string | null;
  readonly engineDir?: string | null;
  readonly expectedEngineCommit?: string;
  readonly workerEntryPath?: string | null;
  readonly nodeExecPath?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly platform?: NodeJS.Platform;
  readonly userHome?: string;
  readonly runAsNode?: boolean;
  readonly startupTimeoutMs?: number;
  readonly shutdownGraceMs?: number;
  readonly maxCrashRestarts?: number;
  readonly restartBaseDelayMs?: number;
  readonly allowReplaceOlderVersion?: boolean;
  readonly onStatusChanged?: (status: DesktopLocalHostStatus) => void;
  readonly providerMcpIssuer?: () => Promise<ProviderMcpIssuancePipeConfig>;
  // Test / dependency injection seams (zero Electron binary download required in CI)
  readonly existsFn?: (path: string) => boolean;
  readonly readInstalledBrokerUidFn?: () => number | null;
  readonly resolveSecureSocketFn?: (
    socketPath: string,
    opts?: ResolveSecureLocalBrokerSocketOptions,
  ) => string | null;
  readonly verifyEngineDirFn?: typeof verifyBundledEngineDirectory;
  readonly allocatePortFn?: () => Promise<number>;
  readonly spawnFn?: typeof spawn;
  readonly fetchFn?: typeof fetch;
  readonly isPidAliveFn?: (pid: number) => boolean;
  readonly killPidFn?: (pid: number, signal: NodeJS.Signals) => void;
  readonly readBootIdFn?: () => string | null;
  readonly readProcessIdentityFn?: (pid: number) => ProcessIdentity | null;
  readonly nowMs?: () => number;
}

/**
 * The context that asked for a start. `isCurrent` answers false once that context is gone (the
 * account was switched or signed out). A start whose context is gone spawns nothing, publishes
 * nothing, and takes down only what it spawned itself.
 */
export interface EmbeddedHostStartOptions {
  readonly isCurrent?: () => boolean;
}

/** Thrown inside one start to unwind it once its initiating context is gone. */
class StartFencedError extends Error {}
/** The installed identity is not, or is no longer, the one the cloud confirmed in this process. */
class StartUnconfirmedError extends Error {}

export class EmbeddedHostSupervisor {
  readonly stateDir: string;
  readonly appVersion: string;
  private readonly options: EmbeddedHostSupervisorOptions;
  private readonly instanceId = randomUUID();
  private readonly nowMs: () => number;
  private readonly isPidAlive: (pid: number) => boolean;
  private readonly killPid: (pid: number, signal: NodeJS.Signals) => void;
  private readonly readBootId: () => string | null;
  private readonly readProcessIdentity: (pid: number) => ProcessIdentity | null;
  private readonly startupTimeoutMs: number;
  private readonly shutdownGraceMs: number;
  private readonly maxCrashRestarts: number;
  private readonly restartBaseDelayMs: number;

  private mode: DesktopLocalHostMode = "embedded";
  private state: DesktopLocalHostState = "idle";
  private verifiedExternalSocketPath: string | null = null;
  private externalOwnerAttached = false;
  private externalOwnerRecord: LocalOwnerAttachRecord | null = null;
  private externalAttachStateDir: string | null = null;
  private verifiedEngineManifest: VerifiedEngineManifest | null = null;
  private bundledVersions: HostVersions | null = null;
  private runningVersions: HostVersions | null = null;
  private activeOwnerSocketPath: string | null = null;
  // Only the main process retains the per-boot authority to request short-lived
  // proof-bound sessions. The relay, broker, and renderer never receive it.
  private stockEngineLease: (StockEngineLease & { readonly engineEnvironmentId: string }) | null = null;
  private stockEngineGeneration = 0;
  private ownerEngineBoot: { port: number; readinessSecret: string; bootstrapSecret: string } | null = null;
  private ownerAuthToken: string | null = null;
  private bridgeAuthToken: string | null = null;
  private deviceId: string | null = null;
  private deviceGeneration: number | null = null;
  private ownerUserId: string | null = null;
  private engineReady = false;
  private brokerReady = false;
  private relayReady = false;
  private upgradeApplied = false;
  private errorCode: string | null = null;
  private errorMessage: string | null = null;

  private engineChild: ChildProcess | null = null;
  private brokerChild: ChildProcess | null = null;
  private bridgeChild: ChildProcess | null = null;
  private lockHeld = false;
  private lockPath: string | null = null;
  private managedPidsPath: string | null = null;
  private runtimeVersionPath: string | null = null;
  private stopping = false;
  private shutdownReserved = false;
  private crashRestartCount = 0;
  private restartTimer: ReturnType<typeof setTimeout> | null = null;
  private opChain: Promise<unknown> = Promise.resolve();
  /** Counts the runs this supervisor spawned. The current value names the run that is up now. */
  private runGeneration = 0;
  private embeddedRun: {
    readonly identity: ConfirmedHostIdentity;
    checking?: Promise<HostActiveConfirmation>;
  } | null = null;
  private confirmRunningHost: ((identity: ConfirmedHostIdentity) => Promise<HostActiveConfirmation>) | null = null;
  private providerMcpIssuer: (() => Promise<ProviderMcpIssuancePipeConfig>) | null = null;
  private readonly statusListeners = new Set<(status: DesktopLocalHostStatus) => void>();
  private readonly activeOwnerTransports = new Set<EngineTransport>();

  constructor(options: EmbeddedHostSupervisorOptions) {
    if (!isAbsolute(options.stateDir) || /[\x00-\x1f\x7f]/.test(options.stateDir)) {
      throw new Error("EmbeddedHostSupervisor requires a clean absolute stateDir.");
    }
    this.stateDir = resolve(options.stateDir);
    this.appVersion = options.appVersion.trim() || "0.0.0";
    this.options = options;
    this.providerMcpIssuer = options.providerMcpIssuer ?? null;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.isPidAlive = options.isPidAliveFn ?? defaultIsPidAlive;
    this.killPid = options.killPidFn ?? defaultKillPid;
    const plat = options.platform ?? process.platform;
    this.readBootId = options.readBootIdFn ?? (() => defaultReadBootId(plat));
    this.readProcessIdentity = options.readProcessIdentityFn ?? ((pid) => defaultReadProcessIdentity(pid, plat));
    this.startupTimeoutMs = options.startupTimeoutMs ?? 20_000;
    this.shutdownGraceMs = options.shutdownGraceMs ?? 2_000;
    this.maxCrashRestarts = options.maxCrashRestarts ?? 3;
    this.restartBaseDelayMs = options.restartBaseDelayMs ?? 1_000;
  }

  setProviderMcpIssuer(issuer: (() => Promise<ProviderMcpIssuancePipeConfig>) | null): void {
    this.providerMcpIssuer = issuer;
  }

  addStatusListener(listener: (status: DesktopLocalHostStatus) => void): () => void {
    this.statusListeners.add(listener);
    return () => {
      this.statusListeners.delete(listener);
    };
  }

  private serialize<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.opChain.then(fn, fn);
    this.opChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private emitStatus(): DesktopLocalHostStatus {
    const snap = this.getStatus();
    this.options.onStatusChanged?.(snap);
    for (const listener of this.statusListeners) {
      try {
        listener(snap);
      } catch {
        // Ignore observer errors so status transitions never fail.
      }
    }
    return snap;
  }

  /**
   * Secret-free status snapshot safe to expose over guarded Desktop IPC.
   */
  getStatus(): DesktopLocalHostStatus {
    const runningVersions = this.state === "running" ? this.runningVersions : null;
    return Object.freeze({
      runningVersions,
      versionSkew: runningVersions && this.bundledVersions
        ? classifyVersionSkew(runningVersions, this.bundledVersions) : null,
      mode: this.mode,
      state: this.state,
      engineBundled: this.verifiedEngineManifest !== null,
      bundledEngineSha256: this.verifiedEngineManifest?.artifactSha256 ?? null,
      appVersion: this.appVersion,
      deviceId: this.deviceId,
      deviceGeneration: this.deviceGeneration,
      ownerUserId: this.ownerUserId,
      engineReady: this.engineReady,
      brokerReady: this.brokerReady,
      relayReady: this.relayReady,
      upgradeApplied: this.upgradeApplied,
      errorCode: this.errorCode,
      errorMessage: this.errorMessage,
      identityPubEd25519: null,
      identitySasFingerprint: null,
      approvedControlKeyIds: Object.freeze([]),
      maxRuntimeMode: null,
    });
  }

  /**
   * Verified `owner.sock` path for `DesktopSessionTransportManager` (strictly main-process).
   */
  getVerifiedOwnerSocketPath(): string | null {
    if (this.mode === "external" || this.mode === "hardened") {
      return this.verifiedExternalSocketPath;
    }
    return this.state === "running" ? this.resolveEmbeddedOwnerSocket() : null;
  }

  private resolveEmbeddedOwnerSocket(): string | null {
    if (!this.activeOwnerSocketPath) return null;
    const resolveSocket = this.options.resolveSecureSocketFn ?? resolveSecureLocalBrokerSocketPath;
    return resolveSocket(this.activeOwnerSocketPath, { trustedBrokerUid: null });
  }

  get defaultRelayUrl(): string | null {
    return this.options.defaultRelayUrl ?? null;
  }

  getBundledEngineManifest(): { readonly pinnedCommit: string; readonly artifactSha256: string } | null {
    if (!this.verifiedEngineManifest) return null;
    return Object.freeze({
      pinnedCommit: this.verifiedEngineManifest.pinnedCommit,
      artifactSha256: this.verifiedEngineManifest.artifactSha256,
    });
  }

  /**
   * Per-boot protocol-level owner authorization token for privileged local broker mutations.
   * Strictly main-process internal; never exposed over IPC or persisted on disk.
   */
  private wakeStateDir: string | null = null;

  getEffectiveStateDir(): string {
    return this.externalAttachStateDir ?? this.stateDir;
  }

  private isExternalDaemonPidAlive(): boolean {
    const rec = this.externalOwnerRecord;
    return rec !== null && this.isPidAlive(rec.pid);
  }

  /**
   * True when Desktop holds verified same-UID local-owner authority, either over its own
   * embedded runtime or attached to a verified per-user external `cswarm host run` daemon.
   * Always false for hardened (3-UID) installs and unattached external sockets.
   */
  isLocalOwnerAttached(): boolean {
    if (this.state !== "running") return false;
    if (this.mode === "embedded") return true;
    return this.mode === "external" && this.externalOwnerAttached && this.isExternalDaemonPidAlive();
  }

  getWakeStateDir(): string | null {
    return this.state === "running" && this.isLocalOwnerAttached() ? this.wakeStateDir : null;
  }

  reloadWakeSeats(): void {
    if (this.state !== "running") return;
    if (this.mode === "embedded") {
      this.bridgeChild?.kill("SIGHUP");
      return;
    }
    if (this.mode === "external" && this.externalOwnerAttached && this.externalOwnerRecord) {
      const rec = this.externalOwnerRecord;
      if (
        verifyPersistedProcessMatches(
          {
            pid: rec.pid,
            bootId: rec.bootId,
            processStartTime: rec.processStartTime,
            commandHint: rec.commandHint,
          },
          this.readBootId(),
          this.readProcessIdentity,
        )
      ) {
        this.killPid(rec.pid, "SIGHUP");
      }
    }
  }

  // Queue behind any pending start, then prevent a new run from replacing
  // the one we observe. Do not hold the operation queue during the wait.
  reserveShutdown() {
    return this.serialize(async () => {
      this.shutdownReserved = true;
      return () => { this.shutdownReserved = false; };
    });
  }

  async openDrainConnection(): Promise<BrokerIpcClient | undefined> {
    if (this.state !== "running" && !this.brokerChild && !this.engineChild) return;
    const path = this.getVerifiedOwnerSocketPath();
    const token = this.getOwnerAuthToken();
    if (!path || !token) throw new Error("Cannot verify the running host.");
    const client = new BrokerIpcClient(path, { authField: "owner_auth_token", authToken: token });
    try {
      await client.connect();
      return client;
    } catch (error) {
      client.close();
      throw error;
    }
  }

  getOwnerAuthToken(): string | null {
    return this.isLocalOwnerAttached() ? this.ownerAuthToken : null;
  }

  getStockEngineLease() {
    const lease = this.stockEngineLease;
    if (
      !lease ||
      this.state !== "running" ||
      !this.brokerReady ||
      lease.expiresAt <= this.nowMs() ||
      stockEngineLeaseSignal(lease).aborted
    ) {
      return null;
    }
    if (this.mode === "embedded") {
      const child = this.engineChild;
      if (!child || child.exitCode !== null || child.signalCode !== null) return null;
      return lease;
    }
    if (this.mode === "external" && this.externalOwnerAttached && this.isExternalDaemonPidAlive()) {
      return lease;
    }
    return null;
  }

  acquireStockEngineLease() {
    return this.serialize(async () => {
      const lease = this.stockEngineLease;
      if (
        lease &&
        (lease.expiresAt <= this.nowMs() || stockEngineLeaseSignal(lease).aborted) &&
        this.state === "running" &&
        this.mode === "embedded"
      ) {
        await this.stopUnlocked();
        await this.startUnlocked();
      } else if (this.state === "running" && this.mode === "external" && this.externalOwnerAttached) {
        if (!this.getStockEngineLease()) {
          await this.refreshExternalOwnerLeaseUnlocked();
        }
      }
      return this.getStockEngineLease();
    });
  }

  withOwnerEngineTransport<T>(
    scopes: readonly ("orchestration:read" | "orchestration:operate" | "settings:write" | "providers:manage")[],
    action: (transport: EngineTransport) => Promise<T>,
  ): Promise<T> {
    return this.serialize(async () => {
      const opened = await this.openLocalOwnerEngineTransport(scopes);
      try {
        return await action(opened.transport);
      } finally {
        await opened.close();
      }
    });
  }

  /**
   * Open an untracked-by-start-mutex DPoP loopback engine session for long-lived local-owner
   * provider sign-in or installation streams. Automatically closed when the host stops/detaches.
   */
  async openLocalOwnerEngineTransport(
    scopes: readonly (
      "orchestration:read" | "orchestration:operate" | "settings:write" | "providers:manage" | "access:read" |
      "access:write"
    )[],
  ): Promise<{ readonly transport: EngineTransport; readonly close: () => Promise<void> }> {
    const boot = this.ownerEngineBoot;
    if (!boot || !this.isLocalOwnerAttached()) {
      throw new Error("Local engine is unavailable.");
    }
    let isAlive: () => boolean;
    let isSameInstance: () => boolean;
    if (this.mode === "embedded") {
      const child = this.engineChild;
      if (!child) throw new Error("Local engine is unavailable.");
      isAlive = () => this.engineChild === child && child.exitCode === null && child.signalCode === null;
      isSameInstance = () => this.engineChild === child && this.ownerEngineBoot === boot && this.state === "running";
    } else {
      const rec = this.externalOwnerRecord;
      const attachDir = this.externalAttachStateDir;
      if (!rec || !attachDir) throw new Error("Local engine is unavailable.");
      const verifiedNow = this.verifyExternalAttachRecord(attachDir);
      if (
        !verifiedNow ||
        verifiedNow.record.ownerAuthToken !== rec.ownerAuthToken ||
        verifiedNow.record.pid !== rec.pid ||
        verifiedNow.record.cloudOrigin !== rec.cloudOrigin
      ) {
        this.clearExternalAttachState();
        throw new Error("External local host state changed.");
      }
      isAlive = () => this.externalOwnerAttached && this.externalOwnerRecord === rec && this.isPidAlive(rec.pid);
      isSameInstance = () =>
        this.externalOwnerAttached &&
        this.externalOwnerRecord === rec &&
        this.ownerEngineBoot === boot &&
        this.state === "running";
    }
    const transport = await openLocalOwnerSession({
      ...boot,
      requiredScopes: scopes,
      isChildAlive: isAlive,
    });
    if (!isSameInstance()) {
      await transport.close().catch(() => undefined);
      throw new Error("Local engine restarted.");
    }
    this.activeOwnerTransports.add(transport);
    let closed = false;
    const close = async () => {
      if (closed) return;
      closed = true;
      this.activeOwnerTransports.delete(transport);
      await transport.close().catch(() => undefined);
    };
    return { transport, close };
  }

  /** Host mode resolved now from the environment, without starting or changing anything. */
  resolveCurrentMode(): DesktopLocalHostMode {
    return resolveDesktopHostMode({
      env: this.options.env,
      platform: this.options.platform,
      stateDir: this.stateDir,
      expectedApiUrl: this.options.apiUrl,
      existsFn: this.options.existsFn,
      readInstalledBrokerUidFn: this.options.readInstalledBrokerUidFn,
      resolveSecureSocketFn: this.options.resolveSecureSocketFn,
      isPidAliveFn: this.isPidAlive,
      readBootIdFn: this.readBootId,
      readProcessIdentityFn: this.readProcessIdentity,
    }).mode;
  }

  /**
   * Start the host. With `isCurrent`, the start is fenced to its initiating context: the fence is
   * read when the queued start begins, again at every step that spawns a process, and again before
   * anything is published as ready. A fenced start answers with `startFenced: true`.
   *
   * `startedRunGeneration` is set only on the answer to the call that spawned the run, so a caller
   * can later stop that run, and only that run, with `stopRun`.
   */
  start(options: EmbeddedHostStartOptions = {}): Promise<DesktopLocalHostStatus> {
    return this.serialize(() => this.startUnlocked(options.isCurrent));
  }

  /**
   * Stop the run `runGeneration` names if it is still the one that is up. A newer run, started by
   * a later and valid operation, is left alone.
   */
  stopRun(runGeneration: number): Promise<DesktopLocalHostStatus> {
    return this.serialize(async () => {
      if (this.runGeneration === runGeneration && this.state === "running" && this.mode === "embedded") {
        await this.stopUnlocked();
      }
      return this.getStatus();
    });
  }

  setRunningHostConfirmation(confirm: typeof this.confirmRunningHost): void {
    this.confirmRunningHost = confirm;
  }

  /** The directory read must never hold up Stop. Only the run that asked may act on its answer. */
  async recheckRunningIdentity(restart = false): Promise<DesktopLocalHostStatus> {
    const run = this.embeddedRun;
    if (!run) return this.getStatus();
    const { identity } = run;
    const stillInstalled = () => hasColdStartClearance(this.stateDir, this.options.apiUrl, identity);
    const installed = stillInstalled();
    let answer: HostActiveConfirmation = "unavailable";
    if (installed && this.confirmRunningHost) {
      run.checking ??= this.confirmRunningHost(identity)
        .catch(() => "unavailable" as const)
        .finally(() => { run.checking = undefined; });
      answer = await run.checking;
    }
    return this.serialize(async () => {
      if (this.embeddedRun !== run) return this.getStatus();
      const block = hostingBlockFor(this.stateDir, identity.deviceId);
      if (block.blocked) {
        this.errorCode = block.code;
      } else if (!installed || !stillInstalled()) {
        // Even a negative reply for the old generation must not block a rotated key on the same device.
        this.errorCode = "revocation_unconfirmed";
      } else if (answer === "unconfirmed") {
        // No durable record: the cloud may already list a rotation this disk has not written yet.
        // Without this clearance nothing starts the old tuple again until the cloud confirms one.
        dropColdStartClearance(this.stateDir, identity);
        this.errorCode = "revocation_unconfirmed";
      } else if (answer === "revoked") {
        this.errorCode = "host_revoked";
        try {
          recordHostRevocation(this.stateDir, {
            ownerUserId: identity.ownerUserId, deviceId: identity.deviceId, nowMs: this.nowMs(),
          });
        } catch {
          // Stop even if the state directory can no longer be named.
        }
      } else {
        if (!restart) return this.getStatus();
        await this.stopUnlocked();
        return this.startUnlocked();
      }
      this.errorMessage = null;
      await this.stopUnlocked();
      return this.getStatus();
    });
  }

  restart(): Promise<DesktopLocalHostStatus> {
    if (this.embeddedRun) return this.recheckRunningIdentity(true);
    return this.serialize(async () => {
      await this.stopUnlocked();
      return await this.startUnlocked();
    });
  }

  stop(): Promise<DesktopLocalHostStatus> {
    return this.serialize(async () => {
      await this.stopUnlocked();
      return this.getStatus();
    });
  }

  // A broken or missing Desktop bundle cannot prevent attaching to a verified daemon.
  private captureBundledVersions(): void {
    if (!this.bundledVersions) {
      let manifest = this.verifiedEngineManifest;
      if (this.mode === "external") {
        try {
          manifest = this.resolveAndVerifyBundledEngine();
        } catch {
          manifest = null;
        }
      }
      this.bundledVersions = captureHostVersions({ ...manifest, app: this.appVersion });
    }
  }

  private resolveAndVerifyBundledEngine(): VerifiedEngineManifest | null {
    const engineDir = this.options.engineDir?.trim() || null;
    if (!engineDir) return null;
    const existsFn = this.options.existsFn ?? existsSync;
    if (!existsFn(engineDir)) return null;
    const verifyFn = this.options.verifyEngineDirFn ?? verifyBundledEngineDirectory;
    return verifyFn({
      engineDir,
      ...(this.options.expectedEngineCommit ? { expectedPinnedCommit: this.options.expectedEngineCommit } : {}),
      allowMissingSourceMaps: true,
    });
  }

  private async cleanupOrphanedPids(
    managedPidsPath: string,
    extraTarget?: VerifiableProcessTarget | null,
  ): Promise<void> {
    const currentBootId = this.readBootId();
    const candidatesByPid = new Map<number, VerifiableProcessTarget>();
    try {
      const record = readPrivateJsonNoFollow<ManagedPidsRecord>(managedPidsPath);
      if (record && Array.isArray(record.children)) {
        for (const entry of record.children) {
          if (typeof entry?.pid === "number" && entry.pid > 1 && entry.pid !== process.pid) {
            candidatesByPid.set(entry.pid, {
              pid: entry.pid,
              bootId: entry.bootId ?? record.bootId ?? null,
              processStartTime: entry.processStartTime ?? null,
              commandHint: entry.commandHint ?? null,
            });
          }
        }
      }
    } catch {
      // Ignore corrupt orphan manifest.
    }
    if (extraTarget && extraTarget.pid > 1 && extraTarget.pid !== process.pid) {
      candidatesByPid.set(extraTarget.pid, extraTarget);
    }

    // Fail closed against PID reuse: verify boot ID + start time + command BEFORE every signal.
    const verifiedTargets = [...candidatesByPid.values()].filter((target) =>
      verifyPersistedProcessMatches(target, currentBootId, this.readProcessIdentity),
    );
    if (verifiedTargets.length > 0) {
      for (const target of verifiedTargets) {
        if (verifyPersistedProcessMatches(target, currentBootId, this.readProcessIdentity)) {
          this.killPid(target.pid, "SIGTERM");
        }
      }
      const deadline = Date.now() + Math.min(this.shutdownGraceMs, 3_000);
      while (Date.now() < deadline) {
        if (
          verifiedTargets.every(
            (target) => !verifyPersistedProcessMatches(target, currentBootId, this.readProcessIdentity),
          )
        ) {
          break;
        }
        await delay(50);
      }
      // Re-verify process identity again immediately before SIGKILL in case of rapid PID reuse.
      for (const target of verifiedTargets) {
        if (verifyPersistedProcessMatches(target, currentBootId, this.readProcessIdentity)) {
          this.killPid(target.pid, "SIGKILL");
        }
      }
    }
    try {
      unlinkSync(managedPidsPath);
    } catch {
      // ignore
    }
  }

  private async acquireStateLock(canonicalStateDir: string, engineSha256: string | null): Promise<void> {
    const lockPath = join(canonicalStateDir, ".supervisor.lock");
    const managedPidsPath = join(canonicalStateDir, ".managed-pids.json");
    this.lockPath = lockPath;
    this.managedPidsPath = managedPidsPath;
    const currentBootId = this.readBootId();
    const selfIdentity = this.readProcessIdentity(process.pid);
    const selfCommandHint = basename(process.execPath || "node");

    const writeExclusiveLock = (): boolean => {
      const payload: SupervisorLockRecord = {
        version: 1,
        kind: "embedded",
        pid: process.pid,
        instanceId: this.instanceId,
        startedAt: new Date(this.nowMs()).toISOString(),
        appVersion: this.appVersion,
        engineSha256,
        bootId: currentBootId,
        processStartTime: selfIdentity?.startTime ?? null,
        commandHint: selfCommandHint,
      };
      const flags =
        fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0);
      let fd: number | null = null;
      try {
        fd = openSync(lockPath, flags, 0o600);
        writeFileSync(fd, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
        closeSync(fd);
        fd = null;
        if (process.platform !== "win32") {
          chmodSync(lockPath, 0o600);
        }
        this.lockHeld = true;
        return true;
      } catch (err) {
        if (fd !== null) {
          try {
            closeSync(fd);
          } catch {
            // ignore
          }
        }
        if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
          return false;
        }
        throw err;
      }
    };

    if (writeExclusiveLock()) {
      // Clean up any verified stray orphan child PIDs left from a prior crash in the same boot.
      await this.cleanupOrphanedPids(managedPidsPath);
      return;
    }

    const existing = readPrivateJsonNoFollow<SupervisorLockRecord>(lockPath);
    const existingPid = typeof existing?.pid === "number" ? existing.pid : -1;
    const lockAlive =
      existingPid > 1 &&
      existingPid !== process.pid &&
      this.isPidAlive(existingPid) &&
      (!existing?.bootId || !currentBootId || existing.bootId === currentBootId);
    const isOlderVersion =
      existing !== null &&
      (existing.appVersion !== this.appVersion ||
        (engineSha256 !== null && existing.engineSha256 !== engineSha256));

    if (lockAlive) {
      if (existing?.kind === "external_daemon") {
        throw Object.assign(
          new Error(`An external CommonSwarm host daemon is active (pid ${existingPid}); refusing to kill or replace it.`),
          { code: "host_lock_held" },
        );
      }
      if (this.options.allowReplaceOlderVersion !== false && isOlderVersion) {
        await this.cleanupOrphanedPids(managedPidsPath, {
          pid: existingPid,
          bootId: existing?.bootId ?? null,
          processStartTime: existing?.processStartTime ?? null,
          commandHint: existing?.commandHint ?? null,
        });
        this.upgradeApplied = true;
      } else {
        throw Object.assign(
          new Error(`Another CommonSwarm Desktop host supervisor is active (pid ${existingPid}).`),
          { code: "host_lock_held" },
        );
      }
    } else {
      await this.cleanupOrphanedPids(managedPidsPath);
    }

    try {
      unlinkSync(lockPath);
    } catch {
      // ignore
    }
    if (!writeExclusiveLock()) {
      throw Object.assign(new Error("Could not acquire embedded host state directory lock."), {
        code: "host_lock_held",
      });
    }
  }

  private releaseStateLock(): void {
    if (this.managedPidsPath) {
      try {
        unlinkSync(this.managedPidsPath);
      } catch {
        // ignore
      }
    }
    if (this.lockHeld && this.lockPath) {
      try {
        const current = readPrivateJsonNoFollow<SupervisorLockRecord>(this.lockPath);
        if (!current || current.instanceId === this.instanceId) {
          unlinkSync(this.lockPath);
        }
      } catch {
        // ignore
      }
    }
    this.lockHeld = false;
  }

  private persistManagedPids(): void {
    if (!this.managedPidsPath) return;
    const children: ManagedPidEntry[] = [];
    const now = this.nowMs();
    const bootId = this.readBootId();
    const recordChild = (role: "engine" | "broker" | "bridge", child: ChildProcess | null, commandHint: string) => {
      if (!child?.pid) return;
      const ident = this.readProcessIdentity(child.pid);
      children.push({
        role,
        pid: child.pid,
        startedAtMs: now,
        bootId,
        processStartTime: ident?.startTime ?? null,
        commandHint,
      });
    };
    recordChild("engine", this.engineChild, this.verifiedEngineManifest?.entryPath ?? "--bootstrap-fd");
    recordChild("broker", this.brokerChild, "--role broker");
    recordChild("bridge", this.bridgeChild, "--role bridge");
    atomicWritePrivateJson0600(this.managedPidsPath, {
      version: 1,
      supervisorPid: process.pid,
      instanceId: this.instanceId,
      bootId,
      children,
    } satisfies ManagedPidsRecord);
  }

  private scheduleCrashRecovery(role: "engine" | "broker" | "bridge", detail: string): void {
    if (this.stopping || this.state === "stopped" || this.state === "stopping") return;
    if (this.crashRestartCount >= this.maxCrashRestarts) {
      this.state = "error";
      this.engineReady = false;
      this.brokerReady = false;
      this.relayReady = false;
      this.errorCode = `${role}_crash_loop`;
      this.errorMessage = `Embedded host ${role} exited repeatedly (${detail}).`;
      this.emitStatus();
      return;
    }
    this.crashRestartCount += 1;
    const backoffMs = this.restartBaseDelayMs * 2 ** (this.crashRestartCount - 1);
    this.state = "starting";
    this.errorCode = `${role}_restarting`;
    this.errorMessage = `Restarting embedded host after ${role} exit.`;
    this.emitStatus();
    if (this.restartTimer) clearTimeout(this.restartTimer);
    this.restartTimer = setTimeout(() => {
      this.restartTimer = null;
      if (!this.stopping) {
        void this.restart();
      }
    }, backoffMs);
    this.restartTimer.unref?.();
  }

  private async readHostVersions(client: BrokerIpcClient): Promise<HostVersions | null> {
    // This is the last request on the socket. Bound even a silent older broker.
    const timer = setTimeout(() => client.close(), 1_000);
    try {
      return parseHostVersions(await client.call("host_versions"));
    } catch (error) {
      if (!isLegacyOwnerMethodRefusal(error, "host_versions")) {
        console.warn("Host version check failed.");
      }
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  private async readRunningVersions(): Promise<HostVersions | null> {
    const token = this.ownerAuthToken;
    if (!token) return null;
    let client: BrokerIpcClient | undefined;
    try {
      let path: string | null;
      if (this.mode === "external") {
        const current = this.externalAttachStateDir && this.verifyExternalAttachRecord(this.externalAttachStateDir);
        if (!current || current.record.pid !== this.externalOwnerRecord?.pid ||
            current.record.ownerAuthToken !== token || current.verifiedSocketPath !== this.verifiedExternalSocketPath) {
          return null;
        }
        path = current.verifiedSocketPath;
      } else {
        path = this.resolveEmbeddedOwnerSocket();
      }
      if (!path) return null;
      client = new BrokerIpcClient(path, { authField: "owner_auth_token", authToken: token });
      await client.connect();
      return await this.readHostVersions(client);
    } catch {
      return null;
    } finally {
      client?.close();
    }
  }

  refreshHostVersions(): Promise<void> {
    return this.serialize(async () => {
      if (this.state !== "running" || !this.ownerAuthToken) return;
      const versions = await this.readRunningVersions();
      if (JSON.stringify(versions) === JSON.stringify(this.runningVersions)) return;
      this.runningVersions = versions;
      this.emitStatus();
    });
  }

  private clearExternalAttachState(): void {
    this.runningVersions = null;
    this.externalOwnerAttached = false;
    this.externalOwnerRecord = null;
    this.externalAttachStateDir = null;
    this.ownerAuthToken = null;
    this.stockEngineLease = null;
    this.ownerEngineBoot = null;
    this.wakeStateDir = null;
    this.engineReady = false;
    this.relayReady = false;
  }

  private verifyExternalAttachRecord(stateDir: string): VerifiedLocalOwnerAttach | null {
    const expectedOrigin = canonicalAttachCloudOrigin(this.options.apiUrl);
    if (!expectedOrigin) {
      return null;
    }
    const resolveSocket = this.options.resolveSecureSocketFn ?? resolveSecureLocalBrokerSocketPath;
    return verifyLocalOwnerAttachFile(stateDir, {
      expectedApiUrl: expectedOrigin,
      platform: this.options.platform ?? process.platform,
      isPidAliveFn: this.isPidAlive,
      readBootIdFn: this.readBootId,
      readProcessIdentityFn: this.readProcessIdentity,
      resolveSecureSocketFn: (sock) => resolveSocket(sock, { trustedBrokerUid: null }),
    });
  }

  private async fetchAndVerifyExternalLease(
    attach: VerifiedLocalOwnerAttach,
  ): Promise<{
    readonly versions: HostVersions | null;
    readonly lease: StockEngineLease & { readonly engineEnvironmentId: string };
    readonly ownerEngineBoot: { readonly port: number; readonly readinessSecret: string; readonly bootstrapSecret: string } | null;
    readonly wakeStateDir: string | null;
  }> {
    // Bind Desktop's configured API origin and live enrollment cloud_url origin before touching owner.sock.
    const expectedOrigin = canonicalAttachCloudOrigin(this.options.apiUrl);
    if (!expectedOrigin || attach.record.cloudOrigin !== expectedOrigin) {
      throw new Error("External host cloud origin does not match Desktop API origin.");
    }
    const liveEnrollment = readHostEnrollmentFile(resolveHostStatePaths(attach.stateDir));
    const liveEnrollmentOrigin = canonicalAttachCloudOrigin(liveEnrollment?.cloud_url);
    if (!liveEnrollmentOrigin || liveEnrollmentOrigin !== expectedOrigin) {
      throw new Error("External host enrollment cloud origin does not match Desktop API origin.");
    }

    const client = new BrokerIpcClient(attach.verifiedSocketPath, {
      authField: "owner_auth_token",
      authToken: attach.record.ownerAuthToken,
    });
    const timeoutTimer = setTimeout(() => client.close(), Math.min(this.startupTimeoutMs, 5_000));
    timeoutTimer.unref?.();
    try {
      await client.connect();
      const brokerStatus = await client.call<BrokerOwnerStatusResult>("status", {});
      const daemonOrigin = canonicalAttachCloudOrigin(brokerStatus.cloud_origin);
      if (
        brokerStatus.device_id.trim().toLowerCase() !== attach.record.deviceId ||
        brokerStatus.device_generation !== attach.record.deviceGeneration ||
        (brokerStatus.owner_user_id ?? "").trim().toLowerCase() !== attach.record.ownerUserId ||
        !daemonOrigin ||
        daemonOrigin !== expectedOrigin ||
        daemonOrigin !== attach.record.cloudOrigin
      ) {
        throw new Error("External broker identity or cloud origin does not match Desktop configuration.");
      }
      const payload = await client.call<LocalOwnerEngineAttachPayload>("get_local_owner_engine_lease", {});
      clearTimeout(timeoutTimer);
      const verified = await this.verifyExternalLeasePayload(attach, payload, expectedOrigin);
      return { ...verified, versions: await this.readHostVersions(client) };
    } finally {
      clearTimeout(timeoutTimer);
      client.close();
    }
  }

  private async verifyExternalLeasePayload(
    attach: VerifiedLocalOwnerAttach,
    payload: LocalOwnerEngineAttachPayload,
    expectedOrigin: string,
  ) {
    if (canonicalAttachCloudOrigin(payload?.cloudOrigin) !== expectedOrigin) {
      throw new Error("External host lease cloud origin does not match Desktop API origin.");
    }

    const rawLease = payload?.lease;
    if (
      !rawLease ||
      !Number.isSafeInteger(rawLease.port) ||
      rawLease.port < 1 ||
      rawLease.port > 65535 ||
      !/^[0-9a-f]{64}$/i.test(rawLease.readinessSecret) ||
      typeof rawLease.token !== "string" ||
      rawLease.token.length === 0 ||
      !Number.isSafeInteger(rawLease.expiresAt) ||
      rawLease.expiresAt <= this.nowMs() ||
      !isStockEngineEnvironmentId(rawLease.engineEnvironmentId)
    ) {
      throw new Error("External host returned an invalid or expired engine lease.");
    }

    const rawBoot = payload.ownerEngineBoot ?? null;
    let verifiedBoot: { readonly port: number; readonly readinessSecret: string; readonly bootstrapSecret: string } | null = null;
    if (rawBoot !== null) {
      if (
        rawBoot.port !== rawLease.port ||
        rawBoot.readinessSecret !== rawLease.readinessSecret ||
        !/^[0-9a-f]{64}$/i.test(rawBoot.bootstrapSecret) ||
        rawBoot.bootstrapSecret === rawBoot.readinessSecret
      ) {
        throw new Error("External host returned invalid local-owner engine boot credentials.");
      }
      verifiedBoot = Object.freeze({
        port: rawBoot.port,
        readinessSecret: rawBoot.readinessSecret,
        bootstrapSecret: rawBoot.bootstrapSecret,
      });
    }

    const candidateLease = Object.freeze({
      port: rawLease.port,
      readinessSecret: rawLease.readinessSecret,
      token: rawLease.token,
      expiresAt: rawLease.expiresAt,
      generation: ++this.stockEngineGeneration,
      engineEnvironmentId: rawLease.engineEnvironmentId,
    });

    // Verify the live loopback engine matches the lease's cryptographic readiness secret + environmentId.
    const response = await requestStockEngine(
      candidateLease,
      "/.well-known/t3/environment",
      "GET",
      AbortSignal.timeout(Math.min(this.startupTimeoutMs, 5_000)),
      async () => {
        if (!this.isPidAlive(attach.record.pid)) {
          throw new Error("External host daemon exited during engine verification.");
        }
      },
    );
    const environment = await readBoundedResponseText(response, 32 * 1024)
      .then((body) => stockRecord(JSON.parse(body)))
      .catch(() => null);
    if (
      response.status !== 200 ||
      !environment || !speaksHostProtocol(environment.orchestrationProtocolVersion) ||
      environment.environmentId !== candidateLease.engineEnvironmentId
    ) {
      throw new Error("External host engine identity verification failed.");
    }

    const wakeStateDir =
      typeof payload.wakeStateDir === "string" && isAbsolute(payload.wakeStateDir)
        ? payload.wakeStateDir
        : attach.record.wakeStateDir;
    return { lease: candidateLease, ownerEngineBoot: verifiedBoot, wakeStateDir };
  }

  private async refreshExternalOwnerLeaseUnlocked(): Promise<void> {
    if (this.mode !== "external" || !this.externalAttachStateDir || !this.verifiedExternalSocketPath) {
      return;
    }
    const attach = this.verifyExternalAttachRecord(this.externalAttachStateDir);
    if (!attach || resolve(attach.verifiedSocketPath) !== resolve(this.verifiedExternalSocketPath)) {
      this.clearExternalAttachState();
      this.verifiedExternalSocketPath = null;
      this.brokerReady = false;
      this.state = "error";
      this.errorCode = "external_owner_attach_lost";
      this.errorMessage = "External host daemon is no longer reachable.";
      this.emitStatus();
      return;
    }
    try {
      const verified = await this.fetchAndVerifyExternalLease(attach);
      this.runningVersions = verified.versions;
      this.externalOwnerRecord = attach.record;
      this.ownerAuthToken = attach.record.ownerAuthToken;
      this.stockEngineLease = verified.lease;
      this.ownerEngineBoot = verified.ownerEngineBoot;
      this.wakeStateDir = verified.wakeStateDir;
      this.deviceId = attach.record.deviceId;
      this.deviceGeneration = attach.record.deviceGeneration;
      this.ownerUserId = attach.record.ownerUserId;
      this.engineReady = true;
      this.brokerReady = true;
      this.externalOwnerAttached = true;
    } catch {
      this.clearExternalAttachState();
      this.verifiedExternalSocketPath = null;
      this.brokerReady = false;
      this.state = "error";
      this.errorCode = "external_owner_attach_lost";
      this.errorMessage = "Could not refresh engine lease from external host daemon.";
      this.emitStatus();
    }
  }

  private async startUnlocked(isCurrent?: () => boolean): Promise<DesktopLocalHostStatus> {
    // The queued start begins here. A context that went away while this start waited behind
    // another operation changes nothing: no state, no status event, no process. A host that is
    // already up belongs to whoever started it and is not touched either.
    if (this.shutdownReserved || (isCurrent && !isCurrent())) {
      return Object.freeze({ ...this.getStatus(), startFenced: true as const });
    }
    const assertStartCurrent = () => {
      if (isCurrent && !isCurrent()) throw new StartFencedError();
    };
    // A crashed run still owns its surviving workers until recovery checks it and tears it down.
    if (this.state === "running" || this.embeddedRun) {
      return this.getStatus();
    }
    this.stopping = false;
    this.errorCode = null;
    this.errorMessage = null;
    this.engineReady = false;
    this.brokerReady = false;
    this.relayReady = false;
    this.clearExternalAttachState();

    const resolvedMode = resolveDesktopHostMode({
      env: this.options.env,
      platform: this.options.platform,
      stateDir: this.stateDir,
      expectedApiUrl: this.options.apiUrl,
      existsFn: this.options.existsFn,
      readInstalledBrokerUidFn: this.options.readInstalledBrokerUidFn,
      resolveSecureSocketFn: this.options.resolveSecureSocketFn,
      isPidAliveFn: this.isPidAlive,
      readBootIdFn: this.readBootId,
      readProcessIdentityFn: this.readProcessIdentity,
    });
    this.mode = resolvedMode.mode;
    this.verifiedExternalSocketPath = resolvedMode.verifiedSocketPath;

    // Fail closed if explicit external socket, installed external daemon, or detected hardened install failed verification.
    if (resolvedMode.mode !== "embedded") {
      if (resolvedMode.errorCode) {
        this.state = "error";
        this.errorCode = resolvedMode.errorCode;
        this.errorMessage = resolvedMode.errorMessage;
        return this.emitStatus();
      }
      if (resolvedMode.mode === "external" && resolvedMode.verifiedSocketPath) {
        const candidateStateDir = resolvedMode.externalStateDir ?? dirname(resolvedMode.verifiedSocketPath);
        const shouldAttach =
          resolvedMode.externalAttach !== null && resolvedMode.externalAttach !== undefined
            ? true
            : Boolean(candidateStateDir && hasOwnerAttachFile(candidateStateDir));
        if (shouldAttach && candidateStateDir) {
          try {
            const attach = resolvedMode.externalAttach ?? this.verifyExternalAttachRecord(candidateStateDir);
            if (!attach || resolve(attach.verifiedSocketPath) !== resolve(resolvedMode.verifiedSocketPath)) {
              throw new Error("External host owner attach descriptor failed verification.");
            }
            const verified = await this.fetchAndVerifyExternalLease(attach);
            this.captureBundledVersions();
            assertStartCurrent();
            this.runningVersions = verified.versions;
            this.externalOwnerAttached = true;
            this.externalOwnerRecord = attach.record;
            this.externalAttachStateDir = attach.stateDir;
            this.ownerAuthToken = attach.record.ownerAuthToken;
            this.stockEngineLease = verified.lease;
            this.ownerEngineBoot = verified.ownerEngineBoot;
            this.deviceId = attach.record.deviceId;
            this.deviceGeneration = attach.record.deviceGeneration;
            this.ownerUserId = attach.record.ownerUserId;
            this.wakeStateDir = verified.wakeStateDir;
            this.engineReady = true;
            this.brokerReady = true;
            this.relayReady = true;
            this.state = "running";
            return this.emitStatus();
          } catch (err) {
            this.clearExternalAttachState();
            this.verifiedExternalSocketPath = null;
            if (err instanceof StartFencedError) {
              this.state = "stopped";
              return Object.freeze({ ...this.emitStatus(), startFenced: true as const });
            }
            this.state = "error";
            this.errorCode = "external_owner_attach_failed";
            this.errorMessage = err instanceof Error ? err.message : "Failed to attach to external host daemon.";
            return this.emitStatus();
          }
        }
      }
      this.state = "running";
      this.brokerReady = true;
      return this.emitStatus();
    }

    this.state = "starting";
    this.emitStatus();

    try {
      this.verifiedEngineManifest = this.resolveAndVerifyBundledEngine();
    } catch (err) {
      this.state = "error";
      this.errorCode = (err as { code?: string })?.code ?? "engine_manifest_invalid";
      this.errorMessage = err instanceof Error ? err.message : "Bundled engine verification failed.";
      return this.emitStatus();
    }

    let canonicalStateDir: string;
    try {
      canonicalStateDir = assertClean0700Dir(this.stateDir);
      ensureHostStateDir(canonicalStateDir);
    } catch (err) {
      this.state = "error";
      this.errorCode = "state_dir_invalid";
      this.errorMessage = err instanceof Error ? err.message : "Could not initialize host state directory.";
      return this.emitStatus();
    }

    const hostPaths = resolveHostStatePaths(canonicalStateDir);
    this.runtimeVersionPath = join(canonicalStateDir, "runtime-version.json");
    const prevVersion = readPrivateJsonNoFollow<RuntimeVersionRecord>(this.runtimeVersionPath);
    const bundledSha = this.verifiedEngineManifest?.artifactSha256 ?? null;
    const versionChanged =
      prevVersion !== null &&
      (prevVersion.appVersion !== this.appVersion ||
        (bundledSha !== null && prevVersion.engineSha256 !== bundledSha));

    const identity = readHostIdentityFile(hostPaths);
    const enrollment = readHostEnrollmentFile(hostPaths);
    if (!identity || !enrollment) {
      this.deviceId = identity?.deviceId ?? null;
      this.deviceGeneration = identity?.deviceGeneration ?? null;
      this.ownerUserId = enrollment?.owner_user_id ?? null;
      this.state = "needs_setup";
      return this.emitStatus();
    }

    this.deviceId = identity.deviceId;
    this.deviceGeneration = identity.deviceGeneration;
    this.ownerUserId = enrollment.owner_user_id;

    // The owner's durable Stop choice, and a removal the server confirmed, outlive restarts,
    // crash restarts and later sign-ins. Every start path passes through here.
    const hostingBlock = hostingBlockFor(canonicalStateDir, identity.deviceId);
    if (hostingBlock.blocked) {
      this.state = "stopped";
      this.errorCode = hostingBlock.code;
      this.errorMessage = null;
      return this.emitStatus();
    }
    // What is on disk cannot rule out a removal an earlier process heard and could not write.
    // No process starts this identity before the cloud confirmed, in this process, that it is
    // an active host. This holds for every start path, a resume after a recorded stop included.
    const clearance = getColdStartClearance(canonicalStateDir, this.options.apiUrl);
    if (!clearance || !hostIdentityKeyTupleEquals(identity, clearance) ||
        enrollment.owner_user_id.toLowerCase() !== clearance.ownerUserId) {
      this.state = "stopped";
      this.errorCode = "revocation_unconfirmed";
      this.errorMessage = null;
      return this.emitStatus();
    }

    if (!this.verifiedEngineManifest) {
      this.state = "error";
      this.errorCode = "engine_bundle_missing";
      this.errorMessage = "Bundled local engine is not present in this build.";
      return this.emitStatus();
    }
    const workerEntryPath = this.options.workerEntryPath?.trim() || null;
    if (!workerEntryPath || !isAbsolute(workerEntryPath)) {
      this.state = "error";
      this.errorCode = "worker_entry_missing";
      this.errorMessage = "Embedded host worker entrypoint is not configured.";
      return this.emitStatus();
    }

    /**
     * At every point a process of this run is about to exist or be published: the identity on
     * disk at that moment must still be the one this start read, and still the one the cloud
     * confirmed. A rotation or a new enrollment that landed since has no clearance.
     */
    const assertIdentityConfirmed = () => {
      if (!hasColdStartClearance(canonicalStateDir, this.options.apiUrl, clearance)) {
        throw new StartUnconfirmedError();
      }
    };

    try {
      await this.acquireStateLock(canonicalStateDir, bundledSha);
      assertStartCurrent();
      assertIdentityConfirmed();
      // Use the enrollment protected by this lock when repairing the persisted relay.
      const lockedEnrollment = readHostEnrollmentFile(hostPaths);
      if (!lockedEnrollment || lockedEnrollment.device_id !== enrollment.device_id ||
          lockedEnrollment.device_generation !== enrollment.device_generation ||
          lockedEnrollment.owner_user_id !== enrollment.owner_user_id) {
        throw new Error("Local host enrollment changed during startup.");
      }
      // A legacy relay URL is repaired for this run only, in memory. The supervisor never writes
      // host_enrollment.json: its own lock is not the enrollment lock, so a write here could
      // replace an enrollment or rotation the CLI committed after the read above.
      const repairedRelay = repairLegacyRelayUrl(this.options.apiUrl, lockedEnrollment);
      if (versionChanged) {
        this.upgradeApplied = true;
      }

      // 1. Spawn bundled engine with FD-3 per-boot secrets & verify cryptographic readiness proof.
      const port = await (this.options.allocatePortFn ?? allocateLoopbackPort)();
      const readinessSecret = randomBytes(32).toString("hex");
      const bootstrapSecret = randomBytes(32).toString("hex");
      const nodeExecPath = this.options.nodeExecPath ?? process.execPath;
      const spawnFn = this.options.spawnFn ?? spawn;

      const workspaceDir = assertClean0700Dir(join(canonicalStateDir, "Workspace"));
      const policy = readRequiredHostPolicyFile(hostPaths);
      const providerUpdatePolicy = resolveEffectiveProviderUpdateChecks(policy, "embedded");
      const providerMcpIssuance = this.providerMcpIssuer ? await this.providerMcpIssuer() : undefined;
      // Last look before the first process of this run exists.
      assertStartCurrent();
      assertIdentityConfirmed();
      const runGeneration = ++this.runGeneration;
      const { child: engineChild } = spawnBundledEngine({
        nodeExecPath,
        engineEntryPath: this.verifiedEngineManifest.entryPath,
        engineHome: hostPaths.engineHomeDir,
        defaultWorktreesDirectory: join(effectiveWorkspaceRoots(policy, workspaceDir)[0] ?? workspaceDir, ".commonswarm-worktrees"),
        workspaceDir,
        port,
        readinessSecret,
        bootstrapSecret,
        enableProviderUpdateChecks: providerUpdatePolicy.enableProviderUpdateChecks,
        lockProviderUpdateChecks: providerUpdatePolicy.locked,
        ...(providerMcpIssuance ? { providerMcpIssuance } : {}),
        nowMs: this.nowMs(),
        parentEnv: this.options.env ?? process.env,
        userHome: this.options.userHome ?? homedir(),
        runAsNode: this.options.runAsNode ?? true,
        spawnFn,
      });
      this.engineChild = engineChild;
      this.persistManagedPids();

      // The embedded Desktop lease also backs local owner preview. The CLI and
      // relayed stock sessions keep their existing scopes and RPC allowlists.
      const requiredScopes = [...brokerEngineScopes(policy, workspaceDir), "preview:operate"];
      const exchanged = this.options.fetchFn
        ? (await verifyEngineReadinessChallenge({
            port,
            readinessSecret,
            timeoutMs: this.startupTimeoutMs,
            fetchFn: this.options.fetchFn,
            isChildAlive: () => engineChild.exitCode === null && engineChild.signalCode === null,
          }),
          await exchangeDesktopBootstrapForScopedToken({
            port,
            bootstrapSecret,
            requiredScopes,
            nowMs: this.nowMs(),
            fetchFn: this.options.fetchFn,
          }))
        : await verifyReadinessAndExchangeOnSingleConnection({
            port,
            readinessSecret,
            bootstrapSecret,
            requiredScopes,
            nowMs: this.nowMs(),
            timeoutMs: this.startupTimeoutMs,
            isChildAlive: () => engineChild.exitCode === null && engineChild.signalCode === null,
          });
      // Both readers share the one serialized boot exchange. A second desktop bearer exchange
      // would revoke the broker's bearer. The lease stays within trusted host processes.
      const lease = {
        port, readinessSecret, token: exchanged.accessToken, expiresAt: this.nowMs() + exchanged.expiresInSec * 1000,
        generation: ++this.stockEngineGeneration,
      };
      const response = await requestStockEngine(lease, "/.well-known/t3/environment", "GET",
        AbortSignal.timeout(this.startupTimeoutMs), async () => {
          if (engineChild.exitCode !== null || engineChild.signalCode !== null) {
            throw new Error("Embedded engine exited before environment discovery.");
          }
        });
      const environment = await readBoundedResponseText(response, 32 * 1024)
        .then((body) => stockRecord(JSON.parse(body))).catch(() => null);
      const engineEnvironmentId = environment?.environmentId;
      if (response.status !== 200 || !speaksHostProtocol(environment?.orchestrationProtocolVersion) ||
          !isStockEngineEnvironmentId(engineEnvironmentId) ||
          engineChild.exitCode !== null || engineChild.signalCode !== null) {
        throw new Error("Embedded engine environment identity is unavailable.");
      }
      // The engine is up. Nothing of it is published, and no broker is spawned, for a context
      // that went away while it was coming up.
      assertStartCurrent();
      assertIdentityConfirmed();
      this.ownerEngineBoot = { port, readinessSecret, bootstrapSecret };
      const bootLease = Object.freeze({ ...lease, engineEnvironmentId });
      this.stockEngineLease = bootLease;
      this.engineReady = true;

      // 2. Spawn separate Broker worker with private stdin bootstrap (engine token + per-boot auth tokens).
      const ownerAuthToken = randomBytes(32).toString("hex");
      const bridgeAuthToken = randomBytes(32).toString("hex");
      const brokerEnv = buildScrubbedBrokerEnv(this.options.env ?? process.env);
      if (this.options.runAsNode !== false) {
        brokerEnv.ELECTRON_RUN_AS_NODE = "1";
      }
      const relayUrl = repairedRelay ?? lockedEnrollment.relay_url ?? this.options.defaultRelayUrl ?? null;
      const brokerChild = spawnFn(nodeExecPath, [workerEntryPath, "--role", "broker"], {
        env: brokerEnv,
        stdio: ["pipe", "pipe", "pipe"],
      });
      this.brokerChild = brokerChild;
      const leaseSignal = stockEngineLeaseSignal(bootLease);
      leaseSignal.addEventListener("abort", () => {
        // The broker owns a separate copy of the same boot lease.
        if (this.brokerChild === brokerChild) brokerChild.kill("SIGTERM");
      }, { once: true });
      if (brokerChild.stdout) {
        const status = createInterface({ input: brokerChild.stdout });
        status.on("line", (line) => {
          if (line === STOCK_ENGINE_IDENTITY_DRIFT && this.stockEngineLease === bootLease) {
            invalidateStockEngineLease(bootLease);
          }
        });
      }
      this.persistManagedPids();

      brokerChild.stdin?.on("error", () => undefined);
      brokerChild.stdin?.end(
        `${JSON.stringify({
          role: "broker",
          build: {
            app: this.appVersion,
            artifactSha256: this.verifiedEngineManifest.artifactSha256,
            pinnedCommit: this.verifiedEngineManifest.pinnedCommit,
            providerOverlaySha256: this.verifiedEngineManifest.providerOverlaySha256,
          },
          verifiedCodexChannelWake: this.verifiedEngineManifest.pinnedCommit === CODEX_CHANNEL_WAKE_ENGINE &&
            this.verifiedEngineManifest.providerOverlaySha256 === CODEX_CHANNEL_WAKE_OVERLAY,
          stateDir: canonicalStateDir,
          apiUrl: this.options.apiUrl,
          ...(this.options.anonKey ? { anonKey: this.options.anonKey } : {}),
          ...(relayUrl ? { relayUrl } : {}),
          engineUrl: `http://127.0.0.1:${port}`,
          engineToken: exchanged.accessToken,
          stockEngine: { port, readinessSecret, expiresAt: lease.expiresAt, engineEnvironmentId },
          engineHome: hostPaths.engineHomeDir,
          ownerUserId: enrollment.owner_user_id,
          ownerAuthToken,
          bridgeAuthToken,
        })}\n`,
        "utf8",
      );

      const brokerReady = await waitForWorkerReady(brokerChild, "broker", this.startupTimeoutMs);
      // The broker answered ready. Its socket and tokens are published, and the bridge is
      // spawned, only for a context that is still there.
      assertStartCurrent();
      assertIdentityConfirmed();
      this.ownerAuthToken = ownerAuthToken;
      this.bridgeAuthToken = bridgeAuthToken;
      this.activeOwnerSocketPath = brokerReady.ownerSocketPath ?? hostPaths.ownerSocketPath;
      this.brokerReady = brokerReady.brokerReady !== false;

      // 3. Spawn separate Bridge worker (receives ONLY bridge.sock + bridgeAuthToken + public relay/API config).
      if (relayUrl) {
        const scope = createHash("sha256")
          .update(JSON.stringify([enrollment.owner_user_id, identity.deviceId, identity.deviceGeneration]))
          .digest("hex");
        const bridgeRoot = ensurePrivateBridgeDir(canonicalStateDir + ".bridge");
        const wakeStateDir = ensurePrivateBridgeDir(join(bridgeRoot, scope));
        writePrivateBridgeJsonSync(join(wakeStateDir, "wake-seats.json"), { version: 1, seats: [] });
        this.wakeStateDir = wakeStateDir;
        const bridgeEnv = buildScrubbedBridgeEnv(this.options.env ?? process.env);
        if (this.options.runAsNode !== false) {
          bridgeEnv.ELECTRON_RUN_AS_NODE = "1";
        }
        const bootstrap = JSON.stringify({
          role: "bridge",
          wakeStateDir,
          wakeSeatsFile: join(wakeStateDir, "wake-seats.json"),
          bridgeSocketPath: brokerReady.bridgeSocketPath ?? hostPaths.bridgeSocketPath,
          bridgeAuthToken,
          apiUrl: this.options.apiUrl,
          ...(this.options.anonKey ? { anonKey: this.options.anonKey } : {}),
          relayUrl,
        });
        // A child can exit before the normal crash listener is installed. Retry just that
        // child once, and only after it exited. A timeout must never leave two bridges.
        for (let attempt = 0; ; attempt++) {
          if (attempt > 0) {
            await delay(this.restartBaseDelayMs);
            assertStartCurrent();
            assertIdentityConfirmed();
            if (this.shutdownReserved || hostingBlockFor(canonicalStateDir, identity.deviceId).blocked) {
              throw new StartFencedError();
            }
            if (leaseSignal.aborted || engineChild.exitCode !== null || engineChild.signalCode !== null ||
                brokerChild.exitCode !== null || brokerChild.signalCode !== null) {
              throw new Error("Embedded host exited during startup.");
            }
          }
          const bridgeChild = spawnFn(nodeExecPath, [workerEntryPath, "--role", "bridge"], {
            env: bridgeEnv,
            stdio: ["pipe", "pipe", "pipe"],
          });
          this.bridgeChild = bridgeChild;
          this.persistManagedPids();
          bridgeChild.stdin?.on("error", () => undefined);
          bridgeChild.stdin?.end(bootstrap + "\n", "utf8");
          let ready: WorkerReadyPayload;
          try {
            ready = await waitForWorkerReady(bridgeChild, "bridge", this.startupTimeoutMs);
          } catch {
            assertStartCurrent();
            assertIdentityConfirmed();
            const exited = bridgeChild.exitCode !== null || bridgeChild.signalCode !== null;
            if (attempt === 0 && exited && this.maxCrashRestarts > 0) continue;
            // Child stderr can contain local paths and stacks. Keep it out of Desktop IPC.
            throw Object.assign(new Error("This Mac couldn't start its relay connection."), {
              code: "embedded_bridge_start_failed",
            });
          }
          assertStartCurrent();
          assertIdentityConfirmed();
          this.relayReady = ready.relayReady === true;
          bridgeChild.once("exit", (code, signal) => {
            if (this.bridgeChild === bridgeChild) {
              this.bridgeChild = null;
              this.relayReady = false;
              this.scheduleCrashRecovery("bridge", `${signal ?? code ?? "unknown"}`);
            }
          });
          break;
        }
      }

      engineChild.once("exit", (code, signal) => {
        if (this.engineChild === engineChild) {
          this.engineChild = null;
          this.engineReady = false;
          this.scheduleCrashRecovery("engine", `${signal ?? code ?? "unknown"}`);
        }
      });
      brokerChild.once("exit", (code, signal) => {
        if (this.brokerChild === brokerChild) {
          this.brokerChild = null;
          this.brokerReady = false;
          this.scheduleCrashRecovery("broker", `${signal ?? code ?? "unknown"}`);
        }
      });

      this.captureBundledVersions();
      this.runningVersions = await this.readRunningVersions();
      if (!this.engineChild || !this.brokerChild || (relayUrl && !this.bridgeChild)) {
        throw new Error("Embedded host exited during startup.");
      }
      if (leaseSignal.aborted) throw new Error("Embedded engine identity changed during startup.");
      // Last look before this run is published as running.
      assertStartCurrent();
      assertIdentityConfirmed();
      atomicWritePrivateJson0600(this.runtimeVersionPath, {
        version: 1,
        appVersion: this.appVersion,
        engineSha256: bundledSha,
        pinnedCommit: this.verifiedEngineManifest.pinnedCommit,
        updatedAt: new Date(this.nowMs()).toISOString(),
      } satisfies RuntimeVersionRecord);

      this.embeddedRun = { identity: clearance };
      this.crashRestartCount = 0;
      this.state = "running";
      return Object.freeze({ ...this.emitStatus(), startedRunGeneration: runGeneration });
    } catch (err) {
      // Operations on this supervisor run one at a time, so the children held here are exactly
      // the ones this start spawned. No other run exists to be touched.
      await this.stopChildrenUnlocked();
      this.releaseStateLock();
      if (err instanceof StartFencedError) {
        this.state = "stopped";
        this.errorCode = null;
        this.errorMessage = null;
        return Object.freeze({ ...this.emitStatus(), startFenced: true as const });
      }
      if (err instanceof StartUnconfirmedError) {
        this.state = "stopped";
        this.errorCode = "revocation_unconfirmed";
        this.errorMessage = null;
        return this.emitStatus();
      }
      this.state = "error";
      this.errorCode = (err as { code?: string })?.code ?? "embedded_host_start_failed";
      this.errorMessage = err instanceof Error ? err.message : "Failed to start embedded host runtime.";
      return this.emitStatus();
    }
  }

  private async stopChildrenUnlocked(): Promise<void> {
    this.embeddedRun = null;
    if (this.restartTimer) {
      clearTimeout(this.restartTimer);
      this.restartTimer = null;
    }
    const bridge = this.bridgeChild;
    const broker = this.brokerChild;
    const engine = this.engineChild;
    this.bridgeChild = null;
    this.wakeStateDir = null;
    this.brokerChild = null;
    this.engineChild = null;
    this.ownerEngineBoot = null;
    this.stockEngineLease = null;
    this.ownerAuthToken = null;
    this.bridgeAuthToken = null;
    this.activeOwnerSocketPath = null;
    this.engineReady = false;
    this.brokerReady = false;
    this.relayReady = false;

    const transports = [...this.activeOwnerTransports];
    this.activeOwnerTransports.clear();
    await Promise.allSettled(transports.map((transport) => Promise.resolve(transport.close?.())));

    await terminateManagedChild(bridge, this.shutdownGraceMs);
    await terminateManagedChild(broker, this.shutdownGraceMs);
    await terminateManagedChild(engine, this.shutdownGraceMs);
  }

  private async stopUnlocked(): Promise<void> {
    this.stopping = true;
    this.state = "stopping";
    if (this.mode !== "embedded") {
      // Detach cleanly without ever signalling or stopping an external/hardened host daemon
      // so active agent turns survive Desktop quit and app updates.
      const transports = [...this.activeOwnerTransports];
      this.activeOwnerTransports.clear();
      await Promise.allSettled(transports.map((transport) => Promise.resolve(transport.close?.())));
      this.clearExternalAttachState();
      this.brokerReady = false;
      this.state = "stopped";
      this.emitStatus();
      return;
    }
    await this.stopChildrenUnlocked();
    this.releaseStateLock();
    this.state = "stopped";
    this.emitStatus();
  }
}
