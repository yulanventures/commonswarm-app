/**
 * Production composition & supervised runtime runners (`cswarm host run`)
 * composing pinned loopback Engine (`127.0.0.1`, WS Effect RPC + `server.probe`),
 * `HostBroker`, kernel-peer-authenticated UDS `BrokerIpcServer` (`LOCAL_PEERCRED` /
 * `SO_PEERCRED`), and `RelayBridge` wired to real `/relay-auth/host` Producer Ticket
 * exchange — with graceful `SIGTERM`/`SIGINT` shutdown, independent Broker restart
 * recovery, and strict split-process isolation under `--hardened`.
 *
 * Hardened Server Profile invariants:
 * - `--role all` (`HostRuntimeSupervisor`) unconditionally refuses `--hardened` so
 *   untrusted `RelayBridge` NEVER shares a UID or address space with `HostBroker`.
 * - `--role broker --hardened` (`HostBrokerSupervisor`) runs ONLY Engine + `HostBroker`
 *   + `BrokerIpcServer` under the dedicated Broker service UID, placing `bridge.sock` and
 *   `owner.sock` outside the `0700` Broker state directory.
 * - `--role bridge --hardened` (`HostBridgeRunner`) runs ONLY `RelayBridge` under the
 *   dedicated Bridge service UID, reaches `HostBroker` exclusively over `bridge.sock`,
 *   and never receives Broker state paths or Engine credentials.
 * - `--role launcher --hardened` (`HardenedHostLauncher`) verifies loopback Engine port
 *   isolation, validates pairwise-distinct non-root UIDs (`brokerUid`, `bridgeUid`,
 *   `ownerUid`), and spawns Broker and Bridge as two separate OS child processes with
 *   explicit service identities (`uid`/`gid`) and scrubbed environments.
 */
import { speaksHostProtocol } from "../version-contract.js";
import {
  brokerAdapterScopes,
  brokerEngineScopes,
  effectiveWorkspaceRoots,
  CODEX_CHANNEL_WAKE_ENGINE,
  CODEX_CHANNEL_WAKE_OVERLAY,
  type HostPolicy,
  type HostProfile,
  resolveEffectiveProviderUpdateChecks,
} from "../broker/policy.js";
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { homedir } from "node:os";
import {
  chmodSync,
  constants as fsConstants,
  closeSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  readlinkSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import {
  fetchHostControlKeys,
  fetchHostProducerTicket,
  publishHostAccountIdentity,
  fetchRelayVerifyJwks,
} from "../../cloud/host-control-plane.js";
import {
  type BrokerBridgeTransport,
  RelayBridge,
  type RelayWebSocketFactory,
  assertSafeRelayUrl,
} from "../bridge/relay-bridge.js";
import {
  type BridgeWakeSeatConfig,
  ensurePrivateBridgeDir,
  readBridgeWakeSeatsConfig,
  writePrivateBridgeJsonSync,
} from "../bridge/wake-journal.js";
import { HostWakeRouter } from "../bridge/wake-router.js";
import { type BrokerOutboundEvent, HostBroker, HostBrokerError, type HostBrokerOptions } from "../broker/broker.js";
import type { HostBrokerUpdateRuntime, HostUpdateRestartDetail } from "../broker/host-update.js";
import { type RelayVerifyJwks, validateRelayVerifyJwks } from "../broker/crypto.js";
import {
  BrokerIpcClient,
  BrokerIpcServer,
  type LocalOwnerEngineAttachPayload,
  type PeerUidVerifier,
  defaultPeerUidVerifier,
} from "../broker/ipc.js";
import {
  invalidateStockEngineLease,
  isStockEngineEnvironmentId,
  stockEngineLeaseSignal,
  type StockEngineLease,
} from "../broker/stock-engine-lease.js";
import { requestStockEngine } from "../broker/stock-engine-transport.js";
import { stockRecord } from "../broker/stock-scope.js";
import { parseEngineBootstrapSecrets, StandaloneEngineSession, type EngineBootstrapSecrets } from "../engine-adapter/standalone-lease.js";
import {
  allocateLoopbackPort,
  buildBundledEngineSpawnSpec,
  prepareIsolatedEngineHome,
  readBoundedResponseText,
  spawnBundledEngine,
  verifyBundledEngineDirectory,
  verifyReadinessAndExchangeOnSingleConnection,
  type VerifiedEngineManifest,
} from "../engine-adapter/embedded-launcher.js";
import {
  EngineAdapter,
  type EngineTransport,
  LoopbackWsEffectRpcTransport,
  assertLoopbackEngineEndpoint,
} from "../engine-adapter/client.js";
import type { EngineScope } from "../engine-adapter/types.js";
import {
  assertIsolatedEngineHome,
  buildScrubbedBridgeEnv,
  buildScrubbedBrokerEnv,
  buildScrubbedEngineEnv,
  ENGINE_HARDENED_HEADLESS_ENV,
  ENGINE_LOCK_PROVIDER_UPDATE_CHECKS_ENV,
} from "../parity-env.js";
import { createEngineStateGapReporter, createEngineStderrSink, createHostLogWriter, type HostLogWriter } from "./host-logs.js";
import { isBrokerUnavailableError } from "./owner-ipc.js";
import {
  OWNER_ATTACH_FILENAME,
  SUPERVISOR_LOCK_FILENAME,
  canonicalAttachCloudOrigin,
  defaultIsHostPidAlive,
  readCurrentHostBootId,
  readHostProcessIdentity,
  readPrivateOwnerJson0600,
  removePrivateOwnerFileIfMatches,
  writeLocalOwnerAttachFile,
} from "./owner-attach.js";
import {
  type HostStatePaths,
  type PersistedBridgeRuntimeStatus,
  type PersistedHostRuntimeStatus,
  ensureHostStateDir,
  readHostEnrollmentFile,
  readHostIdentityFile,
  readPersistedRuntimeStatus,
  readRequiredHostPolicyFile,
  resolveHostStatePaths,
  writeBridgeStatusFile,
  writePersistedRuntimeStatus,
} from "./state.js";

export type HostRunRole = "all" | "broker" | "bridge" | "launcher";

export const DEFAULT_PF_ANCHOR_NAME = "com.commonswarm.engine";

function defaultGetProcessUid(): number | undefined {
  return typeof process.getuid === "function" ? process.getuid() : undefined;
}

function assertValidPositiveUid(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > 2_147_483_647) {
    throw new HostBrokerError(
      "ipc_hardened_uid_required",
      `${label} must be a non-negative integer UID (got ${String(value)}).`,
      400,
    );
  }
  if (value === 0) {
    throw new HostBrokerError(
      "hardened_root_uid_forbidden",
      `Hardened mode forbids running ${label} as UID 0 (root).`,
      400,
    );
  }
  return value;
}

function assertValidNonNegativeGid(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > 2_147_483_647) {
    throw new HostBrokerError(
      "invalid_gid",
      `${label} must be a non-negative integer GID (got ${String(value)}).`,
      400,
    );
  }
  return value;
}

function canonicalizePathOrParent(targetPath: string): string {
  try {
    return realpathSync(targetPath);
  } catch {
    const parent = dirname(targetPath);
    try {
      return join(realpathSync(parent), basename(targetPath));
    } catch {
      return resolve(targetPath);
    }
  }
}

export function isPathWithinDirectory(targetPath: string, rootDir: string): boolean {
  const canonicalRoot = canonicalizePathOrParent(rootDir);
  const canonicalTarget = canonicalizePathOrParent(targetPath);
  const rel = relative(canonicalRoot, canonicalTarget);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

function verifyHardenedAncestorsFromRoot(targetDir: string, label: string, depth = 0): string {
  if (depth > 4) {
    throw new HostBrokerError("symlink_refused", `Hardened ${label} parent resolved too many symlinks.`, 403);
  }
  const normalized = resolve(targetDir);
  const parts = normalized.split("/").filter((part) => part.length > 0);
  let current = "/";
  for (let i = 0; i < parts.length; i += 1) {
    const isDirectParent = i === parts.length - 1;
    current = current === "/" ? `/${parts[i]}` : `${current}/${parts[i]}`;
    let st;
    try {
      st = lstatSync(current);
    } catch {
      throw new HostBrokerError(
        "missing_ipc_dir",
        `Hardened ${label} directory component does not exist: ${current}`,
        400,
      );
    }
    if (st.isSymbolicLink()) {
      if (isDirectParent || st.uid !== 0) {
        throw new HostBrokerError(
          "symlink_refused",
          `Hardened ${label} path must not traverse non-root or direct-parent symlink: ${current}`,
          403,
        );
      }
      const resolvedPrefix = realpathSync(current);
      const remainder = parts.slice(i + 1);
      const nextPath = remainder.length > 0 ? join(resolvedPrefix, ...remainder) : resolvedPrefix;
      return verifyHardenedAncestorsFromRoot(nextPath, label, depth + 1);
    }
    if (!st.isDirectory()) {
      throw new HostBrokerError(
        "invalid_ipc_dir",
        `Hardened ${label} ancestor must be a directory: ${current}`,
        403,
      );
    }
    if (process.platform !== "win32") {
      if (isDirectParent) {
        if ((st.mode & 0o007) !== 0) {
          throw new HostBrokerError(
            "insecure_ipc_dir_mode",
            `Hardened ${label} parent directory must not grant world permissions: ${current}`,
            403,
          );
        }
        if ((st.mode & 0o022) !== 0) {
          throw new HostBrokerError(
            "insecure_ipc_dir_mode",
            `Hardened ${label} parent directory must not be group- or world-writable: ${current}`,
            403,
          );
        }
      } else {
        const isRootSticky = st.uid === 0 && (st.mode & 0o1000) !== 0;
        if (!isRootSticky && (st.mode & 0o022) !== 0) {
          throw new HostBrokerError(
            "insecure_ipc_dir_mode",
            `Hardened ${label} ancestor directory must not be group- or world-writable: ${current}`,
            403,
          );
        }
      }
    }
  }
  return current;
}

export function assertHardenedPrivateDirPath(
  dirPath: string,
  options: {
    readonly label: string;
    readonly forbiddenDir?: string;
  },
): string {
  if (typeof dirPath !== "string" || !isAbsolute(dirPath) || /[\x00-\x1f\x7f]/.test(dirPath)) {
    throw new HostBrokerError(
      "invalid_ipc_path",
      `Hardened ${options.label} must be a clean absolute path.`,
      400,
    );
  }
  const canonicalDir = process.platform === "win32"
    ? realpathSync(dirPath)
    : verifyHardenedAncestorsFromRoot(dirPath, options.label);
  if (options.forbiddenDir && isPathWithinDirectory(canonicalDir, options.forbiddenDir)) {
    throw new HostBrokerError(
      "hardened_ipc_path_in_state_dir",
      `Hardened ${options.label} (${canonicalDir}) must reside in a dedicated directory outside Broker's 0700 state dir (${options.forbiddenDir}).`,
      400,
    );
  }
  return canonicalDir;
}

export function assertHardenedIpcPath(
  targetPath: string,
  options: {
    readonly label: string;
    readonly forbiddenDir?: string;
    readonly allowNonExistingTarget?: boolean;
  },
): string {
  if (typeof targetPath !== "string" || !isAbsolute(targetPath) || /[\x00-\x1f\x7f]/.test(targetPath)) {
    throw new HostBrokerError(
      "invalid_ipc_path",
      `Hardened ${options.label} must be a clean absolute path.`,
      400,
    );
  }
  const parentDir = dirname(targetPath);
  const canonicalParent = process.platform === "win32"
    ? realpathSync(parentDir)
    : verifyHardenedAncestorsFromRoot(parentDir, options.label);
  const canonicalPath = join(canonicalParent, basename(targetPath));
  if (options.forbiddenDir && isPathWithinDirectory(canonicalPath, options.forbiddenDir)) {
    throw new HostBrokerError(
      "hardened_ipc_path_in_state_dir",
      `Hardened ${options.label} (${canonicalPath}) must reside in a dedicated IPC directory outside Broker's 0700 state dir (${options.forbiddenDir}).`,
      400,
    );
  }
  try {
    const targetStat = lstatSync(canonicalPath);
    if (targetStat.isSymbolicLink()) {
      throw new HostBrokerError(
        "symlink_refused",
        `Hardened ${options.label} must not be a symlink: ${canonicalPath}`,
        403,
      );
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") {
      if (error instanceof HostBrokerError) throw error;
      throw error;
    }
    if (options.allowNonExistingTarget === false) {
      throw new HostBrokerError(
        "missing_ipc_target",
        `Hardened ${options.label} does not exist: ${canonicalPath}`,
        400,
      );
    }
  }
  return canonicalPath;
}

/* ---------------- Loopback Engine Port Isolation Verification ---------------- */

export interface LoopbackIsolationCheckParams {
  readonly brokerUid: number;
  readonly bridgeUid: number;
  readonly ownerUid: number;
  readonly enginePort: number;
  readonly pfAnchorName?: string;
}

export interface LoopbackIsolationCheckResult {
  readonly ok: boolean;
  readonly failures: readonly string[];
  readonly anchorRulesSha256?: string;
  readonly rootRulesSha256?: string;
}

export type HardenedLoopbackIsolationVerifier = (
  params: LoopbackIsolationCheckParams,
) => Promise<LoopbackIsolationCheckResult> | LoopbackIsolationCheckResult;

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function normalizePfLines(text: string | undefined): string[] {
  return String(text ?? "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"));
}

/**
 * Pure macOS `pf` loopback-UID anchor verification mirroring `deploy/host-engine/verify-pf-anchor.mjs`.
 * Confirms that ONLY `brokerUid` may reach `127.0.0.1:<enginePort>` (so `bridgeUid` and `ownerUid`
 * are kernel-blocked), `::1:<enginePort>` is blocked, non-`lo0` Broker egress is blocked, and zero
 * stale states exist on `<enginePort>`.
 */
export function evaluateMacosPfLoopbackSnapshot(snapshot: {
  readonly brokerUid: number;
  readonly port: number;
  readonly anchorName?: string;
  readonly pfInfo: string;
  readonly pfOptions?: string;
  readonly pfRootRules: string;
  readonly pfAnchorRules: string;
  readonly pfStates?: string;
  /**
   * Default false (preflight / before Broker connects): requires zero existing PF states on `port`.
   * When true (post-start health check): permits ONLY established IPv4 TCP loopback states on
   * `127.0.0.1:<port>` while still failing on IPv6 (`::1`), non-loopback, or non-ESTABLISHED states.
   */
  readonly allowEstablishedBrokerLoopback?: boolean;
}): LoopbackIsolationCheckResult {
  const brokerUid = assertValidPositiveUid(snapshot.brokerUid, "brokerUid");
  const port = snapshot.port;
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    return { ok: false, failures: [`invalid_engine_port: ${String(port)}`] };
  }
  const anchorName = String(snapshot.anchorName ?? DEFAULT_PF_ANCHOR_NAME).trim();
  if (!/^[A-Za-z0-9._-]+$/.test(anchorName)) {
    return { ok: false, failures: [`invalid_anchor_name: ${anchorName}`] };
  }

  const failures: string[] = [];
  if (!/Status:\s+Enabled\b/i.test(String(snapshot.pfInfo ?? ""))) {
    failures.push("pf_disabled: `pfctl -s info` does not report Status: Enabled.");
  }

  const rootAllText = `${snapshot.pfOptions ?? ""}\n${snapshot.pfRootRules ?? ""}`;
  if (/^\s*set\s+skip\s+on\s+(?:lo0\b|\{[^}]*\blo0\b[^}]*\})/im.test(rootAllText)) {
    failures.push("lo0_skipped: `set skip on lo0` bypasses loopback-UID isolation.");
  }

  const rootLines = normalizePfLines(snapshot.pfRootRules);
  const anchorRe = new RegExp(`^anchor\\s+"?${escapeRegExp(anchorName)}"?(?:\\s|$)`);
  const isOutboundQuickPass = (line: string) => /^pass\b(?!\s+in\b).*\bquick\b/.test(line);
  const lo0ClauseRe = /\bon\s+lo0\b/;
  const portClauseRe = /\bport\b/;
  const enginePortClauseRe = new RegExp(`\\bport\\s*(?:=\\s*)?${port}\\b`);
  const anchorIndex = rootLines.findIndex((line) => anchorRe.test(line));

  if (anchorIndex === -1) {
    failures.push(`anchor_missing: root pf rules do not reference anchor "${anchorName}".`);
  } else {
    for (let idx = 0; idx < anchorIndex; idx += 1) {
      const line = rootLines[idx]!;
      if (!isOutboundQuickPass(line)) continue;
      if (lo0ClauseRe.test(line)) {
        if (!portClauseRe.test(line) || enginePortClauseRe.test(line)) {
          failures.push(
            `anchor_order_invalid: broad or engine-port quick lo0 pass rule at index ${idx} precedes anchor "${anchorName}" at index ${anchorIndex}.`,
          );
          break;
        }
      } else {
        failures.push(
          `root_egress_order_invalid: non-lo0 or interface-unrestricted quick pass rule at index ${idx} precedes anchor "${anchorName}" at index ${anchorIndex}.`,
        );
        break;
      }
    }
  }

  const anchorLines = normalizePfLines(snapshot.pfAnchorRules);
  const passBrokerRe = new RegExp(
    `^pass\\s+out\\s+quick\\s+on\\s+lo0\\s+inet\\s+proto\\s+tcp\\s+from\\s+127\\.0\\.0\\.1\\s+to\\s+127\\.0\\.0\\.1\\s+port\\s*(?:=\\s*)?${port}\\s+user\\s*=\\s*${brokerUid}\\b.*\\bflags\\s+S\\/SA\\b.*\\bkeep\\s+state\\b`,
  );
  const blockV4Re = new RegExp(
    `^block\\s+return\\s+out\\s+quick\\s+on\\s+lo0\\s+inet\\s+proto\\s+tcp\\s+from\\s+any\\s+to\\s+127\\.0\\.0\\.1\\s+port\\s*(?:=\\s*)?${port}\\b`,
  );
  const blockV6Re = new RegExp(
    `^block\\s+return\\s+out\\s+quick\\s+on\\s+lo0\\s+inet6\\s+proto\\s+tcp\\s+from\\s+any\\s+to\\s+::1\\s+port\\s*(?:=\\s*)?${port}\\b`,
  );
  const egressRuleRe = (family: "inet" | "inet6", proto: "tcp" | "udp") =>
    new RegExp(
      `^block\\s+return\\s+out\\s+quick\\s+on\\s+!\\s*lo0\\s+${family}\\s+proto\\s+(?:\\{\\s*(?:tcp,\\s*udp|udp,\\s*tcp)\\s*\\}|${proto})\\s+(?:from\\s+any\\s+to\\s+any|all)\\s+user\\s*=\\s*${brokerUid}(?:\\s|$)`,
    );

  const passIdx = anchorLines.findIndex((line) => passBrokerRe.test(line));
  const blockV4Idx = anchorLines.findIndex((line) => blockV4Re.test(line));
  const blockV6Idx = anchorLines.findIndex((line) => blockV6Re.test(line));
  const nonLo0QuickPassIdx = anchorLines.findIndex((line) => isOutboundQuickPass(line) && !lo0ClauseRe.test(line));
  const missingEgressRules: string[] = [];
  let maxEgressIdx = -1;
  for (const family of ["inet", "inet6"] as const) {
    for (const proto of ["tcp", "udp"] as const) {
      const re = egressRuleRe(family, proto);
      const idx = anchorLines.findIndex((line) => re.test(line));
      if (idx === -1) {
        missingEgressRules.push(`${family}/${proto}`);
      } else if (idx > maxEgressIdx) {
        maxEgressIdx = idx;
      }
    }
  }

  if (passIdx === -1) {
    failures.push(`broker_pass_rule_missing: anchor "${anchorName}" lacks exact Broker UID ${brokerUid} pass rule for 127.0.0.1:${port}.`);
  }
  if (blockV4Idx === -1) {
    failures.push(`ipv4_block_rule_missing: anchor "${anchorName}" lacks IPv4 loopback block rule for 127.0.0.1:${port}.`);
  }
  if (passIdx !== -1 && blockV4Idx !== -1 && blockV4Idx < passIdx) {
    failures.push("anchor_internal_order_invalid: IPv4 block rule precedes Broker UID pass rule.");
  }
  if (blockV6Idx === -1) {
    failures.push(`ipv6_block_rule_missing: anchor "${anchorName}" lacks IPv6 loopback block rule for ::1:${port}.`);
  }
  if (missingEgressRules.length > 0) {
    failures.push(
      `broker_egress_block_missing: anchor "${anchorName}" lacks unrestricted non-lo0 egress deny rule(s) (${missingEgressRules.join(", ")}) for Broker UID ${brokerUid}.`,
    );
  }
  if (nonLo0QuickPassIdx !== -1 && (maxEgressIdx === -1 || nonLo0QuickPassIdx < maxEgressIdx)) {
    failures.push(
      `egress_order_invalid: non-lo0 or interface-unrestricted quick pass rule at index ${nonLo0QuickPassIdx} precedes Broker egress deny rules.`,
    );
  }

  const stateLines = normalizePfLines(snapshot.pfStates);
  const staleStateRe = new RegExp(`(?:127\\.0\\.0\\.1:${port}|::1\\.${port}|::1:${port}|127\\.0\\.0\\.1\\.${port})(?:\\s|$)`);
  const allowedEstablishedLoopbackRe = new RegExp(
    `^ALL\\s+tcp\\s+127\\.0\\.0\\.1:${port}\\s+<-\\s+127\\.0\\.0\\.1:\\d+\\s+ESTABLISHED:ESTABLISHED$|^ALL\\s+tcp\\s+127\\.0\\.0\\.1:\\d+\\s+->\\s+127\\.0\\.0\\.1:${port}\\s+ESTABLISHED:ESTABLISHED$`,
  );
  const matchingStates = stateLines.filter((line) => staleStateRe.test(line));
  const disallowedStates = snapshot.allowEstablishedBrokerLoopback
    ? matchingStates.filter((line) => !allowedEstablishedLoopbackRe.test(line))
    : matchingStates;
  if (disallowedStates.length > 0) {
    failures.push(`stale_pf_states: found ${disallowedStates.length} disallowed pf state(s) for port ${port}.`);
  }

  return {
    ok: failures.length === 0,
    failures,
    anchorRulesSha256: createHash("sha256").update(String(snapshot.pfAnchorRules ?? ""), "utf8").digest("hex"),
    rootRulesSha256: createHash("sha256").update(String(snapshot.pfRootRules ?? ""), "utf8").digest("hex"),
  };
}

function readHostKernelBootTimeSec(): number {
  if (process.platform === "darwin") {
    const out = execFileSync("sysctl", ["-n", "kern.boottime"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 5_000,
    });
    const match = /\bsec\s*=\s*(\d+)\b/.exec(out);
    if (!match) {
      throw new HostBrokerError("boot_time_unavailable", `Unable to parse kern.boottime output: ${out.trim()}`, 500);
    }
    return Number(match[1]);
  }
  if (process.platform === "linux") {
    const stat = readFileSync("/proc/stat", "utf8");
    const match = /^btime\s+(\d+)$/m.exec(stat);
    if (match) {
      return Number(match[1]);
    }
  }
  throw new HostBrokerError(
    "boot_time_unavailable",
    `Unsupported platform for kernel boot time inspection: ${process.platform}`,
    500,
  );
}

/**
 * Write an atomic 0644 PF preflight attestation stamp bound to the current kernel boot so a
 * non-root Aqua GUI Engine launcher can verify privileged PF readiness without `/dev/pf`.
 */
export function writeHostPfPreflightStamp(
  stampPath: string,
  params: {
    readonly anchorName: string;
    readonly brokerUid: number;
    readonly port: number;
    readonly anchorRulesSha256?: string;
    readonly rootRulesSha256?: string;
    readonly bootTimeSec?: number;
    readonly nowMs?: number;
  },
): {
  readonly schemaVersion: 1;
  readonly ok: true;
  readonly anchorName: string;
  readonly brokerUid: number;
  readonly port: number;
  readonly bootTimeSec: number;
  readonly verifiedAt: string;
  readonly anchorRulesSha256: string;
  readonly rootRulesSha256: string;
} {
  if (typeof stampPath !== "string" || !isAbsolute(stampPath) || /[\x00-\x1f\x7f]/.test(stampPath)) {
    throw new HostBrokerError("invalid_pf_stamp_path", "PF preflight stamp path must be a clean absolute path.", 400);
  }
  const absPath = resolve(stampPath);
  const parentDir = dirname(absPath);
  mkdirSync(parentDir, { recursive: true, mode: 0o755 });
  const parentStat = lstatSync(parentDir);
  if (!parentStat.isDirectory() || parentStat.isSymbolicLink()) {
    throw new HostBrokerError("invalid_pf_stamp_dir", `PF stamp parent directory must be a real directory: ${parentDir}`, 403);
  }
  if (process.platform !== "win32" && (parentStat.mode & 0o022) !== 0) {
    throw new HostBrokerError(
      "insecure_pf_stamp_dir",
      `PF stamp parent directory must not be group- or world-writable: ${parentDir}`,
      403,
    );
  }
  try {
    const existing = lstatSync(absPath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new HostBrokerError("symlink_refused", `PF stamp path must be a regular non-symlink file: ${absPath}`, 403);
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") {
      throw error;
    }
  }
  const bootTimeSec =
    typeof params.bootTimeSec === "number" && Number.isInteger(params.bootTimeSec) && params.bootTimeSec > 0
      ? params.bootTimeSec
      : readHostKernelBootTimeSec();
  const payload = {
    schemaVersion: 1 as const,
    ok: true as const,
    anchorName: params.anchorName,
    brokerUid: params.brokerUid,
    port: params.port,
    bootTimeSec,
    verifiedAt: new Date(params.nowMs ?? Date.now()).toISOString(),
    anchorRulesSha256: params.anchorRulesSha256 ?? createHash("sha256").update("", "utf8").digest("hex"),
    rootRulesSha256: params.rootRulesSha256 ?? createHash("sha256").update("", "utf8").digest("hex"),
  };
  const tmpPath = join(parentDir, `.pf-stamp.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);
  try {
    writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, { encoding: "utf8", mode: 0o644 });
    if (process.platform !== "win32") {
      chmodSync(tmpPath, 0o644);
    }
    renameSync(tmpPath, absPath);
  } catch (error) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup errors.
    }
    throw error;
  }
  return payload;
}

export function defaultHardenedLoopbackIsolationVerifier(
  params: LoopbackIsolationCheckParams,
): LoopbackIsolationCheckResult {
  if (process.platform === "darwin") {
    const anchorName = params.pfAnchorName ?? DEFAULT_PF_ANCHOR_NAME;
    try {
      const runPfctl = (args: string[]) =>
        execFileSync("/sbin/pfctl", args, {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
          timeout: 5_000,
        });
      return evaluateMacosPfLoopbackSnapshot({
        brokerUid: params.brokerUid,
        port: params.enginePort,
        anchorName,
        pfInfo: runPfctl(["-s", "info"]),
        pfOptions: runPfctl(["-s", "all"]),
        pfRootRules: runPfctl(["-sr"]),
        pfAnchorRules: runPfctl(["-a", anchorName, "-sr"]),
        pfStates: runPfctl(["-ss"]),
      });
    } catch (error) {
      return {
        ok: false,
        failures: [
          `pfctl_verification_failed: ${error instanceof Error ? error.message : String(error)}`,
        ],
      };
    }
  }
  return {
    ok: false,
    failures: [
      `unsupported_platform_loopback_verifier: hardened loopback UID verification on ${process.platform} requires an explicit OS firewall verifier.`,
    ],
  };
}

/* ---------------- Resilient Bridge UDS Transport ---------------- */

/**
 * Resilient UDS `bridge.sock` transport for `RelayBridge`.
 *
 * Automatically reconnects to `bridge.sock` after an independent Host Broker restart
 * and re-subscribes all outbound Broker event listeners without exposing Broker keys
 * or Engine credentials to Bridge.
 */
export class ReconnectingBrokerBridgeTransport implements BrokerBridgeTransport {
  private readonly socketPath: string;
  private readonly bridgeAuthToken: string | undefined;
  private client: BrokerIpcClient | null = null;
  private unsubClientEvent: (() => void) | null = null;
  private readonly listeners = new Set<(event: BrokerOutboundEvent) => void>();
  private closed = false;

  constructor(socketPath: string, options: { readonly bridgeAuthToken?: string } = {}) {
    this.socketPath = socketPath;
    this.bridgeAuthToken = options.bridgeAuthToken;
  }

  async connect(): Promise<void> {
    this.closed = false;
    await this.ensureConnected();
  }

  private async ensureConnected(): Promise<BrokerIpcClient> {
    if (this.closed) {
      throw new HostBrokerError("ipc_closed", "Bridge transport has been closed.", 503);
    }
    if (this.client) return this.client;
    const next = new BrokerIpcClient(
      this.socketPath,
      this.bridgeAuthToken
        ? { authField: "bridge_auth_token", authToken: this.bridgeAuthToken }
        : {},
    );
    await next.connect();
    this.unsubClientEvent = next.onEvent((event) => {
      for (const listener of this.listeners) {
        listener(event);
      }
    });
    this.client = next;
    return next;
  }

  private resetClient(): void {
    this.unsubClientEvent?.();
    this.unsubClientEvent = null;
    if (this.client) {
      this.client.close();
      this.client = null;
    }
  }

  async reconnect(): Promise<void> {
    this.resetClient();
    if (!this.closed) {
      await this.ensureConnected();
    }
  }

  onEvent(listener: (event: BrokerOutboundEvent) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  async call<TResult = unknown>(
    method: string,
    params: Record<string, unknown> = {},
  ): Promise<TResult> {
    let client = await this.ensureConnected();
    try {
      return await client.call<TResult>(method, params);
    } catch (error) {
      if (this.closed || !isBrokerUnavailableError(error)) {
        throw error;
      }
      // Broker may have restarted independently: reconnect bridge.sock and retry once.
      this.resetClient();
      client = await this.ensureConnected();
      return await client.call<TResult>(method, params);
    }
  }

  close(): void {
    this.closed = true;
    this.resetClient();
  }
}

/* ---------------- Private FD-Verified File Readers ---------------- */

export function readPrivateEngineTokenFile(tokenFilePath: string): string {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  const fd = openSync(tokenFilePath, flags);
  try {
    // fstatSync on the opened descriptor avoids path-vs-fd TOCTOU after O_NOFOLLOW openSync.
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`Engine token file must be a regular non-symlink file: ${tokenFilePath}`);
    }
    if (process.getuid && st.uid !== process.getuid()) {
      throw new Error(`Engine token file must be owned by current user: ${tokenFilePath}`);
    }
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
      throw new Error(`Engine token file must have 0600 permissions: ${tokenFilePath}`);
    }
    if (st.size <= 0 || st.size > 4096) {
      throw new Error(`Engine token file size is out of bounds: ${tokenFilePath}`);
    }
    const maxBytes = 4096;
    const buf = Buffer.alloc(maxBytes + 1);
    let offset = 0;
    while (offset < buf.length) {
      const n = readSync(fd, buf, offset, buf.length - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    if (offset === 0 || offset > maxBytes) {
      throw new Error(`Engine token file size is out of bounds: ${tokenFilePath}`);
    }
    const token = buf.subarray(0, offset).toString("utf8").trim();
    if (token.length < 16) {
      throw new Error("Engine session token must be at least 16 characters.");
    }
    return token;
  } finally {
    closeSync(fd);
  }
}

const MAX_JWKS_SYMLINK_HOPS = 16;

export interface TrustedJwksPathStatLike {
  readonly uid: number;
  readonly mode: number;
  isSymbolicLink(): boolean;
  isDirectory(): boolean;
  isFile(): boolean;
}

export interface VerifyTrustedJwksPathOptions {
  /**
   * Explicit set of POSIX UIDs permitted to own ancestors, the direct parent directory,
   * and the JWKS file itself. Defaults to `[0, process.getuid()]`.
   */
  readonly allowedOwnerUids?: Iterable<number>;
  /** When false, verifies `/` through direct parent directory only (e.g. before writing target). */
  readonly requireExistingFile?: boolean;
  /** Test seams for verifying cross-UID untrusted-ancestor rejection without root `chown`. */
  readonly lstatFn?: (path: string) => TrustedJwksPathStatLike;
  readonly readlinkFn?: (path: string) => string;
}

function resolveAllowedJwksOwnerUids(explicit?: Iterable<number>): ReadonlySet<number> {
  if (explicit !== undefined) {
    const out = new Set<number>();
    for (const uid of explicit) {
      if (typeof uid === "number" && Number.isSafeInteger(uid) && uid >= 0 && uid <= 2_147_483_647) {
        out.add(uid);
      }
    }
    return out;
  }
  const out = new Set<number>([0]);
  const currentUid = defaultGetProcessUid();
  if (typeof currentUid === "number") {
    out.add(currentUid);
  }
  return out;
}

/**
 * Walk every path component from `/` down to `jwksFilePath` and enforce fail-closed trust-root
 * path integrity for the staged Relay JWKS file:
 * - Rejects relative paths, control characters, and `..` traversal segments.
 * - Every ancestor directory from `/` down to the direct parent MUST be owned by a trusted UID
 *   (`0` or current/Broker UID) and MUST NOT be group- or world-writable (`(mode & 0o022) === 0`),
 *   except root-owned sticky directories (e.g. `/private/tmp`, mode `0o1777`) on higher ancestors.
 * - Direct parent directory MUST be a non-symlink directory owned by a trusted UID with
 *   `(mode & 0o022) === 0` (even if sticky).
 * - Higher-ancestor symlinks are followed ONLY when owned by root (`0`, e.g. macOS
 *   `/tmp -> private/tmp`), restarting verification from `/` on the resolved target (<= 16 hops).
 * - When `requireExistingFile !== false`, the JWKS file itself MUST be a regular non-symlink file
 *   owned by a trusted UID with `(mode & 0o022) === 0`.
 *
 * Returns the verified symlink-free canonical path.
 */
export function verifyTrustedJwksFilePath(
  jwksFilePath: string,
  options: VerifyTrustedJwksPathOptions = {},
): string {
  if (
    typeof jwksFilePath !== "string" ||
    !isAbsolute(jwksFilePath) ||
    jwksFilePath.endsWith("/") ||
    /[\x00-\x1f\x7f]/.test(jwksFilePath)
  ) {
    throw new HostBrokerError("invalid_jwks_path", "JWKS file path must be a clean absolute path.", 400);
  }
  const rawSegments = jwksFilePath.split("/").filter((seg) => seg.length > 0 && seg !== ".");
  if (rawSegments.length < 2 || rawSegments.some((seg) => seg === "..")) {
    throw new HostBrokerError("invalid_jwks_path", "JWKS file path must not contain traversal segments.", 400);
  }

  const lstat = options.lstatFn ?? lstatSync;
  const readlink = options.readlinkFn ?? readlinkSync;
  const allowedOwners = resolveAllowedJwksOwnerUids(options.allowedOwnerUids);
  const requireExistingFile = options.requireExistingFile !== false;
  const checkPosixPerms = process.platform !== "win32" || options.lstatFn !== undefined;

  if (checkPosixPerms) {
    let rootStat: TrustedJwksPathStatLike;
    try {
      rootStat = lstat("/");
    } catch {
      throw new HostBrokerError("invalid_jwks_dir", "Unable to inspect filesystem root for JWKS path.", 403);
    }
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory() || rootStat.uid !== 0 || (rootStat.mode & 0o022) !== 0) {
      throw new HostBrokerError("untrusted_jwks_ancestor_owner", "Filesystem root failed JWKS ancestor check.", 403);
    }
  }

  let remaining = [...rawSegments];
  let currentPath = "/";
  let symlinkHops = 0;

  while (remaining.length > 0) {
    const segment = remaining.shift()!;
    const isFinal = remaining.length === 0;
    const isDirectParent = remaining.length === 1;
    const nextPath = currentPath === "/" ? `/${segment}` : join(currentPath, segment);

    if (isFinal && !requireExistingFile) {
      try {
        const existing = lstat(nextPath);
        if (existing.isSymbolicLink() || !existing.isFile()) {
          throw new HostBrokerError(
            "symlink_refused",
            `JWKS output target must be a regular non-symlink file: ${nextPath}`,
            403,
          );
        }
        if (checkPosixPerms && !allowedOwners.has(existing.uid)) {
          throw new HostBrokerError(
            "untrusted_jwks_file_owner",
            `JWKS file must be owned by a trusted UID: ${nextPath} (uid=${existing.uid})`,
            403,
          );
        }
        if (checkPosixPerms && (existing.mode & 0o022) !== 0) {
          throw new HostBrokerError(
            "insecure_jwks_file_mode",
            `JWKS file must not be group- or world-writable: ${nextPath}`,
            403,
          );
        }
      } catch (error) {
        if (error instanceof HostBrokerError) throw error;
        if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") {
          throw error;
        }
      }
      return nextPath;
    }

    let st: TrustedJwksPathStatLike;
    try {
      st = lstat(nextPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === "ENOENT") {
        throw new HostBrokerError(
          isFinal ? "missing_jwks_file" : "missing_jwks_dir",
          `JWKS path component does not exist: ${nextPath}`,
          403,
        );
      }
      throw error;
    }

    if (st.isSymbolicLink()) {
      if (isFinal || isDirectParent) {
        throw new HostBrokerError(
          "symlink_refused",
          `JWKS file and its direct parent directory must not be symlinks: ${nextPath}`,
          403,
        );
      }
      if (checkPosixPerms && st.uid !== 0) {
        throw new HostBrokerError(
          "symlink_refused",
          `JWKS ancestor symlink must be root-owned: ${nextPath} (uid=${st.uid})`,
          403,
        );
      }
      symlinkHops += 1;
      if (symlinkHops > MAX_JWKS_SYMLINK_HOPS) {
        throw new HostBrokerError("symlink_refused", `JWKS path exceeded symlink hop limit: ${jwksFilePath}`, 403);
      }
      const linkTarget = readlink(nextPath);
      if (!linkTarget || /[\x00-\x1f\x7f]/.test(linkTarget)) {
        throw new HostBrokerError("symlink_refused", `Invalid JWKS ancestor symlink target at ${nextPath}`, 403);
      }
      const resolvedAncestor = isAbsolute(linkTarget) ? resolve(linkTarget) : resolve(currentPath, linkTarget);
      const resolvedSegments = resolvedAncestor.split("/").filter((seg) => seg.length > 0 && seg !== ".");
      if (resolvedSegments.some((seg) => seg === "..")) {
        throw new HostBrokerError("invalid_jwks_path", `Invalid JWKS symlink resolution at ${nextPath}`, 403);
      }
      remaining = [...resolvedSegments, ...remaining];
      currentPath = "/";
      continue;
    }

    if (isFinal) {
      if (!st.isFile()) {
        throw new HostBrokerError("invalid_jwks_file", `JWKS path must be a regular file: ${nextPath}`, 403);
      }
      if (checkPosixPerms && !allowedOwners.has(st.uid)) {
        throw new HostBrokerError(
          "untrusted_jwks_file_owner",
          `JWKS file must be owned by a trusted UID: ${nextPath} (uid=${st.uid})`,
          403,
        );
      }
      if (checkPosixPerms && (st.mode & 0o022) !== 0) {
        throw new HostBrokerError(
          "insecure_jwks_file_mode",
          `JWKS file must not be group- or world-writable: ${nextPath}`,
          403,
        );
      }
      return nextPath;
    }

    if (!st.isDirectory()) {
      throw new HostBrokerError("invalid_jwks_dir", `JWKS ancestor must be a directory: ${nextPath}`, 403);
    }

    if (checkPosixPerms) {
      if (!allowedOwners.has(st.uid)) {
        throw new HostBrokerError(
          isDirectParent ? "untrusted_jwks_parent_owner" : "untrusted_jwks_ancestor_owner",
          `JWKS ${isDirectParent ? "parent" : "ancestor"} directory must be owned by a trusted UID: ${nextPath} (uid=${st.uid})`,
          403,
        );
      }
      if (isDirectParent) {
        if ((st.mode & 0o022) !== 0) {
          throw new HostBrokerError(
            "insecure_jwks_dir_mode",
            `JWKS parent directory must not be group- or world-writable: ${nextPath}`,
            403,
          );
        }
      } else {
        const isRootSticky = st.uid === 0 && (st.mode & 0o1000) !== 0;
        if (!isRootSticky && (st.mode & 0o022) !== 0) {
          throw new HostBrokerError(
            "insecure_jwks_dir_mode",
            `JWKS ancestor directory must not be group- or world-writable: ${nextPath}`,
            403,
          );
        }
      }
    }

    currentPath = nextPath;
  }

  throw new HostBrokerError("invalid_jwks_path", `Failed to verify JWKS path: ${jwksFilePath}`, 403);
}

export function readJwksFile(
  jwksFilePath: string,
  options: Omit<VerifyTrustedJwksPathOptions, "requireExistingFile"> & { readonly allowEmpty?: boolean } = {},
): RelayVerifyJwks {
  const canonicalPath = verifyTrustedJwksFilePath(jwksFilePath, {
    ...options,
    requireExistingFile: true,
  });
  const allowedOwners = resolveAllowedJwksOwnerUids(options.allowedOwnerUids);
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = openSync(canonicalPath, flags);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ELOOP") {
      throw new HostBrokerError("symlink_refused", `JWKS file must not be a symlink: ${jwksFilePath}`, 403);
    }
    throw error;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size <= 0 || st.size > 65_536) {
      throw new HostBrokerError("invalid_jwks_file", `Invalid JWKS file: ${jwksFilePath}`, 403);
    }
    if (process.platform !== "win32" && !allowedOwners.has(st.uid)) {
      throw new HostBrokerError(
        "untrusted_jwks_file_owner",
        `JWKS file must be owned by a trusted UID: ${jwksFilePath} (uid=${st.uid})`,
        403,
      );
    }
    if (process.platform !== "win32" && (st.mode & 0o022) !== 0) {
      throw new HostBrokerError(
        "insecure_jwks_file_mode",
        `JWKS file must not be group- or world-writable: ${jwksFilePath}`,
        403,
      );
    }
    const maxBytes = 65_536;
    const buf = Buffer.alloc(maxBytes + 1);
    let offset = 0;
    while (offset < buf.length) {
      const n = readSync(fd, buf, offset, buf.length - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    if (offset === 0 || offset > maxBytes) {
      throw new HostBrokerError("invalid_jwks_file", `Invalid JWKS file: ${jwksFilePath}`, 403);
    }
    const parsed = JSON.parse(buf.subarray(0, offset).toString("utf8")) as unknown;
    return validateRelayVerifyJwks(parsed, { allowEmpty: options.allowEmpty === true });
  } finally {
    closeSync(fd);
  }
}

export interface SyncHostJwksFileOptions {
  readonly apiUrl: string;
  readonly anonKey?: string;
  readonly outPath: string;
  readonly fetcher?: typeof fetch;
}

export interface SyncHostJwksFileResult {
  readonly ok: true;
  readonly out_path: string;
  readonly key_count: number;
  readonly kids: readonly string[];
  readonly synced_at: string;
}

/**
 * Fetch the public ES256 Relay Ticket verification JWKS from `/functions/v1/relay-auth/.well-known/jwks.json`
 * and atomically stage it as a 0644 non-symlink file so the egress-blocked hardened Host Broker can
 * verify and live-reload Producer Relay Tickets without external network egress.
 */
export async function syncHostJwksFile(options: SyncHostJwksFileOptions): Promise<SyncHostJwksFileResult> {
  if (
    typeof options.outPath !== "string" ||
    !isAbsolute(options.outPath) ||
    options.outPath.endsWith("/") ||
    /[\x00-\x1f\x7f]/.test(options.outPath)
  ) {
    throw new HostBrokerError("invalid_jwks_path", "--out must be a clean absolute path.", 400);
  }
  const outSegments = options.outPath.split("/").filter((seg) => seg.length > 0 && seg !== ".");
  if (outSegments.length < 2 || outSegments.some((seg) => seg === "..")) {
    throw new HostBrokerError("invalid_jwks_path", "--out must not contain traversal segments.", 400);
  }
  const jwks = await fetchRelayVerifyJwks({
    apiUrl: options.apiUrl,
    anonKey: options.anonKey,
    fetcher: options.fetcher ?? fetch,
  });
  // Authoritative empty `{ keys: [] }` from Edge is explicitly permitted so operators can
  // stage an emergency all-key revocation and force the hardened Broker to fail closed.
  const validatedJwks = validateRelayVerifyJwks(jwks, { allowEmpty: true });
  const parentDir = dirname(options.outPath);
  mkdirSync(parentDir, { recursive: true, mode: 0o755 });
  const canonicalOutPath = verifyTrustedJwksFilePath(options.outPath, {
    requireExistingFile: false,
  });
  const canonicalParentDir = dirname(canonicalOutPath);
  const tmpPath = join(canonicalParentDir, `.relay-jwks.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);
  try {
    writeFileSync(tmpPath, `${JSON.stringify(validatedJwks, null, 2)}\n`, { encoding: "utf8", mode: 0o644 });
    if (process.platform !== "win32") {
      chmodSync(tmpPath, 0o644);
    }
    renameSync(tmpPath, canonicalOutPath);
  } catch (error) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup errors.
    }
    throw error;
  }
  const kids = validatedJwks.keys
    .map((k) => (typeof (k as { kid?: unknown }).kid === "string" ? (k as { kid: string }).kid : ""))
    .filter((kid) => kid.length > 0);
  return {
    ok: true,
    out_path: canonicalOutPath,
    key_count: validatedJwks.keys.length,
    kids,
    synced_at: new Date().toISOString(),
  };
}

/* ---------------- Role 1: HostBrokerSupervisor (--role broker) ---------------- */

export interface HostBrokerSupervisorOptions {
  readonly embeddedBuild?: HostBrokerOptions["build"];
  readonly verifiedCodexChannelWake?: boolean;
  readonly embeddedWorkspace?: string;
  readonly stateDir?: string;
  readonly apiUrl: string;
  readonly anonKey?: string;
  readonly relayUrl?: string;
  readonly engineUrl?: string;
  readonly engineDir?: string;
  readonly engineToken?: string;
  readonly getStockEngineLease?: HostBrokerOptions["getStockEngineLease"];
  readonly engineTokenFile?: string;
  readonly engineBin?: string;
  readonly engineArgs?: readonly string[];
  readonly engineHome?: string;
  readonly engineTransport?: EngineTransport;
  readonly ownerUserId?: string;
  readonly relayTicketVerifyJwks?: RelayVerifyJwks;
  readonly jwksFile?: string;
  readonly hostUpdate?: HostBrokerUpdateRuntime;
  readonly onHostUpdateRestart?: (detail: HostUpdateRestartDetail) => void | Promise<void>;
  readonly requestProducerTicketRefresh?: () => Promise<void>;
  /**
   * Set only by an entry point that knows what it starts. `HostRuntimeSupervisor` names
   * `standard`. A hardened broker and an embedded one are recognised from their own options and
   * never from this field. A broker started any other way has no profile and pairs manually.
   */
  readonly hostProfile?: HostProfile;
  readonly fetcher?: typeof fetch;
  readonly hardened?: boolean;
  /**
   * Enable same-UID local Desktop owner attachment (`0600` `owner_attach.json` +
   * `get_local_owner_engine_lease` over `owner.sock` + `.supervisor.lock` `kind: "external_daemon"`).
   * Strictly forbidden when `hardened === true`.
   */
  readonly enableLocalOwnerAttach?: boolean;
  readonly wakeStateDir?: string;
  readonly verifyEngineDirFn?: typeof verifyBundledEngineDirectory;
  readonly allocatePortFn?: () => Promise<number>;
  readonly spawnBundledEngineFn?: typeof spawnBundledEngine;
  readonly expectedBrokerUid?: number;
  readonly expectedOwnerUid?: number;
  readonly expectedBridgeUid?: number;
  readonly bridgeSocketPath?: string;
  readonly ownerSocketPath?: string;
  readonly ownerAuthToken?: string;
  readonly bridgeAuthToken?: string;
  readonly peerUidVerifier?: PeerUidVerifier;
  readonly verifyLoopbackIsolation?: HardenedLoopbackIsolationVerifier;
  readonly statusRefreshMs?: number;
  readonly engineStartupTimeoutMs?: number;
  readonly nowMs?: () => number;
}

/**
 * Isolated Host Broker supervisor (`--role broker`).
 *
 * Composes ONLY pinned loopback Engine (`127.0.0.1` WS Effect RPC + `server.probe`),
 * `HostBroker`, and `BrokerIpcServer`. NEVER constructs `RelayBridge` or opens
 * outbound Cloud Relay WebSockets.
 */
export class HostBrokerSupervisor {
  readonly paths: HostStatePaths;
  readonly bridgeSocketPath: string;
  readonly ownerSocketPath: string;
  readonly hardened: boolean;
  readonly processUid: number | null;

  private readonly options: HostBrokerSupervisorOptions;
  private readonly nowMs: () => number;
  private readonly fetcher: typeof fetch;
  private engineUrl: string;
  private enginePort: number;
  private readonly engineHome: string;
  private pinnedEngineHomeIdentity: {
    readonly engine_home: string;
    readonly engine_home_dev: number;
    readonly engine_home_ino: number;
  } | null = null;
  private readonly expectedOwnerUid: number | undefined;
  private readonly expectedBridgeUid: number | undefined;
  private readonly effectiveCloudOrigin: string | null;
  private readonly lockInstanceId = randomUUID();

  private engineChild: ChildProcess | null = null;
  private managedLogs: {
    host: HostLogWriter;
    engine: HostLogWriter;
    stderrSink: ReturnType<typeof createEngineStderrSink>;
    closed?: Promise<void>;
  } | null = null;
  private readonly reportEngineStateGap = createEngineStateGapReporter({
    record: record => this.managedLogs?.host.record(record),
  });
  private engineTransport: EngineTransport | null = null;
  private ownsEngineTransport = false;
  private engineAdapter: EngineAdapter | null = null;
  private standaloneSession: StandaloneEngineSession | null = null;
  private managedEngineManifest: VerifiedEngineManifest | null = null;
  private managedEngineWorkspace: string | null = null;
  private managedVerifiedCodexChannelWake = false;
  private managedStockEngineLease: (StockEngineLease & { readonly engineEnvironmentId: string }) | null = null;
  private managedStockEngineGeneration = 0;
  private managedEngineTransport: LoopbackWsEffectRpcTransport | null = null;
  private managedLeaseRefreshPromise: Promise<(StockEngineLease & { readonly engineEnvironmentId: string }) | null> | null = null;
  private managedOwnerEngineBoot: {
    readonly port: number;
    readonly readinessSecret: string;
    readonly bootstrapSecret: string;
  } | null = null;
  private standaloneEnvironmentId: string | null = null;
  private localOwnerAuthToken: string | null = null;
  private lockHeld = false;
  private lockPath: string | null = null;
  private attachFilePath: string | null = null;
  private broker: HostBroker | null = null;
  private ipcServer: BrokerIpcServer | null = null;
  private relayVerifyJwks: RelayVerifyJwks | null = null;

  private ownerUserId = "";
  private deviceId = "";
  private deviceGeneration = 1;
  private engineReady = false;
  private engineLastError: string | null = null;
  private brokerReady = false;
  private brokerRestartCount = 0;
  private startedAt = "";
  private state: "starting" | "running" | "stopped" = "stopped";
  private statusTimer: ReturnType<typeof setInterval> | null = null;

  constructor(options: HostBrokerSupervisorOptions) {
    this.paths = ensureHostStateDir(options.stateDir);
    this.options = options;
    this.hardened = options.hardened === true;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.fetcher = options.fetcher ?? fetch;
    this.effectiveCloudOrigin = canonicalAttachCloudOrigin(options.apiUrl);

    if (this.hardened && (options.engineDir || options.enableLocalOwnerAttach)) {
      throw new HostBrokerError(
        "hardened_local_owner_attach_forbidden",
        "Hardened Host Broker forbids --engine-dir and --owner-attach local owner attachment.",
        400,
      );
    }
    if (options.engineUrl) {
      const parsedEngine = assertLoopbackEngineEndpoint(options.engineUrl);
      this.engineUrl = parsedEngine.toString();
      this.enginePort = Number(parsedEngine.port);
    } else if (options.engineDir) {
      this.engineUrl = "http://127.0.0.1:0";
      this.enginePort = 0;
    } else {
      throw new HostBrokerError(
        "engine_url_required",
        "Host Broker requires --engine-url <http://127.0.0.1:port> or --engine-dir <path>.",
        400,
      );
    }
    this.engineHome = assertIsolatedEngineHome(options.engineHome ?? this.paths.engineHomeDir);

    const actualUid = defaultGetProcessUid();
    this.processUid = typeof actualUid === "number" ? actualUid : null;

    if (this.hardened) {
      if (actualUid === undefined) {
        throw new HostBrokerError(
          "hardened_uid_unavailable",
          "Hardened Host Broker requires POSIX UID support.",
          400,
        );
      }
      const brokerUid = assertValidPositiveUid(actualUid, "brokerUid");
      if (options.expectedBrokerUid !== undefined) {
        const expectedBroker = assertValidPositiveUid(options.expectedBrokerUid, "expectedBrokerUid");
        if (brokerUid !== expectedBroker) {
          throw new HostBrokerError(
            "hardened_uid_mismatch",
            `Hardened Host Broker expected UID ${expectedBroker} but process is running as UID ${brokerUid}.`,
            403,
          );
        }
      }
      const expectedBridge = assertValidPositiveUid(options.expectedBridgeUid, "expectedBridgeUid");
      const expectedOwner = assertValidPositiveUid(options.expectedOwnerUid, "expectedOwnerUid");
      if (brokerUid === expectedBridge) {
        throw new HostBrokerError(
          "hardened_broker_bridge_uid_collision",
          `Hardened Host Broker UID (${brokerUid}) must be distinct from Bridge UID (${expectedBridge}).`,
          400,
        );
      }
      if (brokerUid === expectedOwner) {
        throw new HostBrokerError(
          "hardened_broker_owner_uid_collision",
          `Hardened Host Broker UID (${brokerUid}) must be distinct from Owner UID (${expectedOwner}).`,
          400,
        );
      }
      if (expectedBridge === expectedOwner) {
        throw new HostBrokerError(
          "ipc_uid_collision",
          "Hardened Broker IPC requires distinct Bridge and Owner UIDs.",
          400,
        );
      }
      if (!options.bridgeSocketPath) {
        throw new HostBrokerError(
          "hardened_bridge_socket_required",
          "Hardened Host Broker requires explicit --bridge-socket outside the 0700 state directory.",
          400,
        );
      }
      if (!options.ownerSocketPath) {
        throw new HostBrokerError(
          "hardened_owner_socket_required",
          "Hardened Host Broker requires explicit --owner-socket outside the 0700 state directory.",
          400,
        );
      }
      this.bridgeSocketPath = assertHardenedIpcPath(options.bridgeSocketPath, {
        label: "bridge.sock",
        forbiddenDir: this.paths.stateDir,
      });
      this.ownerSocketPath = assertHardenedIpcPath(options.ownerSocketPath, {
        label: "owner.sock",
        forbiddenDir: this.paths.stateDir,
      });
      if (this.bridgeSocketPath === this.ownerSocketPath) {
        throw new HostBrokerError(
          "ipc_socket_collision",
          "bridge.sock and owner.sock must be distinct sockets.",
          400,
        );
      }
      this.expectedBridgeUid = expectedBridge;
      this.expectedOwnerUid = expectedOwner;
    } else {
      this.bridgeSocketPath = options.bridgeSocketPath
        ? resolve(options.bridgeSocketPath)
        : this.paths.bridgeSocketPath;
      this.ownerSocketPath = options.ownerSocketPath
        ? resolve(options.ownerSocketPath)
        : this.paths.ownerSocketPath;
      if (this.bridgeSocketPath === this.ownerSocketPath) {
        throw new HostBrokerError(
          "ipc_socket_collision",
          "bridge.sock and owner.sock must be distinct sockets.",
          400,
        );
      }
      this.expectedOwnerUid = options.expectedOwnerUid ?? actualUid;
      this.expectedBridgeUid = options.expectedBridgeUid ?? actualUid;
    }
    if (this.hardened && options.engineBin) {
      throw new HostBrokerError(
        "hardened_engine_spawn_forbidden",
        "Hardened broker must attach to an externally launched GUI-owner Engine (--engine-url + --engine-token-file) and must not spawn --engine-bin under the Broker UID.",
        400,
      );
    }
  }

  getHostBroker(): HostBroker | null {
    return this.broker;
  }

  getOwnerAuthToken(): string | null {
    return this.localOwnerAuthToken;
  }

  getManagedStockEngineLease(): (StockEngineLease & { readonly engineEnvironmentId: string }) | null {
    const child = this.engineChild;
    const lease = this.managedStockEngineLease;
    if (
      !child ||
      child.exitCode !== null ||
      child.signalCode !== null ||
      !lease ||
      lease.expiresAt <= this.nowMs() ||
      stockEngineLeaseSignal(lease).aborted
    ) {
      return null;
    }
    return lease;
  }

  private acquireExternalDaemonLock(engineSha256: string | null): void {
    const lockPath = join(this.paths.stateDir, SUPERVISOR_LOCK_FILENAME);
    this.lockPath = lockPath;
    const currentBootId = readCurrentHostBootId();
    const selfIdentity = readHostProcessIdentity(process.pid);
    const writeLock = (): boolean => {
      const payload = {
        version: 1,
        kind: "external_daemon",
        pid: process.pid,
        instanceId: this.lockInstanceId,
        startedAt: new Date(this.nowMs()).toISOString(),
        appVersion: "external-daemon",
        engineSha256,
        bootId: currentBootId,
        processStartTime: selfIdentity?.startTime ?? null,
        commandHint: basename(process.execPath || "node"),
      };
      const flags =
        fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0);
      let fd: number | null = null;
      try {
        fd = openSync(lockPath, flags, 0o600);
        writeFileSync(fd, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
        closeSync(fd);
        fd = null;
        if (process.platform !== "win32") chmodSync(lockPath, 0o600);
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
        if ((err as NodeJS.ErrnoException)?.code === "EEXIST") return false;
        throw err;
      }
    };
    if (writeLock()) return;

    const existing = readPrivateOwnerJson0600<{
      pid?: number;
      bootId?: string | null;
      instanceId?: string;
    }>(lockPath);
    const existingPid = typeof existing?.pid === "number" ? existing.pid : -1;
    const alive =
      existingPid > 1 &&
      existingPid !== process.pid &&
      defaultIsHostPidAlive(existingPid) &&
      (!existing?.bootId || !currentBootId || existing.bootId === currentBootId);
    if (alive) {
      throw new HostBrokerError(
        "host_lock_held",
        `Another CommonSwarm host supervisor is already running in ${this.paths.stateDir} (pid ${existingPid}).`,
        409,
      );
    }
    removePrivateOwnerFileIfMatches(lockPath);
    if (!writeLock()) {
      throw new HostBrokerError(
        "host_lock_held",
        `Could not acquire host supervisor lock in ${this.paths.stateDir}.`,
        409,
      );
    }
  }

  private releaseExternalDaemonLock(): void {
    if (this.lockHeld && this.lockPath) {
      removePrivateOwnerFileIfMatches(this.lockPath, (current) => {
        const rec = current as { instanceId?: unknown } | null;
        return !rec || rec.instanceId === this.lockInstanceId;
      });
    }
    this.lockHeld = false;
  }

  private async resolveLocalOwnerEngineAttach(): Promise<LocalOwnerEngineAttachPayload | null> {
    if (
      this.hardened ||
      !this.options.enableLocalOwnerAttach ||
      !this.localOwnerAuthToken ||
      !this.effectiveCloudOrigin
    ) {
      return null;
    }
    const liveEnrollment = readHostEnrollmentFile(this.paths);
    const liveEnrollmentOrigin = canonicalAttachCloudOrigin(liveEnrollment?.cloud_url);
    if (!liveEnrollmentOrigin || liveEnrollmentOrigin !== this.effectiveCloudOrigin) {
      return null;
    }
    const managedLease = this.getManagedStockEngineLease();
    if (managedLease) {
      return {
        cloudOrigin: this.effectiveCloudOrigin,
        lease: {
          port: managedLease.port,
          readinessSecret: managedLease.readinessSecret,
          token: managedLease.token,
          expiresAt: managedLease.expiresAt,
          generation: managedLease.generation,
          engineEnvironmentId: managedLease.engineEnvironmentId,
        },
        ownerEngineBoot: this.managedOwnerEngineBoot
          ? { ...this.managedOwnerEngineBoot }
          : null,
        wakeStateDir: this.options.wakeStateDir ?? null,
      };
    }
    if (this.managedOwnerEngineBoot && this.engineChild && this.engineChild.exitCode === null && this.engineChild.signalCode === null) {
      // Refresh an expired managed lease while the bundled engine child is still healthy,
      // rotating the broker's own WS transport in lockstep so both share the single live bearer.
      const refreshed = await this.refreshManagedBundledEngineLease();
      if (refreshed) {
        return {
          cloudOrigin: this.effectiveCloudOrigin,
          lease: {
            port: refreshed.port,
            readinessSecret: refreshed.readinessSecret,
            token: refreshed.token,
            expiresAt: refreshed.expiresAt,
            generation: refreshed.generation,
            engineEnvironmentId: refreshed.engineEnvironmentId,
          },
          ownerEngineBoot: { ...this.managedOwnerEngineBoot },
          wakeStateDir: this.options.wakeStateDir ?? null,
        };
      }
    }
    const standaloneLease = this.standaloneSession?.getLease();
    if (standaloneLease && this.options.engineTokenFile) {
      let envId = this.standaloneEnvironmentId;
      if (!envId) {
        const resp = await requestStockEngine(
          standaloneLease,
          "/.well-known/t3/environment",
          "GET",
          AbortSignal.timeout(3_000),
          async () => {},
        ).catch(() => null);
        const envBody = resp && resp.status === 200
          ? await readBoundedResponseText(resp, 32 * 1024).then((b) => stockRecord(JSON.parse(b))).catch(() => null)
          : null;
        if (envBody && speaksHostProtocol(envBody.orchestrationProtocolVersion) && isStockEngineEnvironmentId(envBody.environmentId)) {
          envId = envBody.environmentId;
          this.standaloneEnvironmentId = envId;
        }
      }
      if (envId) {
        const secrets = parseEngineBootstrapSecrets(readPrivateEngineTokenFile(this.options.engineTokenFile));
        return {
          cloudOrigin: this.effectiveCloudOrigin,
          lease: {
            port: standaloneLease.port,
            readinessSecret: standaloneLease.readinessSecret,
            token: standaloneLease.token,
            expiresAt: standaloneLease.expiresAt,
            generation: standaloneLease.generation,
            engineEnvironmentId: envId,
          },
          ownerEngineBoot: secrets
            ? {
                port: standaloneLease.port,
                readinessSecret: secrets.readinessSecret,
                bootstrapSecret: secrets.bootstrapSecret,
              }
            : null,
          wakeStateDir: this.options.wakeStateDir ?? null,
        };
      }
    }
    return null;
  }

  private get embeddedWorkspace(): string | undefined {
    const workspace = this.options.embeddedWorkspace ?? this.managedEngineWorkspace;
    return workspace && workspace === join(realpathSync(this.paths.stateDir), "Workspace") ? workspace : undefined;
  }

  private engineScopes(): EngineScope[] {
    // Disk-only changes (e.g. ACP onboarding) take effect with the broker snapshot.
    return brokerEngineScopes(this.broker?.getPolicy() ?? readRequiredHostPolicyFile(this.paths), this.embeddedWorkspace);
  }

  private async refreshManagedBundledEngineLease(): Promise<(StockEngineLease & { readonly engineEnvironmentId: string }) | null> {
    const existing = this.getManagedStockEngineLease();
    if (existing) return existing;
    if (this.managedLeaseRefreshPromise) {
      return await this.managedLeaseRefreshPromise;
    }
    const boot = this.managedOwnerEngineBoot;
    const child = this.engineChild;
    if (!boot || !child || child.exitCode !== null || child.signalCode !== null) {
      return null;
    }
    const scopes = this.engineScopes();
    const run = (async () => {
      const lease = await this.exchangeManagedBundledEngineLease(
        boot.port,
        boot.readinessSecret,
        boot.bootstrapSecret,
        scopes,
      );
      if (!lease) return null;
      const prevTransport = this.managedEngineTransport;
      const nextTransport = new LoopbackWsEffectRpcTransport({
        endpointUrl: this.engineUrl,
        sessionToken: lease.token,
        grantedScopes: scopes,
        authenticatedLease: lease,
      });
      this.managedEngineTransport = nextTransport;
      this.engineAdapter?.setWorktreeAccess(scopes.includes("source-control:write"));
      if (prevTransport) {
        void prevTransport.close().catch(() => undefined);
      }
      this.broker?.refreshStockBindingAuthority();
      return lease;
    })().finally(() => {
      if (this.managedLeaseRefreshPromise === run) {
        this.managedLeaseRefreshPromise = null;
      }
    });
    this.managedLeaseRefreshPromise = run;
    return await run;
  }

  private async exchangeManagedBundledEngineLease(
    port: number,
    readinessSecret: string,
    bootstrapSecret: string,
    scopes: readonly EngineScope[],
  ) {
    const host = this.managedLogs?.host;
    let success = false;
    try {
      const lease = await this.requestManagedBundledEngineLease(port, readinessSecret, bootstrapSecret, scopes);
      success = lease !== null;
      return lease;
    } finally {
      if (!success) host?.record({ component: "host", event: "engine.lease_failed" });
    }
  }

  private async closeManagedLogs(): Promise<void> {
    if (!this.managedLogs) return;
    const { host, engine, stderrSink, closed } = this.managedLogs;
    this.managedLogs = null;
    // Exit can precede the last stderr data, including after a forced kill.
    // Bound the wait in case a descendant still holds the pipe.
    if (closed) await Promise.race([closed, delay(500, undefined, { ref: false })]);
    stderrSink.stop();
    await Promise.all([host.close(), engine.close()]);
  }

  private async requestManagedBundledEngineLease(
    port: number,
    readinessSecret: string,
    bootstrapSecret: string,
    scopes: readonly EngineScope[],
  ): Promise<(StockEngineLease & { readonly engineEnvironmentId: string }) | null> {
    const child = this.engineChild;
    if (!child || child.exitCode !== null || child.signalCode !== null) return null;
    const issued = this.nowMs();
    const exchanged = await verifyReadinessAndExchangeOnSingleConnection({
      port,
      readinessSecret,
      bootstrapSecret,
      requiredScopes: scopes,
      nowMs: issued,
      timeoutMs: this.options.engineStartupTimeoutMs ?? 20_000,
      isChildAlive: () => this.engineChild === child && child.exitCode === null && child.signalCode === null,
    });
    const baseLease = {
      port,
      readinessSecret,
      token: exchanged.accessToken,
      expiresAt: issued + exchanged.expiresInSec * 1_000,
      generation: ++this.managedStockEngineGeneration,
    };
    const response = await requestStockEngine(
      baseLease,
      "/.well-known/t3/environment",
      "GET",
      AbortSignal.timeout(this.options.engineStartupTimeoutMs ?? 20_000),
      async () => {
        if (this.engineChild !== child || child.exitCode !== null || child.signalCode !== null) {
          throw new Error("Managed bundled engine exited before environment discovery.");
        }
      },
    );
    const environment = await readBoundedResponseText(response, 32 * 1024)
      .then((body) => stockRecord(JSON.parse(body)))
      .catch(() => null);
    const engineEnvironmentId = environment?.environmentId;
    if (
      response.status !== 200 ||
      !speaksHostProtocol(environment?.orchestrationProtocolVersion) ||
      !isStockEngineEnvironmentId(engineEnvironmentId) ||
      this.engineChild !== child ||
      child.exitCode !== null ||
      child.signalCode !== null
    ) {
      throw new HostBrokerError("engine_identity_unavailable", "Managed engine environment identity is unavailable.", 503);
    }
    const frozenLease = Object.freeze({ ...baseLease, engineEnvironmentId });
    this.managedStockEngineLease = frozenLease;
    return frozenLease;
  }

  async start(): Promise<PersistedHostRuntimeStatus> {
    if (this.state === "running") {
      return this.getStatus();
    }
    this.state = "starting";
    this.startedAt = new Date(this.nowMs()).toISOString();
    this.pinnedEngineHomeIdentity = null;

    const identity = readHostIdentityFile(this.paths);
    if (!identity) {
      throw new Error(
        `Host device is not enrolled in ${this.paths.stateDir}. Run "cswarm host enroll" first.`,
      );
    }
    const enrollment = readHostEnrollmentFile(this.paths);
    const ownerUserId = this.options.ownerUserId ?? enrollment?.owner_user_id;
    if (!ownerUserId) {
      throw new Error(
        `Missing host enrollment owner metadata in ${this.paths.enrollmentPath}. Run "cswarm host enroll" first.`,
      );
    }
    this.ownerUserId = ownerUserId.toLowerCase();
    this.deviceId = identity.deviceId;
    this.deviceGeneration = identity.deviceGeneration;
    if (this.options.enableLocalOwnerAttach) {
      const enrollmentOrigin = canonicalAttachCloudOrigin(enrollment?.cloud_url);
      if (!this.effectiveCloudOrigin || !enrollmentOrigin || this.effectiveCloudOrigin !== enrollmentOrigin) {
        throw new HostBrokerError(
          "cloud_origin_mismatch",
          `External host API origin (${this.effectiveCloudOrigin ?? "invalid"}) must match host enrollment cloud_url origin (${enrollmentOrigin ?? "invalid"}).`,
          400,
        );
      }
    }
    let scopes = this.engineScopes();

    try {
      if (this.hardened && this.options.verifyLoopbackIsolation) {
        const isolation = await this.options.verifyLoopbackIsolation({
          brokerUid: this.processUid!,
          bridgeUid: this.expectedBridgeUid!,
          ownerUid: this.expectedOwnerUid!,
          enginePort: this.enginePort,
        });
        if (!isolation.ok) {
          throw new HostBrokerError(
            "loopback_isolation_failed",
            `Hardened loopback Engine isolation check failed: ${isolation.failures.join("; ")}`,
            403,
          );
        }
      }

      // 1. Resolve ES256 Relay Ticket verification JWKS.
      // Hardened Broker has non-lo0 egress kernel-blocked by PF, so it MUST load JWKS from an
      // explicit local --jwks-file (or injected test JWKS) rather than dialing external HTTPS.
      if (this.hardened && !this.options.relayTicketVerifyJwks && !this.options.jwksFile) {
        throw new HostBrokerError(
          "hardened_jwks_file_required",
          "Hardened Host Broker requires --jwks-file <path> staged by `cswarm host jwks-sync` because Broker non-loopback egress is blocked.",
          400,
        );
      }
      this.relayVerifyJwks = this.options.relayTicketVerifyJwks
        ? this.options.relayTicketVerifyJwks
        : this.options.jwksFile
        ? readJwksFile(this.options.jwksFile, { allowEmpty: true })
        : await fetchRelayVerifyJwks({
          apiUrl: this.options.apiUrl,
          anonKey: this.options.anonKey,
          fetcher: this.fetcher,
        });

      // 2. Launch (if --engine-dir or --engine-bin specified) or attach to pinned loopback Engine over WS Effect RPC.
      // Verify before the exclusive create so the lock describes this boot without a rewrite.
      const manifest = !this.options.engineTransport && this.options.engineDir
        ? (this.options.verifyEngineDirFn ?? verifyBundledEngineDirectory)({
            engineDir: this.options.engineDir,
            allowMissingSourceMaps: true,
          })
        : null;
      this.managedEngineManifest = manifest;
      if (this.options.enableLocalOwnerAttach) {
        this.acquireExternalDaemonLock(manifest?.artifactSha256 ?? null);
        this.localOwnerAuthToken = this.options.ownerAuthToken ?? randomBytes(32).toString("hex");
      } else {
        this.localOwnerAuthToken = this.options.ownerAuthToken ?? null;
      }

      if (this.options.engineTransport) {
        this.pinExistingEngineHomeIdentity();
        this.engineTransport = this.options.engineTransport;
        this.ownsEngineTransport = false;
      } else if (manifest) {
        this.managedVerifiedCodexChannelWake =
          manifest.pinnedCommit === CODEX_CHANNEL_WAKE_ENGINE &&
          manifest.providerOverlaySha256 === CODEX_CHANNEL_WAKE_OVERLAY;
        const port =
          this.enginePort > 0
            ? this.enginePort
            : await (this.options.allocatePortFn ?? allocateLoopbackPort)();
        this.enginePort = port;
        this.engineUrl = `http://127.0.0.1:${port}`;
        const readinessSecret = randomBytes(32).toString("hex");
        const bootstrapSecret = randomBytes(32).toString("hex");
        const workspaceDir = join(this.paths.stateDir, "Workspace");
        mkdirSync(workspaceDir, { recursive: true, mode: 0o700 });
        const wsStat = lstatSync(workspaceDir);
        if (wsStat.isSymbolicLink() || !wsStat.isDirectory()) {
          throw new HostBrokerError("invalid_workspace_dir", `Workspace dir must not be a symlink: ${workspaceDir}`, 403);
        }
        if (process.platform !== "win32") chmodSync(workspaceDir, 0o700);
        const canonicalWorkspaceDir = realpathSync(workspaceDir);
        this.managedEngineWorkspace = canonicalWorkspaceDir;
        const policy = readRequiredHostPolicyFile(this.paths);
        const providerUpdatePolicy = resolveEffectiveProviderUpdateChecks(policy, this.resolveHostProfile());
        const defaultWorktreesDirectory = join(
          effectiveWorkspaceRoots(policy, canonicalWorkspaceDir)[0] ?? canonicalWorkspaceDir,
          ".commonswarm-worktrees",
        );
        const pinnedEngineHome = this.prepareAndPinEngineHomeIdentity({
          defaultWorktreesDirectory,
          enableProviderUpdateChecks: providerUpdatePolicy.enableProviderUpdateChecks,
          locked: providerUpdatePolicy.locked,
        });
        const spawnBundled = this.options.spawnBundledEngineFn ?? spawnBundledEngine;
        await this.closeManagedLogs();
        const dir = join(this.paths.stateDir, "logs");
        const host = createHostLogWriter({ dir, stream: "host", nowMs: this.nowMs });
        const engine = createHostLogWriter({ dir, stream: "engine", nowMs: this.nowMs });
        const stderrSink = createEngineStderrSink(engine, { nowMs: this.nowMs });
        this.managedLogs = { host, engine, stderrSink };
        const { child } = spawnBundled({
          stderrSink,
          nodeExecPath: process.execPath,
          engineEntryPath: manifest.entryPath,
          engineHome: pinnedEngineHome.engine_home,
          defaultWorktreesDirectory,
          workspaceDir: canonicalWorkspaceDir,
          port,
          readinessSecret,
          bootstrapSecret,
          enableProviderUpdateChecks: providerUpdatePolicy.enableProviderUpdateChecks,
          lockProviderUpdateChecks: providerUpdatePolicy.locked,
          nowMs: this.nowMs(),
          parentEnv: process.env,
          userHome: homedir(),
          runAsNode: false,
        });
        this.engineChild = child;
        this.managedLogs.closed = new Promise(resolve => child.once("close", () => resolve()));
        host.record({ component: "host", event: "engine.start" });
        child.once("exit", (code, signal) => {
          host.record({
            component: "host", event: "engine.exit",
            ...(typeof code === "number" ? { counts: { exitCode: code } } : { code: signal?.toLowerCase() }),
          });
          if (this.engineChild === child) {
            this.engineReady = false;
            this.engineLastError = `Managed bundled engine exited (${signal ?? code ?? "unknown"})`;
            if (this.managedStockEngineLease) {
              invalidateStockEngineLease(this.managedStockEngineLease);
              this.managedStockEngineLease = null;
            }
            this.managedOwnerEngineBoot = null;
            this.persistStatus();
          }
        });
        scopes = this.engineScopes();
        const lease = await this.exchangeManagedBundledEngineLease(port, readinessSecret, bootstrapSecret, scopes);
        if (!lease) {
          throw new HostBrokerError("engine_startup_failed", "Managed bundled engine lease exchange failed.", 503);
        }
        this.managedOwnerEngineBoot = Object.freeze({ port, readinessSecret, bootstrapSecret });
        const initialTransport = new LoopbackWsEffectRpcTransport({
          endpointUrl: this.engineUrl,
          sessionToken: lease.token,
          grantedScopes: scopes,
          authenticatedLease: lease,
        });
        this.managedEngineTransport = initialTransport;
        const getActiveTransport = async (): Promise<LoopbackWsEffectRpcTransport> => {
          if (!this.getManagedStockEngineLease()) {
            await this.refreshManagedBundledEngineLease();
          }
          if (!this.managedEngineTransport) {
            throw new HostBrokerError("engine_unavailable", "Managed engine transport is unavailable.", 503);
          }
          return this.managedEngineTransport;
        };
        this.engineTransport = {
          call: async <TResult>(method: string, params: Record<string, unknown>, beforeDispatch?: () => void) =>
            (await getActiveTransport()).call<TResult>(method, params, beforeDispatch),
          subscribe: async (method, params, handlers) =>
            (await getActiveTransport()).subscribe(method, params, handlers),
          close: async () => {
            const current = this.managedEngineTransport;
            this.managedEngineTransport = null;
            if (current) await current.close();
          },
        };
        this.ownsEngineTransport = true;
      } else {
        const token = this.options.engineToken ??
          (this.options.engineTokenFile ? readPrivateEngineTokenFile(this.options.engineTokenFile) : null);
        if (!token) {
          throw new Error(
            "Loopback engine authentication requires --engine-token-file <0600-path>.",
          );
        }
        const bootstrap = this.options.engineTokenFile && !this.options.engineToken
          ? parseEngineBootstrapSecrets(token) : null;
        if (!this.options.engineBin) {
          this.pinExistingEngineHomeIdentity();
        }
        if (bootstrap) {
          this.standaloneSession = new StandaloneEngineSession({
            port: this.enginePort, scopes: () => this.engineScopes(), now: this.nowMs,
            readBootstrap: () => {
              const secrets = parseEngineBootstrapSecrets(readPrivateEngineTokenFile(this.options.engineTokenFile!));
              if (!secrets) throw new Error("Engine bootstrap file is unavailable.");
              const child = this.engineChild;
              if (this.options.engineBin && (!child?.pid || child.exitCode !== null || child.signalCode !== null)) {
                this.spawnPinnedEngine(this.options.engineBin, this.options.engineArgs ?? [], secrets);
              }
              return secrets;
            },
            onChange: (lease, granted) => {
              if (lease) scopes = granted;
              else scopes = ["orchestration:read", "orchestration:operate"];
              this.engineAdapter?.setWorktreeAccess(granted.includes("source-control:write"));
              this.engineReady = Boolean(lease);
              this.engineLastError = lease ? null : "Authenticated engine lease is unavailable.";
              this.broker?.refreshStockBindingAuthority();
            },
          });
          await this.standaloneSession.start();
          this.engineTransport = this.standaloneSession;
        } else {
          this.engineTransport = new LoopbackWsEffectRpcTransport({
            endpointUrl: this.engineUrl, sessionToken: token, grantedScopes: scopes,
          });
        }
        this.ownsEngineTransport = true;
      }

      this.engineAdapter = new EngineAdapter({
        transport: this.engineTransport,
        grantedScopes: brokerAdapterScopes(scopes),
      });

      if (this.options.engineDir) {
        await this.probeEngineReadiness(this.options.engineStartupTimeoutMs ?? 15_000);
      } else if (this.options.engineBin) {
        if (!this.standaloneSession) this.spawnPinnedEngine(this.options.engineBin, this.options.engineArgs ?? []);
        const ready = await this.probeEngineReadiness(this.options.engineStartupTimeoutMs ?? 15_000);
        if (!ready) {
          throw new HostBrokerError(
            "engine_startup_failed",
            `Spawned engine failed readiness probe: ${this.engineLastError ?? "engine not ready"}`,
            503,
          );
        }
      } else {
        await this.probeEngineReadiness(0);
      }

      // 3. Start HostBroker + kernel-peer-authenticated UDS BrokerIpcServer (ZERO RelayBridge).
      await this.startBrokerAndIpc();

      if (this.options.enableLocalOwnerAttach && this.localOwnerAuthToken && !this.hardened && this.effectiveCloudOrigin) {
        const uid = this.processUid ?? process.getuid?.();
        if (typeof uid === "number" && uid > 0) {
          const selfIdentity = readHostProcessIdentity(process.pid);
          this.attachFilePath = writeLocalOwnerAttachFile(this.paths.stateDir, {
            version: 1,
            mode: "external_daemon",
            pid: process.pid,
            uid,
            bootId: readCurrentHostBootId(),
            processStartTime: selfIdentity?.startTime ?? null,
            commandHint: basename(process.execPath || "node"),
            cloudOrigin: this.effectiveCloudOrigin,
            deviceId: this.deviceId,
            deviceGeneration: this.deviceGeneration,
            ownerUserId: this.ownerUserId,
            ownerSocketPath: this.ownerSocketPath,
            ownerAuthToken: this.localOwnerAuthToken,
            wakeStateDir: this.options.wakeStateDir ?? null,
          });
        }
      }

      this.state = "running";
      this.persistStatus();

      const refreshMs = this.options.statusRefreshMs ?? 5_000;
      if (refreshMs > 0) {
        this.statusTimer = setInterval(() => {
          this.persistStatus();
        }, refreshMs);
        this.statusTimer.unref?.();
      }

      return this.getStatus();
    } catch (error) {
      await this.stop().catch(() => undefined);
      throw error;
    }
  }

  private resolveHostProfile(): HostProfile | undefined {
    // A hardened install is hardened whatever else was passed. An embedded host is known by its
    // embedded workspace. Only then does a caller-named profile count; otherwise there is none.
    return this.hardened
      ? "hardened"
      : this.options.embeddedWorkspace
        ? "embedded"
        : this.options.hostProfile === "standard"
          ? "standard"
          : undefined;
  }

  private spawnPinnedEngine(engineBin: string, extraArgs: readonly string[], bootstrap?: EngineBootstrapSecrets): void {
    const parsed = assertLoopbackEngineEndpoint(this.engineUrl);
    let policy: HostPolicy | null = null;
    try {
      policy = readRequiredHostPolicyFile(this.paths);
    } catch {
      policy = null;
    }
    const providerUpdatePolicy = resolveEffectiveProviderUpdateChecks(policy, this.resolveHostProfile());
    const verifiedEngineHome = this.pinnedEngineHomeIdentity
      ? this.resolveCanonicalEngineHomeIdentity()
      : this.prepareAndPinEngineHomeIdentity({
        enableProviderUpdateChecks: providerUpdatePolicy.enableProviderUpdateChecks,
        locked: providerUpdatePolicy.locked,
      });
    if (!verifiedEngineHome) {
      throw new HostBrokerError(
        "invalid_engine_home",
        `Pinned engine home identity changed or became unavailable before launch: ${this.engineHome}`,
        403,
      );
    }
    const scrubbedEnv = buildScrubbedEngineEnv(process.env, {
      engineHome: verifiedEngineHome.engine_home,
      lockProviderUpdateChecks: providerUpdatePolicy.locked,
    });
    const args = extraArgs.length > 0
      ? [...extraArgs]
      : ["--base-dir", verifiedEngineHome.engine_home, "--host", "127.0.0.1", "--port", parsed.port];
    const spec = bootstrap && buildBundledEngineSpawnSpec({
      ...bootstrap, nodeExecPath: process.execPath, engineEntryPath: engineBin,
      engineHome: verifiedEngineHome.engine_home, port: this.enginePort, runAsNode: false,
      enableProviderUpdateChecks: providerUpdatePolicy.enableProviderUpdateChecks,
      lockProviderUpdateChecks: providerUpdatePolicy.locked,
    });
    const engineArgs = spec && extraArgs.length === 0 ? spec.args.slice(1)
      : spec ? [...args, "--mode", "desktop", "--no-browser", "--bootstrap-fd", "3"]
      : args;
    const child = spawn(engineBin, engineArgs, {
      env: spec?.env ?? scrubbedEnv,
      stdio: bootstrap ? ["ignore", "ignore", "pipe", "pipe"] : ["ignore", "ignore", "pipe"],
    });
    this.engineChild = child;
    if (spec) {
      const pipe = child.stdio[3];
      if (pipe && "end" in pipe) {
        pipe.on("error", () => {});
        pipe.end(spec.bootstrapEnvelopeJson);
      }
    }
    let stderrTail = "";
    child.stderr?.on("data", (chunk: Buffer | string) => {
      if (bootstrap) return;
      const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      stderrTail = `${stderrTail}${text}`.slice(-1024);
    });
    child.once("error", (err) => {
      if (this.engineChild === child) {
        this.engineReady = false;
        this.engineLastError = `Engine spawn failed: ${err.message}`;
        this.persistStatus();
      }
    });
    child.once("exit", (code, signal) => {
      if (this.engineChild === child) {
        this.engineReady = false;
        const detail = stderrTail.trim();
        this.engineLastError = detail
          ? `Engine exited (${signal ?? code ?? "unknown"}): ${detail}`
          : `Engine exited (${signal ?? code ?? "unknown"})`;
        this.persistStatus();
      }
    });
  }

  async probeEngineReadiness(waitBudgetMs = 0): Promise<boolean> {
    if (!this.engineAdapter) {
      this.engineReady = false;
      this.engineLastError = "Engine adapter not initialized.";
      return false;
    }
    const deadline = Date.now() + Math.max(0, waitBudgetMs);
    for (;;) {
      if (this.engineChild && (this.engineChild.exitCode !== null || this.engineChild.signalCode !== null)) {
        this.engineReady = false;
        if (!this.engineLastError) {
          this.engineLastError = `Engine exited (${this.engineChild.signalCode ?? this.engineChild.exitCode ?? "unknown"})`;
        }
        return false;
      }
      try {
        await this.engineAdapter.invokeRpc("server.probe", {});
        this.engineReady = true;
        this.engineLastError = null;
        return true;
      } catch (error) {
        this.engineReady = false;
        if (!(this.engineChild && (this.engineChild.exitCode !== null || this.engineChild.signalCode !== null))) {
          this.engineLastError = error instanceof Error ? error.message : String(error);
        }
        if (
          Date.now() >= deadline ||
          (this.engineChild && (this.engineChild.exitCode !== null || this.engineChild.signalCode !== null))
        ) {
          return false;
        }
        await delay(100);
      }
    }
  }

  private async startBrokerAndIpc(): Promise<void> {
    const identity = readHostIdentityFile(this.paths);
    if (!identity) {
      throw new Error(`Missing host device identity at ${this.paths.identityPath}.`);
    }
    if (!this.engineAdapter || !this.relayVerifyJwks) {
      throw new Error("Engine adapter and Relay JWKS must be initialized before starting HostBroker.");
    }

    const hostProfile = this.resolveHostProfile();
    const effectiveStockLeaseGetter =
      this.options.getStockEngineLease ??
      (this.managedStockEngineLease ? () => this.getManagedStockEngineLease() : undefined) ??
      this.standaloneSession?.getLease;
    const broker = new HostBroker({
      build: this.managedEngineManifest ?? this.options.embeddedBuild,
      reportEngineStateGap: this.reportEngineStateGap,
      verifiedCodexChannelWake: this.options.verifiedCodexChannelWake === true || this.managedVerifiedCodexChannelWake,
      embeddedWorkspace: this.embeddedWorkspace,
      stateDir: this.paths.stateDir,
      ownerUserId: this.ownerUserId,
      engineAdapter: this.engineAdapter,
      getStockEngineLease: effectiveStockLeaseGetter,
      // Keep owner-lane events flowing to co-connected Mobile signed-command clients while a
      // hybrid v2 stock tunnel is active; stock tunnel frames themselves traverse v2 only.
      suppressPlaintextOwnerEventsWhenV2Active: effectiveStockLeaseGetter ? false : undefined,
      relayTicketVerifyJwks: this.relayVerifyJwks,
      ...(this.options.jwksFile
        ? {
          reloadRelayVerifyJwks: () => readJwksFile(this.options.jwksFile!, { allowEmpty: true }),
        }
        : {}),
      identity,
      nowMs: this.nowMs,
      ...(this.options.requestProducerTicketRefresh
        ? { requestProducerTicketRefresh: this.options.requestProducerTicketRefresh }
        : {}),
      ...(hostProfile !== undefined ? { hostProfile } : {}),
      ...(!this.hardened && hostProfile === "standard" && (this.options.hostUpdate || this.options.onHostUpdateRestart)
        ? {
            hostUpdate: {
              ...this.options.hostUpdate,
              ...(this.options.onHostUpdateRestart && !this.options.hostUpdate?.requestRestart
                ? { requestRestart: this.options.onHostUpdateRestart }
                : {}),
            },
          }
        : {}),
    });

    const effectiveOwnerAuthToken = this.localOwnerAuthToken ?? this.options.ownerAuthToken;
    const ipcServer = new BrokerIpcServer({
      broker,
      bridgeSocketPath: this.bridgeSocketPath,
      ownerSocketPath: this.ownerSocketPath,
      hardened: this.hardened,
      expectedOwnerUid: this.expectedOwnerUid,
      expectedBridgeUid: this.expectedBridgeUid,
      ...(effectiveOwnerAuthToken ? { ownerAuthToken: effectiveOwnerAuthToken } : {}),
      ...(this.options.bridgeAuthToken ? { bridgeAuthToken: this.options.bridgeAuthToken } : {}),
      ...(this.effectiveCloudOrigin ? { cloudOrigin: this.effectiveCloudOrigin } : {}),
      ...(!this.hardened && this.options.enableLocalOwnerAttach
        ? { getLocalOwnerEngineAttach: () => this.resolveLocalOwnerEngineAttach() }
        : {}),
      peerUidVerifier: this.options.peerUidVerifier ?? defaultPeerUidVerifier,
      socketMode: this.hardened ? 0o660 : 0o600,
    });

    try {
      await ipcServer.start();
    } catch (error) {
      broker.close();
      throw error;
    }

    this.broker = broker;
    this.ipcServer = ipcServer;
    this.brokerReady = true;
  }

  async restartBroker(): Promise<{
    readonly restartCount: number;
    readonly status: PersistedHostRuntimeStatus;
  }> {
    this.brokerReady = false;
    if (this.ipcServer) {
      await this.ipcServer.close();
      this.ipcServer = null;
    }
    if (this.broker) {
      this.broker.close();
      this.broker = null;
    }

    await this.startBrokerAndIpc();
    await this.standaloneSession?.start();
    this.brokerRestartCount += 1;
    this.persistStatus();

    return {
      restartCount: this.brokerRestartCount,
      status: this.getStatus(),
    };
  }

  private readCanonicalEngineHomeIdentity(): {
    readonly engine_home: string;
    readonly engine_home_dev: number;
    readonly engine_home_ino: number;
  } | null {
    try {
      const st = lstatSync(this.engineHome);
      if (st.isSymbolicLink() || !st.isDirectory()) return null;
      const canonical = realpathSync(this.engineHome);
      const canonicalStat = lstatSync(canonical);
      if (canonicalStat.isSymbolicLink() || !canonicalStat.isDirectory()) return null;
      if (canonicalStat.dev !== st.dev || canonicalStat.ino !== st.ino) return null;
      return {
        engine_home: canonical,
        engine_home_dev: canonicalStat.dev,
        engine_home_ino: canonicalStat.ino,
      };
    } catch {
      return null;
    }
  }

  private prepareAndPinEngineHomeIdentity(options: {
    readonly defaultWorktreesDirectory?: string;
    readonly enableProviderUpdateChecks: boolean;
    readonly locked: boolean;
  }): {
    readonly engine_home: string;
    readonly engine_home_dev: number;
    readonly engine_home_ino: number;
  } {
    const effectiveLocked =
      options.locked ||
      process.env[ENGINE_HARDENED_HEADLESS_ENV] === "1" ||
      process.env[ENGINE_LOCK_PROVIDER_UPDATE_CHECKS_ENV] === "1";
    const effectiveEnable = effectiveLocked ? false : options.enableProviderUpdateChecks;
    prepareIsolatedEngineHome(this.engineHome, homedir(), options.defaultWorktreesDirectory, {
      enableProviderUpdateChecks: effectiveEnable,
    });
    const captured = this.readCanonicalEngineHomeIdentity();
    if (!captured) {
      throw new HostBrokerError(
        "invalid_engine_home",
        `Engine home must be a non-symlink directory: ${this.engineHome}`,
        403,
      );
    }
    this.pinnedEngineHomeIdentity = captured;
    return captured;
  }

  private pinExistingEngineHomeIdentity(): void {
    this.pinnedEngineHomeIdentity = this.readCanonicalEngineHomeIdentity();
  }

  private resolveCanonicalEngineHomeIdentity(): {
    readonly engine_home: string;
    readonly engine_home_dev: number;
    readonly engine_home_ino: number;
  } | null {
    const pinned = this.pinnedEngineHomeIdentity;
    if (!pinned) return null;
    try {
      const st = lstatSync(pinned.engine_home);
      if (st.isSymbolicLink() || !st.isDirectory()) return null;
      const canonical = realpathSync(pinned.engine_home);
      const canonicalStat = lstatSync(canonical);
      if (
        canonical !== pinned.engine_home ||
        canonicalStat.isSymbolicLink() ||
        !canonicalStat.isDirectory() ||
        canonicalStat.dev !== pinned.engine_home_dev ||
        canonicalStat.ino !== pinned.engine_home_ino
      ) {
        return null;
      }
      return pinned;
    } catch {
      return null;
    }
  }

  getStatus(): PersistedHostRuntimeStatus {
    const activeBindingIds = this.broker?.getActiveAuthorizedBindingIds() ?? [];
    const engineHomeIdentity = this.resolveCanonicalEngineHomeIdentity();
    return {
      version: 1,
      pid: process.pid,
      role: "broker",
      uid: this.processUid,
      hardened: this.hardened,
      device_id: this.deviceId,
      device_generation: this.deviceGeneration,
      owner_user_id: this.ownerUserId,
      state: this.state,
      started_at: this.startedAt || new Date(this.nowMs()).toISOString(),
      updated_at: new Date(this.nowMs()).toISOString(),
      engine: {
        ready: this.engineReady,
        endpoint: this.engineUrl,
        managed: this.engineChild !== null,
        ...(engineHomeIdentity ?? {}),
        last_error: this.engineLastError,
      },
      broker: {
        ready: this.brokerReady,
        owner_socket: this.ownerSocketPath,
        bridge_socket: this.bridgeSocketPath,
        restart_count: this.brokerRestartCount,
        active_binding_ids: [...activeBindingIds],
      },
      relay: {
        ready: false,
        authenticated: false,
        state: "stopped",
        relay_url: this.options.relayUrl ?? "",
        ticket_expires_at_sec: null,
        last_connected_at: null,
        last_error: "Relay Bridge runs in a separate process (--role bridge).",
      },
    };
  }

  refreshStatus(): PersistedHostRuntimeStatus {
    this.persistStatus();
    return this.getStatus();
  }

  private persistStatus(): void {
    try {
      writePersistedRuntimeStatus(this.paths, this.getStatus());
    } catch {
      // Best-effort status file update; runtime continues safely.
    }
  }

  async stop(): Promise<void> {
    if (this.statusTimer) {
      clearInterval(this.statusTimer);
      this.statusTimer = null;
    }
    this.brokerReady = false;
    if (this.attachFilePath) {
      const myToken = this.localOwnerAuthToken;
      removePrivateOwnerFileIfMatches(this.attachFilePath, (current) => {
        const rec = current as { pid?: unknown; ownerAuthToken?: unknown } | null;
        return !rec || (rec.pid === process.pid && (!myToken || rec.ownerAuthToken === myToken));
      });
      this.attachFilePath = null;
    }
    if (this.managedStockEngineLease) {
      invalidateStockEngineLease(this.managedStockEngineLease);
      this.managedStockEngineLease = null;
    }
    this.managedOwnerEngineBoot = null;
    this.managedLeaseRefreshPromise = null;
    this.localOwnerAuthToken = null;
    if (this.ipcServer) {
      await this.ipcServer.close().catch(() => undefined);
      this.ipcServer = null;
    }
    if (this.broker) {
      this.broker.close();
      this.broker = null;
    }
    if (this.engineTransport && this.ownsEngineTransport) {
      await Promise.resolve(this.engineTransport.close?.()).catch(() => undefined);
    }
    this.engineTransport = null;
    this.standaloneSession = null;
    this.ownsEngineTransport = false;
    this.engineAdapter = null;
    this.managedEngineWorkspace = null;
    if (this.engineChild) {
      const child = this.engineChild;
      this.engineChild = null;
      await terminateChildProcess(child);
    }
    await this.closeManagedLogs();
    this.releaseExternalDaemonLock();
    this.engineReady = false;
    this.state = "stopped";
    if (this.deviceId) {
      this.persistStatus();
    }
  }
}

/* ---------------- Role 2: HostBridgeRunner (--role bridge) ---------------- */

export interface HostBridgeRunnerOptions {
  readonly bridgeSocketPath: string;
  readonly bridgeAuthToken?: string;
  readonly apiUrl: string;
  readonly anonKey?: string;
  readonly relayUrl: string;
  readonly hardened?: boolean;
  readonly expectedBridgeUid?: number;
  readonly forbiddenBrokerUid?: number;
  readonly forbiddenOwnerUid?: number;
  readonly bridgeStatusPath?: string;
  readonly wakeSeatsFile?: string;
  readonly wakeSeats?: readonly BridgeWakeSeatConfig[];
  readonly wakeStateDir?: string;
  readonly wakeHostLabel?: string;
  readonly manageEmbeddedWakeSeats?: boolean;
  readonly fetcher?: typeof fetch;
  readonly webSocketFactory?: RelayWebSocketFactory;
  readonly allowInsecureLocalhostWsForTests?: boolean;
  readonly reauthIntervalMs?: number;
  readonly reconnectBaseMs?: number;
  readonly reconnectMaxMs?: number;
  readonly statusRefreshMs?: number;
  readonly nowMs?: () => number;
}

/**
 * Isolated untrusted network-facing Host Bridge runner (`--role bridge`).
 *
 * Reaches `HostBroker` exclusively over `bridge.sock` and NEVER accesses Broker's
 * `0700` state directory, identity keys, `owner.sock`, or loopback Engine credentials.
 */
export class HostBridgeRunner {
  readonly bridgeSocketPath: string;
  readonly hardened: boolean;
  readonly processUid: number | null;

  private readonly options: HostBridgeRunnerOptions;
  private readonly relayUrl: string;
  private readonly bridgeStatusPath: string | null;
  private readonly nowMs: () => number;
  private readonly fetcher: typeof fetch;

  private bridgeTransport: ReconnectingBrokerBridgeTransport | null = null;
  private bridge: RelayBridge | null = null;
  private wakeRouter: HostWakeRouter | null = null;
  private lastWakeReloadAt: string | null = null;
  private lastWakeReloadError: string | null = null;
  private wakeReloadChain: Promise<void> = Promise.resolve();
  private startedAt = "";
  private state: "starting" | "running" | "stopped" = "stopped";
  private statusTimer: ReturnType<typeof setInterval> | null = null;

  constructor(options: HostBridgeRunnerOptions) {
    this.options = options;
    this.hardened = options.hardened === true;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.fetcher = options.fetcher ?? fetch;
    this.relayUrl = assertSafeRelayUrl(
      options.relayUrl,
      options.allowInsecureLocalhostWsForTests === true,
    ).toString();

    const actualUid = defaultGetProcessUid();
    this.processUid = typeof actualUid === "number" ? actualUid : null;

    if (this.hardened) {
      if (actualUid === undefined) {
        throw new HostBrokerError(
          "hardened_uid_unavailable",
          "Hardened Host Bridge requires POSIX UID support.",
          400,
        );
      }
      const bridgeUid = assertValidPositiveUid(actualUid, "bridgeUid");
      const expectedBridge = assertValidPositiveUid(options.expectedBridgeUid, "expectedBridgeUid");
      if (bridgeUid !== expectedBridge) {
        throw new HostBrokerError(
          "hardened_uid_mismatch",
          `Hardened Host Bridge expected UID ${expectedBridge} but process is running as UID ${bridgeUid}.`,
          403,
        );
      }
      if (options.forbiddenBrokerUid !== undefined) {
        const brokerUid = assertValidPositiveUid(options.forbiddenBrokerUid, "brokerUid");
        if (bridgeUid === brokerUid) {
          throw new HostBrokerError(
            "hardened_broker_bridge_uid_collision",
            `Hardened Host Bridge UID (${bridgeUid}) must be distinct from Broker UID (${brokerUid}).`,
            400,
          );
        }
      }
      if (options.forbiddenOwnerUid !== undefined) {
        const ownerUid = assertValidPositiveUid(options.forbiddenOwnerUid, "ownerUid");
        if (bridgeUid === ownerUid) {
          throw new HostBrokerError(
            "hardened_bridge_owner_uid_collision",
            `Hardened Host Bridge UID (${bridgeUid}) must be distinct from Owner UID (${ownerUid}).`,
            400,
          );
        }
      }
      this.bridgeSocketPath = assertHardenedIpcPath(options.bridgeSocketPath, {
        label: "bridge.sock",
      });
      this.bridgeStatusPath = options.bridgeStatusPath
        ? assertHardenedIpcPath(options.bridgeStatusPath, { label: "bridge status file" })
        : null;
    } else {
      if (
        typeof options.bridgeSocketPath !== "string" ||
        !isAbsolute(options.bridgeSocketPath) ||
        /[\x00-\x1f\x7f]/.test(options.bridgeSocketPath)
      ) {
        throw new HostBrokerError(
          "invalid_ipc_path",
          "Bridge socket path must be a clean absolute path.",
          400,
        );
      }
      this.bridgeSocketPath = resolve(options.bridgeSocketPath);
      this.bridgeStatusPath = options.bridgeStatusPath ? resolve(options.bridgeStatusPath) : null;
    }
  }

  getRelayBridge(): RelayBridge | null {
    return this.bridge;
  }

  getBridgeTransport(): ReconnectingBrokerBridgeTransport | null {
    return this.bridgeTransport;
  }

  getWakeRouter(): HostWakeRouter | null {
    return this.wakeRouter;
  }

  async start(): Promise<PersistedBridgeRuntimeStatus> {
    if (this.state === "running") {
      return this.getStatus();
    }
    this.state = "starting";
    this.startedAt = new Date(this.nowMs()).toISOString();

    try {
      this.bridgeTransport = new ReconnectingBrokerBridgeTransport(this.bridgeSocketPath, {
        ...(this.options.bridgeAuthToken ? { bridgeAuthToken: this.options.bridgeAuthToken } : {}),
      });
      this.bridge = new RelayBridge({
        relayUrl: this.relayUrl,
        broker: this.bridgeTransport,
        fetchProducerTicket: (signedRequest) =>
          fetchHostProducerTicket({
            apiUrl: this.options.apiUrl,
            anonKey: this.options.anonKey,
            signedRequest,
            fetcher: this.fetcher,
          }),
        fetchHostControlKeys: (signedRequest) =>
          fetchHostControlKeys({
            apiUrl: this.options.apiUrl,
            anonKey: this.options.anonKey,
            signedRequest,
            fetcher: this.fetcher,
          }),
        publishHostAccountIdentity: (signedRequest) =>
          publishHostAccountIdentity({
            apiUrl: this.options.apiUrl,
            anonKey: this.options.anonKey,
            signedRequest,
            fetcher: this.fetcher,
          }),
        webSocketFactory: this.options.webSocketFactory,
        allowInsecureLocalhostWsForTests: this.options.allowInsecureLocalhostWsForTests,
        reauthIntervalMs: this.options.reauthIntervalMs,
        reconnectBaseMs: this.options.reconnectBaseMs,
        reconnectMaxMs: this.options.reconnectMaxMs,
        nowMs: this.nowMs,
      });
      await this.bridge.start();

      if (this.options.manageEmbeddedWakeSeats) {
        // Reconcile asynchronously so an offline seat cannot hold relay readiness open.
        void this.reloadWakeSeats().catch(() => undefined);
      } else {
        const seats = this.readWakeSeats();
        if (seats.length > 0) await this.ensureWakeRouterWithSeats(seats);
      }

      this.state = "running";
      this.persistStatus();

      const refreshMs = this.options.statusRefreshMs ?? 5_000;
      if (refreshMs > 0) {
        this.statusTimer = setInterval(() => {
          this.persistStatus();
        }, refreshMs);
        this.statusTimer.unref?.();
      }

      return this.getStatus();
    } catch (error) {
      await this.stop().catch(() => undefined);
      throw error;
    }
  }

  private readWakeSeats(): readonly BridgeWakeSeatConfig[] {
    if (this.options.wakeSeats) return this.options.wakeSeats;
    if (!this.options.wakeSeatsFile) return [];
    const embedded = this.options.manageEmbeddedWakeSeats === true;
    const seats = readBridgeWakeSeatsConfig(this.options.wakeSeatsFile, embedded ? "embedded" : "strict");
    return embedded
      ? seats.map(seat =>
          seat.same_owner_wake
            ? { ...seat, take_over: false }
            : { ...seat, channel_mentions_only: true, take_over: false },
        )
      : seats;
  }

  private async ensureWakeRouterWithSeats(seats: readonly BridgeWakeSeatConfig[]): Promise<void> {
    if (!this.bridgeTransport) {
      throw new HostBrokerError("bridge_not_started", "Bridge transport is not initialized.", 500);
    }
    const wakeStateDir =
      this.options.wakeStateDir ??
      (this.options.wakeSeatsFile ? dirname(this.options.wakeSeatsFile) : null);
    if (!wakeStateDir) {
      throw new HostBrokerError(
        "wake_state_dir_required",
        "Bridge wake router requires --wake-state-dir (or --wake-seats-file inside a 0700 bridge dir).",
        400,
      );
    }
    if (this.wakeRouter) {
      await this.wakeRouter.reloadSeats(seats);
      return;
    }
    this.wakeRouter = new HostWakeRouter({
      target: {
        profileId: "host-bridge-wake",
        url: this.options.apiUrl,
        anonKey: this.options.anonKey ?? "",
      },
      broker: this.bridgeTransport,
      seats,
      allowPartialStart: this.options.manageEmbeddedWakeSeats,
      wakeStateDir,
      ...(this.options.wakeHostLabel ? { hostLabel: this.options.wakeHostLabel } : {}),
      fetcher: this.fetcher,
      nowMs: this.nowMs,
      onStatusChanged: () => this.persistStatus(),
    });
    await this.wakeRouter.start();
  }

  /**
   * Re-read `--wake-seats-file` and live-reconcile active seat workers without restarting Broker
   * or dropping untouched sibling seats (invoked on `SIGHUP` or directly in tests).
   * Overlapping calls are strictly serialized so rapid `SIGHUP`s never race or publish an
   * out-of-order `bridge_status.json` receipt.
   */
  reloadWakeSeats(explicitSeats?: readonly BridgeWakeSeatConfig[]): Promise<PersistedBridgeRuntimeStatus> {
    const run = this.wakeReloadChain.then(async () => {
      try {
        if (this.state === "stopped") return this.getStatus();
        const nextSeats = explicitSeats ?? this.readWakeSeats();
        if (this.wakeRouter) {
          await this.wakeRouter.reloadSeats(nextSeats);
        } else if (nextSeats.length > 0 || this.options.manageEmbeddedWakeSeats) {
          await this.ensureWakeRouterWithSeats(nextSeats);
        }
        this.lastWakeReloadAt = new Date(this.nowMs()).toISOString();
        this.lastWakeReloadError = null;
        this.persistStatus();
        return this.getStatus();
      } catch (error) {
        this.lastWakeReloadAt = new Date(this.nowMs()).toISOString();
        this.lastWakeReloadError = error instanceof Error ? error.message : String(error);
        this.persistStatus();
        throw error;
      }
    });
    this.wakeReloadChain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  getStatus(): PersistedBridgeRuntimeStatus {
    const nowSec = Math.floor(this.nowMs() / 1000);
    const bridgeStatus = this.bridge?.getStatus();
    const ticketExpiresAtSec = bridgeStatus?.ticketExpiresAtSec ?? null;
    const relayAuthenticated =
      bridgeStatus?.state === "connected" &&
      ticketExpiresAtSec !== null &&
      ticketExpiresAtSec > nowSec;

    return {
      version: 1,
      pid: process.pid,
      uid: this.processUid,
      hardened: this.hardened,
      bridge_socket: this.bridgeSocketPath,
      state: this.state,
      started_at: this.startedAt || new Date(this.nowMs()).toISOString(),
      updated_at: new Date(this.nowMs()).toISOString(),
      relay: {
        ready: relayAuthenticated,
        authenticated: relayAuthenticated,
        state: bridgeStatus?.state ?? "stopped",
        relay_url: this.relayUrl,
        ticket_expires_at_sec: ticketExpiresAtSec,
        last_connected_at: bridgeStatus?.lastConnectedAt ?? null,
        last_error: bridgeStatus?.lastError ?? null,
      },
      ...(this.wakeRouter ? { wake_router: this.wakeRouter.getStatus() } : {}),
      ...(this.lastWakeReloadAt !== null ? { last_wake_reload_at: this.lastWakeReloadAt } : {}),
      ...(this.lastWakeReloadError !== null ? { last_wake_reload_error: this.lastWakeReloadError } : {}),
    };
  }

  refreshStatus(): PersistedBridgeRuntimeStatus {
    this.persistStatus();
    return this.getStatus();
  }

  private persistStatus(): void {
    if (!this.bridgeStatusPath) return;
    try {
      if (this.options.manageEmbeddedWakeSeats) writePrivateBridgeJsonSync(this.bridgeStatusPath, this.getStatus());
      else writeBridgeStatusFile(this.bridgeStatusPath, this.getStatus());
    } catch {
      // Best-effort status file update; runtime continues safely.
    }
  }

  async refreshProducerTicketNow(): Promise<void> {
    await this.bridge?.refreshProducerTicketNow();
  }

  async stop(): Promise<void> {
    if (this.statusTimer) {
      clearInterval(this.statusTimer);
      this.statusTimer = null;
    }
    this.state = "stopped";
    await this.wakeReloadChain;
    if (this.wakeRouter) {
      await this.wakeRouter.stop().catch(() => undefined);
      this.wakeRouter = null;
    }
    if (this.bridge) {
      await this.bridge.stop().catch(() => undefined);
      this.bridge = null;
    }
    if (this.bridgeTransport) {
      this.bridgeTransport.close();
      this.bridgeTransport = null;
    }
    this.state = "stopped";
    this.persistStatus();
  }
}

/* ---------------- Role 3: Single-User Dev Supervisor (--role all, non-hardened ONLY) ---------------- */

export interface HostRuntimeSupervisorOptions {
  readonly stateDir?: string;
  readonly apiUrl: string;
  readonly anonKey?: string;
  readonly relayUrl: string;
  readonly engineUrl?: string;
  readonly engineDir?: string;
  readonly engineToken?: string;
  readonly engineTokenFile?: string;
  readonly engineBin?: string;
  readonly engineArgs?: readonly string[];
  readonly engineHome?: string;
  readonly engineTransport?: EngineTransport;
  readonly ownerUserId?: string;
  readonly relayTicketVerifyJwks?: RelayVerifyJwks;
  readonly jwksFile?: string;
  readonly hostUpdate?: HostBrokerUpdateRuntime;
  readonly onHostUpdateRestart?: (detail: HostUpdateRestartDetail) => void | Promise<void>;
  readonly requestProducerTicketRefresh?: () => Promise<void>;
  readonly fetcher?: typeof fetch;
  readonly webSocketFactory?: RelayWebSocketFactory;
  readonly allowInsecureLocalhostWsForTests?: boolean;
  readonly hardened?: boolean;
  readonly enableLocalOwnerAttach?: boolean;
  readonly verifyEngineDirFn?: typeof verifyBundledEngineDirectory;
  readonly allocatePortFn?: () => Promise<number>;
  readonly spawnBundledEngineFn?: typeof spawnBundledEngine;
  readonly expectedOwnerUid?: number;
  readonly expectedBridgeUid?: number;
  readonly peerUidVerifier?: PeerUidVerifier;
  readonly reauthIntervalMs?: number;
  readonly reconnectBaseMs?: number;
  readonly reconnectMaxMs?: number;
  readonly statusRefreshMs?: number;
  readonly engineStartupTimeoutMs?: number;
  readonly wakeSeatsFile?: string;
  readonly wakeSeats?: readonly BridgeWakeSeatConfig[];
  readonly wakeStateDir?: string;
  readonly nowMs?: () => number;
}

/**
 * Single-user convenience supervisor (`--role all`).
 *
 * Explicitly FORBIDS `--hardened` (fail-closed `hardened_requires_split_processes`) because
 * hardened mode requires `HostBroker` and `RelayBridge` to run in separate OS processes under
 * distinct service UIDs (`HostBrokerSupervisor` + `HostBridgeRunner` / `HardenedHostLauncher`).
 */
export class HostRuntimeSupervisor {
  readonly paths: HostStatePaths;
  private readonly brokerSupervisor: HostBrokerSupervisor;
  private readonly bridgeRunner: HostBridgeRunner;
  private readonly nowMs: () => number;
  private readonly statusRefreshMs: number;
  private statusTimer: ReturnType<typeof setInterval> | null = null;
  private state: "starting" | "running" | "stopped" = "stopped";

  constructor(options: HostRuntimeSupervisorOptions) {
    if (options.hardened === true) {
      throw new HostBrokerError(
        "hardened_requires_split_processes",
        "Hardened mode forbids running HostBroker and RelayBridge in the same process. " +
          "Run Broker (--role broker --hardened) and Bridge (--role bridge --hardened) under distinct OS service UIDs, or launch both via HardenedHostLauncher (--role launcher --hardened).",
        400,
      );
    }
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.statusRefreshMs = options.statusRefreshMs ?? 5_000;
    const resolvedPaths = ensureHostStateDir(options.stateDir);
    let managedWakeStateDir = options.wakeStateDir;
    let managedWakeSeatsFile = options.wakeSeatsFile;
    let manageEmbeddedWakeSeats = false;
    if (options.enableLocalOwnerAttach && !managedWakeStateDir && !managedWakeSeatsFile) {
      const identity = readHostIdentityFile(resolvedPaths);
      const enrollment = readHostEnrollmentFile(resolvedPaths);
      if (identity && enrollment) {
        const scope = createHash("sha256")
          .update(JSON.stringify([enrollment.owner_user_id, identity.deviceId, identity.deviceGeneration]))
          .digest("hex");
        const bridgeRoot = ensurePrivateBridgeDir(resolvedPaths.stateDir + ".bridge");
        managedWakeStateDir = ensurePrivateBridgeDir(join(bridgeRoot, scope));
        managedWakeSeatsFile = join(managedWakeStateDir, "wake-seats.json");
        try {
          lstatSync(managedWakeSeatsFile);
        } catch (err) {
          if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
            writePrivateBridgeJsonSync(managedWakeSeatsFile, { version: 1, seats: [] });
          }
        }
        manageEmbeddedWakeSeats = true;
      }
    }
    this.brokerSupervisor = new HostBrokerSupervisor({
      ...options,
      stateDir: resolvedPaths.stateDir,
      ...(managedWakeStateDir ? { wakeStateDir: managedWakeStateDir } : {}),
      hardened: false,
      // The one entry point that runs broker and bridge in a single unhardened process.
      hostProfile: "standard",
      statusRefreshMs: 0,
      requestProducerTicketRefresh: () => this.bridgeRunner.refreshProducerTicketNow(),
    });
    this.paths = this.brokerSupervisor.paths;
    this.bridgeRunner = new HostBridgeRunner({
      bridgeSocketPath: this.brokerSupervisor.bridgeSocketPath,
      apiUrl: options.apiUrl,
      anonKey: options.anonKey,
      relayUrl: options.relayUrl,
      hardened: false,
      fetcher: options.fetcher,
      webSocketFactory: options.webSocketFactory,
      allowInsecureLocalhostWsForTests: options.allowInsecureLocalhostWsForTests,
      reauthIntervalMs: options.reauthIntervalMs,
      reconnectBaseMs: options.reconnectBaseMs,
      reconnectMaxMs: options.reconnectMaxMs,
      ...(managedWakeSeatsFile ? { wakeSeatsFile: managedWakeSeatsFile } : {}),
      ...(options.wakeSeats ? { wakeSeats: options.wakeSeats } : {}),
      ...(managedWakeStateDir ? { wakeStateDir: managedWakeStateDir } : {}),
      ...(manageEmbeddedWakeSeats
        ? {
            bridgeStatusPath: join(managedWakeStateDir!, "bridge_status.json"),
            manageEmbeddedWakeSeats: true,
          }
        : {}),
      statusRefreshMs: 0,
      nowMs: this.nowMs,
    });
  }

  getHostBroker(): HostBroker | null {
    return this.brokerSupervisor.getHostBroker();
  }

  getRelayBridge(): RelayBridge | null {
    return this.bridgeRunner.getRelayBridge();
  }

  getOwnerAuthToken(): string | null {
    return this.brokerSupervisor.getOwnerAuthToken();
  }

  async reloadWakeSeats(): Promise<void> {
    await this.bridgeRunner.reloadWakeSeats();
  }

  async probeEngineReadiness(waitBudgetMs = 0): Promise<boolean> {
    return this.brokerSupervisor.probeEngineReadiness(waitBudgetMs);
  }

  async start(): Promise<PersistedHostRuntimeStatus> {
    if (this.state === "running") {
      return this.getStatus();
    }
    this.state = "starting";
    try {
      await this.brokerSupervisor.start();
      await this.bridgeRunner.start();
      this.state = "running";
      this.persistStatus();

      if (this.statusRefreshMs > 0) {
        this.statusTimer = setInterval(() => {
          this.persistStatus();
        }, this.statusRefreshMs);
        this.statusTimer.unref?.();
      }
      return this.getStatus();
    } catch (error) {
      await this.stop().catch(() => undefined);
      throw error;
    }
  }

  /**
   * Restart `HostBroker` and its UDS IPC sockets independently while keeping Engine and
   * `RelayBridge` alive. Reloads persisted `0600` policy/keys/bindings and SQLite
   * `replay.sqlite`, reconnects `bridge.sock`, and immediately re-authenticates with a
   * fresh Producer Ticket from `/relay-auth/host`.
   */
  async restartBroker(): Promise<{
    readonly restartCount: number;
    readonly ticketRenewed: boolean;
    readonly status: PersistedHostRuntimeStatus;
  }> {
    const restarted = await this.brokerSupervisor.restartBroker();
    const transport = this.bridgeRunner.getBridgeTransport();
    if (transport) {
      await transport.reconnect();
    }
    const bridge = this.bridgeRunner.getRelayBridge();
    const ticketRenewed = bridge ? await bridge.renewTicket() : false;
    this.persistStatus();
    return {
      restartCount: restarted.restartCount,
      ticketRenewed,
      status: this.getStatus(),
    };
  }

  getStatus(): PersistedHostRuntimeStatus {
    const brokerStatus = this.brokerSupervisor.getStatus();
    const bridgeStatus = this.bridgeRunner.getStatus();
    return {
      ...brokerStatus,
      role: "all",
      state: this.state,
      updated_at: new Date(this.nowMs()).toISOString(),
      relay: bridgeStatus.relay,
    };
  }

  refreshStatus(): PersistedHostRuntimeStatus {
    this.persistStatus();
    return this.getStatus();
  }

  private persistStatus(): void {
    try {
      writePersistedRuntimeStatus(this.paths, this.getStatus());
    } catch {
      // Best-effort status file update; runtime continues safely.
    }
  }

  async stop(): Promise<void> {
    if (this.statusTimer) {
      clearInterval(this.statusTimer);
      this.statusTimer = null;
    }
    await this.bridgeRunner.stop().catch(() => undefined);
    await this.brokerSupervisor.stop().catch(() => undefined);
    this.state = "stopped";
    if (this.brokerSupervisor.getStatus().device_id) {
      this.persistStatus();
    }
  }
}

/* ---------------- Role 4: HardenedHostLauncher (--role launcher --hardened) ---------------- */

export interface HardenedChildSpawnSpec {
  readonly role: "broker" | "bridge";
  readonly command: string;
  readonly args: readonly string[];
  readonly uid: number;
  readonly gid?: number;
  readonly env: Readonly<Record<string, string>>;
}

function defaultHardenedProcessSpawner(spec: HardenedChildSpawnSpec): ChildProcess {
  return spawn(spec.command, [...spec.args], {
    uid: spec.uid,
    ...(spec.gid !== undefined ? { gid: spec.gid } : {}),
    env: { ...spec.env },
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function defaultCliEntryPath(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  return resolve(here, "..", "..", "cli.js");
}

export interface HardenedHostLauncherOptions {
  readonly stateDir: string;
  readonly bridgeSocketPath: string;
  readonly ownerSocketPath: string;
  readonly bridgeStatusPath?: string;
  readonly wakeSeatsFile?: string;
  readonly wakeStateDir?: string;
  readonly apiUrl: string;
  readonly anonKey?: string;
  readonly relayUrl: string;
  readonly engineUrl: string;
  readonly engineTokenFile: string;
  readonly engineBin?: string;
  readonly engineHome?: string;
  readonly jwksFile?: string;
  readonly brokerUid: number;
  readonly brokerGid?: number;
  readonly bridgeUid: number;
  readonly bridgeGid?: number;
  readonly ownerUid: number;
  readonly pfAnchorName?: string;
  readonly pfPreflightStampPath?: string;
  readonly cliEntryPath?: string;
  readonly nodeExecPath?: string;
  readonly parentEnv?: NodeJS.ProcessEnv | Record<string, string | undefined>;
  readonly verifyLoopbackIsolation?: HardenedLoopbackIsolationVerifier;
  readonly startupTimeoutMs?: number;
}

export interface HardenedChildReadyPayload {
  readonly status: "running";
  readonly role: "broker" | "bridge";
  readonly pid: number;
  readonly uid: number;
  readonly runtime: Record<string, unknown>;
}

export interface HardenedHostLaunchResult {
  readonly broker: HardenedChildReadyPayload;
  readonly bridge: HardenedChildReadyPayload;
  readonly brokerSpec: HardenedChildSpawnSpec;
  readonly bridgeSpec: HardenedChildSpawnSpec;
  readonly loopbackIsolation: LoopbackIsolationCheckResult;
}

async function waitForChildReadyJson(
  child: ChildProcess,
  role: "broker" | "bridge",
  timeoutMs: number,
): Promise<HardenedChildReadyPayload> {
  return await new Promise<HardenedChildReadyPayload>((resolveReady, rejectReady) => {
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

    const succeed = (payload: HardenedChildReadyPayload) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolveReady(payload);
    };

    const onStderr = (chunk: Buffer | string) => {
      stderrBuf += typeof chunk === "string" ? chunk : chunk.toString("utf8");
      if (stderrBuf.length > 8_192) {
        stderrBuf = stderrBuf.slice(-8_192);
      }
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
          const parsed = JSON.parse(line) as Partial<HardenedChildReadyPayload>;
          if (
            parsed.status === "running" &&
            parsed.role === role &&
            typeof parsed.pid === "number" &&
            typeof parsed.uid === "number" &&
            parsed.runtime &&
            typeof parsed.runtime === "object"
          ) {
            succeed(parsed as HardenedChildReadyPayload);
            return;
          }
        } catch {
          // Ignore non-JSON log lines until ready JSON is emitted.
        }
      }
    };

    const onError = (err: Error) => {
      fail(new HostBrokerError(`hardened_${role}_spawn_failed`, `Failed to spawn ${role}: ${err.message}`, 500));
    };

    const onExit = (code: number | null, signal: NodeJS.Signals | null) => {
      fail(
        new HostBrokerError(
          `hardened_${role}_exited_early`,
          `Hardened ${role} exited before becoming ready (code=${code}, signal=${signal})${
            stderrBuf.trim() ? `: ${stderrBuf.trim()}` : ""
          }`,
          500,
        ),
      );
    };

    const timer = setTimeout(() => {
      fail(
        new HostBrokerError(
          `hardened_${role}_startup_timeout`,
          `Timed out waiting for hardened ${role} readiness after ${timeoutMs}ms${
            stderrBuf.trim() ? `: ${stderrBuf.trim()}` : ""
          }`,
          504,
        ),
      );
    }, timeoutMs);
    timer.unref?.();

    child.stdout?.on("data", onStdout);
    child.stderr?.on("data", onStderr);
    child.on("error", onError);
    child.on("exit", onExit);
  });
}

async function terminateChildProcess(child: ChildProcess | null): Promise<void> {
  if (!child) return;
  if (child.exitCode !== null || child.signalCode !== null) return;
  try {
    child.kill("SIGTERM");
  } catch {
    return;
  }
  await Promise.race([
    new Promise<void>((resolveExit) => child.once("close", () => resolveExit())),
    delay(2_000).then(() => {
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

/**
 * Hardened split-process launcher (`--role launcher --hardened`).
 *
 * Enforces pairwise-distinct non-root UIDs (`brokerUid`, `bridgeUid`, `ownerUid`),
 * verifies loopback Engine port isolation, and spawns `HostBrokerSupervisor`
 * (`--role broker --hardened`) and `HostBridgeRunner` (`--role bridge --hardened`)
 * as two separate OS child processes with explicit `uid`/`gid` and scrubbed environments.
 */
export class HardenedHostLauncher {
  readonly stateDir: string;
  readonly bridgeSocketPath: string;
  readonly ownerSocketPath: string;
  readonly bridgeStatusPath: string | null;
  readonly wakeSeatsFile: string | null;
  readonly wakeStateDir: string | null;
  readonly brokerUid: number;
  readonly brokerGid: number | undefined;
  readonly bridgeUid: number;
  readonly bridgeGid: number | undefined;
  readonly ownerUid: number;
  readonly engineUrl: string;
  readonly enginePort: number;
  readonly relayUrl: string;

  private readonly options: HardenedHostLauncherOptions;
  private readonly cliEntryPath: string;
  private readonly nodeExecPath: string;
  private readonly verifyLoopbackIsolation: HardenedLoopbackIsolationVerifier;
  private readonly startupTimeoutMs: number;

  private brokerChild: ChildProcess | null = null;
  private bridgeChild: ChildProcess | null = null;
  private stopping = false;
  private unexpectedChildExit: {
    readonly role: "broker" | "bridge";
    readonly code: number | null;
    readonly signal: NodeJS.Signals | null;
  } | null = null;
  private readonly unexpectedExitWaiters = new Set<
    (event: {
      readonly role: "broker" | "bridge";
      readonly code: number | null;
      readonly signal: NodeJS.Signals | null;
    }) => void
  >();
  private cleanupChildSupervision: (() => void) | null = null;

  constructor(options: HardenedHostLauncherOptions) {
    this.options = options;
    this.brokerUid = assertValidPositiveUid(options.brokerUid, "brokerUid");
    this.bridgeUid = assertValidPositiveUid(options.bridgeUid, "bridgeUid");
    this.ownerUid = assertValidPositiveUid(options.ownerUid, "ownerUid");

    if (this.brokerUid === this.bridgeUid) {
      throw new HostBrokerError(
        "hardened_broker_bridge_uid_collision",
        `Hardened launcher requires distinct brokerUid (${this.brokerUid}) and bridgeUid (${this.bridgeUid}).`,
        400,
      );
    }
    if (this.brokerUid === this.ownerUid) {
      throw new HostBrokerError(
        "hardened_broker_owner_uid_collision",
        `Hardened launcher requires distinct brokerUid (${this.brokerUid}) and ownerUid (${this.ownerUid}).`,
        400,
      );
    }
    if (this.bridgeUid === this.ownerUid) {
      throw new HostBrokerError(
        "ipc_uid_collision",
        `Hardened launcher requires distinct bridgeUid (${this.bridgeUid}) and ownerUid (${this.ownerUid}).`,
        400,
      );
    }

    this.brokerGid = options.brokerGid !== undefined
      ? assertValidNonNegativeGid(options.brokerGid, "brokerGid")
      : undefined;
    this.bridgeGid = options.bridgeGid !== undefined
      ? assertValidNonNegativeGid(options.bridgeGid, "bridgeGid")
      : undefined;

    if (!isAbsolute(options.stateDir) || /[\x00-\x1f\x7f]/.test(options.stateDir)) {
      throw new HostBrokerError("invalid_state_dir", "Broker stateDir must be a clean absolute path.", 400);
    }
    const stateStat = lstatSync(options.stateDir);
    if (!stateStat.isDirectory() || stateStat.isSymbolicLink()) {
      throw new HostBrokerError("invalid_state_dir", "Broker stateDir must be a real non-symlink directory.", 403);
    }
    if (process.platform !== "win32" && (stateStat.mode & 0o077) !== 0) {
      throw new HostBrokerError("insecure_state_dir_mode", "Broker stateDir must be 0700.", 403);
    }
    if (typeof process.getuid === "function" && process.getuid() === 0 && stateStat.uid !== this.brokerUid) {
      throw new HostBrokerError(
        "untrusted_state_dir_owner",
        `Broker stateDir must be owned by brokerUid ${this.brokerUid} (got ${stateStat.uid}).`,
        403,
      );
    }
    this.stateDir = realpathSync(options.stateDir);

    const parsedEngine = assertLoopbackEngineEndpoint(options.engineUrl);
    this.engineUrl = parsedEngine.toString();
    this.enginePort = Number(parsedEngine.port);
    this.relayUrl = assertSafeRelayUrl(options.relayUrl, false).toString();

    if (!isAbsolute(options.engineTokenFile) || /[\x00-\x1f\x7f]/.test(options.engineTokenFile)) {
      throw new HostBrokerError("invalid_engine_token_file", "engineTokenFile must be a clean absolute path.", 400);
    }
    if (options.engineBin) {
      throw new HostBrokerError(
        "hardened_engine_spawn_forbidden",
        "Hardened launcher must attach Broker to an externally launched GUI-owner Engine (--engine-url + --engine-token-file) rather than spawning --engine-bin under brokerUid.",
        400,
      );
    }

    this.bridgeSocketPath = assertHardenedIpcPath(options.bridgeSocketPath, {
      label: "bridge.sock",
      forbiddenDir: this.stateDir,
    });
    this.ownerSocketPath = assertHardenedIpcPath(options.ownerSocketPath, {
      label: "owner.sock",
      forbiddenDir: this.stateDir,
    });
    if (this.bridgeSocketPath === this.ownerSocketPath) {
      throw new HostBrokerError("ipc_socket_collision", "bridge.sock and owner.sock must be distinct sockets.", 400);
    }
    this.bridgeStatusPath = options.bridgeStatusPath
      ? assertHardenedIpcPath(options.bridgeStatusPath, {
        label: "bridge status file",
        forbiddenDir: this.stateDir,
      })
      : null;
    this.wakeSeatsFile = options.wakeSeatsFile
      ? assertHardenedIpcPath(options.wakeSeatsFile, {
        label: "bridge wake seats file",
        forbiddenDir: this.stateDir,
      })
      : null;
    this.wakeStateDir = options.wakeStateDir
      ? assertHardenedPrivateDirPath(options.wakeStateDir, {
        label: "bridge wake state dir",
        forbiddenDir: this.stateDir,
      })
      : null;

    // Broker socket parent directories MUST be owned by brokerUid (0750, non-group-writable),
    // while Bridge-written status/wake files MUST reside in separate Bridge-owned directories.
    const brokerSocketParents = [dirname(this.bridgeSocketPath), dirname(this.ownerSocketPath)];
    const checkSeparateFromBrokerSockets = (bridgePath: string | null, label: string, isDir = false): void => {
      if (!bridgePath) return;
      const bridgeParent = isDir ? bridgePath : dirname(bridgePath);
      for (const brokerParent of brokerSocketParents) {
        if (
          bridgeParent === brokerParent ||
          isPathWithinDirectory(bridgePath, brokerParent) ||
          isPathWithinDirectory(brokerParent, bridgeParent)
        ) {
          throw new HostBrokerError(
            "hardened_ipc_parent_collision",
            `Hardened ${label} (${bridgePath}) must reside in a separate Bridge-owned directory outside Broker socket parent ${brokerParent}.`,
            400,
          );
        }
      }
    };
    checkSeparateFromBrokerSockets(this.bridgeStatusPath, "bridge status file");
    checkSeparateFromBrokerSockets(this.wakeSeatsFile, "bridge wake seats file");
    checkSeparateFromBrokerSockets(this.wakeStateDir, "bridge wake state dir", true);

    if (
      options.pfPreflightStampPath !== undefined &&
      (typeof options.pfPreflightStampPath !== "string" ||
        !isAbsolute(options.pfPreflightStampPath) ||
        /[\x00-\x1f\x7f]/.test(options.pfPreflightStampPath))
    ) {
      throw new HostBrokerError(
        "invalid_pf_stamp_path",
        "pfPreflightStampPath must be a clean absolute path.",
        400,
      );
    }

    this.cliEntryPath = resolve(options.cliEntryPath ?? defaultCliEntryPath());
    this.nodeExecPath = options.nodeExecPath ?? process.execPath;
    this.verifyLoopbackIsolation = options.verifyLoopbackIsolation ?? defaultHardenedLoopbackIsolationVerifier;
    this.startupTimeoutMs = options.startupTimeoutMs ?? 15_000;
  }

  buildBrokerSpawnSpec(): HardenedChildSpawnSpec {
    const parentEnv = this.options.parentEnv ?? process.env;
    const args: string[] = [
      this.cliEntryPath,
      "host",
      "run",
      "--role",
      "broker",
      "--hardened",
      "--state-dir",
      this.stateDir,
      "--bridge-socket",
      this.bridgeSocketPath,
      "--owner-socket",
      this.ownerSocketPath,
      "--url",
      this.options.apiUrl,
      ...(this.options.anonKey ? ["--anon-key", this.options.anonKey] : []),
      "--relay-url",
      this.relayUrl,
      "--engine-url",
      this.engineUrl,
      "--engine-token-file",
      this.options.engineTokenFile,
      ...(this.options.engineHome ? ["--engine-home", this.options.engineHome] : []),
      ...(this.options.jwksFile ? ["--jwks-file", this.options.jwksFile] : []),
      "--broker-uid",
      String(this.brokerUid),
      "--bridge-uid",
      String(this.bridgeUid),
      "--owner-uid",
      String(this.ownerUid),
      "--json",
    ];
    return {
      role: "broker",
      command: this.nodeExecPath,
      args,
      uid: this.brokerUid,
      ...(this.brokerGid !== undefined ? { gid: this.brokerGid } : {}),
      env: buildScrubbedBrokerEnv(parentEnv),
    };
  }

  buildBridgeSpawnSpec(): HardenedChildSpawnSpec {
    const parentEnv = this.options.parentEnv ?? process.env;
    // Bridge NEVER receives stateDir, ownerSocketPath, engineUrl, engineTokenFile, engineBin/Home, or jwksFile.
    const args: string[] = [
      this.cliEntryPath,
      "host",
      "run",
      "--role",
      "bridge",
      "--hardened",
      "--bridge-socket",
      this.bridgeSocketPath,
      "--relay-url",
      this.relayUrl,
      "--url",
      this.options.apiUrl,
      ...(this.options.anonKey ? ["--anon-key", this.options.anonKey] : []),
      "--bridge-uid",
      String(this.bridgeUid),
      "--broker-uid",
      String(this.brokerUid),
      "--owner-uid",
      String(this.ownerUid),
      ...(this.bridgeStatusPath ? ["--bridge-status-file", this.bridgeStatusPath] : []),
      ...(this.wakeSeatsFile ? ["--wake-seats-file", this.wakeSeatsFile] : []),
      ...(this.wakeStateDir ? ["--wake-state-dir", this.wakeStateDir] : []),
      "--json",
    ];
    return {
      role: "bridge",
      command: this.nodeExecPath,
      args,
      uid: this.bridgeUid,
      ...(this.bridgeGid !== undefined ? { gid: this.bridgeGid } : {}),
      env: buildScrubbedBridgeEnv(parentEnv),
    };
  }

  getBrokerChild(): ChildProcess | null {
    return this.brokerChild;
  }

  getBridgeChild(): ChildProcess | null {
    return this.bridgeChild;
  }

  async start(): Promise<HardenedHostLaunchResult> {
    const loopbackIsolation = await this.verifyLoopbackIsolation({
      brokerUid: this.brokerUid,
      bridgeUid: this.bridgeUid,
      ownerUid: this.ownerUid,
      enginePort: this.enginePort,
      pfAnchorName: this.options.pfAnchorName,
    });
    if (!loopbackIsolation.ok) {
      throw new HostBrokerError(
        "loopback_isolation_failed",
        `Hardened loopback Engine isolation check failed: ${loopbackIsolation.failures.join("; ")}`,
        403,
      );
    }

    if (!this.options.jwksFile) {
      throw new HostBrokerError(
        "hardened_jwks_file_required",
        "Hardened host launcher requires --jwks-file <path> staged by `cswarm host jwks-sync` because Broker non-loopback egress is blocked.",
        400,
      );
    }
    const launcherUid = defaultGetProcessUid();
    const allowedJwksOwners =
      launcherUid === 0
        ? [0, this.brokerUid]
        : typeof launcherUid === "number"
          ? [0, launcherUid]
          : [0, this.brokerUid];
    readJwksFile(this.options.jwksFile, {
      allowedOwnerUids: allowedJwksOwners,
      allowEmpty: true,
    });

    if (this.options.pfPreflightStampPath) {
      writeHostPfPreflightStamp(this.options.pfPreflightStampPath, {
        anchorName: this.options.pfAnchorName ?? DEFAULT_PF_ANCHOR_NAME,
        brokerUid: this.brokerUid,
        port: this.enginePort,
        anchorRulesSha256: loopbackIsolation.anchorRulesSha256,
        rootRulesSha256: loopbackIsolation.rootRulesSha256,
      });
    }

    const brokerSpec = this.buildBrokerSpawnSpec();
    const bridgeSpec = this.buildBridgeSpawnSpec();

    try {
      try {
        this.brokerChild = defaultHardenedProcessSpawner(brokerSpec);
      } catch (err) {
        throw new HostBrokerError(
          "hardened_broker_spawn_failed",
          `Failed to spawn broker: ${err instanceof Error ? err.message : String(err)}`,
          500,
        );
      }
      const brokerReady = await waitForChildReadyJson(this.brokerChild, "broker", this.startupTimeoutMs);
      if (brokerReady.uid !== this.brokerUid) {
        throw new HostBrokerError(
          "hardened_uid_mismatch",
          `Hardened Broker reported UID ${brokerReady.uid}; expected ${this.brokerUid}.`,
          403,
        );
      }

      try {
        this.bridgeChild = defaultHardenedProcessSpawner(bridgeSpec);
      } catch (err) {
        throw new HostBrokerError(
          "hardened_bridge_spawn_failed",
          `Failed to spawn bridge: ${err instanceof Error ? err.message : String(err)}`,
          500,
        );
      }
      const bridgeReady = await waitForChildReadyJson(this.bridgeChild, "bridge", this.startupTimeoutMs);
      if (bridgeReady.uid !== this.bridgeUid) {
        throw new HostBrokerError(
          "hardened_uid_mismatch",
          `Hardened Bridge reported UID ${bridgeReady.uid}; expected ${this.bridgeUid}.`,
          403,
        );
      }
      if (bridgeReady.uid === brokerReady.uid) {
        throw new HostBrokerError(
          "hardened_broker_bridge_uid_collision",
          `Hardened Broker and Bridge reported identical UID ${bridgeReady.uid}.`,
          403,
        );
      }
      if (bridgeReady.pid === brokerReady.pid) {
        throw new HostBrokerError(
          "hardened_requires_split_processes",
          `Hardened Broker and Bridge reported identical PID ${bridgeReady.pid}.`,
          403,
        );
      }

      this.stopping = false;
      this.unexpectedChildExit = null;
      const supervisedBroker = this.brokerChild;
      const supervisedBridge = this.bridgeChild;
      const handleChildExit = (
        role: "broker" | "bridge",
        code: number | null,
        signal: NodeJS.Signals | null,
      ) => {
        if (this.stopping || this.unexpectedChildExit) return;
        const event = { role, code, signal } as const;
        this.unexpectedChildExit = event;
        this.cleanupChildSupervision?.();
        this.cleanupChildSupervision = null;
        void this.stop().finally(() => {
          for (const resolveWaiter of this.unexpectedExitWaiters) {
            resolveWaiter(event);
          }
          this.unexpectedExitWaiters.clear();
        });
      };
      const onBrokerExit = (code: number | null, signal: NodeJS.Signals | null) =>
        handleChildExit("broker", code, signal);
      const onBridgeExit = (code: number | null, signal: NodeJS.Signals | null) =>
        handleChildExit("bridge", code, signal);
      supervisedBroker.once("exit", onBrokerExit);
      supervisedBridge.once("exit", onBridgeExit);
      this.cleanupChildSupervision = () => {
        supervisedBroker.off("exit", onBrokerExit);
        supervisedBridge.off("exit", onBridgeExit);
      };
      // Catch a child that exited between readiness JSON flush and attaching the supervision hook.
      if (supervisedBroker.exitCode !== null || supervisedBroker.signalCode !== null) {
        onBrokerExit(supervisedBroker.exitCode, supervisedBroker.signalCode);
      } else if (supervisedBridge.exitCode !== null || supervisedBridge.signalCode !== null) {
        onBridgeExit(supervisedBridge.exitCode, supervisedBridge.signalCode);
      }

      return {
        broker: brokerReady,
        bridge: bridgeReady,
        brokerSpec,
        bridgeSpec,
        loopbackIsolation,
      };
    } catch (error) {
      await this.stop().catch(() => undefined);
      throw error;
    }
  }

  /**
   * Resolves if either supervised child (Broker or Bridge) exits unexpectedly after startup,
   * AFTER the sibling child has been stopped cleanly so `launchd` `KeepAlive` restarts the pair.
   */
  waitForUnexpectedChildExit(): Promise<{
    readonly role: "broker" | "bridge";
    readonly code: number | null;
    readonly signal: NodeJS.Signals | null;
  }> {
    if (this.unexpectedChildExit) {
      return Promise.resolve(this.unexpectedChildExit);
    }
    return new Promise((resolveWaiter) => {
      this.unexpectedExitWaiters.add(resolveWaiter);
    });
  }

  /** Forward a reload signal (`SIGHUP`) to the Bridge child so `wake_seats.json` reloads live. */
  forwardReloadSignal(): boolean {
    if (!this.bridgeChild || this.bridgeChild.exitCode !== null || this.bridgeChild.signalCode !== null) {
      return false;
    }
    try {
      return this.bridgeChild.kill("SIGHUP");
    } catch {
      return false;
    }
  }

  async stop(): Promise<void> {
    this.stopping = true;
    this.cleanupChildSupervision?.();
    this.cleanupChildSupervision = null;
    const bridge = this.bridgeChild;
    const broker = this.brokerChild;
    this.bridgeChild = null;
    this.brokerChild = null;
    await terminateChildProcess(bridge);
    await terminateChildProcess(broker);
  }
}

/* ---------------- Foreground Runners for CLI ---------------- */

async function waitForShutdownSignal(
  onShutdown: () => Promise<void>,
  registerExternalTrigger?: (trigger: () => void) => void,
): Promise<void> {
  await new Promise<void>((resolveDone) => {
    let shuttingDown = false;
    const shutdown = () => {
      if (shuttingDown) return;
      shuttingDown = true;
      process.off("SIGINT", shutdown);
      process.off("SIGTERM", shutdown);
      void onShutdown().finally(resolveDone);
    };
    registerExternalTrigger?.(shutdown);
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  });
}

export async function runHostForeground(
  options: HostRuntimeSupervisorOptions & { readonly json?: boolean },
): Promise<void> {
  let triggerHostUpdateShutdown: (() => void) | null = null;
  let hostUpdateShutdownRequested = false;
  const supervisor = new HostRuntimeSupervisor({
    ...options,
    onHostUpdateRestart: async (detail) => {
      await options.onHostUpdateRestart?.(detail);
      hostUpdateShutdownRequested = true;
      triggerHostUpdateShutdown?.();
    },
  });
  const status = await supervisor.start();

  if (options.json) {
    process.stdout.write(
      `${JSON.stringify({ status: "running", role: "all", pid: process.pid, uid: status.uid ?? null, runtime: status })}\n`,
    );
  } else {
    process.stdout.write(
      `Host runtime started for device ${status.device_id} (gen ${status.device_generation})\n` +
        `  Engine: ${status.engine.ready ? "ready" : "not ready"} (${status.engine.endpoint})\n` +
        `  Broker IPC: ${status.broker.ready ? "ready" : "not ready"} (${status.broker.owner_socket})\n` +
        `  Relay: ${status.relay.authenticated ? "authenticated" : status.relay.state} (${status.relay.relay_url})\n`,
    );
  }

  const onSighup = () => {
    void supervisor.reloadWakeSeats().catch((err) => {
      process.stderr.write(
        `Host wake-seat reload failed: ${err instanceof Error ? err.message : String(err)}\n`,
      );
    });
  };
  if (process.platform !== "win32") {
    process.on("SIGHUP", onSighup);
  }
  try {
    await waitForShutdownSignal(
      () => supervisor.stop(),
      (trigger) => {
        triggerHostUpdateShutdown = trigger;
        if (hostUpdateShutdownRequested) {
          trigger();
        }
      },
    );
  } finally {
    if (process.platform !== "win32") {
      process.off("SIGHUP", onSighup);
    }
  }
}

export async function runHostBrokerForeground(
  options: HostBrokerSupervisorOptions & { readonly json?: boolean },
): Promise<void> {
  const supervisor = new HostBrokerSupervisor(options);
  const status = await supervisor.start();

  if (options.json) {
    process.stdout.write(
      `${JSON.stringify({
        status: "running",
        role: "broker",
        pid: process.pid,
        uid: supervisor.processUid,
        runtime: status,
      })}\n`,
    );
  } else {
    process.stdout.write(
      `Host Broker started for device ${status.device_id} (gen ${status.device_generation}, hardened=${supervisor.hardened}, uid=${supervisor.processUid})\n` +
        `  Engine: ${status.engine.ready ? "ready" : "not ready"} (${status.engine.endpoint})\n` +
        `  Owner IPC: ${status.broker.owner_socket}\n` +
        `  Bridge IPC: ${status.broker.bridge_socket}\n`,
    );
  }

  await waitForShutdownSignal(() => supervisor.stop());
}

export async function runHostBridgeForeground(
  options: HostBridgeRunnerOptions & { readonly json?: boolean },
): Promise<void> {
  const runner = new HostBridgeRunner(options);
  const status = await runner.start();

  if (options.json) {
    process.stdout.write(
      `${JSON.stringify({
        status: "running",
        role: "bridge",
        pid: process.pid,
        uid: runner.processUid,
        runtime: status,
      })}\n`,
    );
  } else {
    process.stdout.write(
      `Host Bridge started (hardened=${runner.hardened}, uid=${runner.processUid})\n` +
        `  Bridge IPC: ${status.bridge_socket}\n` +
        `  Relay: ${status.relay.authenticated ? "authenticated" : status.relay.state} (${status.relay.relay_url})\n`,
    );
  }

  const onSighup = () => {
    void runner.reloadWakeSeats().catch((err) => {
      process.stderr.write(
        `Host Bridge wake-seat reload failed: ${err instanceof Error ? err.message : String(err)}\n`,
      );
    });
  };
  if (process.platform !== "win32") {
    process.on("SIGHUP", onSighup);
  }
  try {
    await waitForShutdownSignal(() => runner.stop());
  } finally {
    if (process.platform !== "win32") {
      process.off("SIGHUP", onSighup);
    }
  }
}

export async function runHardenedLauncherForeground(
  options: HardenedHostLauncherOptions & { readonly json?: boolean },
): Promise<void> {
  const launcher = new HardenedHostLauncher(options);
  const result = await launcher.start();

  if (options.json) {
    process.stdout.write(
      `${JSON.stringify({
        status: "running",
        role: "launcher",
        pid: process.pid,
        broker: result.broker,
        bridge: result.bridge,
      })}\n`,
    );
  } else {
    process.stdout.write(
      `Hardened host launcher started separate Broker and Bridge processes\n` +
        `  Broker: pid=${result.broker.pid} uid=${result.broker.uid} (${launcher.bridgeSocketPath})\n` +
        `  Bridge: pid=${result.bridge.pid} uid=${result.bridge.uid} (${launcher.relayUrl})\n`,
    );
  }

  const onSighup = () => {
    launcher.forwardReloadSignal();
  };
  if (process.platform !== "win32") {
    process.on("SIGHUP", onSighup);
  }
  try {
    await new Promise<void>((resolveDone) => {
      let finished = false;
      const cleanupSignals = () => {
        process.off("SIGINT", onShutdownSignal);
        process.off("SIGTERM", onShutdownSignal);
      };
      const onShutdownSignal = () => {
        if (finished) return;
        finished = true;
        cleanupSignals();
        void launcher.stop().finally(resolveDone);
      };
      process.on("SIGINT", onShutdownSignal);
      process.on("SIGTERM", onShutdownSignal);
      void launcher.waitForUnexpectedChildExit().then((ev) => {
        if (finished) return;
        finished = true;
        cleanupSignals();
        process.stderr.write(
          `Hardened host launcher exiting after unexpected ${ev.role} exit (code=${String(ev.code)}, signal=${String(ev.signal)}).\n`,
        );
        process.exitCode = 1;
        resolveDone();
      });
    });
  } finally {
    if (process.platform !== "win32") {
      process.off("SIGHUP", onSighup);
    }
  }
}

/**
 * Resolve the authoritative offline host profile and effective `enableProviderUpdateChecks`
 * value for CLI commands (`cswarm host mcp-attach`, `cswarm host add-acp-agent`).
 *
 * Fails closed to `false` whenever the host is hardened, locked via environment variables,
 * or lacks a verified `policy.json`.
 */
export function resolveOfflineHostProviderUpdatePolicy(options: {
  readonly stateDir?: string;
  readonly settingsFile?: string;
  readonly env?: NodeJS.ProcessEnv | Record<string, string | undefined>;
} = {}): {
  readonly hostProfile?: HostProfile;
  readonly enableProviderUpdateChecks: boolean;
} {
  const env = options.env ?? process.env;
  if (
    env.COMMONSWARM_HARDENED_HEADLESS === "1" ||
    env.COMMONSWARM_LOCK_PROVIDER_UPDATE_CHECKS === "1"
  ) {
    return { hostProfile: "hardened", enableProviderUpdateChecks: false };
  }
  const paths = resolveHostStatePaths(options.stateDir);
  const hardenedRoots = ["/var/lib/commonswarm-host", "/Library/Application Support/CommonSwarm"];
  const canonicalizeExistingDirOrPath = (candidate: string): string => {
    const normalized = resolve(candidate);
    try {
      return realpathSync(normalized);
    } catch {
      const parent = dirname(normalized);
      if (parent === normalized) return normalized;
      return join(canonicalizeExistingDirOrPath(parent), basename(normalized));
    }
  };
  const canonicalizeSettingsLeaf = (candidate: string): string => {
    const normalized = resolve(candidate);
    return join(canonicalizeExistingDirOrPath(dirname(normalized)), basename(normalized));
  };
  const isUnderHardenedRoot = (candidate?: string): boolean => {
    if (!candidate) return false;
    const normalized = resolve(candidate);
    const canonical = canonicalizeExistingDirOrPath(candidate);
    return hardenedRoots.some((root) => {
      const canonicalRoot = canonicalizeExistingDirOrPath(root);
      return (
        normalized === root ||
        normalized.startsWith(`${root}/`) ||
        canonical === canonicalRoot ||
        canonical.startsWith(`${canonicalRoot}/`)
      );
    });
  };
  if (isUnderHardenedRoot(paths.stateDir) || isUnderHardenedRoot(options.settingsFile)) {
    return { hostProfile: "hardened", enableProviderUpdateChecks: false };
  }
  if (!options.settingsFile) {
    return { hostProfile: undefined, enableProviderUpdateChecks: false };
  }
  let runtimeStatus: PersistedHostRuntimeStatus | null = null;
  try {
    runtimeStatus = readPersistedRuntimeStatus(paths);
  } catch {
    runtimeStatus = null;
  }
  if (runtimeStatus?.hardened === true) {
    return { hostProfile: "hardened", enableProviderUpdateChecks: false };
  }
  let policy: HostPolicy;
  try {
    policy = readRequiredHostPolicyFile(paths);
  } catch {
    return { hostProfile: undefined, enableProviderUpdateChecks: false };
  }

  // Require an exact, symlink-free association between `stateDir` and the target engine home's
  // `userdata/settings.json` before permitting `enableProviderUpdateChecks: true`.
  const verifySymlinkFreeDescendant = (
    baseDir: string,
    segments: readonly string[],
  ): string | null => {
    try {
      const baseStat = lstatSync(baseDir);
      if (baseStat.isSymbolicLink() || !baseStat.isDirectory()) return null;
    } catch {
      return null;
    }
    const canonicalBase = canonicalizeExistingDirOrPath(baseDir);
    let current = canonicalBase;
    for (let i = 0; i < segments.length; i += 1) {
      const segment = segments[i]!;
      const isLeaf = i === segments.length - 1;
      current = join(current, segment);
      try {
        const st = lstatSync(current);
        if (st.isSymbolicLink()) return null;
        if (!isLeaf && !st.isDirectory()) return null;
        if (isLeaf && !st.isFile()) return null;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code === "ENOENT") {
          // A not-yet-created directory or settings file under a verified symlink-free prefix is allowed.
          continue;
        }
        return null;
      }
    }
    return current;
  };

  const targetSettingsStat = (() => {
    try {
      return lstatSync(resolve(options.settingsFile));
    } catch (err) {
      return (err as NodeJS.ErrnoException)?.code === "ENOENT" ? null : "error";
    }
  })();
  if (targetSettingsStat === "error" || (targetSettingsStat !== null && (targetSettingsStat.isSymbolicLink() || !targetSettingsStat.isFile()))) {
    return { hostProfile: undefined, enableProviderUpdateChecks: false };
  }
  const canonicalTargetSettings = canonicalizeSettingsLeaf(options.settingsFile);
  let hostProfile: HostProfile | undefined;

  // 1. Desktop embedded engine home (`<stateDir>/engine-home/userdata/settings.json` with Workspace dir).
  try {
    const stateStat = lstatSync(paths.stateDir);
    const wsStat = lstatSync(join(paths.stateDir, "Workspace"));
    if (!stateStat.isSymbolicLink() && stateStat.isDirectory() && !wsStat.isSymbolicLink() && wsStat.isDirectory()) {
      const embeddedSettings = verifySymlinkFreeDescendant(paths.stateDir, ["engine-home", "userdata", "settings.json"]);
      if (embeddedSettings && canonicalTargetSettings === embeddedSettings) {
        hostProfile = "embedded";
      }
    }
  } catch {
    // Not a Desktop embedded state dir.
  }

  // 2. Managed standard host default engine home (`<stateDir>/engine/userdata/settings.json`).
  if (!hostProfile) {
    const defaultEngineSettings = verifySymlinkFreeDescendant(paths.stateDir, ["engine", "userdata", "settings.json"]);
    if (defaultEngineSettings && canonicalTargetSettings === defaultEngineSettings) {
      hostProfile = "standard";
    }
  }

  // 3. Verified custom `--engine-home` recorded in owner-private `runtime_status.json` for this host.
  //    Requires canonical path plus verified (dev, ino) identity so ancestor symlink/directory
  //    redirection after status publication fails closed.
  if (
    !hostProfile &&
    runtimeStatus &&
    typeof runtimeStatus.engine?.engine_home === "string" &&
    typeof runtimeStatus.engine?.engine_home_dev === "number" &&
    Number.isSafeInteger(runtimeStatus.engine.engine_home_dev) &&
    runtimeStatus.engine.engine_home_dev >= 0 &&
    typeof runtimeStatus.engine?.engine_home_ino === "number" &&
    Number.isSafeInteger(runtimeStatus.engine.engine_home_ino) &&
    runtimeStatus.engine.engine_home_ino >= 0
  ) {
    const recordedHome = runtimeStatus.engine.engine_home;
    const recordedDev = runtimeStatus.engine.engine_home_dev;
    const recordedIno = runtimeStatus.engine.engine_home_ino;
    if (isAbsolute(recordedHome) && !isUnderHardenedRoot(recordedHome)) {
      try {
        const homeLstat = lstatSync(recordedHome);
        if (!homeLstat.isSymbolicLink() && homeLstat.isDirectory()) {
          const canonicalHome = realpathSync(recordedHome);
          const canonicalStat = lstatSync(canonicalHome);
          if (
            canonicalHome === recordedHome &&
            !canonicalStat.isSymbolicLink() &&
            canonicalStat.isDirectory() &&
            canonicalStat.dev === recordedDev &&
            canonicalStat.ino === recordedIno &&
            !isUnderHardenedRoot(canonicalHome)
          ) {
            const isolated = assertIsolatedEngineHome(canonicalHome, env.HOME ?? homedir());
            const recordedSettings = verifySymlinkFreeDescendant(isolated, ["userdata", "settings.json"]);
            if (recordedSettings && canonicalTargetSettings === recordedSettings) {
              hostProfile = "standard";
            }
          }
        }
      } catch {
        // Ignore missing, redirected, or non-isolated recorded engine home.
      }
    }
  }

  if (!hostProfile) {
    return { hostProfile: undefined, enableProviderUpdateChecks: false };
  }
  const effective = resolveEffectiveProviderUpdateChecks(policy, hostProfile);
  return {
    hostProfile,
    enableProviderUpdateChecks: effective.enableProviderUpdateChecks,
  };
}
