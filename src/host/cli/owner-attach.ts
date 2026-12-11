/**
 * Same-UID local-owner attachment descriptor and LaunchAgent marker helpers for an
 * unprivileged external `cswarm host run --owner-attach` daemon.
 *
 * Security invariants:
 * - Strictly same-UID, non-hardened local hosts ONLY (`0700` state dir, `0600` files,
 *   `O_NOFOLLOW`, owner UID === current process UID).
 * - NEVER stores engine bearer tokens, `readinessSecret`, or `bootstrapSecret` on disk;
 *   those remain strictly in memory and are served only over peer-UID + `ownerAuthToken`
 *   authenticated `owner.sock` (`get_local_owner_engine_lease`).
 * - Verifies boot ID + OS process start time + command hint alongside `device_identity.json`
 *   and `host_enrollment.json` so stale or recycled PIDs fail closed.
 */
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import {
  readHostEnrollmentFile,
  readHostIdentityFile,
  resolveHostStatePaths,
} from "./state.js";

export const OWNER_ATTACH_FILENAME = "owner_attach.json";
export const LAUNCHD_AGENT_MARKER_FILENAME = "launchd_agent.json";
export const SUPERVISOR_LOCK_FILENAME = ".supervisor.lock";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX64_RE = /^[0-9a-f]{64}$/i;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;

export interface HostProcessIdentity {
  readonly pid: number;
  readonly startTime: string;
  readonly command: string;
}

export interface LocalOwnerAttachRecord {
  readonly version: 1;
  readonly mode: "external_daemon";
  readonly pid: number;
  readonly uid: number;
  readonly bootId: string | null;
  readonly processStartTime: string | null;
  readonly commandHint: string;
  readonly cloudOrigin: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly ownerUserId: string;
  readonly ownerSocketPath: string;
  readonly ownerAuthToken: string;
  readonly wakeStateDir: string | null;
}

export interface LaunchdAgentMarkerRecord {
  readonly version: 1;
  readonly label: string;
  readonly plistPath: string;
  readonly stateDir: string;
  readonly engineDir: string;
  readonly installedAt: string;
}

export interface VerifyLocalOwnerAttachOptions {
  readonly expectedUid?: number;
  readonly expectedApiUrl?: string;
  readonly platform?: NodeJS.Platform;
  readonly isPidAliveFn?: (pid: number) => boolean;
  readonly readBootIdFn?: () => string | null;
  readonly readProcessIdentityFn?: (pid: number) => HostProcessIdentity | null;
  readonly resolveSecureSocketFn?: (socketPath: string) => string | null;
}

/**
 * Canonicalize a CommonSwarm cloud API URL to its strict origin (`scheme://host[:port]`).
 * Rejects embedded credentials, query strings, fragments, control characters, and non-HTTPS
 * remote origins (only loopback `http://` is permitted for local testing).
 */
export function canonicalAttachCloudOrigin(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048 || CONTROL_CHARS_RE.test(trimmed)) return null;
  if (trimmed.includes("?") || trimmed.includes("#")) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) return null;
  const isLoopback =
    parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    return null;
  }
  return parsed.origin === "null" ? null : parsed.origin;
}

export interface VerifiedLocalOwnerAttach {
  readonly stateDir: string;
  readonly attachPath: string;
  readonly record: LocalOwnerAttachRecord;
  readonly verifiedSocketPath: string;
}

export function readCurrentHostBootId(platform: NodeJS.Platform = process.platform): string | null {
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

export function readHostProcessIdentity(
  pid: number,
  platform: NodeJS.Platform = process.platform,
): HostProcessIdentity | null {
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
    const match = firstLine.match(/^(\S+\s+\S+\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+(.+)$/);
    if (!match) return null;
    return {
      pid,
      startTime: match[1]!.trim(),
      command: match[2]!.trim(),
    };
  } catch {
    return null;
  }
}

export function defaultIsHostPidAlive(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid <= 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code === "EPERM";
  }
}

export function writePrivateOwnerFile0600(filePath: string, data: unknown): void {
  if (!isAbsolute(filePath) || CONTROL_CHARS_RE.test(filePath)) {
    throw new Error(`Private owner file path must be clean and absolute: ${filePath}`);
  }
  const dir = dirname(filePath);
  const dirStat = lstatSync(dir);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new Error(`Private owner file parent must be a real directory: ${dir}`);
  }
  if (process.platform !== "win32" && (dirStat.mode & 0o077) !== 0) {
    throw new Error(`Private owner file parent must be 0700: ${dir}`);
  }
  try {
    const existing = lstatSync(filePath);
    if (existing.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite symlink at ${filePath}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") throw err;
  }
  const tmpPath = join(dir, `.tmp.owner.${process.pid}.${randomBytes(6).toString("hex")}`);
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

export function readPrivateOwnerJson0600<T>(
  filePath: string,
  options: { readonly expectedUid?: number; readonly maxBytes?: number } = {},
): T | null {
  if (!isAbsolute(filePath) || CONTROL_CHARS_RE.test(filePath)) {
    return null;
  }
  const maxBytes = options.maxBytes ?? 16_384;
  const expectedUid = options.expectedUid ?? process.getuid?.();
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
    if (!st.isFile() || st.size <= 0 || st.size > maxBytes) {
      throw new Error(`Invalid private owner file size or type: ${filePath}`);
    }
    if (process.platform !== "win32") {
      if (typeof expectedUid === "number" && st.uid !== expectedUid) {
        throw new Error(`Untrusted private owner file UID for ${filePath}`);
      }
      if ((st.mode & 0o077) !== 0) {
        throw new Error(`Private owner file must be 0600: ${filePath}`);
      }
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

export function removePrivateOwnerFileIfMatches(
  filePath: string,
  predicate?: (current: unknown) => boolean,
): void {
  try {
    const st = lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) return;
    if (predicate) {
      const current = readPrivateOwnerJson0600<unknown>(filePath);
      if (current !== null && !predicate(current)) return;
    }
    unlinkSync(filePath);
  } catch {
    // ignore cleanup failures
  }
}

function assertPrivateStateDir0700(stateDir: string, expectedUid?: number): string {
  if (!isAbsolute(stateDir) || CONTROL_CHARS_RE.test(stateDir)) {
    throw new Error("Host stateDir must be a clean absolute path.");
  }
  const st = lstatSync(stateDir);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Host stateDir must be a real non-symlink directory: ${stateDir}`);
  }
  if (process.platform !== "win32") {
    const uid = expectedUid ?? process.getuid?.();
    if (typeof uid === "number" && st.uid !== uid) {
      throw new Error(`Host stateDir is not owned by current user: ${stateDir}`);
    }
    if ((st.mode & 0o077) !== 0) {
      throw new Error(`Host stateDir must be 0700: ${stateDir}`);
    }
  }
  return realpathSync(stateDir);
}

export function parseLocalOwnerAttachRecord(raw: unknown): LocalOwnerAttachRecord | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const expectedKeys = [
    "bootId",
    "cloudOrigin",
    "commandHint",
    "deviceGeneration",
    "deviceId",
    "mode",
    "ownerAuthToken",
    "ownerSocketPath",
    "ownerUserId",
    "pid",
    "processStartTime",
    "uid",
    "version",
    "wakeStateDir",
  ].join(",");
  if (Object.keys(obj).sort().join(",") !== expectedKeys) return null;
  if (obj.version !== 1 || obj.mode !== "external_daemon") return null;
  if (typeof obj.pid !== "number" || !Number.isSafeInteger(obj.pid) || obj.pid <= 1) return null;
  if (typeof obj.uid !== "number" || !Number.isSafeInteger(obj.uid) || obj.uid <= 0) return null;
  if (obj.bootId !== null && (typeof obj.bootId !== "string" || obj.bootId.length === 0 || CONTROL_CHARS_RE.test(obj.bootId))) {
    return null;
  }
  if (
    obj.processStartTime !== null &&
    (typeof obj.processStartTime !== "string" || obj.processStartTime.length === 0 || CONTROL_CHARS_RE.test(obj.processStartTime))
  ) {
    return null;
  }
  if (typeof obj.commandHint !== "string" || obj.commandHint.trim().length === 0 || CONTROL_CHARS_RE.test(obj.commandHint)) {
    return null;
  }
  const cloudOrigin = canonicalAttachCloudOrigin(obj.cloudOrigin);
  if (!cloudOrigin || cloudOrigin !== obj.cloudOrigin) return null;
  if (typeof obj.deviceId !== "string" || !UUID_RE.test(obj.deviceId)) return null;
  if (typeof obj.deviceGeneration !== "number" || !Number.isSafeInteger(obj.deviceGeneration) || obj.deviceGeneration < 1) {
    return null;
  }
  if (typeof obj.ownerUserId !== "string" || !UUID_RE.test(obj.ownerUserId)) return null;
  if (typeof obj.ownerSocketPath !== "string" || !isAbsolute(obj.ownerSocketPath) || CONTROL_CHARS_RE.test(obj.ownerSocketPath)) {
    return null;
  }
  if (typeof obj.ownerAuthToken !== "string" || !HEX64_RE.test(obj.ownerAuthToken)) return null;
  if (
    obj.wakeStateDir !== null &&
    (typeof obj.wakeStateDir !== "string" || !isAbsolute(obj.wakeStateDir) || CONTROL_CHARS_RE.test(obj.wakeStateDir))
  ) {
    return null;
  }
  return {
    version: 1,
    mode: "external_daemon",
    pid: obj.pid,
    uid: obj.uid,
    bootId: obj.bootId,
    processStartTime: obj.processStartTime,
    commandHint: obj.commandHint.trim(),
    cloudOrigin,
    deviceId: obj.deviceId.toLowerCase(),
    deviceGeneration: obj.deviceGeneration,
    ownerUserId: obj.ownerUserId.toLowerCase(),
    ownerSocketPath: obj.ownerSocketPath,
    ownerAuthToken: obj.ownerAuthToken,
    wakeStateDir: obj.wakeStateDir,
  };
}

export function writeLocalOwnerAttachFile(stateDir: string, record: LocalOwnerAttachRecord): string {
  const canonicalDir = assertPrivateStateDir0700(stateDir);
  const validated = parseLocalOwnerAttachRecord(record);
  if (!validated) {
    throw new Error("Invalid LocalOwnerAttachRecord.");
  }
  const attachPath = join(canonicalDir, OWNER_ATTACH_FILENAME);
  writePrivateOwnerFile0600(attachPath, validated);
  return attachPath;
}

export function readLaunchdAgentMarker(
  stateDir: string,
  expectedUid?: number,
): LaunchdAgentMarkerRecord | null {
  try {
    const canonicalDir = assertPrivateStateDir0700(stateDir, expectedUid);
    const markerPath = join(canonicalDir, LAUNCHD_AGENT_MARKER_FILENAME);
    const raw = readPrivateOwnerJson0600<Record<string, unknown>>(markerPath, { expectedUid });
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
    if (
      raw.version !== 1 ||
      typeof raw.label !== "string" ||
      typeof raw.plistPath !== "string" ||
      typeof raw.stateDir !== "string" ||
      typeof raw.engineDir !== "string" ||
      typeof raw.installedAt !== "string"
    ) {
      return null;
    }
    return {
      version: 1,
      label: raw.label,
      plistPath: raw.plistPath,
      stateDir: raw.stateDir,
      engineDir: raw.engineDir,
      installedAt: raw.installedAt,
    };
  } catch {
    return null;
  }
}

export function hasOwnerAttachFile(stateDir: string): boolean {
  try {
    lstatSync(join(resolve(stateDir), OWNER_ATTACH_FILENAME));
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException)?.code !== "ENOENT";
  }
}

export function verifyLocalOwnerAttachFile(
  stateDir: string,
  options: VerifyLocalOwnerAttachOptions = {},
): VerifiedLocalOwnerAttach | null {
  let canonicalDir: string;
  try {
    canonicalDir = assertPrivateStateDir0700(stateDir, options.expectedUid);
  } catch {
    return null;
  }
  const attachPath = join(canonicalDir, OWNER_ATTACH_FILENAME);
  let raw: unknown;
  try {
    raw = readPrivateOwnerJson0600<unknown>(attachPath, { expectedUid: options.expectedUid });
  } catch {
    return null;
  }
  if (!raw) return null;
  const record = parseLocalOwnerAttachRecord(raw);
  if (!record) return null;

  const expectedUid = options.expectedUid ?? process.getuid?.();
  if (process.platform !== "win32" && typeof expectedUid === "number" && record.uid !== expectedUid) {
    return null;
  }

  // Must match on-disk host identity and enrollment in the exact same 0700 stateDir.
  const hostPaths = resolveHostStatePaths(canonicalDir);
  let identity: ReturnType<typeof readHostIdentityFile>;
  let enrollment: ReturnType<typeof readHostEnrollmentFile>;
  try {
    identity = readHostIdentityFile(hostPaths);
    enrollment = readHostEnrollmentFile(hostPaths);
  } catch {
    return null;
  }
  if (
    !identity ||
    !enrollment ||
    identity.deviceId.toLowerCase() !== record.deviceId ||
    identity.deviceGeneration !== record.deviceGeneration ||
    enrollment.device_id.toLowerCase() !== record.deviceId ||
    enrollment.device_generation !== record.deviceGeneration ||
    enrollment.owner_user_id.toLowerCase() !== record.ownerUserId
  ) {
    return null;
  }

  // Bind external attach to both enrollment cloud_url origin and the caller's configured API origin.
  const enrollmentOrigin = canonicalAttachCloudOrigin(enrollment.cloud_url);
  if (!enrollmentOrigin || enrollmentOrigin !== record.cloudOrigin) {
    return null;
  }
  if (options.expectedApiUrl !== undefined) {
    const expectedOrigin = canonicalAttachCloudOrigin(options.expectedApiUrl);
    if (!expectedOrigin || expectedOrigin !== record.cloudOrigin || expectedOrigin !== enrollmentOrigin) {
      return null;
    }
  }

  // Socket path must stay inside canonicalDir (or match its resolved owner.sock).
  const expectedSocketPath = join(canonicalDir, "owner.sock");
  if (resolve(record.ownerSocketPath) !== expectedSocketPath) {
    return null;
  }

  // Verify live daemon PID and boot/process identity to fail closed on stale/recycled PIDs.
  const isPidAlive = options.isPidAliveFn ?? defaultIsHostPidAlive;
  if (!isPidAlive(record.pid)) {
    return null;
  }
  const plat = options.platform ?? process.platform;
  const currentBootId = (options.readBootIdFn ?? (() => readCurrentHostBootId(plat)))();
  if (currentBootId && (!record.bootId || record.bootId !== currentBootId)) {
    return null;
  }
  const readIdentity = options.readProcessIdentityFn ?? ((pid: number) => readHostProcessIdentity(pid, plat));
  if (plat === "darwin" || plat === "linux" || record.processStartTime !== null) {
    if (!record.processStartTime) {
      return null;
    }
    const liveProc = readIdentity(record.pid);
    if (!liveProc || liveProc.pid !== record.pid || liveProc.startTime !== record.processStartTime) {
      return null;
    }
    if (!liveProc.command.includes(record.commandHint)) {
      return null;
    }
  }

  const verifiedSocketPath = options.resolveSecureSocketFn
    ? options.resolveSecureSocketFn(expectedSocketPath)
    : verifySameUidSocketPath(expectedSocketPath, expectedUid);
  if (!verifiedSocketPath) {
    return null;
  }

  return {
    stateDir: canonicalDir,
    attachPath,
    record,
    verifiedSocketPath,
  };
}

function verifySameUidSocketPath(socketPath: string, expectedUid?: number): string | null {
  try {
    const st = lstatSync(socketPath);
    if (st.isSymbolicLink() || !st.isSocket()) return null;
    if (process.platform !== "win32") {
      if (typeof expectedUid === "number" && st.uid !== expectedUid) return null;
      if ((st.mode & 0o077) !== 0) return null;
    }
    return socketPath;
  } catch {
    return null;
  }
}
