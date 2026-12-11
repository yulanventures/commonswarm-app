/**
 * Owner-signed fleet host self-update coordinator (`host.update`).
 *
 * Security and restart invariants:
 * - Wire payload accepts ONLY a single key (`target_version`) holding a strict `x.y.z` semver
 *   string (no prerelease/build metadata, no URLs, no repo overrides, no flags, no extra keys).
 * - Target version MUST be strictly newer than the running host CLI version; downgrades and
 *   same-version no-ops fail closed.
 * - Reuses `runSelfUpdate` from `src/cli-update.ts` directly with `allowDowngrade: false`.
 *   Never shells out to arbitrary commands and never accepts release sources or URLs on the wire.
 * - Requires `policy.allow_host_update === true`, explicit `hostProfile === "standard"`,
 *   non-root UID, zero hardened `/opt/commonswarm` sentinels, a verified non-dev `standalone` or
 *   `npm` install target, and a managed restart supervisor (macOS LaunchAgent with `KeepAlive`,
 *   Linux systemd unit, or an explicitly injected supervisor restart hook).
 * - Unmanaged foreground processes fail closed (`host_update_unmanaged_runtime`) rather than
 *   exiting and stranding a remote host permanently offline.
 * - Serializes host updates with a strict single-flight guard (`inFlight` + `restartScheduled`)
 *   so two signed `host.update` commands can never race.
 * - Restart semantics: after `runSelfUpdate` verifies SHA-256 and atomically replaces the
 *   installed CLI, the broker revalidates live owner authority and `allow_host_update`, marks
 *   `restartScheduled = true`, returns the sanitized ACK first, and schedules graceful supervisor
 *   shutdown after a short flush delay (`default 250ms`) so LaunchAgent/systemd restarts the
 *   service on the newly installed `cswarm` binary.
 */
import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  realpathSync,
  type Stats,
} from "node:fs";
import { basename, dirname, isAbsolute, resolve } from "node:path";
import {
  PINNED_RELEASE_REPO,
  UpdateError,
  assertSafeStandaloneTarget,
  compareSemver,
  detectInstallKind,
  parseStrictSemver,
  resolveNpmInstallLayout,
  runSelfUpdate,
  type InstallKind,
  type SelfUpdateDeps,
  type UpdateErrorCode,
} from "../../cli-update.js";
import { CLI_BUILD_VERSION } from "../../cloud/client-build.js";
import { readLaunchdAgentMarker, type LaunchdAgentMarkerRecord } from "../cli/owner-attach.js";
import type { HostPolicy, HostProfile } from "./policy.js";

export const HOST_UPDATE_COMMAND_KIND = "host.update" as const;
export const DEFAULT_HOST_UPDATE_RESTART_DELAY_MS = 250;

const HARDENED_HOST_SENTINELS = [
  "/opt/commonswarm/ipc/owner/owner.sock",
  "/opt/commonswarm/pf-stamp/engine-pf.json",
] as const;

export type HostUpdateRestartMode = "launchd" | "systemd" | "custom_supervisor" | "unmanaged";
export type ManagedHostUpdateRestartMode = Exclude<HostUpdateRestartMode, "unmanaged">;

export interface HostUpdatePayload {
  readonly target_version: string;
}

export interface HostUpdateRestartDetail {
  readonly fromVersion: string;
  readonly targetVersion: string;
  readonly restartMode: ManagedHostUpdateRestartMode;
}

export interface SystemctlResult {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

export type SystemctlRunner = (args: readonly string[]) => SystemctlResult;
export type LaunchctlPrintRunner = (args: readonly string[]) => SystemctlResult;

export interface HostBrokerUpdateRuntime {
  readonly currentVersion?: string;
  readonly execScriptPath?: string;
  readonly restartMode?: HostUpdateRestartMode;
  readonly requestRestart?: (detail: HostUpdateRestartDetail) => void | Promise<void>;
  readonly restartDelayMs?: number;
  readonly runSelfUpdateFn?: typeof runSelfUpdate;
  readonly updateDeps?: SelfUpdateDeps;
  readonly env?: NodeJS.ProcessEnv;
  readonly platform?: NodeJS.Platform;
  readonly ppid?: number;
  readonly pid?: number;
  readonly getuid?: () => number | null;
  readonly existsSyncFn?: (path: string) => boolean;
  readonly lstatSyncFn?: (path: string) => Pick<Stats, "uid" | "mode" | "size" | "isSymbolicLink" | "isFile" | "isDirectory">;
  readonly readPlistFileFn?: (path: string) => string;
  readonly readLaunchdMarkerFn?: (stateDir: string) => LaunchdAgentMarkerRecord | null;
  readonly launchctlFn?: LaunchctlPrintRunner;
  readonly readCgroupFn?: () => string;
  readonly systemctlFn?: SystemctlRunner;
}

export interface HostUpdateErrorLike {
  readonly code: string;
  readonly message: string;
  readonly httpStatus: number;
}

export class HostUpdateRefusalError extends Error {
  readonly code: string;
  readonly httpStatus: number;

  constructor(code: string, message: string, httpStatus: number) {
    super(message);
    this.name = "HostUpdateRefusalError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export interface HostUpdateEligibility {
  readonly eligible: boolean;
  readonly cliVersion: string | null;
  readonly restartMode: HostUpdateRestartMode;
  readonly installKind: InstallKind | null;
  readonly refusalCode?: string;
  readonly refusalMessage?: string;
  readonly refusalStatus?: number;
}

export interface HostUpdateAck {
  readonly ok: true;
  readonly command_id: string;
  readonly updated: true;
  readonly from_version: string;
  readonly target_version: string;
  readonly install_kind: Exclude<InstallKind, "dev">;
  readonly source_repo: typeof PINNED_RELEASE_REPO;
  readonly sha256?: string;
  readonly restart_scheduled: true;
  readonly restart_mode: ManagedHostUpdateRestartMode;
}

/**
 * Strictly validate the `host.update` wire payload.
 * Accepts ONLY `{ target_version: "<major>.<minor>.<patch>" }` with zero extra keys.
 */
export function parseHostUpdatePayload(raw: unknown): HostUpdatePayload {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new HostUpdateRefusalError(
      "invalid_host_update_payload",
      "host.update payload must be a JSON object with target_version.",
      400,
    );
  }
  const obj = raw as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length !== 1 || keys[0] !== "target_version") {
    throw new HostUpdateRefusalError(
      "invalid_host_update_payload",
      "host.update payload must contain only target_version with no extra keys.",
      400,
    );
  }
  const rawVersion = obj.target_version;
  if (typeof rawVersion !== "string") {
    throw new HostUpdateRefusalError(
      "invalid_host_update_version",
      "host.update target_version must be a strict semver string (x.y.z).",
      400,
    );
  }
  const parsed = parseStrictSemver(rawVersion);
  if (parsed === null) {
    throw new HostUpdateRefusalError(
      "invalid_host_update_version",
      "host.update target_version must be an exact x.y.z semver string without prerelease, build tags, or URLs.",
      400,
    );
  }
  return { target_version: parsed.raw };
}

function canonicalPathSafe(inputPath: string): string {
  const abs = resolve(inputPath);
  try {
    return realpathSync(abs);
  } catch {
    return abs;
  }
}

export function detectHardenedHostSentinels(
  stateDir: string,
  existsFn: (path: string) => boolean = existsSync,
): boolean {
  const canonicalState = canonicalPathSafe(stateDir);
  if (canonicalState === "/opt/commonswarm" || canonicalState.startsWith("/opt/commonswarm/")) {
    return true;
  }
  for (const sentinel of HARDENED_HOST_SENTINELS) {
    try {
      if (existsFn(sentinel)) return true;
    } catch {
      // Treat probe errors conservatively as unavailable sentinel.
    }
  }
  return false;
}

const MAX_LAUNCHD_PLIST_BYTES = 64 * 1024;
const SYSTEMD_INVOCATION_ID_RE = /^[A-Za-z0-9_.:-]{8,128}$/;
const SYSTEMD_SERVICE_UNIT_RE = /^[A-Za-z0-9_.@-]+\.service$/;

type PlistValue =
  | { readonly kind: "boolean"; readonly value: boolean }
  | { readonly kind: "string"; readonly value: string }
  | { readonly kind: "string_array"; readonly value: readonly string[] }
  | { readonly kind: "other" };

function unescapePlistXml(raw: string): string {
  return raw
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&apos;", "'")
    .replaceAll("&amp;", "&");
}

function stripPlistCommentsAndProlog(xml: string): string | null {
  if (xml.includes("<!ENTITY")) return null;
  let cleaned = "";
  let idx = 0;
  while (idx < xml.length) {
    const start = xml.indexOf("<!--", idx);
    if (start < 0) {
      cleaned += xml.slice(idx);
      break;
    }
    cleaned += xml.slice(idx, start);
    const end = xml.indexOf("-->", start + 4);
    if (end < 0) return null;
    idx = end + 3;
  }
  cleaned = cleaned.replace(/^\s*(?:<\?xml[\s\S]*?\?>\s*)?(?:<!DOCTYPE[\s\S]*?>\s*)?/i, "").trim();
  return cleaned;
}

/**
 * Strictly parses the top-level `<dict>` of an XML macOS LaunchAgent plist.
 * Rejects malformed XML, nested-key confusion, duplicate top-level keys, and entity definitions.
 */
export function parseLaunchdPlistTopLevelDict(rawXml: string): ReadonlyMap<string, PlistValue> | null {
  const cleaned = stripPlistCommentsAndProlog(rawXml);
  if (!cleaned) return null;
  const plistMatch = /^<plist(?:\s+[^>]*)?>([\s\S]*)<\/plist>$/.exec(cleaned);
  if (!plistMatch || !plistMatch[1]) return null;
  const inner = plistMatch[1].trim();
  if (!inner.startsWith("<dict>") || !inner.endsWith("</dict>")) return null;

  const body = inner.slice("<dict>".length, inner.length - "</dict>".length);
  const tagRe = /<\/?([A-Za-z][A-Za-z0-9_-]*)(?:\s[^>]*)?\/?>/g;
  const tokens: Array<{
    readonly raw: string;
    readonly name: string;
    readonly isClose: boolean;
    readonly isSelfClose: boolean;
    readonly start: number;
    readonly end: number;
  }> = [];

  let cursor = 0;
  let match: RegExpExecArray | null;
  while ((match = tagRe.exec(body)) !== null) {
    tokens.push({
      raw: match[0],
      name: match[1]!,
      isClose: match[0].startsWith("</"),
      isSelfClose: match[0].endsWith("/>"),
      start: match.index,
      end: tagRe.lastIndex,
    });
    cursor = tagRe.lastIndex;
  }
  if (body.slice(cursor).trim().length > 0) return null;

  let pos = 0;
  const skipWhitespaceBetween = (from: number, to: number): boolean => body.slice(from, to).trim().length === 0;

  const readSimpleTextElement = (expectedTag: string): string | null => {
    const open = tokens[pos];
    if (!open || open.name !== expectedTag || open.isClose) return null;
    if (open.isSelfClose) {
      pos += 1;
      return "";
    }
    const close = tokens[pos + 1];
    if (!close || close.name !== expectedTag || !close.isClose) return null;
    const text = unescapePlistXml(body.slice(open.end, close.start));
    pos += 2;
    return text;
  };

  const skipBalancedElement = (): boolean => {
    const open = tokens[pos];
    if (!open || open.isClose) return false;
    if (open.isSelfClose) {
      pos += 1;
      return true;
    }
    const stack: string[] = [open.name];
    pos += 1;
    while (pos < tokens.length && stack.length > 0) {
      const tok = tokens[pos]!;
      pos += 1;
      if (tok.isSelfClose) continue;
      if (tok.isClose) {
        if (stack[stack.length - 1] !== tok.name) return false;
        stack.pop();
      } else {
        stack.push(tok.name);
      }
    }
    return stack.length === 0;
  };

  const readValue = (): PlistValue | null => {
    const tok = tokens[pos];
    if (!tok || tok.isClose) return null;
    if (tok.name === "true" && tok.isSelfClose) {
      pos += 1;
      return { kind: "boolean", value: true };
    }
    if (tok.name === "false" && tok.isSelfClose) {
      pos += 1;
      return { kind: "boolean", value: false };
    }
    if (tok.name === "string") {
      const str = readSimpleTextElement("string");
      return str === null ? null : { kind: "string", value: str };
    }
    if (tok.name === "array") {
      if (tok.isSelfClose) {
        pos += 1;
        return { kind: "string_array", value: [] };
      }
      const startPos = pos;
      pos += 1;
      const strings: string[] = [];
      let allStrings = true;
      let prevEnd = tok.end;
      while (pos < tokens.length) {
        const next = tokens[pos]!;
        if (!skipWhitespaceBetween(prevEnd, next.start)) return null;
        if (next.isClose && next.name === "array") {
          pos += 1;
          return allStrings ? { kind: "string_array", value: strings } : { kind: "other" };
        }
        if (allStrings && next.name === "string" && !next.isClose) {
          const val = readSimpleTextElement("string");
          if (val === null) return null;
          strings.push(val);
          prevEnd = tokens[pos - 1]!.end;
        } else {
          allStrings = false;
          if (!skipBalancedElement()) return null;
          prevEnd = tokens[pos - 1]!.end;
        }
      }
      // Unclosed array.
      void startPos;
      return null;
    }
    if (!skipBalancedElement()) return null;
    return { kind: "other" };
  };

  const entries = new Map<string, PlistValue>();
  let prevEnd = 0;
  while (pos < tokens.length) {
    const keyTok = tokens[pos]!;
    if (!skipWhitespaceBetween(prevEnd, keyTok.start)) return null;
    const key = readSimpleTextElement("key");
    if (key === null || entries.has(key)) return null;
    const valStartTok = tokens[pos];
    if (!valStartTok || !skipWhitespaceBetween(tokens[pos - 1]!.end, valStartTok.start)) return null;
    const value = readValue();
    if (value === null) return null;
    entries.set(key, value);
    prevEnd = tokens[pos - 1]!.end;
  }
  return entries;
}

function readOwnerTrustedLaunchdPlist(
  plistPath: string,
  expectedUid: number | null,
  runtime?: HostBrokerUpdateRuntime,
): string | null {
  if (!isAbsolute(plistPath)) return null;
  const parentDir = dirname(plistPath);
  const checkStatTrust = (
    stat: Pick<Stats, "uid" | "mode" | "isSymbolicLink">,
    expectedKind: "file" | "dir",
    isKind: boolean,
  ): boolean => {
    if (stat.isSymbolicLink() || !isKind) return false;
    if (expectedUid !== null) {
      if (stat.uid !== expectedUid) return false;
      if ((stat.mode & 0o022) !== 0) return false;
    }
    void expectedKind;
    return true;
  };

  if (runtime?.readPlistFileFn) {
    if (runtime.lstatSyncFn) {
      try {
        const dirStat = runtime.lstatSyncFn(parentDir);
        const fileStat = runtime.lstatSyncFn(plistPath);
        if (
          !checkStatTrust(dirStat, "dir", dirStat.isDirectory()) ||
          !checkStatTrust(fileStat, "file", fileStat.isFile()) ||
          fileStat.size > MAX_LAUNCHD_PLIST_BYTES
        ) {
          return null;
        }
      } catch {
        return null;
      }
    }
    try {
      const content = runtime.readPlistFileFn(plistPath);
      return Buffer.byteLength(content, "utf8") <= MAX_LAUNCHD_PLIST_BYTES ? content : null;
    } catch {
      return null;
    }
  }

  let fd: number | null = null;
  try {
    assertSafeStandaloneTarget(plistPath, {
      getuid: () => expectedUid,
    });
    const openFlags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
    fd = openSync(plistPath, openFlags);
    const fileStat = fstatSync(fd);
    if (
      !fileStat.isFile() ||
      fileStat.size > MAX_LAUNCHD_PLIST_BYTES ||
      (expectedUid !== null && (fileStat.uid !== expectedUid || (fileStat.mode & 0o022) !== 0))
    ) {
      return null;
    }
    const content = readFileSync(fd, "utf8");
    return Buffer.byteLength(content, "utf8") <= MAX_LAUNCHD_PLIST_BYTES ? content : null;
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close cleanup failure.
      }
    }
  }
}

function verifyLaunchdPlistRestartSupervision(input: {
  readonly xml: string;
  readonly expectedLabel: string;
  readonly currentStateDir: string;
  readonly execScriptPath: string;
}): boolean {
  const dict = parseLaunchdPlistTopLevelDict(input.xml);
  if (!dict) return false;

  const label = dict.get("Label");
  if (!label || label.kind !== "string" || label.value !== input.expectedLabel) {
    return false;
  }

  const disabled = dict.get("Disabled");
  if (disabled && disabled.kind === "boolean" && disabled.value === true) {
    return false;
  }

  // Only unconditional `<key>KeepAlive</key><true/>` guarantees restart on clean exit (0).
  // `<false/>`, omitted KeepAlive, or conditional dicts (e.g. SuccessfulExit: false) fail closed.
  const keepAlive = dict.get("KeepAlive");
  if (!keepAlive || keepAlive.kind !== "boolean" || keepAlive.value !== true) {
    return false;
  }

  const programArgs = dict.get("ProgramArguments");
  if (!programArgs || programArgs.kind !== "string_array" || programArgs.value.length < 3) {
    return false;
  }
  const args = programArgs.value;
  let hasHostRun = false;
  for (let i = 0; i < args.length - 1; i += 1) {
    if (args[i] === "host" && args[i + 1] === "run") {
      hasHostRun = true;
      break;
    }
  }
  if (!hasHostRun) return false;

  const stateDirFlagIdx = args.indexOf("--state-dir");
  if (stateDirFlagIdx < 0 || stateDirFlagIdx + 1 >= args.length) {
    return false;
  }
  const plistStateDir = canonicalPathSafe(args[stateDirFlagIdx + 1]!);
  if (plistStateDir !== input.currentStateDir) {
    return false;
  }

  if (input.execScriptPath) {
    const expectedScript = canonicalPathSafe(input.execScriptPath);
    const matchesPrimaryProgram =
      (typeof args[0] === "string" && canonicalPathSafe(args[0]) === expectedScript) ||
      (typeof args[1] === "string" && canonicalPathSafe(args[1]) === expectedScript);
    if (!matchesPrimaryProgram) {
      return false;
    }
  }

  return true;
}

function defaultLaunchctlPrintRunner(args: readonly string[]): SystemctlResult {
  const result: SpawnSyncReturns<string> = spawnSync("/bin/launchctl", [...args], {
    encoding: "utf8",
    shell: false,
    timeout: 5_000,
    stdio: ["ignore", "pipe", "pipe"],
  });
  return {
    status: result.error ? 1 : result.status,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

/**
 * Parses top-level key/value properties of `launchctl print gui/<uid>/<label>` output,
 * ignoring nested blocks (such as `event triggers` or `jetsam coalition`) so nested lines
 * can never spoof top-level `pid`, `state`, `path`, or `properties`.
 */
function parseLaunchctlPrintTopLevel(
  stdout: string,
  expectedTarget: string,
): ReadonlyMap<string, string> | null {
  const lines = stdout.split(/\r?\n/);
  let started = false;
  let depth = 0;
  const props = new Map<string, string>();
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!started) {
      if (!trimmed) continue;
      if (trimmed !== `${expectedTarget} = {`) {
        return null;
      }
      started = true;
      depth = 1;
      continue;
    }
    if (depth === 1) {
      if (trimmed === "}") {
        depth = 0;
        break;
      }
      if (trimmed.endsWith("= {") || trimmed.endsWith("=> {")) {
        depth += 1;
        continue;
      }
      const eq = trimmed.indexOf(" = ");
      if (eq > 0) {
        const key = trimmed.slice(0, eq).trim();
        const val = trimmed.slice(eq + 3).trim();
        if (key && !props.has(key)) {
          props.set(key, val);
        }
      }
    } else {
      if (trimmed.endsWith("= {") || trimmed.endsWith("=> {")) {
        depth += 1;
      } else if (trimmed === "}") {
        depth -= 1;
      }
    }
  }
  return started && depth === 0 ? props : null;
}

function verifyLoadedLaunchdJobSupervision(input: {
  readonly expectedUid: number | null;
  readonly expectedLabel: string;
  readonly expectedPlistPath: string;
  readonly currentPid: number;
  readonly runtime?: HostBrokerUpdateRuntime;
}): boolean {
  if (input.expectedUid === null || !Number.isSafeInteger(input.expectedUid) || input.expectedUid <= 0) {
    return false;
  }
  if (!Number.isSafeInteger(input.currentPid) || input.currentPid <= 0) {
    return false;
  }
  const target = `gui/${input.expectedUid}/${input.expectedLabel}`;
  const runner = input.runtime?.launchctlFn ?? defaultLaunchctlPrintRunner;
  let result: SystemctlResult;
  try {
    result = runner(["print", target]);
  } catch {
    return false;
  }
  if (result.status !== 0) return false;

  const props = parseLaunchctlPrintTopLevel(result.stdout, target);
  if (!props) return false;

  if (props.get("type") !== "LaunchAgent") return false;
  if (props.get("state") !== "running") return false;

  const loadedPath = props.get("path");
  if (!loadedPath || !isAbsolute(loadedPath)) return false;
  if (canonicalPathSafe(loadedPath) !== canonicalPathSafe(input.expectedPlistPath)) {
    return false;
  }

  const pidRaw = props.get("pid");
  const loadedPid = pidRaw !== undefined && /^\d+$/.test(pidRaw) ? Number(pidRaw) : NaN;
  if (!Number.isSafeInteger(loadedPid) || loadedPid !== input.currentPid) {
    return false;
  }

  // Require effective unconditional `keepalive` on the live loaded launchd job (not just on-disk plist).
  const rawProperties = props.get("properties");
  if (!rawProperties) return false;
  const flags = new Set(
    rawProperties
      .split("|")
      .map((token) => token.trim().toLowerCase())
      .filter(Boolean),
  );
  if (!flags.has("keepalive")) {
    return false;
  }

  return true;
}

function isSafeRestartPreventExitStatus(rawValue: string | undefined): boolean {
  if (rawValue === undefined) return false;
  const trimmed = rawValue.trim();
  if (trimmed.length === 0) return true;
  for (const token of trimmed.split(/\s+/)) {
    if (!token) continue;
    if (/^\d+$/.test(token)) {
      const code = Number(token);
      if (!Number.isSafeInteger(code) || code < 1 || code > 255) {
        return false;
      }
      continue;
    }
    if (/^SIG[A-Z][A-Z0-9+_-]*$/.test(token)) {
      continue;
    }
    // Fail closed on EXIT_SUCCESS or any unexpected clean-exit prevention token.
    return false;
  }
  return true;
}

function parseSystemdServiceFromCgroup(
  cgroupText: string,
  expectedUid: number | null,
): { readonly unitName: string; readonly isUserService: boolean } | null {
  for (const rawLine of cgroupText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const secondColon = line.indexOf(":", line.indexOf(":") + 1);
    if (secondColon < 0) continue;
    const pathPart = line.slice(secondColon + 1).trim();
    if (!pathPart.startsWith("/")) continue;
    const segments = pathPart.split("/").filter(Boolean);
    if (segments.length === 0) continue;
    const last = segments[segments.length - 1]!;
    if (!SYSTEMD_SERVICE_UNIT_RE.test(last) || last.startsWith("-") || last.includes("..")) {
      continue;
    }
    if (/^user@\d+\.service$/.test(last)) {
      continue;
    }
    const userSliceIdx = segments.findIndex((seg) => /^user@\d+\.service$/.test(seg));
    if (userSliceIdx >= 0 && userSliceIdx < segments.length - 1) {
      if (expectedUid !== null && segments[userSliceIdx] !== `user@${expectedUid}.service`) {
        continue;
      }
      return { unitName: last, isUserService: true };
    }
    return { unitName: last, isUserService: false };
  }
  return null;
}

function defaultSystemctlRunner(args: readonly string[]): SystemctlResult {
  const bin = existsSync("/bin/systemctl")
    ? "/bin/systemctl"
    : existsSync("/usr/bin/systemctl")
      ? "/usr/bin/systemctl"
      : null;
  if (!bin) {
    return { status: 127, stdout: "", stderr: "systemctl not found" };
  }
  const result: SpawnSyncReturns<string> = spawnSync(bin, [...args], {
    encoding: "utf8",
    shell: false,
    timeout: 5_000,
    stdio: ["ignore", "pipe", "pipe"],
  });
  return {
    status: result.error ? 1 : result.status,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

function verifySystemdRestartSupervision(
  invocationId: string,
  expectedUid: number | null,
  runtime?: HostBrokerUpdateRuntime,
): boolean {
  if (!SYSTEMD_INVOCATION_ID_RE.test(invocationId)) {
    return false;
  }
  let cgroupText: string;
  try {
    cgroupText = runtime?.readCgroupFn ? runtime.readCgroupFn() : readFileSync("/proc/self/cgroup", "utf8");
  } catch {
    return false;
  }
  const parsed = parseSystemdServiceFromCgroup(cgroupText, expectedUid);
  if (!parsed) return false;

  const runner = runtime?.systemctlFn ?? defaultSystemctlRunner;
  const args = [
    ...(parsed.isUserService ? ["--user"] : []),
    "show",
    "--no-pager",
    "--property=Id,ActiveState,SubState,InvocationID,Restart,RestartPreventExitStatus,MainPID",
    "--",
    parsed.unitName,
  ];
  let result: SystemctlResult;
  try {
    result = runner(args);
  } catch {
    return false;
  }
  if (result.status !== 0) return false;

  const props = new Map<string, string>();
  for (const rawLine of result.stdout.split(/\r?\n/)) {
    const eq = rawLine.indexOf("=");
    if (eq <= 0) continue;
    const key = rawLine.slice(0, eq).trim();
    const val = rawLine.slice(eq + 1).trim();
    props.set(key, val);
  }

  if (props.get("Id") !== parsed.unitName) return false;
  if (props.get("ActiveState") !== "active" || props.get("SubState") !== "running") return false;
  if (props.get("InvocationID") !== invocationId) return false;
  // Require Restart=always strictly and ensure RestartPreventExitStatus does not suppress clean exit (0).
  if (props.get("Restart") !== "always") return false;
  if (!isSafeRestartPreventExitStatus(props.get("RestartPreventExitStatus"))) return false;

  const currentPid = runtime?.pid ?? process.pid;
  const mainPidRaw = props.get("MainPID");
  const mainPid = mainPidRaw !== undefined && /^\d+$/.test(mainPidRaw) ? Number(mainPidRaw) : NaN;
  if (!Number.isSafeInteger(mainPid) || mainPid <= 0 || mainPid !== currentPid) {
    return false;
  }

  return true;
}

/**
 * Determine whether this host process runs under a managed service supervisor verified to
 * restart `cswarm host run` on clean exit (0) after a verified binary replacement.
 */
export function detectHostUpdateRestartMode(
  stateDir: string,
  runtime?: HostBrokerUpdateRuntime,
): HostUpdateRestartMode {
  if (runtime?.restartMode) {
    return runtime.restartMode;
  }
  const platform = runtime?.platform ?? process.platform;
  const env = runtime?.env ?? process.env;
  const getuid = runtime?.getuid ?? runtime?.updateDeps?.getuid ?? defaultGetUid;
  const expectedUid = getuid();
  const execScriptPath = runtime?.execScriptPath ?? runtime?.updateDeps?.execScriptPath ?? process.argv[1] ?? "";

  if (platform === "darwin") {
    const readMarker = runtime?.readLaunchdMarkerFn ?? readLaunchdAgentMarker;
    let marker: LaunchdAgentMarkerRecord | null = null;
    try {
      marker = readMarker(stateDir);
    } catch {
      marker = null;
    }
    if (marker) {
      const markerState = canonicalPathSafe(marker.stateDir);
      const currentState = canonicalPathSafe(stateDir);
      const xpcService = typeof env.XPC_SERVICE_NAME === "string" ? env.XPC_SERVICE_NAME.trim() : "";
      const underLaunchd = xpcService.length > 0 && xpcService === marker.label;
      if (
        markerState === currentState &&
        underLaunchd &&
        isAbsolute(marker.plistPath) &&
        basename(marker.plistPath) === `${marker.label}.plist`
      ) {
        const plistXml = readOwnerTrustedLaunchdPlist(marker.plistPath, expectedUid, runtime);
        if (
          plistXml !== null &&
          verifyLaunchdPlistRestartSupervision({
            xml: plistXml,
            expectedLabel: marker.label,
            currentStateDir: currentState,
            execScriptPath,
          }) &&
          verifyLoadedLaunchdJobSupervision({
            expectedUid,
            expectedLabel: marker.label,
            expectedPlistPath: marker.plistPath,
            currentPid: runtime?.pid ?? process.pid,
            runtime,
          })
        ) {
          return "launchd";
        }
      }
    }
    return "unmanaged";
  }

  if (platform === "linux") {
    const invocationId = typeof env.INVOCATION_ID === "string" ? env.INVOCATION_ID.trim() : "";
    if (invocationId.length > 0 && verifySystemdRestartSupervision(invocationId, expectedUid, runtime)) {
      return "systemd";
    }
    return "unmanaged";
  }

  return "unmanaged";
}

function defaultGetUid(): number | null {
  return typeof process.getuid === "function" ? process.getuid() : null;
}

export function evaluateHostUpdateEligibility(input: {
  readonly stateDir: string;
  readonly policy: HostPolicy;
  readonly hostProfile?: HostProfile;
  readonly runtime?: HostBrokerUpdateRuntime;
}): HostUpdateEligibility {
  const runtime = input.runtime;
  const rawCurrentVersion = runtime?.currentVersion ?? runtime?.updateDeps?.currentVersion ?? CLI_BUILD_VERSION;
  const parsedCurrent = parseStrictSemver(rawCurrentVersion);
  const cliVersion = parsedCurrent?.raw ?? null;
  const restartMode = detectHostUpdateRestartMode(input.stateDir, runtime);
  const existsFn = runtime?.existsSyncFn ?? existsSync;

  const refuse = (
    refusalCode: string,
    refusalMessage: string,
    refusalStatus: number,
    installKind: InstallKind | null = null,
  ): HostUpdateEligibility => ({
    eligible: false,
    cliVersion,
    restartMode,
    installKind,
    refusalCode,
    refusalMessage,
    refusalStatus,
  });

  if (input.hostProfile === "hardened" || detectHardenedHostSentinels(input.stateDir, existsFn)) {
    return refuse(
      "host_update_hardened_forbidden",
      "Remote host updates are forbidden on hardened hosts.",
      403,
    );
  }
  if (input.hostProfile === "embedded") {
    return refuse(
      "host_update_embedded_forbidden",
      "Embedded Desktop hosts update through the Desktop app updater, not host.update.",
      403,
    );
  }
  if (input.hostProfile !== "standard") {
    return refuse(
      "host_update_profile_forbidden",
      "Remote host updates require an explicitly identified standard host runtime.",
      403,
    );
  }

  const getuid = runtime?.getuid ?? runtime?.updateDeps?.getuid ?? defaultGetUid;
  if (getuid() === 0) {
    return refuse(
      "host_update_root_forbidden",
      "Remote host updates are forbidden when running as root (uid 0).",
      403,
    );
  }

  if (input.policy.allow_host_update !== true) {
    return refuse(
      "host_update_denied",
      "Remote host updates are disabled by host policy.json (allow_host_update is false).",
      403,
    );
  }

  if (!cliVersion) {
    return refuse(
      "host_update_invalid_current_version",
      "Running host CLI version is not a valid strict semver string.",
      500,
    );
  }

  const scriptPath = runtime?.execScriptPath ?? runtime?.updateDeps?.execScriptPath ?? process.argv[1] ?? "";
  if (!scriptPath) {
    return refuse(
      "host_update_unverified_install",
      "Cannot determine the running cswarm install path for host.update.",
      409,
    );
  }
  const install = detectInstallKind(scriptPath, {
    lstatSyncImpl: runtime?.updateDeps?.lstatSyncImpl,
    realpathSyncImpl: runtime?.updateDeps?.realpathSyncImpl,
    existsSyncImpl: runtime?.updateDeps?.existsSyncImpl,
  });
  if (install.kind === "dev") {
    return refuse(
      "host_update_dev_checkout_refused",
      "Refusing remote host update on a development checkout.",
      409,
      install.kind,
    );
  }
  if (install.kind === "standalone") {
    try {
      assertSafeStandaloneTarget(install.targetPath, {
        lstatSyncImpl: runtime?.updateDeps?.lstatSyncImpl,
        readlinkSyncImpl: runtime?.updateDeps?.readlinkSyncImpl,
        getuid,
      });
    } catch (err) {
      const detail = err instanceof UpdateError ? err.code : "unsafe_target";
      return refuse(
        "host_update_unverified_install",
        `Refusing remote host update: standalone install path failed safety check (${detail}).`,
        403,
        install.kind,
      );
    }
  } else {
    try {
      resolveNpmInstallLayout(install.resolvedPath, runtime?.platform ?? runtime?.updateDeps?.platform ?? process.platform);
    } catch (err) {
      const detail = err instanceof UpdateError ? err.code : "unsafe_npm_layout";
      return refuse(
        "host_update_unverified_install",
        `Refusing remote host update: npm install layout failed safety check (${detail}).`,
        403,
        install.kind,
      );
    }
  }

  if (restartMode === "unmanaged" || !runtime?.requestRestart) {
    return refuse(
      "host_update_unmanaged_runtime",
      "Refusing remote host update: host is not running under a managed LaunchAgent or systemd supervisor.",
      409,
      install.kind,
    );
  }

  return {
    eligible: true,
    cliVersion,
    restartMode,
    installKind: install.kind,
  };
}

function mapUpdateErrorToRefusal(err: UpdateError): HostUpdateRefusalError {
  const codeMap: Readonly<Record<UpdateErrorCode, { readonly code: string; readonly status: number; readonly message: string }>> = {
    invalid_version: { code: "invalid_host_update_version", status: 400, message: "Target host version is invalid." },
    invalid_current_version: { code: "host_update_invalid_current_version", status: 500, message: "Current host version is invalid." },
    downgrade_refused: { code: "host_update_downgrade_refused", status: 400, message: "Host update downgrade is forbidden." },
    dev_checkout_refused: { code: "host_update_dev_checkout_refused", status: 409, message: "Development checkout cannot self-update." },
    symlink_target_refused: { code: "host_update_unverified_install", status: 403, message: "Symlink CLI binary cannot be self-updated." },
    symlink_directory_refused: { code: "host_update_unverified_install", status: 403, message: "Symlink install directory cannot be self-updated." },
    invalid_target_path: { code: "host_update_unverified_install", status: 403, message: "Installed CLI target path failed verification." },
    invalid_target_directory: { code: "host_update_unverified_install", status: 403, message: "Installed CLI directory failed verification." },
    directory_not_owned: { code: "host_update_unverified_install", status: 403, message: "Installed CLI directory ownership check failed." },
    directory_world_writable: { code: "host_update_unverified_install", status: 403, message: "Installed CLI directory is world-writable." },
    directory_group_writable: { code: "host_update_unverified_install", status: 403, message: "Installed CLI directory is group-writable." },
    target_not_owned: { code: "host_update_unverified_install", status: 403, message: "Installed CLI binary ownership check failed." },
    target_world_writable: { code: "host_update_unverified_install", status: 403, message: "Installed CLI binary is world-writable." },
    target_group_writable: { code: "host_update_unverified_install", status: 403, message: "Installed CLI binary is group-writable." },
    untrusted_release_url: { code: "host_update_untrusted_source", status: 403, message: "Release download URL failed pinned source verification." },
    network_error: { code: "host_update_network_error", status: 502, message: "Host could not download verified release artifacts." },
    release_not_found: { code: "host_update_release_not_found", status: 404, message: "Requested CommonSwarm CLI release was not found." },
    invalid_release_metadata: { code: "host_update_invalid_metadata", status: 502, message: "Release metadata failed validation." },
    checksum_malformed: { code: "host_update_checksum_failed", status: 502, message: "Release checksum metadata was malformed." },
    checksum_mismatch: { code: "host_update_checksum_failed", status: 502, message: "Release SHA-256 checksum verification failed." },
    provenance_verification_failed: { code: "host_update_provenance_failed", status: 502, message: "Release signature provenance verification failed." },
    concurrent_update_conflict: { code: "host_update_in_flight", status: 409, message: "Installed CLI changed concurrently during update." },
    invalid_binary: { code: "host_update_invalid_binary", status: 502, message: "Downloaded release binary failed integrity verification." },
    npm_install_failed: { code: "host_update_install_failed", status: 502, message: "Verified npm package installation failed." },
    replace_failed: { code: "host_update_install_failed", status: 502, message: "Atomic binary replacement failed." },
  };
  const mapped = codeMap[err.code];
  return new HostUpdateRefusalError(mapped.code, mapped.message, mapped.status);
}

/**
 * Single-flight coordinator for signed `host.update` commands inside `HostBroker`.
 */
export class HostUpdateCoordinator {
  private inFlight = false;
  private restartScheduled = false;
  private restartTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(
    private readonly options: {
      readonly stateDir: string;
      readonly hostProfile?: HostProfile;
      readonly getPolicy: () => HostPolicy;
      readonly runtime?: HostBrokerUpdateRuntime;
    },
  ) {}

  close(): void {
    if (this.restartTimer !== null) {
      clearTimeout(this.restartTimer);
      this.restartTimer = null;
    }
  }

  isBusy(): boolean {
    return this.inFlight || this.restartScheduled;
  }

  /**
   * Read-only host update descriptor for remote owner stock sessions.
   * Returns null for non-standard hosts (hardened, embedded, or unknown profile).
   */
  getFleetDescriptor(): { readonly cliVersion: string; readonly eligible: boolean } | null {
    if (this.options.hostProfile !== "standard") {
      return null;
    }
    const eligibility = evaluateHostUpdateEligibility({
      stateDir: this.options.stateDir,
      policy: this.options.getPolicy(),
      hostProfile: this.options.hostProfile,
      runtime: this.options.runtime,
    });
    if (!eligibility.cliVersion) {
      return null;
    }
    return {
      cliVersion: eligibility.cliVersion,
      eligible: eligibility.eligible && !this.restartScheduled,
    };
  }

  async execute(input: {
    readonly commandId: string;
    readonly rawPayload: unknown;
    readonly revalidateAuthority: () => void;
  }): Promise<HostUpdateAck> {
    input.revalidateAuthority();
    const { target_version: targetVersion } = parseHostUpdatePayload(input.rawPayload);

    if (this.restartScheduled) {
      throw new HostUpdateRefusalError(
        "host_update_restart_pending",
        "A host update has already completed and restart is pending.",
        409,
      );
    }
    if (this.inFlight) {
      throw new HostUpdateRefusalError(
        "host_update_in_flight",
        "Another host update is already in progress on this host.",
        409,
      );
    }

    const preflight = evaluateHostUpdateEligibility({
      stateDir: this.options.stateDir,
      policy: this.options.getPolicy(),
      hostProfile: this.options.hostProfile,
      runtime: this.options.runtime,
    });
    if (!preflight.eligible || !preflight.cliVersion || preflight.restartMode === "unmanaged") {
      throw new HostUpdateRefusalError(
        preflight.refusalCode ?? "host_update_denied",
        preflight.refusalMessage ?? "Host update is unavailable on this host.",
        preflight.refusalStatus ?? 403,
      );
    }

    const cmp = compareSemver(targetVersion, preflight.cliVersion);
    if (cmp === 0) {
      throw new HostUpdateRefusalError(
        "host_update_already_current",
        `Host is already running CommonSwarm CLI ${preflight.cliVersion}.`,
        409,
      );
    }
    if (cmp < 0) {
      throw new HostUpdateRefusalError(
        "host_update_downgrade_refused",
        `Refusing to downgrade host CLI from ${preflight.cliVersion} to ${targetVersion}.`,
        400,
      );
    }

    this.inFlight = true;
    try {
      const revalidateLiveFence = (): void => {
        input.revalidateAuthority();
        const liveEligibility = evaluateHostUpdateEligibility({
          stateDir: this.options.stateDir,
          policy: this.options.getPolicy(),
          hostProfile: this.options.hostProfile,
          runtime: this.options.runtime,
        });
        if (!liveEligibility.eligible || liveEligibility.restartMode === "unmanaged") {
          throw new HostUpdateRefusalError(
            liveEligibility.refusalCode ?? "host_update_denied",
            liveEligibility.refusalMessage ?? "Remote host update authority or policy was revoked.",
            liveEligibility.refusalStatus ?? 403,
          );
        }
      };

      const callerBeforeCommit = this.options.runtime?.updateDeps?.beforeCommit;
      const runUpdate = this.options.runtime?.runSelfUpdateFn ?? runSelfUpdate;
      const updateDeps: SelfUpdateDeps = {
        ...this.options.runtime?.updateDeps,
        currentVersion: preflight.cliVersion,
        ...(this.options.runtime?.execScriptPath !== undefined
          ? { execScriptPath: this.options.runtime.execScriptPath }
          : {}),
        ...(this.options.runtime?.platform !== undefined
          ? { platform: this.options.runtime.platform }
          : {}),
        ...(this.options.runtime?.getuid !== undefined
          ? { getuid: this.options.runtime.getuid }
          : {}),
        beforeCommit: () => {
          callerBeforeCommit?.();
          revalidateLiveFence();
        },
      };

      let result;
      try {
        result = await runUpdate(
          {
            version: targetVersion,
            check: false,
            allowDowngrade: false,
          },
          updateDeps,
        );
      } catch (err) {
        if (err instanceof HostUpdateRefusalError) {
          throw err;
        }
        if (err instanceof UpdateError) {
          throw mapUpdateErrorToRefusal(err);
        }
        if (
          err &&
          typeof err === "object" &&
          typeof (err as { code?: unknown }).code === "string" &&
          typeof (err as { httpStatus?: unknown }).httpStatus === "number"
        ) {
          throw err;
        }
        throw new HostUpdateRefusalError(
          "host_update_install_failed",
          "Host self-update failed before completion.",
          502,
        );
      }

      if (!result.updated || result.status !== "updated" || result.target_version !== targetVersion) {
        throw new HostUpdateRefusalError(
          "host_update_not_applied",
          `Host update did not apply version ${targetVersion}.`,
          409,
        );
      }
      if (result.install_kind === "dev") {
        throw new HostUpdateRefusalError(
          "host_update_dev_checkout_refused",
          "Development checkout cannot self-update.",
          409,
        );
      }

      // Revalidate live owner authority, workspace role, and host policy after async install.
      revalidateLiveFence();

      const restartMode: ManagedHostUpdateRestartMode = preflight.restartMode;
      const requestRestart = this.options.runtime?.requestRestart;
      if (!requestRestart) {
        throw new HostUpdateRefusalError(
          "host_update_unmanaged_runtime",
          "Managed host restart handler is unavailable.",
          409,
        );
      }

      this.restartScheduled = true;
      const delayMs = Math.max(
        0,
        Math.min(10_000, this.options.runtime?.restartDelayMs ?? DEFAULT_HOST_UPDATE_RESTART_DELAY_MS),
      );
      const detail: HostUpdateRestartDetail = {
        fromVersion: result.current_version,
        targetVersion: result.target_version,
        restartMode,
      };
      this.restartTimer = setTimeout(() => {
        this.restartTimer = null;
        try {
          revalidateLiveFence();
        } catch {
          this.restartScheduled = false;
          return;
        }
        try {
          void Promise.resolve(requestRestart(detail)).catch(() => undefined);
        } catch {
          // Best-effort deferred restart invocation.
        }
      }, delayMs);
      this.restartTimer.unref?.();

      return {
        ok: true,
        command_id: input.commandId,
        updated: true,
        from_version: result.current_version,
        target_version: result.target_version,
        install_kind: result.install_kind,
        source_repo: result.source_repo,
        ...(result.sha256 ? { sha256: result.sha256 } : {}),
        restart_scheduled: true,
        restart_mode: restartMode,
      };
    } finally {
      this.inFlight = false;
    }
  }
}
