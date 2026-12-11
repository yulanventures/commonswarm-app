/**
 * Unprivileged per-user macOS LaunchAgent (`~/Library/LaunchAgents`) installer and controller
 * for running `cswarm host run --owner-attach` as a persistent background daemon that outlives
 * CommonSwarm Desktop quits and app updates.
 *
 * Security invariants:
 * - Strictly per-user (`gui/<uid>`), strictly non-root (`uid === 0` refused), strictly
 *   `~/Library/LaunchAgents` (NEVER `/Library/LaunchDaemons` or `/opt/commonswarm`).
 * - Refuses installation if a hardened 3-UID `/opt/commonswarm` host install is detected.
 * - ZERO secrets in the LaunchAgent plist (`ownerAuthToken`, engine bearer tokens,
 *   `readinessSecret`, and `bootstrapSecret` are generated per boot in memory / FD-3 only).
 * - Validates engine bundle (`verifyBundledEngineDirectory`), executables, paths, XML escaping,
 *   symlink-free `LaunchAgents` directory ownership/permissions, and enrolled `0700` state dir
 *   fail-closed before writing or loading any plist.
 */
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  accessSync,
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readlinkSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { HostBrokerError } from "../broker/broker.js";
import { verifyBundledEngineDirectory, type VerifiedEngineManifest } from "../engine-adapter/embedded-launcher.js";
import { getBrokerOwnerStatus, isBrokerUnavailableError } from "./owner-ipc.js";
import {
  canonicalAttachCloudOrigin,
  LAUNCHD_AGENT_MARKER_FILENAME,
  readLaunchdAgentMarker,
  removePrivateOwnerFileIfMatches,
  verifyLocalOwnerAttachFile,
  writePrivateOwnerFile0600,
  type LaunchdAgentMarkerRecord,
} from "./owner-attach.js";
import {
  defaultHostStateDir,
  readHostEnrollmentFile,
  readHostIdentityFile,
  readRequiredHostPolicyFile,
  resolveHostStatePaths,
} from "./state.js";

export const DEFAULT_HOST_LAUNCHD_LABEL = "com.commonswarm.host";
export const DEFAULT_MACOS_BUNDLED_ENGINE_DIR = "/Applications/CommonSwarm.app/Contents/Resources/engine";

const LAUNCHD_LABEL_RE = /^com\.commonswarm\.host(?:\.[a-z0-9][a-z0-9_-]{0,47})?$/;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const HARDENED_INSTALL_SENTINELS = [
  "/opt/commonswarm/ipc/owner/owner.sock",
  "/opt/commonswarm/pf-stamp/engine-pf.json",
] as const;

export interface LaunchctlResult {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
}

export type LaunchctlRunner = (args: readonly string[]) => LaunchctlResult;

export interface LaunchdStatLike {
  readonly uid: number;
  readonly mode: number;
  isSymbolicLink(): boolean;
  isDirectory(): boolean;
  isFile(): boolean;
}

export type LaunchdLstatFn = (path: string) => LaunchdStatLike;

export interface LaunchdHostEnvironmentOptions {
  readonly stateDir?: string;
  readonly desktop?: boolean;
  readonly label?: string;
  readonly userHome?: string;
  readonly platform?: NodeJS.Platform;
  readonly uid?: number;
  readonly existsFn?: (path: string) => boolean;
  readonly lstatFn?: LaunchdLstatFn;
  readonly readlinkFn?: (path: string) => string;
  readonly launchctl?: LaunchctlRunner;
}

export interface InstallHostLaunchAgentOptions extends LaunchdHostEnvironmentOptions {
  readonly engineDir?: string;
  readonly apiUrl?: string;
  readonly anonKey?: string;
  readonly relayUrl?: string;
  readonly nodeExecPath?: string;
  readonly cliEntryPath?: string;
  readonly load?: boolean;
  readonly verifyEngineDirFn?: typeof verifyBundledEngineDirectory;
  readonly realpathFn?: (path: string) => string;
  readonly accessFn?: (path: string, mode: number) => void;
  readonly nowMs?: () => number;
}

export interface HostLaunchAgentSpec {
  readonly label: string;
  readonly nodeExecPath: string;
  readonly cliEntryPath: string;
  readonly stateDir: string;
  readonly engineDir: string;
  readonly apiUrl: string;
  readonly relayUrl: string;
  readonly userHome: string;
  readonly stdoutLogPath: string;
  readonly stderrLogPath: string;
}

export interface InstallHostLaunchAgentResult {
  readonly ok: true;
  readonly label: string;
  readonly plistPath: string;
  readonly stateDir: string;
  readonly engineDir: string;
  readonly enginePinnedCommit: string;
  readonly engineSha256: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly ownerUserId: string;
  readonly loaded: boolean;
  readonly stdoutLogPath: string;
  readonly stderrLogPath: string;
}

export interface UninstallHostLaunchAgentResult {
  readonly ok: true;
  readonly label: string;
  readonly plistPath: string;
  readonly stateDir: string;
  readonly removedPlist: boolean;
  readonly removedMarker: boolean;
  readonly unloaded: boolean;
}

export interface ControlHostLaunchAgentResult {
  readonly ok: true;
  readonly action: "start" | "stop" | "restart";
  readonly label: string;
  readonly plistPath: string;
  readonly stateDir: string;
  readonly domainTarget: string;
}

export interface HostLaunchAgentStatusResult {
  readonly label: string;
  readonly plistPath: string;
  readonly stateDir: string;
  readonly installed: boolean;
  readonly marker: LaunchdAgentMarkerRecord | null;
  readonly launchdLoaded: boolean;
  readonly launchdPid: number | null;
  readonly launchdState: string | null;
  readonly ownerAttachReady: boolean;
  readonly ownerAttachPid: number | null;
  readonly brokerReachable: boolean;
  readonly deviceId: string | null;
  readonly deviceGeneration: number | null;
}

export function resolveDesktopHostStateDir(userHome: string = homedir()): string {
  return join(resolve(userHome), "Library", "Application Support", "CommonSwarm", "host");
}

export function validateLaunchdLabel(rawLabel?: string): string {
  const label = (rawLabel?.trim() || DEFAULT_HOST_LAUNCHD_LABEL);
  if (!LAUNCHD_LABEL_RE.test(label)) {
    throw new HostBrokerError(
      "invalid_launchd_label",
      `LaunchAgent label must match ${LAUNCHD_LABEL_RE.source} (got "${label}").`,
      400,
    );
  }
  return label;
}

export function resolveLaunchAgentPaths(options: {
  readonly userHome?: string;
  readonly label?: string;
  readonly stateDir?: string;
  readonly desktop?: boolean;
}): {
  readonly userHome: string;
  readonly label: string;
  readonly launchAgentsDir: string;
  readonly plistPath: string;
  readonly stateDir: string;
} {
  const userHome = resolve(options.userHome ?? homedir());
  if (!isAbsolute(userHome) || CONTROL_CHARS_RE.test(userHome)) {
    throw new HostBrokerError("invalid_user_home", "User home directory must be a clean absolute path.", 400);
  }
  const label = validateLaunchdLabel(options.label);
  const launchAgentsDir = join(userHome, "Library", "LaunchAgents");
  const plistPath = join(launchAgentsDir, `${label}.plist`);
  const stateDir = options.stateDir?.trim()
    ? resolve(options.stateDir.trim())
    : options.desktop === true
      ? resolveDesktopHostStateDir(userHome)
      : resolve(defaultHostStateDir());
  if (!isAbsolute(stateDir) || CONTROL_CHARS_RE.test(stateDir)) {
    throw new HostBrokerError("invalid_state_dir", "Host state directory must be a clean absolute path.", 400);
  }
  return { userHome, label, launchAgentsDir, plistPath, stateDir };
}

function escapeXml(value: string): string {
  if (CONTROL_CHARS_RE.test(value)) {
    throw new HostBrokerError("invalid_plist_value", "LaunchAgent plist values must not contain control characters.", 400);
  }
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function assertCleanHttpsOrLoopbackUrl(raw: string, label: string): string {
  const trimmed = raw.trim();
  if (!trimmed || CONTROL_CHARS_RE.test(trimmed)) {
    throw new HostBrokerError("invalid_url", `${label} must be a valid URL.`, 400);
  }
  if (trimmed.includes("?") || trimmed.includes("#")) {
    throw new HostBrokerError("invalid_url", `${label} must not contain query parameters or fragments.`, 400);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new HostBrokerError("invalid_url", `${label} must be a valid URL.`, 400);
  }
  if (parsed.username || parsed.password) {
    throw new HostBrokerError("invalid_url", `${label} must not embed credentials.`, 400);
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    throw new HostBrokerError("invalid_url", `${label} must not contain query parameters or fragments.`, 400);
  }
  const isLoopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw new HostBrokerError("invalid_url", `${label} must use https:// (or loopback http:// for local testing).`, 400);
  }
  if (parsed.pathname !== "/" && parsed.pathname !== "") {
    throw new HostBrokerError("invalid_url", `${label} must be a bare origin without path segments.`, 400);
  }
  return parsed.origin;
}

function assertCleanRelayWssUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed || CONTROL_CHARS_RE.test(trimmed)) {
    throw new HostBrokerError("invalid_relay_url", "Relay URL must be a valid wss:// URL.", 400);
  }
  if (trimmed.includes("?") || trimmed.includes("#")) {
    throw new HostBrokerError("invalid_relay_url", "Relay URL must not contain query parameters or fragments.", 400);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new HostBrokerError("invalid_relay_url", "Relay URL must be a valid wss:// URL.", 400);
  }
  if (parsed.username || parsed.password) {
    throw new HostBrokerError("invalid_relay_url", "Relay URL must not embed credentials.", 400);
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    throw new HostBrokerError("invalid_relay_url", "Relay URL must not contain query parameters or fragments.", 400);
  }
  const isLoopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "[::1]";
  if (parsed.protocol !== "wss:" && !(parsed.protocol === "ws:" && isLoopback)) {
    throw new HostBrokerError("invalid_relay_url", "Relay URL must use wss:// (or loopback ws:// for local testing).", 400);
  }
  if (
    (parsed.pathname !== "/relay/v1" && !parsed.pathname.startsWith("/relay/v1/")) ||
    parsed.pathname.split("/").some((segment) => segment === "..")
  ) {
    throw new HostBrokerError("invalid_relay_url", `Relay URL path must target /relay/v1 (got ${parsed.pathname}).`, 400);
  }
  return `${parsed.origin}${parsed.pathname}`;
}

export function buildHostLaunchAgentPlistXml(spec: HostLaunchAgentSpec): string {
  const label = validateLaunchdLabel(spec.label);
  const apiUrl = assertCleanHttpsOrLoopbackUrl(spec.apiUrl, "API URL");
  const relayUrl = assertCleanRelayWssUrl(spec.relayUrl);
  for (const [name, p] of [
    ["nodeExecPath", spec.nodeExecPath],
    ["cliEntryPath", spec.cliEntryPath],
    ["stateDir", spec.stateDir],
    ["engineDir", spec.engineDir],
    ["userHome", spec.userHome],
    ["stdoutLogPath", spec.stdoutLogPath],
    ["stderrLogPath", spec.stderrLogPath],
  ] as const) {
    if (!isAbsolute(p) || CONTROL_CHARS_RE.test(p)) {
      throw new HostBrokerError("invalid_plist_value", `${name} must be a clean absolute path.`, 400);
    }
  }

  const nodeBinDir = dirname(spec.nodeExecPath);
  const safePathEntries = Array.from(
    new Set([
      nodeBinDir,
      "/opt/homebrew/bin",
      "/usr/local/bin",
      "/usr/bin",
      "/bin",
      "/usr/sbin",
      "/sbin",
      join(spec.userHome, ".local", "bin"),
      join(spec.userHome, "bin"),
    ]),
  ).join(":");

  const programArgs = [
    spec.nodeExecPath,
    spec.cliEntryPath,
    "host",
    "run",
    "--role",
    "all",
    "--state-dir",
    spec.stateDir,
    "--engine-dir",
    spec.engineDir,
    "--url",
    apiUrl,
    "--relay-url",
    relayUrl,
    "--owner-attach",
  ];

  const argsXml = programArgs.map((arg) => `    <string>${escapeXml(arg)}</string>`).join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${escapeXml(label)}</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>ProcessType</key>
  <string>Interactive</string>
  <key>ProgramArguments</key>
  <array>
${argsXml}
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key>
    <string>${escapeXml(spec.userHome)}</string>
    <key>PATH</key>
    <string>${escapeXml(safePathEntries)}</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>StandardOutPath</key>
  <string>${escapeXml(spec.stdoutLogPath)}</string>
  <key>StandardErrorPath</key>
  <string>${escapeXml(spec.stderrLogPath)}</string>
</dict>
</plist>
`;
}

function defaultLaunchctlRunner(args: readonly string[]): LaunchctlResult {
  try {
    const stdout = execFileSync("/bin/launchctl", [...args], {
      encoding: "utf8",
      timeout: 15_000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { status: 0, stdout, stderr: "" };
  } catch (err) {
    const e = err as { status?: number; stdout?: Buffer | string; stderr?: Buffer | string; message?: string };
    return {
      status: typeof e.status === "number" ? e.status : 1,
      stdout: typeof e.stdout === "string" ? e.stdout : Buffer.isBuffer(e.stdout) ? e.stdout.toString("utf8") : "",
      stderr: typeof e.stderr === "string" ? e.stderr : Buffer.isBuffer(e.stderr) ? e.stderr.toString("utf8") : (e.message ?? ""),
    };
  }
}

function assertUnprivilegedMacosUser(options: LaunchdHostEnvironmentOptions): number {
  const platform = options.platform ?? process.platform;
  if (platform !== "darwin") {
    throw new HostBrokerError(
      "launchd_unsupported_platform",
      `Unprivileged LaunchAgent management is supported on macOS only (current platform: ${platform}).`,
      400,
    );
  }
  const uid = options.uid ?? process.getuid?.();
  if (typeof uid !== "number" || !Number.isSafeInteger(uid) || uid <= 0) {
    throw new HostBrokerError(
      "root_forbidden",
      "Per-user LaunchAgent commands must run as a regular non-root user (do not use sudo).",
      403,
    );
  }
  return uid;
}

const MAX_ANCESTOR_SYMLINK_HOPS = 16;

interface VerifiedLaunchAgentsChain {
  readonly exists: boolean;
  readonly canonicalHome: string;
  readonly canonicalLaunchAgentsDir: string | null;
  readonly canonicalPlistPath: string | null;
}

function verifyTrustedDirectoryChainToHome(
  rawHome: string,
  uid: number,
  options: { readonly lstatFn?: LaunchdLstatFn; readonly readlinkFn?: (path: string) => string },
): string {
  if (!isAbsolute(rawHome) || CONTROL_CHARS_RE.test(rawHome)) {
    throw new HostBrokerError("invalid_user_home", "User home directory must be a clean absolute path.", 400);
  }
  const rawSegments = rawHome.split("/").filter((seg) => seg.length > 0 && seg !== ".");
  if (rawSegments.length < 1 || rawSegments.some((seg) => seg === "..")) {
    throw new HostBrokerError("invalid_user_home", "User home directory must not contain traversal segments.", 400);
  }
  const lstat = options.lstatFn ?? lstatSync;
  const readlink = options.readlinkFn ?? readlinkSync;
  const checkPosixPerms = process.platform !== "win32" || options.lstatFn !== undefined;

  if (checkPosixPerms) {
    const rootStat = lstat("/");
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory() || rootStat.uid !== 0 || (rootStat.mode & 0o022) !== 0) {
      throw new HostBrokerError("untrusted_launchagents_owner", "Filesystem root failed LaunchAgents ancestry check.", 403);
    }
  }

  let remaining = [...rawSegments];
  let currentPath = "/";
  let symlinkHops = 0;

  while (remaining.length > 0) {
    const segment = remaining.shift()!;
    const isFinal = remaining.length === 0;
    const nextPath = currentPath === "/" ? `/${segment}` : join(currentPath, segment);
    const st = lstat(nextPath);

    if (st.isSymbolicLink()) {
      if (isFinal) {
        throw new HostBrokerError("symlink_refused", `User home directory must not be a symlink: ${nextPath}`, 403);
      }
      if (checkPosixPerms && st.uid !== 0) {
        throw new HostBrokerError(
          "symlink_refused",
          `User home ancestor symlink must be root-owned: ${nextPath} (uid=${st.uid})`,
          403,
        );
      }
      symlinkHops += 1;
      if (symlinkHops > MAX_ANCESTOR_SYMLINK_HOPS) {
        throw new HostBrokerError("symlink_refused", `User home path exceeded symlink hop limit: ${rawHome}`, 403);
      }
      const target = readlink(nextPath);
      if (!target || CONTROL_CHARS_RE.test(target)) {
        throw new HostBrokerError("symlink_refused", `Invalid user home ancestor symlink target at ${nextPath}`, 403);
      }
      const resolvedAncestor = isAbsolute(target) ? resolve(target) : resolve(currentPath, target);
      const resolvedSegments = resolvedAncestor.split("/").filter((seg) => seg.length > 0 && seg !== ".");
      if (resolvedSegments.some((seg) => seg === "..")) {
        throw new HostBrokerError("invalid_user_home", `Invalid symlink resolution at ${nextPath}`, 403);
      }
      remaining = [...resolvedSegments, ...remaining];
      currentPath = "/";
      continue;
    }

    if (!st.isDirectory()) {
      throw new HostBrokerError("symlink_refused", `LaunchAgents ancestor must be a directory: ${nextPath}`, 403);
    }
    if (checkPosixPerms) {
      if (isFinal) {
        if (st.uid !== uid) {
          throw new HostBrokerError("untrusted_launchagents_owner", `User home must be owned by current user: ${nextPath}`, 403);
        }
        if ((st.mode & 0o022) !== 0) {
          throw new HostBrokerError("insecure_launchagents_mode", `User home must not be group- or world-writable: ${nextPath}`, 403);
        }
      } else {
        if (st.uid !== 0 && st.uid !== uid) {
          throw new HostBrokerError("untrusted_launchagents_owner", `User home ancestor must be owned by root or current user: ${nextPath}`, 403);
        }
        if ((st.mode & 0o022) !== 0) {
          const isRootStickyHigher = st.uid === 0 && (st.mode & 0o1000) !== 0;
          if (!isRootStickyHigher) {
            throw new HostBrokerError("insecure_launchagents_mode", `User home ancestor must not be group- or world-writable: ${nextPath}`, 403);
          }
        }
      }
    }
    currentPath = nextPath;
  }

  return currentPath;
}

function verifyLaunchAgentsAncestry(
  userHome: string,
  uid: number,
  options: {
    readonly label: string;
    readonly createIfMissing: boolean;
    readonly lstatFn?: LaunchdLstatFn;
    readonly readlinkFn?: (path: string) => string;
  },
): VerifiedLaunchAgentsChain {
  const lstat = options.lstatFn ?? lstatSync;
  const checkPosixPerms = process.platform !== "win32" || options.lstatFn !== undefined;
  const canonicalHome = verifyTrustedDirectoryChainToHome(userHome, uid, options);
  const libraryDir = join(canonicalHome, "Library");
  const launchAgentsDir = join(libraryDir, "LaunchAgents");

  for (const dir of [libraryDir, launchAgentsDir]) {
    let st: LaunchdStatLike | null = null;
    try {
      st = lstat(dir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") throw err;
    }
    if (st === null) {
      if (!options.createIfMissing) {
        return {
          exists: false,
          canonicalHome,
          canonicalLaunchAgentsDir: null,
          canonicalPlistPath: null,
        };
      }
      mkdirSync(dir, { mode: 0o700 });
      st = lstat(dir);
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new HostBrokerError("symlink_refused", `LaunchAgents path must not be a symlink: ${dir}`, 403);
    }
    if (checkPosixPerms) {
      if (st.uid !== uid) {
        throw new HostBrokerError("untrusted_launchagents_owner", `Directory must be owned by current user: ${dir}`, 403);
      }
      if ((st.mode & 0o022) !== 0) {
        throw new HostBrokerError("insecure_launchagents_mode", `Directory must not be group- or world-writable: ${dir}`, 403);
      }
    }
  }

  return {
    exists: true,
    canonicalHome,
    canonicalLaunchAgentsDir: launchAgentsDir,
    canonicalPlistPath: join(launchAgentsDir, `${options.label}.plist`),
  };
}

function verifyExistingLaunchAgentPlist(
  plistPath: string,
  uid: number,
  options: { readonly requireExists: boolean; readonly lstatFn?: LaunchdLstatFn },
): boolean {
  const lstat = options.lstatFn ?? lstatSync;
  const checkPosixPerms = process.platform !== "win32" || options.lstatFn !== undefined;
  let st: LaunchdStatLike;
  try {
    st = lstat(plistPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
      if (options.requireExists) {
        throw new HostBrokerError(
          "launchd_not_installed",
          `LaunchAgent plist not found at ${plistPath}. Run "cswarm host daemon install" first.`,
          404,
        );
      }
      return false;
    }
    throw err;
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new HostBrokerError("symlink_refused", `LaunchAgent plist must be a regular non-symlink file: ${plistPath}`, 403);
  }
  if (checkPosixPerms) {
    if (st.uid !== uid) {
      throw new HostBrokerError("untrusted_plist_owner", `LaunchAgent plist must be owned by current user: ${plistPath}`, 403);
    }
    if ((st.mode & 0o022) !== 0) {
      throw new HostBrokerError("insecure_plist_mode", `LaunchAgent plist must not be group- or world-writable: ${plistPath}`, 403);
    }
  }
  return true;
}

export function verifyTrustedExecutableOrScript(
  rawPath: string,
  uid: number,
  options: {
    readonly requireExecutable: boolean;
    readonly label: string;
    readonly lstatFn?: LaunchdLstatFn;
    readonly realpathFn?: (path: string) => string;
    readonly accessFn?: (path: string, mode: number) => void;
  },
): string {
  if (!isAbsolute(rawPath) || CONTROL_CHARS_RE.test(rawPath)) {
    throw new HostBrokerError("invalid_binary_path", `${options.label} must be a clean absolute path.`, 400);
  }
  const realpath = options.realpathFn ?? realpathSync;
  const lstat = options.lstatFn ?? lstatSync;
  const access = options.accessFn ?? accessSync;
  const canonical = realpath(rawPath);
  if (!isAbsolute(canonical) || CONTROL_CHARS_RE.test(canonical) || canonical.endsWith("/")) {
    throw new HostBrokerError("invalid_binary_path", `${options.label} must resolve to a clean absolute file path.`, 400);
  }
  const segments = canonical.split("/").filter((seg) => seg.length > 0 && seg !== ".");
  if (segments.length < 1 || segments.some((seg) => seg === "..")) {
    throw new HostBrokerError("invalid_binary_path", `${options.label} resolved path is invalid: ${canonical}`, 400);
  }

  const checkPosixPerms = process.platform !== "win32" || options.lstatFn !== undefined;
  if (checkPosixPerms) {
    const rootStat = lstat("/");
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
      throw new HostBrokerError("invalid_binary_dir", `Filesystem root must be a real directory for ${options.label}.`, 403);
    }
    if (rootStat.uid !== 0 || (rootStat.mode & 0o022) !== 0) {
      throw new HostBrokerError("untrusted_binary_ancestor_owner", `Filesystem root failed trust check for ${options.label}.`, 403);
    }
  }

  // Validate full canonical directory ancestry from `/` down to the direct parent for
  // ownership and replacement rights (launchd executes by pathname at load/restart time).
  const dirSegments = segments.slice(0, -1);
  let ancestorPath = "";
  for (let i = 0; i < dirSegments.length; i += 1) {
    ancestorPath = `${ancestorPath}/${dirSegments[i]}`;
    const isDirectParent = i === dirSegments.length - 1;
    const dirStat = lstat(ancestorPath);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
      throw new HostBrokerError(
        "symlink_refused",
        `${options.label} ancestor must be a real non-symlink directory: ${ancestorPath}`,
        403,
      );
    }
    if (checkPosixPerms) {
      if (dirStat.uid !== 0 && dirStat.uid !== uid) {
        throw new HostBrokerError(
          isDirectParent ? "untrusted_binary_parent_owner" : "untrusted_binary_ancestor_owner",
          `${options.label} ${isDirectParent ? "parent" : "ancestor"} directory must be owned by root or current user: ${ancestorPath} (uid=${dirStat.uid})`,
          403,
        );
      }
      if ((dirStat.mode & 0o022) !== 0) {
        const isRootStickyHigherAncestor = !isDirectParent && dirStat.uid === 0 && (dirStat.mode & 0o1000) !== 0;
        if (!isRootStickyHigherAncestor) {
          throw new HostBrokerError(
            isDirectParent ? "insecure_binary_dir" : "insecure_binary_ancestor_mode",
            `${options.label} ${isDirectParent ? "parent" : "ancestor"} directory must not be group- or world-writable: ${ancestorPath}`,
            403,
          );
        }
      }
    }
  }

  const st = lstat(canonical);
  if (!st.isFile() || st.isSymbolicLink()) {
    throw new HostBrokerError("invalid_binary_path", `${options.label} must resolve to a regular file: ${canonical}`, 400);
  }
  if (checkPosixPerms) {
    if (st.uid !== 0 && st.uid !== uid) {
      throw new HostBrokerError("untrusted_binary_owner", `${options.label} must be owned by root or current user: ${canonical}`, 403);
    }
    if ((st.mode & 0o022) !== 0) {
      throw new HostBrokerError("insecure_binary_mode", `${options.label} must not be group- or world-writable: ${canonical}`, 403);
    }
  }
  if (options.requireExecutable) {
    access(canonical, fsConstants.X_OK);
  } else {
    access(canonical, fsConstants.R_OK);
  }
  return canonical;
}

function defaultCliEntryPath(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  return resolve(here, "..", "..", "cli.js");
}

function atomicWritePlist0600(plistPath: string, xml: string): void {
  try {
    const existing = lstatSync(plistPath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new HostBrokerError("symlink_refused", `Refusing to overwrite non-regular LaunchAgent plist: ${plistPath}`, 403);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") throw err;
  }
  const tmpPath = join(dirname(plistPath), `.tmp.plist.${process.pid}.${randomBytes(6).toString("hex")}`);
  const flags =
    fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = openSync(tmpPath, flags, 0o600);
    writeFileSync(fd, xml, "utf8");
    closeSync(fd);
    fd = null;
    if (process.platform !== "win32") {
      chmodSync(tmpPath, 0o600);
    }
    renameSync(tmpPath, plistPath);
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

export function installHostLaunchAgent(
  options: InstallHostLaunchAgentOptions = {},
): InstallHostLaunchAgentResult {
  const uid = assertUnprivilegedMacosUser(options);
  const existsFn = options.existsFn ?? existsSync;
  for (const sentinel of HARDENED_INSTALL_SENTINELS) {
    if (existsFn(sentinel)) {
      throw new HostBrokerError(
        "hardened_host_present",
        `Hardened host installation detected (${sentinel}); refusing to install an unprivileged user LaunchAgent alongside it.`,
        409,
      );
    }
  }

  const paths = resolveLaunchAgentPaths(options);
  const stateStat = lstatSync(paths.stateDir);
  if (stateStat.isSymbolicLink() || !stateStat.isDirectory()) {
    throw new HostBrokerError("invalid_state_dir", `Host state directory must be a real directory: ${paths.stateDir}`, 400);
  }
  if (process.platform !== "win32") {
    if (stateStat.uid !== uid) {
      throw new HostBrokerError("untrusted_state_dir_owner", `Host state directory must be owned by current user: ${paths.stateDir}`, 403);
    }
    if ((stateStat.mode & 0o077) !== 0) {
      throw new HostBrokerError("insecure_state_dir_mode", `Host state directory must be 0700: ${paths.stateDir}`, 403);
    }
  }
  const canonicalStateDir = realpathSync(paths.stateDir);
  const hostPaths = resolveHostStatePaths(canonicalStateDir);
  const identity = readHostIdentityFile(hostPaths);
  const enrollment = readHostEnrollmentFile(hostPaths);
  if (!identity || !enrollment) {
    throw new HostBrokerError(
      "host_not_enrolled",
      `Host identity and enrollment are required in ${canonicalStateDir}. Enroll this host first.`,
      400,
    );
  }
  // Verify policy.json is present and valid before installing a persistent daemon.
  readRequiredHostPolicyFile(hostPaths);

  const apiUrl = assertCleanHttpsOrLoopbackUrl(options.apiUrl ?? enrollment.cloud_url, "API URL");
  const enrollmentOrigin = canonicalAttachCloudOrigin(enrollment.cloud_url);
  const apiOrigin = canonicalAttachCloudOrigin(apiUrl);
  if (!enrollmentOrigin || !apiOrigin || enrollmentOrigin !== apiOrigin) {
    throw new HostBrokerError(
      "cloud_origin_mismatch",
      `API URL origin (${apiOrigin ?? "invalid"}) must match host enrollment cloud_url origin (${enrollmentOrigin ?? "invalid"}).`,
      400,
    );
  }
  const rawRelayUrl = options.relayUrl ?? enrollment.relay_url;
  if (!rawRelayUrl) {
    throw new HostBrokerError(
      "relay_url_required",
      "Relay URL is required (pass --relay-url <wss://.../relay/v1> or enroll with a relay URL).",
      400,
    );
  }
  const relayUrl = assertCleanRelayWssUrl(rawRelayUrl);

  const candidateEngineDir = options.engineDir?.trim() || DEFAULT_MACOS_BUNDLED_ENGINE_DIR;
  const verifyEngineDir = options.verifyEngineDirFn ?? verifyBundledEngineDirectory;
  const verifiedEngine: VerifiedEngineManifest = verifyEngineDir({
    engineDir: candidateEngineDir,
    allowMissingSourceMaps: true,
  });
  const canonicalEngineDir = realpathSync(candidateEngineDir);

  const nodeExecPath = verifyTrustedExecutableOrScript(
    options.nodeExecPath ?? process.execPath,
    uid,
    {
      requireExecutable: true,
      label: "Node runtime",
      lstatFn: options.lstatFn,
      realpathFn: options.realpathFn,
      accessFn: options.accessFn,
    },
  );
  const cliEntryPath = verifyTrustedExecutableOrScript(
    options.cliEntryPath ?? defaultCliEntryPath(),
    uid,
    {
      requireExecutable: false,
      label: "CommonSwarm CLI entrypoint",
      lstatFn: options.lstatFn,
      realpathFn: options.realpathFn,
      accessFn: options.accessFn,
    },
  );

  const logsDir = join(canonicalStateDir, "logs");
  mkdirSync(logsDir, { recursive: true, mode: 0o700 });
  const logsStat = lstatSync(logsDir);
  if (logsStat.isSymbolicLink() || !logsStat.isDirectory()) {
    throw new HostBrokerError("symlink_refused", `Daemon logs directory must not be a symlink: ${logsDir}`, 403);
  }
  if (process.platform !== "win32") {
    chmodSync(logsDir, 0o700);
  }
  const stdoutLogPath = join(logsDir, "host-daemon.stdout.log");
  const stderrLogPath = join(logsDir, "host-daemon.stderr.log");

  const launchAgentsChain = verifyLaunchAgentsAncestry(paths.userHome, uid, {
    label: paths.label,
    createIfMissing: true,
    lstatFn: options.lstatFn,
    readlinkFn: options.readlinkFn,
  });
  const plistPath = launchAgentsChain.canonicalPlistPath!;
  verifyExistingLaunchAgentPlist(plistPath, uid, { requireExists: false, lstatFn: options.lstatFn });

  const xml = buildHostLaunchAgentPlistXml({
    label: paths.label,
    nodeExecPath,
    cliEntryPath,
    stateDir: canonicalStateDir,
    engineDir: canonicalEngineDir,
    apiUrl,
    relayUrl,
    userHome: launchAgentsChain.canonicalHome,
    stdoutLogPath,
    stderrLogPath,
  });
  atomicWritePlist0600(plistPath, xml);

  const marker: LaunchdAgentMarkerRecord = {
    version: 1,
    label: paths.label,
    plistPath,
    stateDir: canonicalStateDir,
    engineDir: canonicalEngineDir,
    installedAt: new Date(options.nowMs?.() ?? Date.now()).toISOString(),
  };
  writePrivateOwnerFile0600(join(canonicalStateDir, LAUNCHD_AGENT_MARKER_FILENAME), marker);

  let loaded = false;
  if (options.load !== false) {
    const launchctl = options.launchctl ?? defaultLaunchctlRunner;
    const domain = `gui/${uid}`;
    const service = `${domain}/${paths.label}`;
    // Best-effort unload of any prior definition before bootstrapping the updated plist.
    launchctl(["bootout", service]);
    const boot = launchctl(["bootstrap", domain, plistPath]);
    if (boot.status !== 0) {
      throw new HostBrokerError(
        "launchd_bootstrap_failed",
        `launchctl bootstrap failed (${boot.status}): ${(boot.stderr || boot.stdout).trim()}`,
        500,
      );
    }
    const kick = launchctl(["kickstart", "-k", service]);
    if (kick.status !== 0) {
      throw new HostBrokerError(
        "launchd_kickstart_failed",
        `launchctl kickstart failed (${kick.status}): ${(kick.stderr || kick.stdout).trim()}`,
        500,
      );
    }
    loaded = true;
  }

  return {
    ok: true,
    label: paths.label,
    plistPath,
    stateDir: canonicalStateDir,
    engineDir: canonicalEngineDir,
    enginePinnedCommit: verifiedEngine.pinnedCommit,
    engineSha256: verifiedEngine.artifactSha256,
    deviceId: identity.deviceId,
    deviceGeneration: identity.deviceGeneration,
    ownerUserId: enrollment.owner_user_id,
    loaded,
    stdoutLogPath,
    stderrLogPath,
  };
}

export function uninstallHostLaunchAgent(
  options: LaunchdHostEnvironmentOptions = {},
): UninstallHostLaunchAgentResult {
  const uid = assertUnprivilegedMacosUser(options);
  const paths = resolveLaunchAgentPaths(options);
  const chain = verifyLaunchAgentsAncestry(paths.userHome, uid, {
    label: paths.label,
    createIfMissing: false,
    lstatFn: options.lstatFn,
    readlinkFn: options.readlinkFn,
  });
  const verifiedPlistPath = chain.canonicalPlistPath;
  const plistExistsBefore = verifiedPlistPath
    ? verifyExistingLaunchAgentPlist(verifiedPlistPath, uid, { requireExists: false, lstatFn: options.lstatFn })
    : false;

  const launchctl = options.launchctl ?? defaultLaunchctlRunner;
  const service = `gui/${uid}/${paths.label}`;
  const bootout = launchctl(["bootout", service]);
  const unloaded = bootout.status === 0;

  let removedPlist = false;
  if (plistExistsBefore && verifiedPlistPath) {
    // Re-verify LaunchAgents ancestry and plist right before unlinking.
    const chainAfter = verifyLaunchAgentsAncestry(paths.userHome, uid, {
      label: paths.label,
      createIfMissing: false,
      lstatFn: options.lstatFn,
      readlinkFn: options.readlinkFn,
    });
    if (
      chainAfter.canonicalPlistPath === verifiedPlistPath &&
      verifyExistingLaunchAgentPlist(verifiedPlistPath, uid, { requireExists: false, lstatFn: options.lstatFn })
    ) {
      unlinkSync(verifiedPlistPath);
      removedPlist = true;
    }
  }

  let removedMarker = false;
  try {
    const stateStat = lstatSync(paths.stateDir);
    const stateDirTrusted =
      !stateStat.isSymbolicLink() &&
      stateStat.isDirectory() &&
      (process.platform === "win32" || (stateStat.uid === uid && (stateStat.mode & 0o077) === 0));
    if (stateDirTrusted) {
      const canonicalStateDir = realpathSync(paths.stateDir);
      const markerPath = join(canonicalStateDir, LAUNCHD_AGENT_MARKER_FILENAME);
      if (existsSync(markerPath)) {
        removePrivateOwnerFileIfMatches(markerPath, (current) => {
          const rec = current as { label?: unknown } | null;
          return !rec || rec.label === paths.label;
        });
        removedMarker = !existsSync(markerPath);
      }
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") throw err;
  }

  return {
    ok: true,
    label: paths.label,
    plistPath: verifiedPlistPath ?? paths.plistPath,
    stateDir: paths.stateDir,
    removedPlist,
    removedMarker,
    unloaded,
  };
}

export function controlHostLaunchAgent(
  action: "start" | "stop" | "restart",
  options: LaunchdHostEnvironmentOptions = {},
): ControlHostLaunchAgentResult {
  const uid = assertUnprivilegedMacosUser(options);
  const paths = resolveLaunchAgentPaths(options);
  const chain = verifyLaunchAgentsAncestry(paths.userHome, uid, {
    label: paths.label,
    createIfMissing: false,
    lstatFn: options.lstatFn,
    readlinkFn: options.readlinkFn,
  });
  const launchctl = options.launchctl ?? defaultLaunchctlRunner;
  const domain = `gui/${uid}`;
  const service = `${domain}/${paths.label}`;

  if (action === "stop") {
    if (chain.exists && chain.canonicalPlistPath) {
      verifyExistingLaunchAgentPlist(chain.canonicalPlistPath, uid, { requireExists: false, lstatFn: options.lstatFn });
    }
    const res = launchctl(["bootout", service]);
    if (res.status !== 0 && !/could not find service|no such process|3: no such process/i.test(`${res.stderr} ${res.stdout}`)) {
      throw new HostBrokerError(
        "launchd_stop_failed",
        `launchctl bootout failed (${res.status}): ${(res.stderr || res.stdout).trim()}`,
        500,
      );
    }
    return {
      ok: true,
      action,
      label: paths.label,
      plistPath: chain.canonicalPlistPath ?? paths.plistPath,
      stateDir: paths.stateDir,
      domainTarget: service,
    };
  }

  // start / restart require the verified non-symlink LaunchAgents chain and regular user-owned plist.
  if (!chain.exists || !chain.canonicalPlistPath) {
    throw new HostBrokerError(
      "launchd_not_installed",
      `LaunchAgent plist not found at ${paths.plistPath}. Run "cswarm host daemon install" first.`,
      404,
    );
  }
  const verifiedPlistPath = chain.canonicalPlistPath;
  verifyExistingLaunchAgentPlist(verifiedPlistPath, uid, { requireExists: true, lstatFn: options.lstatFn });

  if (action === "restart") {
    const kick = launchctl(["kickstart", "-k", service]);
    if (kick.status !== 0) {
      const boot = launchctl(["bootstrap", domain, verifiedPlistPath]);
      if (boot.status !== 0) {
        throw new HostBrokerError(
          "launchd_restart_failed",
          `launchctl restart failed (${boot.status}): ${(boot.stderr || boot.stdout).trim()}`,
          500,
        );
      }
      const kick2 = launchctl(["kickstart", "-k", service]);
      if (kick2.status !== 0) {
        throw new HostBrokerError(
          "launchd_restart_failed",
          `launchctl kickstart failed (${kick2.status}): ${(kick2.stderr || kick2.stdout).trim()}`,
          500,
        );
      }
    }
  } else {
    const probe = launchctl(["print", service]);
    if (probe.status !== 0) {
      const boot = launchctl(["bootstrap", domain, verifiedPlistPath]);
      if (boot.status !== 0) {
        throw new HostBrokerError(
          "launchd_start_failed",
          `launchctl bootstrap failed (${boot.status}): ${(boot.stderr || boot.stdout).trim()}`,
          500,
        );
      }
    }
    const kick = launchctl(["kickstart", service]);
    if (kick.status !== 0) {
      throw new HostBrokerError(
        "launchd_start_failed",
        `launchctl kickstart failed (${kick.status}): ${(kick.stderr || kick.stdout).trim()}`,
        500,
      );
    }
  }

  return {
    ok: true,
    action,
    label: paths.label,
    plistPath: verifiedPlistPath,
    stateDir: paths.stateDir,
    domainTarget: service,
  };
}

export async function inspectHostLaunchAgentStatus(
  options: LaunchdHostEnvironmentOptions = {},
): Promise<HostLaunchAgentStatusResult> {
  const uid = assertUnprivilegedMacosUser(options);
  const paths = resolveLaunchAgentPaths(options);
  const chain = verifyLaunchAgentsAncestry(paths.userHome, uid, {
    label: paths.label,
    createIfMissing: false,
    lstatFn: options.lstatFn,
    readlinkFn: options.readlinkFn,
  });
  const verifiedPlistPath = chain.canonicalPlistPath;
  const installed = verifiedPlistPath
    ? verifyExistingLaunchAgentPlist(verifiedPlistPath, uid, { requireExists: false, lstatFn: options.lstatFn })
    : false;
  const launchctl = options.launchctl ?? defaultLaunchctlRunner;
  const service = `gui/${uid}/${paths.label}`;
  const marker = readLaunchdAgentMarker(paths.stateDir, uid);
  const printed = launchctl(["print", service]);
  const launchdLoaded = printed.status === 0;
  const pidMatch = printed.stdout.match(/\bpid\s*=\s*(\d+)/);
  const stateMatch = printed.stdout.match(/\bstate\s*=\s*([a-zA-Z0-9 _-]+)/);
  const launchdPid = launchdLoaded && pidMatch ? Number(pidMatch[1]) : null;
  const launchdState = launchdLoaded && stateMatch ? stateMatch[1]!.trim() : null;

  const attach = verifyLocalOwnerAttachFile(paths.stateDir, { expectedUid: uid });
  let brokerReachable = false;
  let deviceId: string | null = attach?.record.deviceId ?? null;
  let deviceGeneration: number | null = attach?.record.deviceGeneration ?? null;
  const ownerSocket = attach?.verifiedSocketPath ?? resolveHostStatePaths(paths.stateDir).ownerSocketPath;
  if (existsSync(ownerSocket)) {
    try {
      const brokerStatus = await getBrokerOwnerStatus(ownerSocket, 2_000);
      brokerReachable = true;
      deviceId = brokerStatus.device_id;
      deviceGeneration = brokerStatus.device_generation;
    } catch (err) {
      if (!isBrokerUnavailableError(err)) {
        brokerReachable = false;
      }
    }
  }

  return {
    label: paths.label,
    plistPath: verifiedPlistPath ?? paths.plistPath,
    stateDir: paths.stateDir,
    installed,
    marker,
    launchdLoaded,
    launchdPid,
    launchdState,
    ownerAttachReady: attach !== null,
    ownerAttachPid: attach?.record.pid ?? null,
    brokerReachable,
    deviceId,
    deviceGeneration,
  };
}
