/**
 * First-class local onboarding for Hermes (`hermes-t3-acp`) and OpenClaw (`openclaw-t3-acp`)
 * native ACP agents on a CommonSwarm host (`cswarm host discover-acp` & `cswarm host add-acp-agent`).
 *
 * Security invariants:
 * - Strict local binary allowlist & trusted-path ancestor verification: ONLY `hermes-t3-acp`
 *   (for `hermes`) and `openclaw-t3-acp` (for `openclaw`) regular non-symlink executables are
 *   admitted. Every ancestor from `/` down to the direct parent and the executable leaf itself
 *   must satisfy the fail-closed trusted-path rules (trusted owner UID `0` or current UID,
 *   non-group/world-writable `(mode & 0o022) === 0` except root-owned sticky higher ancestors,
 *   root-only higher-ancestor symlinks, and zero symlinks at the direct parent or executable leaf).
 * - Mandatory safe defaults enforced unconditionally:
 *   1. `inbound_policy = "owner_only"` (provider ID MUST satisfy `isProviderMandatoryOwnerOnly`).
 *   2. `projectSettingsOverrides[projectId].mcpServers = {}` (strictly empty — never attaches
 *      CommonSwarm or third-party MCP servers to Hermes/OpenClaw).
 *   3. Unique canonical `0700` anchor directory per agent (refuses `..` traversal, symlinks,
 *      control chars, or reuse of an anchor root already bound to another seat).
 *   4. Host Broker `policy.json` is updated with `0600` atomic write without widening
 *      `max_runtime_mode`, `allow_accept_always`, `allow_remote_launch`,
 *      `allow_remote_provider_manage`, or `allow_remote_terminal`.
 * - Zero secrets written into `settings.json`, `policy.json`, or CLI output.
 */
import { randomUUID } from "node:crypto";
import {
  accessSync,
  chmodSync,
  closeSync,
  constants as fsConstants,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, delimiter, dirname, isAbsolute, join, normalize, relative, resolve, sep } from "node:path";
import type { HostControlPlaneClient } from "../../cloud/host-control-plane.js";
import { HostBrokerError } from "../broker/broker.js";
import {
  BrokerPolicyError,
  type HostPolicy,
  type HostProfile,
  type LocalBindingWakeThreadMode,
  createDefaultHostPolicy,
  isProviderMandatoryOwnerOnly,
  readPrivateBrokerJsonEntrySync,
  validateHostPolicy,
  writePrivateBrokerJsonExclusiveSync,
  writePrivateBrokerJsonSync,
} from "../broker/policy.js";
import { type CoordinatedBindResult, bindHostAgentThread } from "./commands.js";
import { type TrustedJwksPathStatLike, verifyTrustedJwksFilePath } from "./runtime.js";
import {
  ensureHostStateDir,
  hasExistingHostIdentityOrEnrollment,
  readLocalBindingsFile,
  readRequiredHostPolicyFile,
  resolveHostStatePaths,
} from "./state.js";

export type KnownAcpAgentKind = "hermes" | "openclaw";

export interface KnownAcpAdapterSpec {
  readonly kind: KnownAcpAgentKind;
  readonly displayName: string;
  readonly defaultProviderId: string;
  readonly binaryNames: readonly string[];
  readonly mandatoryInboundPolicy: "owner_only";
  readonly mcpServersPolicy: "empty";
}

export const KNOWN_ACP_ADAPTERS: Readonly<Record<KnownAcpAgentKind, KnownAcpAdapterSpec>> = Object.freeze({
  hermes: Object.freeze({
    kind: "hermes",
    displayName: "Hermes",
    defaultProviderId: "hermes",
    binaryNames: Object.freeze(["hermes-t3-acp"]),
    mandatoryInboundPolicy: "owner_only",
    mcpServersPolicy: "empty",
  }),
  openclaw: Object.freeze({
    kind: "openclaw",
    displayName: "OpenClaw",
    defaultProviderId: "openclaw",
    binaryNames: Object.freeze(["openclaw-t3-acp"]),
    mandatoryInboundPolicy: "owner_only",
    mcpServersPolicy: "empty",
  }),
});

export function isKnownAcpAgentKind(value: string): value is KnownAcpAgentKind {
  return value === "hermes" || value === "openclaw";
}

const PROVIDER_ID_RE = /^[a-z][a-z0-9_-]{0,47}$/;
const PROJECT_ID_RE = /^[a-zA-Z0-9._:-]{1,96}$/;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const MAX_SETTINGS_BYTES = 1_048_576;

export class HostAcpOnboardingError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "HostAcpOnboardingError";
    this.code = code;
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

export function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

export function defaultEngineSettingsPath(env: NodeJS.ProcessEnv = process.env): string {
  const engineHome = env.ENGINE_HOME?.trim() || env.COMMONSWARM_ENGINE_HOME?.trim();
  if (engineHome && isAbsolute(engineHome) && !CONTROL_CHARS_RE.test(engineHome)) {
    return join(engineHome, "userdata", "settings.json");
  }
  return join(homedir(), ".t3", "userdata", "settings.json");
}

export function defaultAcpAnchorRoot(providerId: string, homeDir: string = homedir()): string {
  return join(homeDir, ".commonswarm", "acp-anchors", providerId);
}

function hasParentTraversal(rawPath: string): boolean {
  const segments = rawPath.split(/[\\/]+/);
  return segments.includes("..");
}

export interface VerifyAllowlistedAcpBinaryOptions {
  readonly expectedOwnerUid?: number;
  /** Test seams for verifying cross-UID untrusted-ancestor rejection without root `chown`. */
  readonly lstatFn?: (path: string) => TrustedJwksPathStatLike;
  readonly readlinkFn?: (path: string) => string;
}

function mapTrustedPathErrorForAcpBinary(err: unknown, candidatePath: string): HostAcpOnboardingError {
  if (err instanceof HostBrokerError) {
    const cleanMsg = err.message.replace(/\bJWKS\b/g, "ACP binary");
    switch (err.code) {
      case "symlink_refused":
        return new HostAcpOnboardingError("acp_binary_symlink_refused", cleanMsg);
      case "untrusted_jwks_ancestor_owner":
      case "untrusted_jwks_parent_owner":
        return new HostAcpOnboardingError("acp_binary_untrusted_ancestor", cleanMsg);
      case "insecure_jwks_dir_mode":
        return new HostAcpOnboardingError("acp_binary_writable_ancestor", cleanMsg);
      case "untrusted_jwks_file_owner":
        return new HostAcpOnboardingError("acp_binary_unowned", cleanMsg);
      case "insecure_jwks_file_mode":
        return new HostAcpOnboardingError("acp_binary_writable", cleanMsg);
      case "invalid_jwks_path":
        return new HostAcpOnboardingError("invalid_acp_binary_path", cleanMsg);
      case "missing_jwks_file":
      case "missing_jwks_dir":
        return new HostAcpOnboardingError("acp_binary_missing", `ACP adapter binary not found at ${candidatePath}.`);
      case "invalid_jwks_file":
      case "invalid_jwks_dir":
        return new HostAcpOnboardingError("acp_binary_not_file", cleanMsg);
      default:
        return new HostAcpOnboardingError("acp_binary_untrusted_path", cleanMsg);
    }
  }
  return new HostAcpOnboardingError("acp_binary_unreadable", `Cannot inspect ACP binary: ${candidatePath}`);
}

/**
 * Verify a candidate local ACP binary against the kind's strict allowlist, full ancestor
 * trust-root integrity (reusing `verifyTrustedJwksFilePath` from `/` down to the leaf so
 * every ancestor is owned by a trusted UID and non-group/world-writable, direct parent and
 * executable leaf are non-symlinks, and the executable is non-group/world-writable), plus
 * execute permission (`X_OK`).
 */
export function verifyAllowlistedAcpBinary(
  candidatePath: string,
  kind: KnownAcpAgentKind,
  opts?: VerifyAllowlistedAcpBinaryOptions,
): string {
  const spec = KNOWN_ACP_ADAPTERS[kind];
  if (
    typeof candidatePath !== "string" ||
    candidatePath.trim().length === 0 ||
    !isAbsolute(candidatePath) ||
    CONTROL_CHARS_RE.test(candidatePath) ||
    hasParentTraversal(candidatePath)
  ) {
    throw new HostAcpOnboardingError(
      "invalid_acp_binary_path",
      `ACP binary path for ${kind} must be a clean absolute path without traversal.`,
    );
  }
  const suppliedBase = basename(candidatePath);
  if (!spec.binaryNames.includes(suppliedBase)) {
    throw new HostAcpOnboardingError(
      "binary_not_allowlisted",
      `Refusing "${suppliedBase}" for ${kind}; expected one of: ${spec.binaryNames.join(", ")}.`,
    );
  }

  let canonicalPath: string;
  try {
    canonicalPath = verifyTrustedJwksFilePath(candidatePath, {
      allowedOwnerUids: opts?.expectedOwnerUid !== undefined ? [0, opts.expectedOwnerUid] : undefined,
      requireExistingFile: true,
      lstatFn: opts?.lstatFn,
      readlinkFn: opts?.readlinkFn,
    });
  } catch (err) {
    throw mapTrustedPathErrorForAcpBinary(err, candidatePath);
  }

  const canonicalBase = basename(canonicalPath);
  if (!spec.binaryNames.includes(canonicalBase)) {
    throw new HostAcpOnboardingError(
      "binary_target_not_allowlisted",
      `Resolved binary "${canonicalBase}" (${canonicalPath}) is not in the ${kind} allowlist (${spec.binaryNames.join(", ")}).`,
    );
  }

  try {
    accessSync(canonicalPath, fsConstants.X_OK);
  } catch {
    throw new HostAcpOnboardingError("acp_binary_not_executable", `ACP binary is not executable: ${canonicalPath}`);
  }
  return canonicalPath;
}

function buildSearchDirectories(opts?: {
  readonly searchDirs?: readonly string[];
  readonly homeDir?: string;
  readonly envPath?: string;
}): readonly string[] {
  if (opts?.searchDirs) {
    return opts.searchDirs.filter((d) => isAbsolute(d) && !CONTROL_CHARS_RE.test(d));
  }
  const home = opts?.homeDir ?? homedir();
  const seen = new Set<string>();
  const dirs: string[] = [];
  const push = (dir: string) => {
    const clean = dir.trim();
    if (!clean || !isAbsolute(clean) || CONTROL_CHARS_RE.test(clean)) return;
    const norm = normalize(clean);
    if (seen.has(norm)) return;
    seen.add(norm);
    dirs.push(norm);
  };
  push(join(home, "bin"));
  push(join(home, ".local", "bin"));
  push("/opt/homebrew/bin");
  push("/usr/local/bin");
  const rawPath = opts?.envPath ?? process.env.PATH ?? "";
  for (const part of rawPath.split(delimiter)) {
    push(part);
  }
  return dirs;
}

function readExistingSettingsReadOnly(settingsFile: string): Record<string, unknown> | null {
  if (!isAbsolute(settingsFile) || CONTROL_CHARS_RE.test(settingsFile)) return null;
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = openSync(settingsFile, flags);
  } catch {
    return null;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size <= 0 || st.size > MAX_SETTINGS_BYTES) return null;
    const buf = Buffer.alloc(st.size + 1);
    let offset = 0;
    while (offset < buf.length) {
      const n = readSync(fd, buf, offset, buf.length - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    const parsed = JSON.parse(buf.subarray(0, offset).toString("utf8"));
    return asRecord(parsed);
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}

export interface DiscoveredAcpAdapter {
  readonly kind: KnownAcpAgentKind;
  readonly displayName: string;
  readonly defaultProviderId: string;
  readonly expectedBinaries: readonly string[];
  readonly found: boolean;
  readonly binaryPath: string | null;
  readonly alreadyConfigured: boolean;
  readonly configuredInstanceIds: readonly string[];
  readonly mandatoryInboundPolicy: "owner_only";
  readonly mcpServersPolicy: "empty";
  readonly suggestedCommand: string;
}

export interface DiscoverLocalAcpResult {
  readonly settingsFile: string;
  readonly settingsReadable: boolean;
  readonly adapters: readonly DiscoveredAcpAdapter[];
}

export function discoverLocalAcpAdapters(opts?: {
  readonly settingsFile?: string;
  readonly searchDirs?: readonly string[];
  readonly homeDir?: string;
  readonly envPath?: string;
  readonly expectedOwnerUid?: number;
}): DiscoverLocalAcpResult {
  const settingsFile = opts?.settingsFile ?? defaultEngineSettingsPath();
  const settings = readExistingSettingsReadOnly(settingsFile);
  const providerInstances = asRecord(settings?.providerInstances) ?? {};
  const searchDirs = buildSearchDirectories(opts);

  const adapters: DiscoveredAcpAdapter[] = [];
  for (const kind of ["hermes", "openclaw"] as const) {
    const spec = KNOWN_ACP_ADAPTERS[kind];
    let detectedPath: string | null = null;
    for (const dir of searchDirs) {
      for (const binName of spec.binaryNames) {
        const candidate = join(dir, binName);
        try {
          detectedPath = verifyAllowlistedAcpBinary(candidate, kind, {
            expectedOwnerUid: opts?.expectedOwnerUid,
          });
          break;
        } catch {
          // Keep scanning.
        }
      }
      if (detectedPath) break;
    }

    const configuredInstanceIds: string[] = [];
    for (const [instanceId, rawCfg] of Object.entries(providerInstances)) {
      const rec = asRecord(rawCfg);
      if (!rec || rec.driver !== "acpRegistry") continue;
      const cfg = asRecord(rec.config);
      const cmdPath = typeof cfg?.commandPath === "string" ? cfg.commandPath.trim() : "";
      const cmdBase = cmdPath ? basename(cmdPath) : "";
      if (
        spec.binaryNames.includes(cmdBase) ||
        instanceId.toLowerCase() === kind ||
        instanceId.toLowerCase().startsWith(`${kind}-`) ||
        instanceId.toLowerCase().startsWith(`${kind}_`)
      ) {
        configuredInstanceIds.push(instanceId);
      }
    }

    adapters.push({
      kind,
      displayName: spec.displayName,
      defaultProviderId: spec.defaultProviderId,
      expectedBinaries: spec.binaryNames,
      found: detectedPath !== null,
      binaryPath: detectedPath,
      alreadyConfigured: configuredInstanceIds.length > 0,
      configuredInstanceIds,
      mandatoryInboundPolicy: "owner_only",
      mcpServersPolicy: "empty",
      suggestedCommand: `cswarm host add-acp-agent --kind ${kind} --name ${shellSingleQuote(spec.displayName)}`,
    });
  }

  return {
    settingsFile,
    settingsReadable: settings !== null,
    adapters,
  };
}

function pathsOverlap(a: string, b: string): boolean {
  const relA = relative(a, b);
  const relB = relative(b, a);
  return (
    relA === "" ||
    (!relA.startsWith("..") && !isAbsolute(relA)) ||
    (!relB.startsWith("..") && !isAbsolute(relB))
  );
}

function canonicalizePathBestEffort(target: string): string {
  const normalizedTarget = normalize(target);
  try {
    return realpathSync(normalizedTarget);
  } catch {
    let probe = dirname(normalizedTarget);
    while (probe && probe !== dirname(probe)) {
      try {
        const canonicalParent = realpathSync(probe);
        return join(canonicalParent, relative(probe, normalizedTarget));
      } catch {
        probe = dirname(probe);
      }
    }
    return normalizedTarget;
  }
}

function validateAndEnsureAnchorRoot(params: {
  readonly anchorRoot: string;
  readonly dryRun: boolean;
  readonly existingBindings: readonly { readonly principal_id: string; readonly workspace_root?: string }[];
  readonly forbiddenDirs: readonly string[];
  readonly homeDir?: string;
  readonly principalId?: string;
}): string {
  const { anchorRoot, dryRun, existingBindings, forbiddenDirs, homeDir, principalId } = params;
  if (
    typeof anchorRoot !== "string" ||
    anchorRoot.trim().length === 0 ||
    !isAbsolute(anchorRoot) ||
    CONTROL_CHARS_RE.test(anchorRoot) ||
    hasParentTraversal(anchorRoot)
  ) {
    throw new HostAcpOnboardingError(
      "invalid_anchor_root",
      "Anchor root must be a clean absolute path without traversal segments.",
    );
  }
  const normalizedTarget = normalize(anchorRoot);
  if (normalizedTarget === sep || normalizedTarget === "/") {
    throw new HostAcpOnboardingError("invalid_anchor_root", "Refusing filesystem root as ACP anchor directory.");
  }

  // Check if target already exists; refuse symlinks or non-directories.
  let canonicalAnchor = normalizedTarget;
  let exists = false;
  try {
    const st = lstatSync(normalizedTarget);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new HostAcpOnboardingError(
        "anchor_root_not_directory",
        `Anchor root must be a real directory (not a symlink or file): ${normalizedTarget}`,
      );
    }
    if (process.getuid && st.uid !== process.getuid()) {
      throw new HostAcpOnboardingError(
        "anchor_root_unowned",
        `Anchor root must be owned by current user: ${normalizedTarget}`,
      );
    }
    exists = true;
    canonicalAnchor = realpathSync(normalizedTarget);
  } catch (err) {
    if (err instanceof HostAcpOnboardingError) throw err;
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== "ENOENT") {
      throw new HostAcpOnboardingError("anchor_root_unreadable", `Cannot inspect anchor root: ${normalizedTarget}`);
    }
    // Resolve nearest existing ancestor so symlinked prefixes (e.g. macOS /tmp -> /private/tmp)
    // canonicalize accurately for collision checks even in --dry-run.
    let probe = dirname(normalizedTarget);
    while (probe && probe !== dirname(probe)) {
      try {
        const canonicalParent = realpathSync(probe);
        canonicalAnchor = join(canonicalParent, relative(probe, normalizedTarget));
        break;
      } catch {
        probe = dirname(probe);
      }
    }
  }

  // Refuse home directory root or overlapping host/engine state directories.
  const canonicalHome = canonicalizePathBestEffort(homeDir ?? homedir());
  if (canonicalAnchor === canonicalHome) {
    throw new HostAcpOnboardingError(
      "invalid_anchor_root",
      "Refusing home directory root as ACP anchor directory. Allocate a dedicated subdirectory per ACP agent.",
    );
  }
  for (const forbidden of forbiddenDirs) {
    const canonForbidden = canonicalizePathBestEffort(forbidden);
    if (pathsOverlap(canonForbidden, canonicalAnchor)) {
      throw new HostAcpOnboardingError(
        "anchor_root_collision",
        `Anchor root "${canonicalAnchor}" overlaps protected host/engine directory "${canonForbidden}".`,
      );
    }
  }

  // Ensure the anchor root is not already bound to another seat (strict isolation per seat).
  const normPrincipal = principalId?.trim().toLowerCase() ?? null;
  for (const existing of existingBindings) {
    if (normPrincipal && existing.principal_id.toLowerCase() === normPrincipal) continue;
    if (!existing.workspace_root) continue;
    const existingCanon = canonicalizePathBestEffort(existing.workspace_root);
    if (pathsOverlap(existingCanon, canonicalAnchor)) {
      throw new HostAcpOnboardingError(
        "anchor_root_collision",
        `Anchor root "${canonicalAnchor}" overlaps existing seat binding (${existing.principal_id} -> ${existingCanon}). Allocate a dedicated anchor directory per ACP agent.`,
      );
    }
  }

  if (!dryRun) {
    if (!exists) {
      mkdirSync(normalizedTarget, { recursive: true, mode: 0o700 });
    }
    if (process.platform !== "win32") {
      chmodSync(normalizedTarget, 0o700);
    }
    canonicalAnchor = realpathSync(normalizedTarget);
  }
  return canonicalAnchor;
}

function patchEngineSettingsForAcpAgent(params: {
  readonly settingsFile: string;
  readonly providerId: string;
  readonly displayName: string;
  readonly binaryPath: string;
  readonly projectId: string;
  readonly dryRun: boolean;
  readonly hostProfile?: HostProfile;
  readonly enableProviderUpdateChecks?: boolean;
}): { readonly createdSettingsFile: boolean; readonly providerConfigured: boolean; readonly mcpServersCleared: boolean } {
  const {
    settingsFile,
    providerId,
    displayName,
    binaryPath,
    projectId,
    dryRun,
    hostProfile,
    enableProviderUpdateChecks,
  } = params;
  if (!isAbsolute(settingsFile) || CONTROL_CHARS_RE.test(settingsFile) || hasParentTraversal(settingsFile)) {
    throw new HostAcpOnboardingError("invalid_settings_file", "--settings-file must be a clean absolute path.");
  }
  const parentDir = dirname(settingsFile);
  if (!dryRun) {
    mkdirSync(parentDir, { recursive: true, mode: 0o700 });
  }

  let parentStat;
  try {
    parentStat = lstatSync(parentDir);
  } catch {
    if (dryRun) {
      return { createdSettingsFile: true, providerConfigured: true, mcpServersCleared: true };
    }
    throw new HostAcpOnboardingError("settings_dir_missing", `Settings parent directory does not exist: ${parentDir}`);
  }
  if (!parentStat.isDirectory() || parentStat.isSymbolicLink()) {
    throw new HostAcpOnboardingError("settings_dir_invalid", "Settings parent must be a real directory.");
  }
  if (process.getuid && parentStat.uid !== process.getuid()) {
    throw new HostAcpOnboardingError("settings_dir_unowned", "Settings parent directory must be owned by current user.");
  }

  let existingSettings: Record<string, unknown> = { enableProviderUpdateChecks: false };
  let createdSettingsFile = true;
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = openSync(settingsFile, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP") {
      throw new HostAcpOnboardingError("settings_symlink_refused", `Refusing symlink at ${settingsFile}.`);
    }
    if (code !== "ENOENT") {
      throw new HostAcpOnboardingError("settings_unreadable", `Cannot open settings file: ${settingsFile}`);
    }
  }
  if (fd !== null) {
    createdSettingsFile = false;
    try {
      const st = fstatSync(fd);
      if (!st.isFile()) {
        throw new HostAcpOnboardingError("settings_not_file", `${settingsFile} must be a regular file.`);
      }
      if (process.getuid && st.uid !== process.getuid()) {
        throw new HostAcpOnboardingError("settings_unowned", `${settingsFile} must be owned by current user.`);
      }
      if (st.size > MAX_SETTINGS_BYTES) {
        throw new HostAcpOnboardingError("settings_too_large", `${settingsFile} exceeds size limit.`);
      }
      const buf = Buffer.alloc(st.size + 1);
      let offset = 0;
      while (offset < buf.length) {
        const n = readSync(fd, buf, offset, buf.length - offset, offset);
        if (n === 0) break;
        offset += n;
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(buf.subarray(0, offset).toString("utf8"));
      } catch {
        throw new HostAcpOnboardingError("settings_invalid_json", `${settingsFile} contains malformed JSON.`);
      }
      const rec = asRecord(parsed);
      if (!rec) {
        throw new HostAcpOnboardingError("settings_invalid_json", `${settingsFile} must contain a JSON object.`);
      }
      existingSettings = { ...rec };
    } finally {
      closeSync(fd);
    }
  }

  const existingProviders = asRecord(existingSettings.providerInstances) ?? {};
  const existingOverrides = asRecord(existingSettings.projectSettingsOverrides) ?? {};
  const existingProjectOverride = asRecord(existingOverrides[projectId]) ?? {};

  const nextEnableProviderUpdateChecks =
    (hostProfile === "embedded" || hostProfile === "standard") && enableProviderUpdateChecks === true;
  const nextSettings: Record<string, unknown> = {
    ...existingSettings,
    enableProviderUpdateChecks: nextEnableProviderUpdateChecks,
    providerInstances: {
      ...existingProviders,
      [providerId]: {
        driver: "acpRegistry",
        displayName,
        enabled: true,
        config: {
          source: "local",
          commandPath: binaryPath,
          commandArgs: [],
        },
      },
    },
    projectSettingsOverrides: {
      ...existingOverrides,
      [projectId]: {
        ...existingProjectOverride,
        // Hard invariant for Hermes/OpenClaw: never attach MCP servers to custom ACP anchor projects.
        mcpServers: {},
      },
    },
  };

  if (!dryRun) {
    const tmpPath = join(parentDir, `.tmp.settings.${process.pid}.${randomUUID()}`);
    const writeFlags =
      fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0);
    let wfd: number | null = null;
    try {
      wfd = openSync(tmpPath, writeFlags, 0o600);
      writeFileSync(wfd, JSON.stringify(nextSettings, null, 2) + "\n", "utf8");
      fsyncSync(wfd);
      closeSync(wfd);
      wfd = null;
      if (process.platform !== "win32") chmodSync(tmpPath, 0o600);
      renameSync(tmpPath, settingsFile);
    } catch (err) {
      if (wfd !== null) {
        try {
          closeSync(wfd);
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

  return {
    createdSettingsFile,
    providerConfigured: true,
    mcpServersCleared: true,
  };
}

const RUNTIME_MODE_RANK: Readonly<Record<HostPolicy["max_runtime_mode"], number>> = Object.freeze({
  "approval-required": 0,
  "auto-accept-edits": 1,
  auto: 2,
  "full-access": 3,
});

function stricterRuntimeMode(
  a: HostPolicy["max_runtime_mode"] | undefined,
  b: HostPolicy["max_runtime_mode"],
): HostPolicy["max_runtime_mode"] {
  if (!a) return b;
  return RUNTIME_MODE_RANK[a] <= RUNTIME_MODE_RANK[b] ? a : b;
}

function updateHostPolicyForAcpAgent(params: {
  readonly stateDir?: string;
  readonly providerId: string;
  readonly canonicalAnchorRoot: string;
  readonly principalId?: string;
  readonly dryRun: boolean;
}): { readonly policyPath: string; readonly policyUpdated: boolean } {
  const { stateDir, providerId, canonicalAnchorRoot, principalId, dryRun } = params;
  const paths = dryRun ? resolveHostStatePaths(stateDir) : ensureHostStateDir(stateDir);
  const existingHostState = hasExistingHostIdentityOrEnrollment(paths);
  let current: HostPolicy;
  let hadExistingPolicy = false;
  if (existingHostState) {
    // An enrolled host must have a valid persisted policy.json; never synthesize defaults.
    current = readRequiredHostPolicyFile(paths);
    hadExistingPolicy = true;
  } else {
    let policyEntry:
      | { readonly exists: true; readonly value: unknown }
      | { readonly exists: false };
    try {
      policyEntry = readPrivateBrokerJsonEntrySync<unknown>(paths.policyPath);
    } catch (err) {
      if (err instanceof BrokerPolicyError) throw err;
      throw new BrokerPolicyError(
        "invalid_policy",
        `Host policy at ${paths.policyPath} is unreadable or invalid JSON. Restore policy.json or recover host policy explicitly.`,
        400,
      );
    }
    // ACP setup is not fresh host enrollment; an unenrolled directory starts fail-closed at approval-required.
    hadExistingPolicy = policyEntry.exists;
    current = policyEntry.exists ? validateHostPolicy(policyEntry.value) : createDefaultHostPolicy();
  }

  const nextProviders = current.allowed_providers.includes(providerId)
    ? [...current.allowed_providers]
    : [...current.allowed_providers, providerId];
  const nextRoots = current.allowed_workspace_roots.includes(canonicalAnchorRoot)
    ? [...current.allowed_workspace_roots]
    : [...current.allowed_workspace_roots, canonicalAnchorRoot];

  const nextSeatPolicies: Record<string, HostPolicy["seat_policies"][string]> = {
    ...current.seat_policies,
  };
  if (principalId) {
    const key = principalId.trim().toLowerCase();
    const existingSeat = current.seat_policies[key];
    nextSeatPolicies[key] = {
      // Unconditionally enforce owner_only inbound policy on Hermes/OpenClaw seats without widening runtime mode.
      inbound_policy: "owner_only",
      max_runtime_mode: stricterRuntimeMode(existingSeat?.max_runtime_mode, current.max_runtime_mode),
      allowed_workspace_roots: [canonicalAnchorRoot],
    };
  }

  const nextPolicy = validateHostPolicy({
    ...current,
    allowed_providers: nextProviders,
    allowed_workspace_roots: nextRoots,
    seat_policies: nextSeatPolicies,
  });

  if (!dryRun) {
    if (hadExistingPolicy) {
      writePrivateBrokerJsonSync(paths.policyPath, nextPolicy);
    } else {
      const published = writePrivateBrokerJsonExclusiveSync(paths.policyPath, nextPolicy);
      if (!published) {
        throw new BrokerPolicyError(
          "policy_changed",
          `Host policy at ${paths.policyPath} was created concurrently during ACP setup. Re-run to update the persisted policy.`,
          409,
        );
      }
    }
  }
  return {
    policyPath: paths.policyPath,
    policyUpdated: true,
  };
}

export interface AddLocalAcpAgentOptions {
  readonly kind: KnownAcpAgentKind;
  readonly name?: string;
  readonly providerId?: string;
  readonly binaryPath?: string;
  readonly anchorRoot?: string;
  readonly settingsFile?: string;
  readonly stateDir?: string;
  readonly ownerSocketPath?: string;
  readonly projectId?: string;
  readonly workspaceId?: string;
  readonly principalId?: string;
  readonly engineEnvId?: string;
  readonly engineThreadId?: string;
  readonly wakeThreadMode?: LocalBindingWakeThreadMode;
  readonly client?: HostControlPlaneClient;
  readonly searchDirs?: readonly string[];
  readonly homeDir?: string;
  readonly envPath?: string;
  readonly expectedOwnerUid?: number;
  readonly dryRun?: boolean;
  readonly hostProfile?: HostProfile;
  readonly enableProviderUpdateChecks?: boolean;
}

export interface AddLocalAcpAgentResult {
  readonly ok: true;
  readonly dryRun: boolean;
  readonly kind: KnownAcpAgentKind;
  readonly displayName: string;
  readonly providerId: string;
  readonly binaryPath: string;
  readonly anchorRoot: string;
  readonly projectId: string;
  readonly settingsFile: string;
  readonly policyPath: string;
  readonly enforcedDefaults: {
    readonly inbound_policy: "owner_only";
    readonly mcpServers: "empty";
    readonly isolated_anchor_root: true;
  };
  readonly binding: CoordinatedBindResult | null;
  readonly nextSteps: readonly string[];
}

export async function addLocalAcpAgent(options: AddLocalAcpAgentOptions): Promise<AddLocalAcpAgentResult> {
  if (!isKnownAcpAgentKind(options.kind)) {
    throw new HostAcpOnboardingError(
      "unsupported_acp_kind",
      `Unsupported ACP agent kind "${String(options.kind)}". Expected "hermes" or "openclaw".`,
    );
  }
  const spec = KNOWN_ACP_ADAPTERS[options.kind];
  const displayName = (options.name?.trim() || spec.displayName).replace(CONTROL_CHARS_RE, "").slice(0, 80);
  if (!displayName) {
    throw new HostAcpOnboardingError("invalid_name", "Agent display name must not be empty.");
  }

  const providerId = (options.providerId?.trim() || spec.defaultProviderId).toLowerCase();
  if (!PROVIDER_ID_RE.test(providerId)) {
    throw new HostAcpOnboardingError(
      "invalid_provider_id",
      `Provider ID "${providerId}" must match ${PROVIDER_ID_RE.source}.`,
    );
  }
  if (!isProviderMandatoryOwnerOnly(providerId) || !(providerId === options.kind || providerId.startsWith(`${options.kind}-`) || providerId.startsWith(`${options.kind}_`))) {
    throw new HostAcpOnboardingError(
      "provider_id_policy_mismatch",
      `Provider ID "${providerId}" must be "${options.kind}" or prefixed with "${options.kind}-" / "${options.kind}_" so mandatory owner_only policy is enforced.`,
    );
  }

  const projectId = (options.projectId?.trim() || `acp-${providerId}`).trim();
  if (!PROJECT_ID_RE.test(projectId)) {
    throw new HostAcpOnboardingError(
      "invalid_project_id",
      `Project ID "${projectId}" must match ${PROJECT_ID_RE.source}.`,
    );
  }

  let verifiedBinary: string;
  if (options.binaryPath) {
    verifiedBinary = verifyAllowlistedAcpBinary(options.binaryPath, options.kind, {
      expectedOwnerUid: options.expectedOwnerUid,
    });
  } else {
    const discovered = discoverLocalAcpAdapters({
      settingsFile: options.settingsFile,
      searchDirs: options.searchDirs,
      homeDir: options.homeDir,
      envPath: options.envPath,
      expectedOwnerUid: options.expectedOwnerUid,
    });
    const matched = discovered.adapters.find((a) => a.kind === options.kind);
    if (!matched?.binaryPath) {
      throw new HostAcpOnboardingError(
        "acp_binary_not_found",
        `Could not find ${spec.binaryNames.join(" or ")} on PATH or ~/bin. Install it locally or pass --binary <abs-path>.`,
      );
    }
    verifiedBinary = matched.binaryPath;
  }

  const dryRun = options.dryRun === true;
  const hostPaths = dryRun ? resolveHostStatePaths(options.stateDir) : ensureHostStateDir(options.stateDir);
  const existingBindings = readLocalBindingsFile(hostPaths);
  const settingsFile = options.settingsFile?.trim() || defaultEngineSettingsPath();
  const rawAnchorRoot = options.anchorRoot?.trim() || defaultAcpAnchorRoot(providerId, options.homeDir);
  const canonicalAnchorRoot = validateAndEnsureAnchorRoot({
    anchorRoot: rawAnchorRoot,
    dryRun,
    existingBindings,
    forbiddenDirs: [hostPaths.stateDir, dirname(settingsFile)],
    homeDir: options.homeDir,
    principalId: options.principalId,
  });

  patchEngineSettingsForAcpAgent({
    settingsFile,
    providerId,
    displayName,
    binaryPath: verifiedBinary,
    projectId,
    dryRun,
    ...(options.hostProfile ? { hostProfile: options.hostProfile } : {}),
    ...(typeof options.enableProviderUpdateChecks === "boolean"
      ? { enableProviderUpdateChecks: options.enableProviderUpdateChecks }
      : {}),
  });

  const { policyPath } = updateHostPolicyForAcpAgent({
    stateDir: options.stateDir,
    providerId,
    canonicalAnchorRoot,
    principalId: options.principalId,
    dryRun,
  });

  let binding: CoordinatedBindResult | null = null;
  const wantsBind =
    Boolean(options.workspaceId && options.principalId) &&
    (Boolean(options.engineThreadId) || options.wakeThreadMode === "new_thread");

  if (wantsBind && !dryRun) {
    if (!options.client) {
      throw new HostAcpOnboardingError(
        "missing_cloud_client",
        "Cloud login is required to bind a seat (--workspace-id + --principal-id).",
      );
    }
    binding = await bindHostAgentThread({
      client: options.client,
      stateDir: options.stateDir,
      ownerSocketPath: options.ownerSocketPath,
      primaryWorkspaceId: options.workspaceId!,
      principalId: options.principalId!,
      engineEnvId: options.engineEnvId?.trim() || "local",
      engineProjectId: projectId,
      engineThreadId: options.engineThreadId,
      wakeThreadMode: options.wakeThreadMode ?? (options.engineThreadId ? "inbox" : "new_thread"),
      workspaceRoot: canonicalAnchorRoot,
      provider: providerId,
      inboundPolicy: "owner_only",
    });
  }

  const nextSteps: string[] = [];
  if (!binding) {
    const wsFlag = options.workspaceId ? ` --workspace-id ${shellSingleQuote(options.workspaceId)}` : " --workspace-id <workspace-uuid>";
    const seatFlag = options.principalId ? ` --principal-id ${shellSingleQuote(options.principalId)}` : " --principal-id <agent-principal-uuid>";
    nextSteps.push(
      `cswarm host bind${wsFlag}${seatFlag} --engine-env-id local --engine-project-id ${shellSingleQuote(projectId)} --wake-thread-mode new_thread --workspace-root ${shellSingleQuote(canonicalAnchorRoot)} --provider ${shellSingleQuote(providerId)} --inbound-policy owner_only`,
    );
  }

  return {
    ok: true,
    dryRun,
    kind: options.kind,
    displayName,
    providerId,
    binaryPath: verifiedBinary,
    anchorRoot: canonicalAnchorRoot,
    projectId,
    settingsFile,
    policyPath,
    enforcedDefaults: {
      inbound_policy: "owner_only",
      mcpServers: "empty",
      isolated_anchor_root: true,
    },
    binding,
    nextSteps,
  };
}
