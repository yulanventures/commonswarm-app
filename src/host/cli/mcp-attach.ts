/**
 * Local `cswarm host mcp-attach` helper for pinned `commonswarm-engine` (`18757dfd`).
 *
 * Security & architecture invariants:
 * - Connects strictly to local loopback Engine (`127.0.0.1` WS Effect RPC) using an owner-local
 *   scoped Engine token file (`providers:manage` + `settings:write` required by upstream
 *   `server.updateSettings` when defining a project MCP stdio command). Never exposed over
 *   the remote Owner Relay lane or model tools.
 * - Binds the `commonswarm` MCP server at the Engine project level
 *   (`projectSettingsOverrides[projectId].mcpServers[serverName]`), preserving all existing
 *   project overrides and sibling MCP servers, so the seat's inbox thread, sibling threads,
 *   forks, worktrees, and `delegate_task` children all inherit the exact seat-bound `cswarm`
 *   credential automatically.
 * - NEVER writes raw `swm_agt_*` bearer tokens into Engine settings JSON: configures stdio
 *   invocation referencing either a private `0600` seat profile (`--profile <abs-path>`) or
 *   a private `0600` agent token file (`--workspace-id <uuid> --agent-token-file <abs-path>`),
 *   verifying `O_NOFOLLOW`, regular file, current UID ownership, `0600` mode, and `0700`
 *   parent directory before attaching.
 * - Preserves the `openclaw-t3-acp` / `hermes-t3-acp` `mcpServers: []` invariant by refusing
 *   attachment when the target seat provider is a mandatory `owner_only` custom ACP provider.
 */
import { randomUUID } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  readSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { type HostProfile, isProviderMandatoryOwnerOnly } from "../broker/policy.js";
import {
  assertLoopbackEngineEndpoint,
  type EngineTransport,
  LoopbackWsEffectRpcTransport,
} from "../engine-adapter/client.js";
import { readPrivateEngineTokenFile } from "./runtime.js";

const MCP_SERVER_NAME_RE = /^[a-z][a-z0-9_-]{0,47}$/;
const RESERVED_MCP_NAMES = new Set(["t3-code", "t3-code-direct"]);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export class HostMcpAttachError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "HostMcpAttachError";
    this.code = code;
  }
}

export interface AttachCommonswarmMcpOptions {
  readonly engineUrl?: string;
  readonly engineToken?: string;
  readonly engineTokenFile?: string;
  readonly engineTransport?: EngineTransport;
  /**
   * Optional offline/pre-start target (`$ENGINE_HOME/userdata/settings.json`).
   * Allows the Engine's GUI owner UID to atomically patch `projectSettingsOverrides`
   * without requiring a temporary `settings:write` + `providers:manage` Engine token
   * or crossing the hardened `pf` `_cs_broker` loopback boundary.
   */
  readonly settingsFile?: string;
  /** Expected UID owner of `--seat-profile` / `--agent-token-file` (defaults to current UID). */
  readonly expectedProfileOwnerUid?: number;
  readonly projectId: string;
  readonly serverName?: string;
  readonly provider?: string;
  readonly cswarmBin?: string;
  /** Path to private 0600 host-bound seat profile JSON inside a 0700 directory. */
  readonly seatProfilePath?: string;
  /** Alternative to seatProfilePath: private 0600 agent token file + explicit workspaceId. */
  readonly agentTokenFile?: string;
  readonly workspaceId?: string;
  readonly hostSessionId?: string;
  readonly detach?: boolean;
  /** Required to overwrite an existing `mcpServers[serverName]` entry on the same project with different seat credentials. */
  readonly forceReplace?: boolean;
  readonly verifyToolsList?: boolean;
  /** Optional host profile for offline `settings.json` writes (`hardened` forces `enableProviderUpdateChecks: false`). */
  readonly hostProfile?: HostProfile;
  /** Optional explicit override for `enableProviderUpdateChecks` in offline `settings.json` writes. */
  readonly enableProviderUpdateChecks?: boolean;
}

export interface AttachCommonswarmMcpResult {
  readonly ok: true;
  readonly action: "attached" | "detached";
  readonly project_id: string;
  readonly server_name: string;
  readonly command_summary: string | null;
  readonly verified_in_tools_list: boolean;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function validateServerName(raw?: string): string {
  const name = (raw ?? "commonswarm").trim();
  if (!MCP_SERVER_NAME_RE.test(name)) {
    throw new HostMcpAttachError(
      "invalid_mcp_server_name",
      `MCP server name "${name}" must match ${MCP_SERVER_NAME_RE.source}.`,
    );
  }
  if (RESERVED_MCP_NAMES.has(name)) {
    throw new HostMcpAttachError(
      "reserved_mcp_server_name",
      `MCP server name "${name}" is reserved by the Engine.`,
    );
  }
  return name;
}

function assertPrivateSeatCredentialFile(
  filePath: string,
  label: string,
  expectedOwnerUid?: number,
): string {
  if (typeof filePath !== "string" || !isAbsolute(filePath) || /[\x00-\x1f\x7f]/.test(filePath)) {
    throw new HostMcpAttachError("invalid_credential_path", `${label} must be a clean absolute path.`);
  }
  const requiredUid = expectedOwnerUid ?? (process.getuid ? process.getuid() : undefined);
  const parentDir = dirname(filePath);
  let parentStat;
  try {
    parentStat = lstatSync(parentDir);
  } catch {
    throw new HostMcpAttachError("credential_dir_missing", `${label} directory does not exist: ${parentDir}`);
  }
  if (!parentStat.isDirectory() || parentStat.isSymbolicLink()) {
    throw new HostMcpAttachError("credential_dir_invalid", `${label} parent must be a real directory.`);
  }
  if (requiredUid !== undefined && parentStat.uid !== requiredUid) {
    throw new HostMcpAttachError(
      "credential_dir_unowned",
      `${label} directory must be owned by UID ${requiredUid}.`,
    );
  }
  if (process.platform !== "win32" && (parentStat.mode & 0o077) !== 0) {
    throw new HostMcpAttachError("credential_dir_mode", `${label} directory must have mode 0700.`);
  }

  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = openSync(filePath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP") {
      throw new HostMcpAttachError("credential_symlink_refused", `Refusing symlink for ${label}: ${filePath}`);
    }
    throw new HostMcpAttachError("credential_unreadable", `Cannot open ${label}: ${filePath}`);
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new HostMcpAttachError("credential_not_file", `${label} must be a regular file.`);
    }
    if (requiredUid !== undefined && st.uid !== requiredUid) {
      throw new HostMcpAttachError("credential_unowned", `${label} must be owned by UID ${requiredUid}.`);
    }
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
      throw new HostMcpAttachError("credential_mode", `${label} must have mode 0600.`);
    }
    if (st.size <= 0 || st.size > 65_536) {
      throw new HostMcpAttachError("credential_size", `${label} is empty or exceeds size limit.`);
    }
    return realpathSync(filePath);
  } finally {
    closeSync(fd);
  }
}

const MAX_ENGINE_SETTINGS_BYTES = 1_048_576;

function assertNoMcpCredentialCollision(params: {
  readonly existingMcpServers: Record<string, unknown>;
  readonly projectId: string;
  readonly serverName: string;
  readonly stdioCommand: string;
  readonly stdioArgs: readonly string[];
  readonly forceReplace: boolean;
}): void {
  if (params.forceReplace) return;
  const existingEntry = asRecord(params.existingMcpServers[params.serverName]);
  if (!existingEntry) return;
  const transport = asRecord(existingEntry.transport);
  if (!transport) return;
  const existingCmd = typeof transport.command === "string" ? transport.command : "";
  const existingArgs = Array.isArray(transport.args)
    ? transport.args.filter((v): v is string => typeof v === "string")
    : [];
  const sameCommand = existingCmd === params.stdioCommand;
  const sameArgs =
    existingArgs.length === params.stdioArgs.length &&
    existingArgs.every((arg, idx) => arg === params.stdioArgs[idx]);
  if (!sameCommand || !sameArgs) {
    throw new HostMcpAttachError(
      "mcp_credential_collision",
      `Engine project "${params.projectId}" already has MCP server "${params.serverName}" bound to a different seat credential (${[existingCmd, ...existingArgs].join(" ")}). Allocate a dedicated Engine project per seat to prevent principal cross-talk, or pass --force-replace to intentionally rotate this project's credential.`,
    );
  }
}

function readAndPatchLocalSettingsFile(params: {
  readonly settingsFile: string;
  readonly projectId: string;
  readonly serverName: string;
  readonly detach: boolean;
  readonly forceReplace: boolean;
  readonly stdioCommand: string | null;
  readonly stdioArgs: readonly string[];
  readonly hostProfile?: HostProfile;
  readonly enableProviderUpdateChecks?: boolean;
}): void {
  const {
    settingsFile,
    projectId,
    serverName,
    detach,
    forceReplace,
    stdioCommand,
    stdioArgs,
    hostProfile,
    enableProviderUpdateChecks,
  } = params;
  if (!isAbsolute(settingsFile) || /[\x00-\x1f\x7f]/.test(settingsFile)) {
    throw new HostMcpAttachError("invalid_settings_file", "--settings-file must be a clean absolute path.");
  }
  const parentDir = dirname(settingsFile);
  let parentStat;
  try {
    parentStat = lstatSync(parentDir);
  } catch {
    throw new HostMcpAttachError("settings_dir_missing", `Settings parent directory does not exist: ${parentDir}`);
  }
  if (!parentStat.isDirectory() || parentStat.isSymbolicLink()) {
    throw new HostMcpAttachError("settings_dir_invalid", "Settings parent must be a real directory.");
  }
  if (process.getuid && parentStat.uid !== process.getuid()) {
    throw new HostMcpAttachError("settings_dir_unowned", "Settings parent directory must be owned by current user.");
  }
  if (process.platform !== "win32" && (parentStat.mode & 0o077) !== 0) {
    throw new HostMcpAttachError("settings_dir_mode", "Settings parent directory must have mode 0700.");
  }

  let existingSettings: Record<string, unknown> = { enableProviderUpdateChecks: false };
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = openSync(settingsFile, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP") {
      throw new HostMcpAttachError("settings_symlink_refused", `Refusing symlink at ${settingsFile}.`);
    }
    if (code !== "ENOENT") {
      throw new HostMcpAttachError("settings_unreadable", `Cannot open settings file: ${settingsFile}`);
    }
  }
  if (fd !== null) {
    try {
      const st = fstatSync(fd);
      if (!st.isFile()) {
        throw new HostMcpAttachError("settings_not_file", `${settingsFile} must be a regular file.`);
      }
      if (process.getuid && st.uid !== process.getuid()) {
        throw new HostMcpAttachError("settings_unowned", `${settingsFile} must be owned by current user.`);
      }
      if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
        throw new HostMcpAttachError("settings_mode", `${settingsFile} must have mode 0600.`);
      }
      if (st.size > MAX_ENGINE_SETTINGS_BYTES) {
        throw new HostMcpAttachError("settings_too_large", `${settingsFile} exceeds size limit.`);
      }
      const buf = Buffer.alloc(st.size + 1);
      let offset = 0;
      while (offset < buf.length) {
        const n = readSync(fd, buf, offset, buf.length - offset, offset);
        if (n === 0) break;
        offset += n;
      }
      const parsed = JSON.parse(buf.subarray(0, offset).toString("utf8"));
      const rec = asRecord(parsed);
      if (!rec) {
        throw new HostMcpAttachError("settings_invalid_json", `${settingsFile} must contain a JSON object.`);
      }
      existingSettings = { ...rec };
    } finally {
      closeSync(fd);
    }
  }

  const allProjectOverrides = asRecord(existingSettings.projectSettingsOverrides) ?? {};
  const existingProjectOverride = asRecord(allProjectOverrides[projectId]) ?? {};
  const existingMcpServers = asRecord(existingProjectOverride.mcpServers) ?? {};
  const nextMcpServers: Record<string, unknown> = { ...existingMcpServers };
  if (detach) {
    delete nextMcpServers[serverName];
  } else {
    assertNoMcpCredentialCollision({
      existingMcpServers,
      projectId,
      serverName,
      stdioCommand: stdioCommand!,
      stdioArgs,
      forceReplace,
    });
    nextMcpServers[serverName] = {
      enabled: true,
      transport: {
        type: "stdio",
        command: stdioCommand!,
        args: [...stdioArgs],
        env: [],
      },
    };
  }
  const nextEnableProviderUpdateChecks =
    (hostProfile === "embedded" || hostProfile === "standard") && enableProviderUpdateChecks === true;
  const nextSettings: Record<string, unknown> = {
    ...existingSettings,
    enableProviderUpdateChecks: nextEnableProviderUpdateChecks,
    projectSettingsOverrides: {
      ...allProjectOverrides,
      [projectId]: {
        ...existingProjectOverride,
        mcpServers: nextMcpServers,
      },
    },
  };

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

export function buildCommonswarmMcpStdioArgs(options: {
  readonly seatProfilePath?: string;
  readonly agentTokenFile?: string;
  readonly workspaceId?: string;
  readonly hostSessionId?: string;
  readonly expectedProfileOwnerUid?: number;
}): readonly string[] {
  const hasProfile = typeof options.seatProfilePath === "string" && options.seatProfilePath.trim().length > 0;
  const hasTokenFile = typeof options.agentTokenFile === "string" && options.agentTokenFile.trim().length > 0;
  if (hasProfile === hasTokenFile) {
    throw new HostMcpAttachError(
      "invalid_mcp_credentials",
      "Specify exactly one of --seat-profile <path> or --agent-token-file <path> (with --workspace-id).",
    );
  }
  if (hasProfile) {
    const canonicalProfile = assertPrivateSeatCredentialFile(
      options.seatProfilePath!.trim(),
      "seat profile",
      options.expectedProfileOwnerUid,
    );
    const args = ["mcp", "--profile", canonicalProfile];
    if (typeof options.hostSessionId === "string" && options.hostSessionId.trim().length > 0) {
      args.push("--host-session-id", options.hostSessionId.trim());
    }
    return args;
  }

  const workspaceId = typeof options.workspaceId === "string" ? options.workspaceId.trim().toLowerCase() : "";
  if (!UUID_RE.test(workspaceId)) {
    throw new HostMcpAttachError(
      "invalid_workspace_id",
      "--workspace-id <uuid> is required when using --agent-token-file.",
    );
  }
  const canonicalToken = assertPrivateSeatCredentialFile(
    options.agentTokenFile!.trim(),
    "agent token file",
    options.expectedProfileOwnerUid,
  );
  return ["mcp", "--workspace-id", workspaceId, "--agent-token-file", canonicalToken];
}

export async function attachCommonswarmMcpToEngine(
  options: AttachCommonswarmMcpOptions,
): Promise<AttachCommonswarmMcpResult> {
  const projectId = typeof options.projectId === "string" ? options.projectId.trim() : "";
  if (!projectId) {
    throw new HostMcpAttachError("missing_project_id", "--project-id <id> is required.");
  }
  const serverName = validateServerName(options.serverName);
  const detach = options.detach === true;
  const forceReplace = options.forceReplace === true;

  if (!detach && typeof options.provider === "string" && options.provider.trim().length > 0) {
    if (isProviderMandatoryOwnerOnly(options.provider)) {
      throw new HostMcpAttachError(
        "mandatory_owner_only_mcp_forbidden",
        `Provider "${options.provider}" enforces mcpServers: [] invariant; refusing to attach "${serverName}" MCP server.`,
      );
    }
  }

  let stdioCommand: string | null = null;
  let stdioArgs: readonly string[] = [];
  if (!detach) {
    stdioCommand = (options.cswarmBin?.trim() || "cswarm").trim();
    if (/[\x00-\x1f\x7f]/.test(stdioCommand) || stdioCommand.length === 0) {
      throw new HostMcpAttachError("invalid_cswarm_bin", "Invalid --cswarm-bin executable path.");
    }
    if (isAbsolute(stdioCommand)) {
      stdioCommand = resolve(stdioCommand);
    }
    stdioArgs = buildCommonswarmMcpStdioArgs({
      seatProfilePath: options.seatProfilePath,
      agentTokenFile: options.agentTokenFile,
      workspaceId: options.workspaceId,
      hostSessionId: options.hostSessionId,
      expectedProfileOwnerUid: options.expectedProfileOwnerUid,
    });
  }

  // Offline / owner-local `userdata/settings.json` mode: avoids needing a `settings:write` +
  // `providers:manage` bearer token or crossing the hardened `pf` `_cs_broker` loopback boundary.
  if (typeof options.settingsFile === "string" && options.settingsFile.trim().length > 0) {
    readAndPatchLocalSettingsFile({
      settingsFile: options.settingsFile.trim(),
      projectId,
      serverName,
      detach,
      forceReplace,
      stdioCommand,
      stdioArgs,
      ...(options.hostProfile ? { hostProfile: options.hostProfile } : {}),
      ...(typeof options.enableProviderUpdateChecks === "boolean"
        ? { enableProviderUpdateChecks: options.enableProviderUpdateChecks }
        : {}),
    });
    return {
      ok: true,
      action: detach ? "detached" : "attached",
      project_id: projectId,
      server_name: serverName,
      command_summary: detach ? null : [stdioCommand!, ...stdioArgs].join(" "),
      verified_in_tools_list: false,
    };
  }

  let transport: EngineTransport;
  let ownsTransport = false;
  if (options.engineTransport) {
    transport = options.engineTransport;
  } else {
    if (!options.engineUrl || options.engineUrl.trim().length === 0) {
      throw new HostMcpAttachError(
        "engine_target_required",
        "Provide either --settings-file <userdata/settings.json> or --engine-url <ws://127.0.0.1:port> --engine-token-file <0600-path>.",
      );
    }
    const parsed = assertLoopbackEngineEndpoint(options.engineUrl);
    const token =
      options.engineToken?.trim() ||
      (options.engineTokenFile ? readPrivateEngineTokenFile(options.engineTokenFile) : "");
    if (!token) {
      throw new HostMcpAttachError(
        "engine_token_required",
        "Provide --engine-token-file <0600-path> to authenticate with the local Engine.",
      );
    }
    transport = new LoopbackWsEffectRpcTransport({
      endpointUrl: parsed.toString(),
      sessionToken: token,
    });
    ownsTransport = true;
  }

  try {
    // 1. Read existing Engine settings so we preserve every sibling project override & MCP server.
    const config = asRecord(await transport.call<unknown>("server.getConfig", {}));
    const settings = asRecord(config?.settings) ?? config;
    const allProjectOverrides = asRecord(settings?.projectSettingsOverrides) ?? {};
    const existingProjectOverride = asRecord(allProjectOverrides[projectId]) ?? {};
    const existingMcpServers = asRecord(existingProjectOverride.mcpServers) ?? {};

    const nextMcpServers: Record<string, unknown> = { ...existingMcpServers };
    if (detach) {
      delete nextMcpServers[serverName];
    } else {
      assertNoMcpCredentialCollision({
        existingMcpServers,
        projectId,
        serverName,
        stdioCommand: stdioCommand!,
        stdioArgs,
        forceReplace,
      });
      nextMcpServers[serverName] = {
        enabled: true,
        transport: {
          type: "stdio",
          command: stdioCommand!,
          args: [...stdioArgs],
          env: [],
        },
      };
    }

    const nextProjectOverride: Record<string, unknown> = {
      ...existingProjectOverride,
      mcpServers: nextMcpServers,
    };

    // 2. Patch upstream 18757dfd server.updateSettings (`WsServerUpdateSettingsRpc`: `{ patch }`).
    await transport.call<unknown>("server.updateSettings", {
      patch: {
        projectSettingsOverrides: {
          [projectId]: nextProjectOverride,
        },
      },
    });

    // 3. Optionally verify effective visibility through Engine's tools.list RPC.
    let verifiedInToolsList = false;
    if (options.verifyToolsList !== false) {
      try {
        const listed = asRecord(await transport.call<unknown>("tools.list", { projectId }));
        const servers = Array.isArray(listed?.mcpServers) ? listed.mcpServers : [];
        const matched = servers.some(
          (entry) => asRecord(entry)?.name === serverName && asRecord(entry)?.enabled === true,
        );
        verifiedInToolsList = detach ? !matched : matched;
      } catch {
        verifiedInToolsList = false;
      }
    }

    return {
      ok: true,
      action: detach ? "detached" : "attached",
      project_id: projectId,
      server_name: serverName,
      command_summary: detach ? null : [stdioCommand!, ...stdioArgs].join(" "),
      verified_in_tools_list: verifiedInToolsList,
    };
  } finally {
    if (ownsTransport) {
      await Promise.resolve(transport.close?.()).catch(() => undefined);
    }
  }
}
