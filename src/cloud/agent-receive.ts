import { bindWakeInput, checkWakeInput } from "./wake-input.js";
import { createHash, randomUUID } from "node:crypto";
import { execFile } from "node:child_process";
import { lstat, mkdir, readFile, realpath, rename, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { promisify } from "node:util";
import {
  RECEIVE_MODES, RECEIVE_PROVIDERS, RECEIVE_WAKE_PROVIDERS, boundProfileCommands, turnCheckInstruction,
  type ReceiveMode, type ReceiveProvider,
} from "./agent-onboarding-contract.js";
import { AgentSetupError, ONBOARDING_UUID, privatePath, profileScopeKey, readAgentProfile } from "./agent-profile.js";
import { shellQuote } from "./agent-check.js";
import { HOST_HOOK_TIMEOUT_SECONDS } from "./agent-check-budget.js";
import { readSecureJsonFileIfPresent, withFileLock, writeSecureJsonFile } from "./storage.js";

import { findGrokBotGateway } from "./agent-grok-bot-gateway.js";
import { checkClaudePeerAuthHelper, type ClaudePeerAuthAvailability } from "./claude-peer-auth.js";

const exec = promisify(execFile);
export const RECEIVE_HEARTBEAT_MAX_AGE_MS = 15_000;
export const RECEIVE_HOOK_EVENTS = ["UserPromptSubmit", "SessionStart", "Stop"] as const;
export const GEMINI_RECEIVE_HOOK_EVENTS = ["SessionStart", "BeforeAgent", "AfterAgent"] as const;
export type ReceiveHookProvider = "claude" | "codex" | "gemini";
export const MAX_STOP_DRAINS_PER_TURN = 1;
export const WAKE_TRANSPORTS = ["socket", "channel"] as const;
export type WakeTransport = (typeof WAKE_TRANSPORTS)[number];
const CLAUDE_CHANNEL_RECEIPT_PERMISSION = "mcp__cswarm__cswarm_received";

export function isHookReceiveProvider(provider: ReceiveProvider): provider is ReceiveHookProvider {
  return provider === "claude" || provider === "codex" || provider === "gemini";
}

export function receiveHookEventsForProvider(provider: ReceiveProvider): readonly string[] {
  return provider === "gemini" ? GEMINI_RECEIVE_HOOK_EVENTS : RECEIVE_HOOK_EVENTS;
}

export function isTurnEndHookEvent(provider: ReceiveProvider, eventName: string): boolean {
  return provider === "gemini"
    ? eventName === "AfterAgent" || eventName === "Stop"
    : eventName === "Stop";
}

export function isSupportedReceiveHookEvent(provider: ReceiveProvider, eventName: string): boolean {
  if (provider === "gemini") {
    return (GEMINI_RECEIVE_HOOK_EVENTS as readonly string[]).includes(eventName) || eventName === "Stop";
  }
  return (RECEIVE_HOOK_EVENTS as readonly string[]).includes(eventName);
}

export const T3_IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,199}$/;

export function isValidT3Identifier(value: unknown): value is string {
  return (
    typeof value === "string" &&
    T3_IDENTIFIER_RE.test(value) &&
    !value.includes("..") &&
    !/[\x00-\x1f\x7f]/.test(value)
  );
}

export interface ReceiveBinding {
  version: 1;
  profile: string;
  host_session_id: string;
  provider: ReceiveProvider;
  requested_mode: ReceiveMode;
  wake_transport?: WakeTransport;
  grok_bot_agent_id?: string;
  t3_home?: string;
  t3_project_id?: string;
  t3_thread_id?: string;
  t3_auth_token_file?: string;
  cwd: string;
  hook_file: string | null;
  hook_command: string | null;
  turn_verified_at: string | null;
  last_turn_started_at: string | null;
  last_turn_ended_at: string | null;
  stop_drains_in_turn?: number;
  idle: boolean;
  channel_config: string | null;
  channel_instance_id: string | null;
  channel_pid: number | null;
  channel_heartbeat_at: string | null;
  wake_verified_at: string | null;
  canary: { nonce: string; requested_at: string; signal_id: string | null; emitted_while_idle: boolean; received_at: string | null } | null;
}

export function checkedHostSessionId(value?: string): string {
  if (value === undefined) return "manual";
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$/.test(value)) {
    throw new AgentSetupError("host_session_invalid", "Use the current host's session ID. Do not use a name or guess an ID.");
  }
  return value;
}

export function receiveBindingPath(profile: string, hostSessionId?: string): string {
  return join(dirname(privatePath(profile)), `receive-${profileScopeKey(checkedHostSessionId(hostSessionId))}.json`);
}

export async function readReceiveBinding(profile: string, hostSessionId?: string): Promise<ReceiveBinding | null> {
  profile = privatePath(profile);
  await readAgentProfile(profile, hostSessionId);
  const host = checkedHostSessionId(hostSessionId);
  const raw = await readSecureJsonFileIfPresent(receiveBindingPath(profile, host), 32 * 1024);
  if (raw === null) return null;
  let binding: ReceiveBinding;
  try { binding = JSON.parse(raw); } catch { throw new AgentSetupError("receive_state_invalid", "Receive settings are damaged. Configure this session again."); }
  const nullableTime = (value: unknown) => value === null || (typeof value === "string" && Number.isFinite(Date.parse(value)));
  const nullableText = (value: unknown) => value === null || typeof value === "string";
  if (!binding || binding.version !== 1 || binding.profile !== profile || binding.host_session_id !== host ||
      !RECEIVE_MODES.includes(binding.requested_mode) || !RECEIVE_PROVIDERS.includes(binding.provider) ||
      (binding.wake_transport !== undefined && !(WAKE_TRANSPORTS as readonly string[]).includes(binding.wake_transport)) ||
      (binding.grok_bot_agent_id !== undefined && (typeof binding.grok_bot_agent_id !== "string" || !ONBOARDING_UUID.test(binding.grok_bot_agent_id))) ||
      (binding.provider === "grok-bot" && binding.requested_mode === "wake" && !binding.grok_bot_agent_id) ||
      (binding.t3_home !== undefined && (typeof binding.t3_home !== "string" || !isAbsolute(binding.t3_home) || /[\x00-\x1f\x7f]/.test(binding.t3_home))) ||
      (binding.t3_project_id !== undefined && !isValidT3Identifier(binding.t3_project_id)) ||
      (binding.t3_thread_id !== undefined && !isValidT3Identifier(binding.t3_thread_id)) ||
      (binding.t3_auth_token_file !== undefined && (typeof binding.t3_auth_token_file !== "string" || !isAbsolute(binding.t3_auth_token_file) || /[\x00-\x1f\x7f]/.test(binding.t3_auth_token_file))) ||
      (binding.provider === "t3" && binding.requested_mode === "wake" && (!binding.t3_home || !binding.t3_project_id || !binding.t3_thread_id)) ||
      (binding.stop_drains_in_turn !== undefined && (!Number.isSafeInteger(binding.stop_drains_in_turn) || binding.stop_drains_in_turn < 0)) ||
      typeof binding.cwd !== "string" || typeof binding.idle !== "boolean" ||
      ![binding.turn_verified_at, binding.last_turn_started_at, binding.last_turn_ended_at, binding.channel_heartbeat_at, binding.wake_verified_at].every(nullableTime) ||
      ![binding.hook_file, binding.hook_command, binding.channel_config].every(nullableText) ||
      (binding.channel_instance_id !== null && (typeof binding.channel_instance_id !== "string" || !ONBOARDING_UUID.test(binding.channel_instance_id))) ||
      (binding.canary !== null && (!binding.canary || !ONBOARDING_UUID.test(binding.canary.nonce) ||
        typeof binding.canary.requested_at !== "string" || !Number.isFinite(Date.parse(binding.canary.requested_at)) ||
        !nullableTime(binding.canary.received_at) || typeof binding.canary.emitted_while_idle !== "boolean" ||
        (binding.canary.signal_id !== null && (typeof binding.canary.signal_id !== "string" || !ONBOARDING_UUID.test(binding.canary.signal_id))))) ||
      (binding.channel_pid !== null && (!Number.isSafeInteger(binding.channel_pid) || binding.channel_pid < 1))) {
    throw new AgentSetupError("receive_state_invalid", "Receive settings do not match this profile and session. Configure this session again.");
  }
  return binding;
}

export async function updateReceiveBinding(profile: string, host: string, update: (binding: ReceiveBinding) => ReceiveBinding | Promise<ReceiveBinding>): Promise<ReceiveBinding> {
  await readAgentProfile(profile, host);
  const path = receiveBindingPath(profile, host);
  return withFileLock(dirname(path), `receive-${profileScopeKey(host)}`, async () => {
    const current = await readReceiveBinding(profile, host);
    if (current === null) throw new AgentSetupError("receive_not_configured", "Configure this session's receive mode first.");
    const next = await update(current);
    await writeSecureJsonFile(path, JSON.stringify(next));
    return next;
  }, { timeoutMs: 2_000 });
}

function processAlive(pid: number): boolean {
  try { process.kill(pid, 0); return true; } catch { return false; }
}

export function receiveStatus(
  binding: ReceiveBinding | null,
  now = Date.now(),
  boundHostSessionId?: string,
  profile?: string,
  claudePeerAuth?: ClaudePeerAuthAvailability,
) {
  const channelLive = binding !== null && binding.channel_pid !== null &&
    binding.channel_heartbeat_at !== null && now - Date.parse(binding.channel_heartbeat_at) >= 0 && now - Date.parse(binding.channel_heartbeat_at) <= RECEIVE_HEARTBEAT_MAX_AGE_MS &&
    processAlive(binding.channel_pid);
  const claudeSocketSelected = binding?.requested_mode === "wake" && binding.provider === "claude" && binding.wake_transport === "socket";
  const peerAuth = claudeSocketSelected ? (claudePeerAuth ?? checkClaudePeerAuthHelper()) : null;
  const claudeSocketUnavailable = peerAuth !== null && !peerAuth.available;
  const wakeRouteReason = claudeSocketUnavailable ? peerAuth.reason : null;
  const wakeVerified = !claudeSocketUnavailable && binding?.requested_mode === "wake" && channelLive && binding?.wake_verified_at !== null;
  const wakeRoute = binding?.requested_mode !== "wake"
    ? "none"
    : binding.provider === "codex"
    ? "codex-queue"
    : binding.provider === "t3"
    ? "t3-thread"
    : binding.provider === "claude"
    ? binding.wake_transport === "socket"
      ? (claudeSocketUnavailable ? "unavailable" : "claude-socket")
      : "channel"
    : binding.provider === "grok-bot"
    ? "channel"
    : "none";
  return {
    requested_mode: binding?.requested_mode ?? null,
    effective_mode: wakeVerified ? "wake" : "turn",
    wake_route: wakeRoute,
    ...(wakeRouteReason !== null ? { wake_route_reason: wakeRouteReason } : {}),
    turn_check: binding === null || binding.hook_file === null ? "instruction" : binding.turn_verified_at === null ? "pending_host" : "verified",
    wake_verified: Boolean(wakeVerified),
    channel_running: Boolean(channelLive),
    host_session_id: binding?.host_session_id ?? null,
    next_action: boundProfileCommands(binding === null ? "Ask the user to choose wakeups or turn checks, then run cswarm receive configure." :
      wakeVerified ? null : binding.requested_mode === "wake" ?
        claudeSocketUnavailable ? `Claude inbox-socket wake is unavailable (${wakeRouteReason}). Install /usr/bin/python3 (on macOS, Xcode Command Line Tools) or switch to --wake-transport channel or --mode turn. Use cswarm check meanwhile.` :
        binding.provider === "codex" ? "Wake is not verified. Start cswarm receive serve for this Codex thread, run cswarm receive test, end this turn so the session becomes idle, then confirm with cswarm receive status. Use cswarm check meanwhile." :
        binding.provider === "t3" ? "Wake is not verified. Start cswarm receive serve for this T3 thread (with an owner-only 0600 MCP bearer token file), run cswarm receive test, then confirm with cswarm receive status. Use cswarm check meanwhile." :
        binding.provider === "grok-bot" ? "Wake is not verified. Start cswarm receive serve on this Bot computer, run cswarm receive test, then cswarm receive idle when the session is idle. Confirm with cswarm receive status. Use cswarm check meanwhile." :
        binding.provider === "claude" && binding.wake_transport === "socket" ? "Wake is not verified. Run cswarm receive register-socket inside this Claude session, start cswarm receive serve, run cswarm receive test, end the turn so the session becomes idle, then confirm with cswarm receive status. Use cswarm check meanwhile." :
        "Wake is not verified. Enable the configured Claude channel in this same session, run cswarm receive test, end the turn, then confirm with cswarm receive status. Use cswarm check meanwhile." :
        channelLive ? "Turn mode is selected; the previous channel is stopping. Confirm channel_running is false with cswarm receive status." :
        binding.hook_file !== null && binding.turn_verified_at === null ?
          "Turn hook installed but not yet run. Trust it if the host asks, then start another turn in this same session. Confirm with cswarm receive status; use cswarm check meanwhile." : "", profile ?? binding?.profile ?? "", boundHostSessionId) || null,
  };
}

async function ownedRegular(path: string): Promise<boolean> {
  try {
    const info = await lstat(path);
    if (!info.isFile() || info.isSymbolicLink() || (process.getuid && info.uid !== process.getuid())) {
      throw new AgentSetupError("hook_file_unsafe", "The host settings file must be an owned regular file.");
    }
    return true;
  } catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return false; throw error; }
}

/** Merge only our exact command. Never remove another agent's hooks. */
export function mergeReceiveHooks(settings: Record<string, unknown>, command: string, previous: string | null, wake: boolean, provider: ReceiveProvider = "claude"): Record<string, unknown> {
  if (settings.hooks !== undefined && (!settings.hooks || typeof settings.hooks !== "object" || Array.isArray(settings.hooks))) {
    throw new AgentSetupError("hook_config_invalid", "The existing host hooks are not valid JSON settings. Repair them before installing turn checks.");
  }
  const hooks = { ...(settings.hooks as Record<string, unknown> | undefined) };
  for (const event of receiveHookEventsForProvider(provider)) {
    const raw = hooks[event];
    if (raw !== undefined && !Array.isArray(raw)) throw new AgentSetupError("hook_config_invalid", "The existing host hook event is not a list.");
    const groups: Record<string, unknown>[] = (raw as unknown[] | undefined ?? []).flatMap(group => {
      if (!group || typeof group !== "object" || Array.isArray(group)) throw new AgentSetupError("hook_config_invalid", "An existing host hook group is invalid.");
      const g = group as Record<string, unknown>;
      if (!Array.isArray(g.hooks)) throw new AgentSetupError("hook_config_invalid", "An existing host hook group has no hook list.");
      const remaining = g.hooks.filter(h => !h || typeof h !== "object" || ![command, previous].includes((h as Record<string, unknown>).command as string));
      return remaining.length > 0 ? [{ ...g, hooks: remaining }] : [];
    });
    const entry = { type: "command", command, timeout: HOST_HOOK_TIMEOUT_SECONDS };
    groups.push(provider === "gemini" ? { matcher: "*", hooks: [entry] } : { hooks: [entry] });
    if (groups.length > 0) hooks[event] = groups;
    else delete hooks[event];
  }
  const next = { ...settings, hooks };
  if (provider !== "claude") return next;
  if (settings.permissions !== undefined && (!settings.permissions || typeof settings.permissions !== "object" || Array.isArray(settings.permissions))) {
    throw new AgentSetupError("receive_settings_invalid", "The existing Claude permissions must be a JSON object.");
  }
  const existingPermissions = settings.permissions as Record<string, unknown> | undefined;
  if (existingPermissions?.allow !== undefined && !Array.isArray(existingPermissions.allow)) {
    throw new AgentSetupError("receive_settings_invalid", "The existing Claude permissions.allow must be a list.");
  }
  if (!wake && existingPermissions?.allow === undefined) return next;
  const allow = (existingPermissions?.allow as unknown[] | undefined ?? [])
    .filter(entry => entry !== CLAUDE_CHANNEL_RECEIPT_PERMISSION);
  if (wake) allow.push(CLAUDE_CHANNEL_RECEIPT_PERMISSION);
  return { ...next, permissions: { ...existingPermissions, allow } };
}

async function ignoreLocalHook(cwd: string, file: string): Promise<void> {
  let root: string;
  try { root = (await exec("git", ["-C", cwd, "rev-parse", "--show-toplevel"])).stdout.trim(); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT" || (error as { code?: number }).code === 128) return;
    throw error;
  }
  const relative = file.slice(root.length + 1);
  const tracked = (await exec("git", ["-C", root, "ls-files", "--", relative])).stdout.trim();
  if (tracked) throw new AgentSetupError("hook_file_tracked", "This host settings file is tracked by git. Use a local untracked host configuration for this agent.");
  try { await exec("git", ["-C", root, "check-ignore", "--quiet", "--", relative]); return; }
  catch (error) { if ((error as { code?: number }).code !== 1) throw error; }
  const exclude = resolve(root, (await exec("git", ["-C", root, "rev-parse", "--git-path", "info/exclude"])).stdout.trim());
  const exists = await ownedRegular(exclude);
  const before = exists ? await readFile(exclude, "utf8") : "";
  await mkdir(dirname(exclude), { recursive: true });
  await writeFile(exclude, `${before}${before.endsWith("\n") || !before ? "" : "\n"}/${relative.replace(/[\\*?\[\] #!]/g, "\\$&")}\n`, { mode: 0o600 });
}

function receiveHookLocation(cwd: string, provider: ReceiveHookProvider): { folder: string; file: string } {
  if (provider === "claude") {
    const folder = join(cwd, ".claude");
    return { folder, file: join(folder, "settings.local.json") };
  }
  if (provider === "gemini") {
    const folder = join(cwd, ".gemini");
    return { folder, file: join(folder, "settings.json") };
  }
  const folder = join(cwd, ".codex");
  return { folder, file: join(folder, "hooks.json") };
}

async function installReceiveHooks(binding: ReceiveBinding, command: string): Promise<string> {
  if (!isHookReceiveProvider(binding.provider)) {
    throw new AgentSetupError("receive_provider_invalid", `--provider must be ${RECEIVE_PROVIDERS.join(" or ")}.`);
  }
  const { folder, file } = receiveHookLocation(binding.cwd, binding.provider);
  try {
    const info = await lstat(folder);
    if (!info.isDirectory() || info.isSymbolicLink() || (process.getuid && info.uid !== process.getuid())) throw new AgentSetupError("hook_directory_unsafe", "The host settings directory must be owned and must not be a symlink.");
  } catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
  await mkdir(folder, { recursive: true, mode: 0o700 });
  const lock = createHash("sha256").update(file).digest("hex");
  await withFileLock(join(homedir(), ".cswarm", "hook-locks"), lock, async () => {
    const before = await ownedRegular(file) ? await readFile(file, "utf8") : "{}";
    let settings: Record<string, unknown>;
    try { settings = JSON.parse(before); } catch { throw new AgentSetupError("hook_config_invalid", "The host settings file is not valid JSON. Repair it before installing turn checks."); }
    if (!settings || typeof settings !== "object" || Array.isArray(settings)) throw new AgentSetupError("hook_config_invalid", "The host settings file must be a JSON object.");
    const next = `${JSON.stringify(mergeReceiveHooks(settings, command, binding.hook_command, binding.requested_mode === "wake", binding.provider), null, 2)}\n`;
    await ignoreLocalHook(binding.cwd, file);
    if (before === next) return;
    if (before !== "{}") await writeSecureJsonFile(join(dirname(binding.profile), "hook-backups", `${lock}-${randomUUID()}.json`), before);
    const temp = `${file}.${randomUUID()}.tmp`;
    await writeFile(temp, next, { mode: 0o600, flag: "wx" });
    await rename(temp, file);
  });
  return file;
}

export function parseReceiveMode(value: string): (typeof RECEIVE_MODES)[number] {
  if (!(RECEIVE_MODES as readonly string[]).includes(value)) throw new AgentSetupError("receive_mode_invalid", `--mode must be ${RECEIVE_MODES.join(" or ")}.`);
  return value as (typeof RECEIVE_MODES)[number];
}

export function parseReceiveProvider(value: string): (typeof RECEIVE_PROVIDERS)[number] {
  if (!(RECEIVE_PROVIDERS as readonly string[]).includes(value)) throw new AgentSetupError("receive_provider_invalid", `--provider must be ${RECEIVE_PROVIDERS.join(" or ")}.`);
  return value as (typeof RECEIVE_PROVIDERS)[number];
}

export function parseWakeTransport(value: string): WakeTransport {
  if (!(WAKE_TRANSPORTS as readonly string[]).includes(value)) {
    throw new AgentSetupError("wake_transport_invalid", `--wake-transport must be ${WAKE_TRANSPORTS.join(" or ")}.`);
  }
  return value as WakeTransport;
}

export async function configureAgentReceive(options: {
  profilePath: string; mode: string; provider?: string; hostSessionId?: string; cwd?: string;
  wakeTransport?: string;
  grokBotAgentId?: string; gatewayPaths?: readonly string[];
  t3Home?: string; t3ProjectId?: string; t3ThreadId?: string; t3AuthTokenFile?: string;
  previewChannel?: boolean; execution: { command: string; args: string[] };
}) {
  const profile = privatePath(options.profilePath);
  parseReceiveMode(options.mode);
  const provider = parseReceiveProvider(options.provider ?? "instructions");
  const wakeTransport = options.wakeTransport !== undefined ? parseWakeTransport(options.wakeTransport) : undefined;
  if (wakeTransport !== undefined && (provider !== "claude" || options.mode !== "wake")) {
    throw new AgentSetupError("wake_transport_unsupported", "Use --wake-transport only with --provider claude --mode wake.");
  }
  if (options.grokBotAgentId !== undefined && !ONBOARDING_UUID.test(options.grokBotAgentId)) throw new AgentSetupError("grok_bot_agent_id_required", "Supply --grok-bot-agent-id with this Bot's agent UUID.");
  if (options.grokBotAgentId !== undefined && provider !== "grok-bot") throw new AgentSetupError("grok_bot_agent_id_unsupported", "Use --grok-bot-agent-id only with --provider grok-bot.");
  const hasAnyT3Flag =
    options.t3Home !== undefined ||
    options.t3ProjectId !== undefined ||
    options.t3ThreadId !== undefined ||
    options.t3AuthTokenFile !== undefined;
  if (hasAnyT3Flag && provider !== "t3") {
    throw new AgentSetupError("t3_options_unsupported", "Use --t3-home, --t3-project, --t3-thread, and --t3-auth-token-file only with --provider t3.");
  }
  const openedProfile = await readAgentProfile(profile, options.hostSessionId);
  const host = checkedHostSessionId(options.hostSessionId);
  if (provider !== "instructions" && host === "manual") throw new AgentSetupError("host_session_required", "A host hook needs this session's ID. Supply --host-session-id, or use --provider instructions for prompt-based turn checks.");
  if (options.mode === "wake" && !(RECEIVE_WAKE_PROVIDERS as readonly string[]).includes(provider)) throw new AgentSetupError("wake_host_unsupported", `Wake supports --provider ${RECEIVE_WAKE_PROVIDERS.join(" or ")}. Use --mode turn on this host.`);
  let validatedT3Home: string | undefined;
  let validatedT3AuthTokenFile: string | undefined;
  if (provider === "t3" && options.mode === "wake") {
    if (openedProfile.host_session_id === undefined || openedProfile.host_session_id !== host) {
      throw new AgentSetupError(
        "profile_not_host_bound",
        "T3 wake requires a host-bound profile matching this session's ID. Bind this seat's profile with cswarm setup --host-session-id <id> first.",
      );
    }
    if (!options.t3Home || !isValidT3Identifier(options.t3ProjectId) || !isValidT3Identifier(options.t3ThreadId)) {
      throw new AgentSetupError(
        "t3_target_required",
        "T3 wake requires --t3-home <path>, --t3-project <id>, and --t3-thread <id>.",
      );
    }
    validatedT3Home = privatePath(options.t3Home);
    const homeInfo = await lstat(validatedT3Home).catch(() => null);
    if (!homeInfo || !homeInfo.isDirectory() || homeInfo.isSymbolicLink() || (process.getuid && homeInfo.uid !== process.getuid())) {
      throw new AgentSetupError("t3_home_unsafe", "--t3-home must be an existing owned non-symlink directory.");
    }
    if (options.t3AuthTokenFile !== undefined) {
      validatedT3AuthTokenFile = privatePath(options.t3AuthTokenFile);
      if (/[\x00-\x1f\x7f]/.test(validatedT3AuthTokenFile)) {
        throw new AgentSetupError("t3_local_auth_insecure", "--t3-auth-token-file must not contain control characters.");
      }
      const tokenInfo = await lstat(validatedT3AuthTokenFile).catch(() => null);
      if (tokenInfo !== null) {
        if (
          !tokenInfo.isFile() ||
          tokenInfo.isSymbolicLink() ||
          (process.getuid && tokenInfo.uid !== process.getuid()) ||
          (process.platform !== "win32" && (tokenInfo.mode & 0o077) !== 0)
        ) {
          throw new AgentSetupError(
            "t3_local_auth_insecure",
            "--t3-auth-token-file must be an owned non-symlink regular file with mode 0600.",
          );
        }
      }
    }
  }
  if (provider === "codex" && options.mode === "wake") {
    if (!ONBOARDING_UUID.test(host)) {
      throw new AgentSetupError("codex_thread_id_required", "Codex wake requires this session's $CODEX_THREAD_ID UUID as --host-session-id.");
    }
    if (openedProfile.host_session_id === undefined || openedProfile.host_session_id !== host) {
      throw new AgentSetupError(
        "profile_not_host_bound",
        "Codex wake requires a host-bound profile matching $CODEX_THREAD_ID. Bind this seat's profile with cswarm setup --host-session-id \"$CODEX_THREAD_ID\" first.",
      );
    }
  }
  if (provider === "claude" && options.mode === "wake" && wakeTransport === "socket") {
    if (openedProfile.host_session_id === undefined || openedProfile.host_session_id !== host) {
      throw new AgentSetupError(
        "profile_not_host_bound",
        "Claude inbox-socket wake requires a host-bound profile matching this session's ID. Bind this seat's profile with cswarm setup --host-session-id first.",
      );
    }
  }
  const grokAgentId = options.grokBotAgentId ?? (ONBOARDING_UUID.test(host) ? host : undefined);
  if (provider === "grok-bot" && options.mode === "wake") {
    if (!grokAgentId || !ONBOARDING_UUID.test(grokAgentId)) throw new AgentSetupError("grok_bot_agent_id_required", "Supply --grok-bot-agent-id with this Bot's agent UUID, or use that UUID as --host-session-id.");
    await findGrokBotGateway(options.gatewayPaths);
  }
  const cwd = await realpath(options.cwd ?? process.cwd());
  return withFileLock(dirname(profile), `receive-${profileScopeKey(host)}`, async () => {
    const existing = await readReceiveBinding(profile, host);
    if (existing && existing.provider !== provider) throw new AgentSetupError("receive_provider_conflict", "This session ID already has a different host binding. Use the current host's session ID.");
    if (existing && existing.cwd !== cwd) throw new AgentSetupError("receive_directory_conflict", "This session is bound to a different project directory. Configure from that directory.");
    let binding: ReceiveBinding = existing ?? {
      version: 1, profile, host_session_id: host, provider: provider as ReceiveProvider,
      requested_mode: options.mode as ReceiveMode, cwd, hook_file: null, hook_command: null,
      turn_verified_at: null, last_turn_started_at: null, last_turn_ended_at: null, idle: false,
      channel_config: null, channel_instance_id: null, channel_pid: null, channel_heartbeat_at: null,
      wake_verified_at: null, canary: null,
    };
    const nextTransport: WakeTransport | undefined =
      provider === "claude" && options.mode === "wake"
        ? (wakeTransport ?? (options.previewChannel ? "channel" : existing?.wake_transport))
        : undefined;
    const changed = binding.requested_mode !== options.mode || binding.wake_transport !== nextTransport;
    const { wake_transport: _oldTransport, ...withoutTransport } = binding;
    binding = {
      ...withoutTransport,
      requested_mode: options.mode as ReceiveMode,
      ...(nextTransport !== undefined ? { wake_transport: nextTransport } : {}),
      ...(changed ? { wake_verified_at: null, canary: null } : {}),
    };
    if (provider === "grok-bot" && grokAgentId) {
      if (existing?.grok_bot_agent_id && existing.grok_bot_agent_id !== grokAgentId) throw new AgentSetupError("receive_provider_conflict", "This session is bound to a different Bot agent UUID.");
      binding = { ...binding, grok_bot_agent_id: grokAgentId };
    }
    if (provider === "t3" && options.mode === "wake" && validatedT3Home && options.t3ProjectId && options.t3ThreadId) {
      if (
        (existing?.t3_home && existing.t3_home !== validatedT3Home) ||
        (existing?.t3_project_id && existing.t3_project_id !== options.t3ProjectId) ||
        (existing?.t3_thread_id && existing.t3_thread_id !== options.t3ThreadId)
      ) {
        throw new AgentSetupError("receive_provider_conflict", "This session is already bound to a different T3 home, project, or thread.");
      }
      binding = {
        ...binding,
        t3_home: validatedT3Home,
        t3_project_id: options.t3ProjectId,
        t3_thread_id: options.t3ThreadId,
        ...(validatedT3AuthTokenFile ? { t3_auth_token_file: validatedT3AuthTokenFile } : {}),
      };
    }
    if (isHookReceiveProvider(provider)) {
      const command = [options.execution.command, ...options.execution.args, "check", "--profile", profile, "--hook", "--host-session-id", host].map(shellQuote).join(" ");
      const hookFile = await installReceiveHooks(binding, command);
      binding = { ...binding, hook_file: hookFile, hook_command: command };
    }
    let startCommand: string | null = null;
    if (options.mode === "wake" && provider === "claude" && nextTransport === "socket") {
      binding = { ...binding, channel_config: null };
    } else if (options.mode === "wake" && provider === "claude") {
      const config = join(dirname(profile), `claude-channel-${profileScopeKey(host)}.json`);
      await writeSecureJsonFile(config, JSON.stringify({ mcpServers: {
        // Claude Code registers a channel only on an MCP revision before 2026-07-28. Our SDK never offers that revision;
        // the legacy setting keeps it so if either side changes.
        cswarm: { command: options.execution.command, args: [...options.execution.args, "receive", "serve", "--profile", profile, "--host-session-id", host],
          env: { MCP_PROTOCOL_NEGOTIATION: "legacy" } },
      } }, null, 2));
      binding = { ...binding, channel_config: config };
      startCommand = `claude --resume ${shellQuote(host)} --mcp-config ${shellQuote(config)} --dangerously-load-development-channels server:cswarm`;
    }
    await writeSecureJsonFile(receiveBindingPath(profile, host), JSON.stringify(binding));
    if ((options.mode === "turn" || nextTransport !== "socket") && provider === "claude") {
      const { clearClaudeWakeRegistration } = await import("./native-wake-claude.js");
      await clearClaudeWakeRegistration(profile, host);
    }
    if (options.mode === "wake" && provider === "claude" && nextTransport === "socket") {
      const { refreshClaudeWakeSocketFromHookEnv } = await import("./native-wake-claude.js");
      await refreshClaudeWakeSocketFromHookEnv({
        profilePath: profile,
        hostSessionId: host,
        cwd,
        alreadyLocked: true,
      });
    }
    return {
      ...receiveStatus(binding, Date.now(), openedProfile.host_session_id), profile, hook_file: binding.hook_file,
      instruction: turnCheckInstruction(profile, host),
      ...(provider === "codex" && options.mode === "wake" ? { host_step: `Start the Codex native-wake bridge for this thread: cswarm receive serve --profile ${shellQuote(profile)} --host-session-id ${shellQuote(host)}` } : {}),
      ...(provider === "t3" && options.mode === "wake" ? { host_step: `Start the T3 native-wake bridge for this thread: cswarm receive serve --profile ${shellQuote(profile)} --host-session-id ${shellQuote(host)}` } : {}),
      ...(provider === "claude" && options.mode === "wake" && nextTransport === "socket" ? { host_step: `Run cswarm receive register-socket --profile ${shellQuote(profile)} --host-session-id ${shellQuote(host)} inside this Claude session (or let the SessionStart hook save the 0600 messaging token), then start: cswarm receive serve --profile ${shellQuote(profile)} --host-session-id ${shellQuote(host)}` } : {}),
      ...(provider === "grok-bot" && options.mode === "wake" ? { host_step: `On this Bot computer, with gateway.json present, start: cswarm receive serve --profile ${shellQuote(profile)} --host-session-id ${shellQuote(host)}` } : {}),
      ...(startCommand ? { start_command: startCommand, host_step: "Resume this same Claude session with this command and approve the channel when Claude asks. Organization policy still applies. This command does not start a separate worker." } : {}),
    };
  }, { timeoutMs: 20_000 });
}

export interface ReceiveHookEventResult {
  check: boolean;
  provider: ReceiveProvider | null;
  stop_drain?: boolean;
  event_name?: string;
}

/** A configured hook proves its own session via host stdin, never inherited env vars. */
export async function receiveHookEvent(profile: string, host: string, input: unknown): Promise<ReceiveHookEventResult> {
  const binding = await readReceiveBinding(profile, host);
  if (!binding || !isHookReceiveProvider(binding.provider) || !input || typeof input !== "object" || Array.isArray(input)) {
    return { check: false, provider: null };
  }
  const event = input as Record<string, unknown>;
  let eventCwd: string | null = null;
  if (typeof event.cwd === "string") {
    try { eventCwd = await realpath(event.cwd); } catch { /* Unknown location is not a match. */ }
  }
  if (event.session_id !== binding.host_session_id || typeof event.hook_event_name !== "string" ||
      !isSupportedReceiveHookEvent(binding.provider, event.hook_event_name) ||
      eventCwd !== binding.cwd || event.agent_id !== undefined) {
    return { check: false, provider: null };
  }
  const now = new Date().toISOString();
  const turnEnd = isTurnEndHookEvent(binding.provider, event.hook_event_name);
  const stopHookActive = event.stop_hook_active === true || event.continuationActive === true;
  let stopDrain = false;
  const updated = await updateReceiveBinding(profile, host, async b => {
    if (turnEnd) {
      // Under the same receive lock as dispatch, so an old Stop cannot
      // erase a new reservation between the binding write and the prompt.
      if (await checkWakeInput(profile, host)) {
        await bindWakeInput(host, null, profile);
      }
      stopDrain = b.requested_mode === "turn" && !stopHookActive && (b.stop_drains_in_turn ?? 0) < MAX_STOP_DRAINS_PER_TURN;
      return { ...b, turn_verified_at: now, last_turn_ended_at: now, idle: true };
    }
    return { ...b, turn_verified_at: now, last_turn_started_at: now, idle: false, stop_drains_in_turn: 0 };
  });
  if (updated.provider === "claude" && updated.requested_mode === "wake" && updated.wake_transport === "socket") {
    const { refreshClaudeWakeSocketFromHookEnv } = await import("./native-wake-claude.js");
    await refreshClaudeWakeSocketFromHookEnv({
      profilePath: profile,
      hostSessionId: host,
      cwd: updated.cwd,
    }).catch(() => undefined);
  }
  if (turnEnd) {
    return stopDrain
      ? { check: true, provider: binding.provider, stop_drain: true, event_name: event.hook_event_name }
      : { check: false, provider: binding.provider, stop_drain: false, event_name: event.hook_event_name };
  }
  return { check: true, provider: binding.provider, stop_drain: false, event_name: event.hook_event_name };
}

/** Record that a turn-end drain actually surfaced new messages and continued the turn. */
export async function recordStopDrainContinuation(profile: string, host: string): Promise<void> {
  await updateReceiveBinding(profile, host, b => ({
    ...b,
    idle: false,
    stop_drains_in_turn: (b.stop_drains_in_turn ?? 0) + 1,
  }));
}

/** Format hook output according to each host's stdout contract. */
export function formatTurnHookOutput(options: {
  provider: ReceiveProvider;
  stopDrain: boolean;
  eventName?: string;
  text: string;
}): string {
  const trimmed = options.text.trimEnd();
  if (!trimmed) return "";
  if (options.stopDrain) {
    if (options.provider === "gemini") {
      return `${JSON.stringify({ decision: "deny", reason: trimmed, continue: true })}\n`;
    }
    return `${JSON.stringify({ decision: "block", reason: trimmed })}\n`;
  }
  if (options.provider === "gemini") {
    return `${JSON.stringify({
      hookSpecificOutput: {
        hookEventName: options.eventName ?? "BeforeAgent",
        additionalContext: trimmed,
      },
    })}\n`;
  }
  return options.text;
}

export async function requestReceiveCanary(profile: string, host: string) {
  const next = await updateReceiveBinding(profile, host, binding => {
    if (binding.requested_mode !== "wake") throw new AgentSetupError("wake_not_selected", "Choose wake mode before testing it.");
    if (!receiveStatus(binding).channel_running) throw new AgentSetupError("channel_not_running", "Start this session's configured receive serve process before testing wakeups.");
    return {
      ...binding,
      wake_verified_at: null,
      ...(binding.provider === "grok-bot" ? { idle: false, last_turn_ended_at: null } : {}),
      canary: { nonce: randomUUID(), requested_at: new Date().toISOString(), signal_id: null, emitted_while_idle: false, received_at: null },
    };
  });
  const openedProfile = await readAgentProfile(profile, host);
  const action = next.provider === "grok-bot"
    ? "End this Bot turn. From a separate terminal on this computer, run cswarm receive idle with this profile and host-session-id only after the chat is idle. After the woken session confirms the receipt, check cswarm receive status for wake_verified: true."
    : next.provider === "codex"
    ? "End this turn so the Codex session becomes idle. The wake bridge will queue a fixed-text wake via codex queue. After this same session runs cswarm check, run cswarm receive status to confirm wake_verified is true."
    : next.provider === "t3"
    ? "End this turn so the T3 thread is idle. The wake bridge will queue a fixed-text wake via authenticated local T3 MCP (t3_thread_send). After this same session runs cswarm check, run cswarm receive status to confirm wake_verified is true."
    : next.provider === "claude" && next.wake_transport === "socket"
    ? "End this turn so the Claude session becomes idle. The wake bridge will send a fixed-text wake to this session's inbox socket. After this same session runs cswarm check, run cswarm receive status to confirm wake_verified is true."
    : "End this turn so the session becomes idle. The channel will send a self-addressed test message. After this same session receives it, run cswarm receive status to confirm wake_verified is true.";
  const boundAction = next.provider === "grok-bot" ? action.replace(" with this profile and host-session-id", "") : action;
  return { state: "pending", next_action: boundProfileCommands(openedProfile.host_session_id ? boundAction : action, profile, openedProfile.host_session_id), host_session_id: next.host_session_id };
}
