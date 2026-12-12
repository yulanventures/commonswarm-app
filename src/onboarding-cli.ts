import { AgentQuarantine } from "./cloud/agent-quarantine.js";
import { delimiter, dirname, isAbsolute, join, resolve } from "node:path";
import { realpath } from "node:fs/promises";
import { recordDispatch } from "./dispatch-trace.js";
import {
  AGENT_CONNECTION_VERSION, AGENT_QUICK_GUIDE, turnCheckInstruction,
} from "./cloud/agent-onboarding-contract.js";
import { setupAgent } from "./cloud/agent-setup.js";
import { AgentCredentialInputError } from "./cloud/agent-credential-input.js";
import {
  cachedAgentMessage, checkAgentMessages, renderAgentCheck, shellQuote,
} from "./cloud/agent-check.js";
import {
  AGENT_CHECK_DIRECT_TIMEOUT_MS,
  HOST_HOOK_PROCESS_DEADLINE_MS,
  hostHookCheckDeadlineAt,
  processDeadlineDelayMs,
} from "./cloud/agent-check-budget.js";
import { AgentSetupError, privatePath, profileScopeKey, profileTarget, readAgentProfile, selectAgentWorkspace, readProfileCredential } from "./cloud/agent-profile.js";
import { cloudTarget } from "./cloud/config.js";
import { agentCredentialStore, credentialLineageKey } from "./cloud/agent-credential.js";
import { verifiedLiveSessionContexts } from "./cloud/live-session-context.js";
import {
  checkedHostSessionId, configureAgentReceive, formatTurnHookOutput, readReceiveBinding,
  receiveHookEvent, receiveStatus, recordStopDrainContinuation, requestReceiveCanary,
} from "./cloud/agent-receive.js";
import type { ReceiveProvider } from "./cloud/agent-onboarding-contract.js";
import { readSecureJsonFileIfPresent, writeSecureJsonFile } from "./cloud/storage.js";
import { decodeOpaqueCursor } from "./cli/ax.js";

export interface OnboardingArguments {
  positionals: string[];
  has(name: string): boolean;
  optional(name: string): string | undefined;
  required(name: string): string;
  assertShape(flags: readonly string[], positionals: number): void;
}

export const ONBOARDING_VALUE_FLAGS = ["connection-file", "profile", "message-id", "grok-bot-agent-id", "t3-home", "t3-project", "t3-thread", "t3-auth-token-file", "signal-id", "receipt", "after"] as const;
export const ONBOARDING_BOOLEAN_FLAGS = ["check-version", "hook", "full", "preview-channel"] as const;

export function onboardingUsage(): string {
  return `setup imports a private connection file and checks the authenticated identity. It starts no listener.
check reads new directed messages without a listener; --force also performs a fresh read (there is no cooldown).
--message-id reads the full body from the bounded local preview cache. Fetching does not ACK a delivery.
receive configure records the user's choice. Host hooks require the current session ID; inherited host variables are not trusted.
Wake uses a Claude Code preview channel or the local Grok Bot gateway in this same session. It remains unverified until an idle canary is received.
Turn mode uses a scoped host hook or a saved instruction. No background process renews credentials in turn mode.
Agent commands accept --profile with optional --workspace-id for one call; the saved workspace remains the default.`;
}

export async function writeOnboardingOutput(value: string): Promise<void> {
  if (!value) return;
  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error) => reject(error);
    process.stdout.once("error", onError);
    process.stdout.write(value, error => {
      process.stdout.off("error", onError);
      if (error) reject(error); else resolve();
    });
  });
}

async function output(value: unknown): Promise<void> {
  await writeOnboardingOutput(`${JSON.stringify(value)}\n`);
}

export function turnHookFailureText(profile: string, code: string, hostSessionId?: string): string {
  return `CommonSwarm check failed (${code}); the inbox was not proved empty. Run cswarm check --profile ${shellQuote(profile)}${hostSessionId && hostSessionId !== "manual" ? ` --host-session-id ${shellQuote(hostSessionId)}` : ""} to see the error.\n`;
}

async function exitTurnHookProcess(text?: string): Promise<never> {
  if (text) await writeOnboardingOutput(text).catch(() => undefined);
  process.exit(0);
}

async function hookInput(): Promise<unknown> {
  const chunks: Buffer[] = [];
  let bytes = 0;
  const controller = new AbortController();
  const timer = setTimeout(() => { controller.abort(); process.stdin.destroy(); }, 1_000);
  try {
    for await (const chunk of process.stdin) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      bytes += buffer.length;
      if (bytes > 256 * 1024) throw new AgentSetupError("hook_input_too_large", "The host hook input is too large.");
      chunks.push(buffer);
    }
    if (controller.signal.aborted) return null;
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch { return null; }
  finally { clearTimeout(timer); }
}

async function runTurnHook(args: OnboardingArguments): Promise<void> {
  const profile = privatePath(args.required("profile"));
  const host = checkedHostSessionId(args.required("host-session-id"));
  const diagnostic = join(dirname(profile), `check-error-${profileScopeKey(host)}.json`);
  let hardExitStarted = false;
  let failureText: string | undefined;
  let boundHostSessionId: string | undefined;
  let hookProvider: ReceiveProvider | null = null;
  let isStopDrain = false;
  let hookEventName: string | undefined;
  const hardExit = setTimeout(() => {
    hardExitStarted = true;
    const timeoutText = isStopDrain
      ? undefined
      : formatTurnHookOutput({
          provider: hookProvider ?? "claude",
          stopDrain: false,
          eventName: hookEventName,
          text: turnHookFailureText(profile, "check_timeout", boundHostSessionId),
        });
    void exitTurnHookProcess(timeoutText);
  }, processDeadlineDelayMs(HOST_HOOK_PROCESS_DEADLINE_MS));
  try {
    const event = await hookInput();
    const stdinSessionId = event && typeof event === "object" && !Array.isArray(event) &&
      typeof (event as Record<string, unknown>).session_id === "string"
      ? (event as Record<string, string>).session_id : undefined;
    // Project hooks run for every session in that project. Another session's turn
    // belongs to its own hook and must not alter this seat's shared diagnostic.
    if (stdinSessionId !== host) return;
    boundHostSessionId = (await readAgentProfile(profile, host)).host_session_id;
    const result = await receiveHookEvent(profile, host, event);
    hookProvider = result.provider;
    isStopDrain = result.stop_drain === true;
    hookEventName = result.event_name;
    if (!result.check) return;
    const previous = await readSecureJsonFileIfPresent(diagnostic, 4096);
    const provider: ReceiveProvider = hookProvider ?? "claude";
    await checkAgentMessages({ profilePath: profile, workspaceId:args.optional("workspace-id"), hostSessionId: host, deadlineAtMs: hostHookCheckDeadlineAt(), present: async checkResult => {
      const rendered = renderAgentCheck(checkResult);
      if (isStopDrain) {
        if (!rendered) return;
        const payload = formatTurnHookOutput({ provider, stopDrain: true, eventName: hookEventName, text: rendered });
        if (payload) {
          await writeOnboardingOutput(payload);
          await recordStopDrainContinuation(profile, host).catch(() => undefined);
        }
        return;
      }
      const recovery = previous !== null && previous !== '"ok"' ? "CommonSwarm message checks are working again.\n" : "";
      const combined = rendered && recovery
        ? `${rendered}${rendered.endsWith("\n") ? "" : "\n"}${recovery}`
        : (rendered || recovery);
      if (combined) {
        const payload = formatTurnHookOutput({ provider, stopDrain: false, eventName: hookEventName, text: combined });
        if (payload) await writeOnboardingOutput(payload);
      }
    } });
    if (previous !== '"ok"') await writeSecureJsonFile(diagnostic, '"ok"');
  } catch (error) {
    const code = error instanceof AgentSetupError ? error.code : "check_failed";
    let changed = true;
    try {
      changed = await readSecureJsonFileIfPresent(diagnostic, 4096) !== JSON.stringify(code);
      if (changed) await writeSecureJsonFile(diagnostic, JSON.stringify(code));
    } catch { /* A broken state directory cannot hold a diagnostic. */ }
    if (changed && !isStopDrain) {
      failureText = formatTurnHookOutput({
        provider: hookProvider ?? "claude",
        stopDrain: false,
        eventName: hookEventName,
        text: turnHookFailureText(profile, code, boundHostSessionId),
      });
    }
    // A coordination outage must not block the user's host turn.
  } finally {
    clearTimeout(hardExit);
    if (!hardExitStarted) await exitTurnHookProcess(failureText);
  }
}

export const SETUP_OPERATOR_STEP = "Stop and tell the operator. Do not open another agent's profile.";

export function withSetupOperatorStep(message: string): string {
  const trimmed = message.trimEnd();
  return `${/[.!?]$/.test(trimmed) ? trimmed : `${trimmed}.`} ${SETUP_OPERATOR_STEP}`;
}

export const RUN_SETUP_IMPORT_1_ACCEPTED_FLAGS = ["connection-file", "profile", "host-session-id", "json"] as const;

export async function runSetupImport(args: OnboardingArguments): Promise<void> {
  recordDispatch("runOnboardingCommand:setup-import");
  // Argument errors are the caller's to fix; only a setup that ran and failed ends with the operator step.
  args.assertShape(RUN_SETUP_IMPORT_1_ACCEPTED_FLAGS, 1);
  const connectionFile = args.required("connection-file");
  const hostSessionId = args.optional("host-session-id");
  if (hostSessionId !== undefined) checkedHostSessionId(hostSessionId);
  try {
    await output(await setupAgent({ connectionFile, profilePath: args.optional("profile"), hostSessionId }));
  } catch (error) {
    if (error instanceof AgentSetupError && !["profile_other_session", "host_session_required", "setup_host_session_required"].includes(error.code) && !error.code.startsWith("token_")) {
      throw new AgentSetupError(error.code, withSetupOperatorStep(error.message));
    }
    if (error instanceof AgentCredentialInputError) {
      throw new AgentCredentialInputError(error.code, withSetupOperatorStep(error.detail));
    }
    if (error instanceof AgentSetupError) throw error;
    if (error instanceof Error) {
      error.message = withSetupOperatorStep(error.message);
      throw error;
    }
    throw new Error(withSetupOperatorStep("Setup failed."), { cause: error });
  }
}

export const RUN_SETUP_VERSION_1_ACCEPTED_FLAGS = ["check-version"] as const;

export async function runSetupVersion(args: OnboardingArguments): Promise<void> {
  recordDispatch("runOnboardingCommand:setup-version");
  args.assertShape(RUN_SETUP_VERSION_1_ACCEPTED_FLAGS, 1);
  await output({ setup_version: AGENT_CONNECTION_VERSION });
}

export const RUN_SETUP_GUIDE_1_ACCEPTED_FLAGS = [] as const;

export async function runSetupGuide(args: OnboardingArguments): Promise<void> {
  recordDispatch("runOnboardingCommand:setup-guide");
  args.assertShape(RUN_SETUP_GUIDE_1_ACCEPTED_FLAGS, 2);
  await writeOnboardingOutput(`${AGENT_QUICK_GUIDE}\n`);
}

export const CHECK_FLAGS = ["profile", "host-session-id", "force", "full", "message-id", "after", "json", "hook", "workspace-id"] as const;
export const CHECK_HOOK_REFUSED_FLAGS = ["full", "message-id", "after", "json"] as const;
export const CHECK_MESSAGE_REFUSED_FLAGS = ["full", "after"] as const;

export async function runCheckHook(args: OnboardingArguments): Promise<void> {
  recordDispatch("runOnboardingCommand:check-hook");
  args.assertShape(CHECK_FLAGS, 1);
  if (CHECK_HOOK_REFUSED_FLAGS.some(flag => args.has(flag))) throw new AgentSetupError("hook_options_invalid", "A host hook cannot also request full text or JSON output.");
  await runTurnHook(args);
}

export async function runCheckMessage(args: OnboardingArguments): Promise<void> {
  recordDispatch("runOnboardingCommand:check-message");
  args.assertShape(CHECK_FLAGS, 1);
  if (CHECK_MESSAGE_REFUSED_FLAGS.some(flag => args.has(flag))) throw new AgentSetupError("check_options_invalid", "Use either --full or --message-id.");
  const message = await cachedAgentMessage(args.required("profile"), args.required("message-id"), args.optional("host-session-id"),args.optional("workspace-id"));
  await output({ source: "local_preview_cache", message });
}

export async function runCheckMessages(args: OnboardingArguments): Promise<void> {
  recordDispatch("runOnboardingCommand:check-messages");
  args.assertShape(CHECK_FLAGS, 1);
  if (args.has("host-session-id")) checkedHostSessionId(args.required("host-session-id"));
  const rawAfter = args.optional("after");
  const afterCursor = rawAfter !== undefined ? decodeOpaqueCursor(rawAfter) : undefined;
  await checkAgentMessages({
    profilePath: args.required("profile"),
    workspaceId: args.optional("workspace-id"),
    hostSessionId: args.optional("host-session-id"),
    full: args.has("full"),
    includeWithheld: true,
    afterCursor,
    // No host hook times a direct check (--hook goes through runTurnHook and its process deadline).
    timeoutMs: AGENT_CHECK_DIRECT_TIMEOUT_MS,
    present: async result => args.has("json") ? output(result) : writeOnboardingOutput(renderAgentCheck(result)),
  });
}

export const RECEIVE_COMMON_FLAGS = ["profile", "host-session-id", "json"] as const;

export const RUN_RECEIVE_CONFIGURE_1_ACCEPTED_FLAGS = [...RECEIVE_COMMON_FLAGS, "mode", "provider", "cwd", "preview-channel", "wake-transport", "grok-bot-agent-id", "t3-home", "t3-project", "t3-thread", "t3-auth-token-file"] as const;

export async function runReceiveConfigure(args: OnboardingArguments): Promise<void> {
  recordDispatch("runOnboardingCommand:receive-configure");
  args.assertShape(RUN_RECEIVE_CONFIGURE_1_ACCEPTED_FLAGS, 2);
  await output(await configureAgentReceive({
    profilePath: args.required("profile"), mode: args.required("mode"), provider: args.optional("provider"),
    hostSessionId: args.optional("host-session-id"), cwd: args.optional("cwd"), previewChannel: args.has("preview-channel"),
    wakeTransport: args.optional("wake-transport"),
    grokBotAgentId: args.optional("grok-bot-agent-id"),
    t3Home: args.optional("t3-home"),
    t3ProjectId: args.optional("t3-project"),
    t3ThreadId: args.optional("t3-thread"),
    t3AuthTokenFile: args.optional("t3-auth-token-file"),
    execution: { command: await stableNodePath(), args: [...process.execArgv, resolve(process.argv[1]!)] },
  }));
}

/**
 * The node path written into hooks and the channel config. A package manager's versioned path
 * (for example /opt/homebrew/Cellar/node/<version>/bin/node) breaks on the next upgrade, so prefer
 * a `node` on PATH that resolves to this same binary, such as /opt/homebrew/bin/node.
 */
export async function stableNodePath(execPath = process.execPath, path = process.env.PATH ?? ""): Promise<string> {
  const actual = await realpath(execPath).catch(() => execPath);
  for (const dir of path.split(delimiter)) {
    if (!dir || !isAbsolute(dir)) continue;
    const candidate = join(dir, process.platform === "win32" ? "node.exe" : "node");
    if (candidate === execPath) break; // PATH reached this binary's own directory first: nothing steadier.
    try { if (await realpath(candidate) === actual) return candidate; } catch { /* Not on this PATH entry. */ }
  }
  return execPath;
}

export async function runReceiveStatus(args: OnboardingArguments): Promise<void> {
  recordDispatch("runOnboardingCommand:receive-status");
  args.assertShape(RECEIVE_COMMON_FLAGS, 2);
  const path = args.required("profile");
  const profile = await readAgentProfile(path, args.optional("host-session-id"));
  const quarantine = new AgentQuarantine(profileTarget(profile).profileId, profile.workspace_id, profile.principal_id);
  await output({
    ...receiveStatus(await readReceiveBinding(path, args.optional("host-session-id")), Date.now(), profile.host_session_id, path),
    quarantine: await quarantine.list(),
  });
}

export async function runReceiveTest(args: OnboardingArguments): Promise<void> {
  recordDispatch("runOnboardingCommand:receive-test");
  args.assertShape(RECEIVE_COMMON_FLAGS, 2);
  await output(await requestReceiveCanary(args.required("profile"), checkedHostSessionId(args.required("host-session-id"))));
}

export const RUN_RECEIVE_CONFIRM_1_ACCEPTED_FLAGS = [...RECEIVE_COMMON_FLAGS, "signal-id", "receipt"] as const;

export async function runReceiveConfirm(args: OnboardingArguments): Promise<void> {
  recordDispatch("runOnboardingCommand:receive-confirm");
  args.assertShape(RUN_RECEIVE_CONFIRM_1_ACCEPTED_FLAGS, 2);
  const { confirmAgentChannel } = await import("./cloud/agent-channel.js");
  await output(await confirmAgentChannel({ profilePath: args.required("profile"), hostSessionId: checkedHostSessionId(args.required("host-session-id")), signalId: args.required("signal-id"), receipt: args.required("receipt") }));
}

export async function runReceiveIdle(args: OnboardingArguments): Promise<void> {
  recordDispatch("runOnboardingCommand:receive-idle");
  args.assertShape(RECEIVE_COMMON_FLAGS, 2);
  const { markGrokBotIdle } = await import("./cloud/agent-channel-grok-bot.js");
  await output(await markGrokBotIdle(args.required("profile"), checkedHostSessionId(args.required("host-session-id"))));
}

export async function runReceiveRegisterSocket(args: OnboardingArguments): Promise<void> {
  recordDispatch("runOnboardingCommand:receive-register-socket");
  args.assertShape(RECEIVE_COMMON_FLAGS, 2);
  const { registerClaudeWakeSocket } = await import("./cloud/native-wake-claude.js");
  await output(await registerClaudeWakeSocket({
    profilePath: args.required("profile"),
    hostSessionId: checkedHostSessionId(args.required("host-session-id")),
  }));
}

export const RUN_RECEIVE_SERVE_1_ACCEPTED_FLAGS = ["profile", "host-session-id"] as const;

export async function runReceiveServe(args: OnboardingArguments): Promise<void> {
  recordDispatch("runOnboardingCommand:receive-serve");
  args.assertShape(RUN_RECEIVE_SERVE_1_ACCEPTED_FLAGS, 2);
  const options = { profilePath: args.required("profile"), hostSessionId: checkedHostSessionId(args.required("host-session-id")) };
  const binding = await readReceiveBinding(options.profilePath, options.hostSessionId);
  if (binding?.provider === "codex") {
    const { serveCodexWakeBridge } = await import("./cloud/native-wake-codex.js");
    await serveCodexWakeBridge(options);
  } else if (binding?.provider === "t3") {
    const { serveT3WakeBridge } = await import("./cloud/native-wake-t3.js");
    await serveT3WakeBridge(options);
  } else if (binding?.provider === "claude" && binding.wake_transport === "socket") {
    const { serveClaudeWakeBridge } = await import("./cloud/native-wake-claude.js");
    await serveClaudeWakeBridge(options);
  } else if (binding?.provider === "grok-bot") {
    const { serveGrokBotChannel } = await import("./cloud/agent-channel-grok-bot.js");
    await serveGrokBotChannel(options);
  } else {
    const { serveAgentChannel } = await import("./cloud/agent-channel.js");
    await serveAgentChannel(options);
  }
}

export const RUN_RESUME_SNAPSHOT_1_ACCEPTED_FLAGS = ["profile", "host-session-id", "url", "json", "workspace-id"] as const;

export async function runResumeSnapshot(args: OnboardingArguments): Promise<void> {
  recordDispatch("runOnboardingCommand:resume-profile");
  args.assertShape(RUN_RESUME_SNAPSHOT_1_ACCEPTED_FLAGS, 1);
  const path = privatePath(args.required("profile"));
  const profile = selectAgentWorkspace(await readAgentProfile(path, args.optional("host-session-id")),args.optional("workspace-id"));
  if (args.optional("url") !== undefined && args.optional("url") !== profile.url) {
    throw new AgentSetupError("profile_target_mismatch", "The supplied URL differs from this profile's URL.");
  }
  const binding = await readReceiveBinding(path, args.optional("host-session-id"));
  let credentialReason: string | null = null;
  const credential = await readProfileCredential(profile).catch(error => {
    credentialReason = error instanceof AgentSetupError && error.code === "profile_credential_missing"
      ? `the credential file is missing: ${profile.credential_file}. Run setup again.`
      : error instanceof AgentSetupError && error.code === "profile_identity_mismatch"
      ? `the credential file belongs to another agent: ${profile.credential_file}. Run setup again.`
      : error instanceof AgentCredentialInputError
      ? `the credential file cannot be parsed: ${profile.credential_file}. Run setup again.`
      : `the credential file could not be read: ${profile.credential_file}. Check its permissions, then resume.`;
    return null;
  });
  let renewalStoreReason: string | null = null;
  const renewed = credential === null ? null : await (async () => {
    const store = await agentCredentialStore({ target: cloudTarget(profile.url, profile.anon_key),
      lineageKey: credentialLineageKey(credential.token), readOnly: true });
    return await store.read().catch(() => {
      renewalStoreReason = "the saved renewal record could not be read; using the profile credential file";
      return null;
    });
  })();
  const contexts = credential === null ? null : await verifiedLiveSessionContexts({
    target: cloudTarget(profile.url, profile.anon_key),
    workspaceId: profile.workspace_id, principalId: profile.principal_id,
    credential: renewed?.token && renewed.principalId === profile.principal_id ? renewed.token : credential.token,
    tokenFile: profile.credential_file,
    ...(args.optional("host-session-id") === undefined ? {} : { hostSessionId: args.optional("host-session-id")! }) });
  const liveContextLines = contexts === null
    ? [`Live session context on this host: could not verify because ${credentialReason}`]
    : contexts.verificationRefused
    ? ["Live session context on this host: the service refused the saved credential (expired or revoked). Run the profile's turn check; if it cannot renew, run setup again, then resume."]
    : contexts.verificationServiceError
    ? ["Live session context on this host: the read service returned an error; try again after it recovers."]
    : contexts.verificationUnavailable
    ? ["Live session context on this host: could not verify with the read service; check again when it is reachable."]
    : contexts.paths.length === 0
    ? ["Live session context on this host: no live session on this host was verified for this seat."]
    : contexts.paths.map(contextPath => `Live session context on this host: ${contextPath}`);
  if (renewalStoreReason) liveContextLines.unshift(`Credential renewal: ${renewalStoreReason}.`);
  await output({ profile: path, principal_id: profile.principal_id, workspace_id: profile.workspace_id,
    authenticated_now: false, ...receiveStatus(binding, Date.now(), profile.host_session_id, path),
    live_session_context_lines: liveContextLines,
    live_session_context_paths: contexts?.paths ?? [],
    live_session_context_verification_unavailable: contexts?.verificationUnavailable ?? true,
    instruction: turnCheckInstruction(path, profile.host_session_id ?? binding?.host_session_id),
  });
}
