/**
 * Shipped production local run executor for the `cswarm` local daemon (Phase B1).
 *
 * Bridges:
 * - Local ACP v1 providers (`claude`, `codex`, `grok`, `opencode`) via `src/host/*`,
 *   preserving default host permission callbacks, ACP permission-boundary canary checks,
 *   sanitized outputs, and AbortSignal cancellation + awaited child shutdown.
 * - First-class `--provider t3` via `#780`'s `verifyT3LocalRuntimeMetadata` +
 *   authenticated loopback `T3McpHttpSession` (`t3_environment_read`, `t3_thread_list`,
 *   `t3_thread_send`), with zero unauthenticated fallback.
 */
import {
  T3McpHttpSession,
  verifyServerIdentityAndThread,
  verifyT3LocalRuntimeMetadata,
  type VerifyT3RuntimeInput,
} from "../cloud/native-wake-t3.js";
import { openClaudeAcpSession } from "../host/claude.js";
import { openCodexAcpSession } from "../host/codex.js";
import { openGrokAcpSession } from "../host/grok.js";
import { openOpenCodeAcpSession } from "../host/opencode.js";
import { defaultPermissionCallback } from "../host/permission.js";
import { sanitizeText } from "../host/sanitize.js";
import type { AcpHostSession } from "../host/session.js";
import { DaemonSecurityError } from "./auth.js";
import type {
  LocalRunExecutionRequest,
  LocalRunExecutionResult,
  LocalRunExecutor,
  T3BindingConfig,
} from "./provider-bridge.js";

export interface LocalProviderExecutables {
  readonly claude?: string;
  readonly codex?: string;
  readonly grok?: string;
  readonly opencode?: string;
}

export interface ProductionLocalRunExecutorOptions {
  readonly executables?: LocalProviderExecutables;
  readonly t3Binding?: T3BindingConfig | null;
  readonly verifyT3Options?: Omit<VerifyT3RuntimeInput, "t3Home" | "projectId" | "threadId" | "authTokenFile">;
}

interface AcpSessionHandleLike {
  readonly session: AcpHostSession;
  close(): Promise<void>;
}

async function runT3Provider(
  request: LocalRunExecutionRequest,
  t3Binding: T3BindingConfig | null | undefined,
  verifyT3Options: Omit<VerifyT3RuntimeInput, "t3Home" | "projectId" | "threadId" | "authTokenFile"> | undefined,
): Promise<LocalRunExecutionResult> {
  if (!t3Binding) {
    throw new DaemonSecurityError(
      "t3_not_configured",
      "Local daemon does not have a --t3-home/--t3-project/--t3-thread binding configured.",
      400,
    );
  }
  if (request.signal.aborted) {
    throw new DaemonSecurityError("cancelled", "Local T3 run was cancelled before start.", 499);
  }

  const meta = await verifyT3LocalRuntimeMetadata({
    t3Home: t3Binding.t3Home,
    projectId: t3Binding.projectId,
    threadId: t3Binding.threadId,
    authTokenFile: t3Binding.authTokenFile,
    isPidAlive: verifyT3Options?.isPidAlive,
  });

  const session = new T3McpHttpSession({
    endpoint: meta.mcpEndpoint,
    token: meta.auth.token,
    fetcher: verifyT3Options?.fetcher,
    timeoutMs: verifyT3Options?.timeoutMs,
  });

  try {
    await session.initialize(request.signal);
    // Reuse #780's exact paginated identity check (t3_environment_read + paginated
    // t3_thread_list requiring exact environmentId, projectId, and threadId).
    await verifyServerIdentityAndThread(session, meta, request.signal);

    if (request.signal.aborted) {
      throw new DaemonSecurityError("cancelled", "Local T3 run was cancelled before dispatch.", 499);
    }

    await session.callTool(
      "t3_thread_send",
      {
        environmentId: meta.environmentId,
        threadId: meta.threadId,
        message: request.prompt,
        mode: "queue",
      },
      request.signal,
    );

    return {
      summary: sanitizeText(`queued_t3:${meta.threadId}`),
    };
  } finally {
    await session.close();
  }
}

async function openAcpProviderSession(
  request: LocalRunExecutionRequest,
  executables: LocalProviderExecutables | undefined,
): Promise<AcpSessionHandleLike> {
  const base = {
    cwd: request.cwd,
    permissionCallback: defaultPermissionCallback,
    signal: request.signal,
  };
  switch (request.provider) {
    case "claude":
      return openClaudeAcpSession({
        ...base,
        ...(executables?.claude ? { executable: executables.claude } : {}),
      });
    case "codex":
      return openCodexAcpSession({
        ...base,
        ...(executables?.codex ? { executable: executables.codex } : {}),
      });
    case "grok":
      return openGrokAcpSession({
        cwd: request.cwd,
        permissionCallback: defaultPermissionCallback,
        ...(executables?.grok ? { executable: executables.grok } : {}),
      });
    case "opencode":
      return openOpenCodeAcpSession({
        ...base,
        ...(executables?.opencode ? { executable: executables.opencode } : {}),
      });
    default:
      throw new DaemonSecurityError("unknown_provider", `Unsupported ACP provider: ${request.provider}.`, 400);
  }
}

/**
 * Create the production local run executor wired into `LocalDaemonServer` and `cswarm daemon start`.
 */
export function createProductionLocalRunExecutor(
  options: ProductionLocalRunExecutorOptions = {},
): LocalRunExecutor {
  return async (request: LocalRunExecutionRequest): Promise<LocalRunExecutionResult> => {
    if (request.provider === "t3") {
      return runT3Provider(request, options.t3Binding, options.verifyT3Options);
    }

    if (request.signal.aborted) {
      throw new DaemonSecurityError("cancelled", "Local ACP run was cancelled before session open.", 499);
    }

    const handle = await openAcpProviderSession(request, options.executables);
    const onAbort = () => {
      try {
        handle.session.cancel();
      } catch {
        // Best-effort cancel notification; close() in finally terminates child cleanly.
      }
    };
    request.signal.addEventListener("abort", onAbort, { once: true });
    try {
      if (request.signal.aborted) {
        onAbort();
        throw new DaemonSecurityError("cancelled", "Local ACP run was cancelled.", 499);
      }
      await handle.session.enablePromptsAfterCanary();
      if (request.signal.aborted) {
        onAbort();
        throw new DaemonSecurityError("cancelled", "Local ACP run was cancelled.", 499);
      }
      const promptResult = await handle.session.prompt(request.prompt);
      return {
        summary: sanitizeText(promptResult.message || promptResult.stopReason),
      };
    } finally {
      request.signal.removeEventListener("abort", onAbort);
      // Always await child exit/cleanup before settling the executor promise so
      // concurrency capacity is NEVER released while a subprocess is still alive.
      await handle.close();
    }
  };
}
