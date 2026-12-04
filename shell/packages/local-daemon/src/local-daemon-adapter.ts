/**
 * Phase A -> Phase B LocalDaemonAdapter implementing `@commonswarm/shell-contracts`
 * `EnvironmentTransportPort` over the authenticated local `cswarm` daemon RPC
 * (shell architecture specification §5, §5.1, §7, & §8 Criterion #4).
 *
 * Enforces:
 * - Strict loopback-only HTTP (`http://127.0.0.1:<port>/rpc`, zero embedded credentials)
 *   or injected owner-only Unix socket RPC caller (used by Electron main process).
 * - Mandatory per-instance Bearer token (`>= 32` chars) on every RPC; token is strictly
 *   redacted from all thrown errors.
 * - Strict `PinnedAccountContext.isCurrent()` verification BEFORE sending and AFTER
 *   receiving every read, command, and local execution run call (F-05 fence).
 * - Dynamic capability discovery via `daemon.capabilities` so Phase A UI unlocks Phase B
 *   local execution surfaces without any UI rewrite.
 */
import type {
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  LocalDiffSnapshot,
  LocalExecutionPort,
  LocalExecutionRunRecord,
  LocalProviderEntry,
  LocalTerminalPollResult,
  LocalTerminalSessionSummary,
  LocalWorktreeRecord,
  PinnedAccountContext,
  SubscriptionHandle,
  TransportCommandRequest,
  TransportReadRequest,
  WorkspaceSignalEvent,
} from "../../contracts/src/index.ts";

const MIN_TOKEN_CHARS = 32;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi;

export class LocalDaemonAdapterError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "LocalDaemonAdapterError";
    this.code = code;
  }
}

export type LocalDaemonProviderEntry = LocalProviderEntry;
export type LocalDaemonRunRecord = LocalExecutionRunRecord;

export interface LocalDaemonRpcCaller {
  call<T = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown>,
    signal?: AbortSignal,
  ): Promise<T>;
}

export interface LocalDaemonAdapterOptions {
  /** Strictly `http://127.0.0.1:<port>/rpc` when using fetch-based loopback transport. */
  readonly endpointUrl?: string;
  /** Per-instance 0600 bearer token minted by `cswarm daemon`. Required for HTTP loopback transport. */
  readonly bearerToken?: string;
  /** Optional custom RPC caller (e.g. Electron main-process Unix domain socket client). */
  readonly rpcCaller?: LocalDaemonRpcCaller;
  readonly fetchImpl?: typeof fetch;
  /** Optional fallback cloud transport for realtime subscriptions while Phase B1 runs hybrid. */
  readonly realtimeDelegate?: EnvironmentTransportPort | null;
}

function validateLoopbackRpcEndpoint(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new LocalDaemonAdapterError("invalid_endpoint", "Local daemon endpoint URL is malformed.");
  }
  if (
    parsed.protocol !== "http:" ||
    parsed.hostname !== "127.0.0.1" ||
    parsed.pathname !== "/rpc" ||
    parsed.username ||
    parsed.password ||
    !parsed.port
  ) {
    throw new LocalDaemonAdapterError(
      "insecure_endpoint",
      "LocalDaemonAdapter HTTP endpoint must be strictly http://127.0.0.1:<port>/rpc without credentials.",
    );
  }
  return parsed.toString();
}

function redactToken(text: string, token: string): string {
  const safe = token && text.includes(token) ? text.replaceAll(token, "[REDACTED]") : text;
  return safe.replace(BEARER_RE, "Bearer [REDACTED]").slice(0, 300);
}

function createLoopbackFetchCaller(
  endpointUrl: string,
  bearerToken: string,
  fetchImpl: typeof fetch,
): LocalDaemonRpcCaller {
  const validatedUrl = validateLoopbackRpcEndpoint(endpointUrl);
  if (typeof bearerToken !== "string" || bearerToken.length < MIN_TOKEN_CHARS || /[\x00-\x20\x7f]/.test(bearerToken)) {
    throw new LocalDaemonAdapterError(
      "invalid_token",
      "LocalDaemonAdapter requires a valid per-instance Bearer token (>= 32 chars).",
    );
  }
  let nextId = 1;

  return {
    async call<T = Record<string, unknown>>(
      method: string,
      params: Record<string, unknown>,
      signal?: AbortSignal,
    ): Promise<T> {
      const id = nextId++;
      let res: Response;
      try {
        res = await fetchImpl(validatedUrl, {
          method: "POST",
          redirect: "error",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${bearerToken}`,
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id,
            method,
            params,
          }),
          signal,
        });
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error);
        throw new LocalDaemonAdapterError("transport_error", redactToken(msg, bearerToken));
      }

      let envelope:
        | { jsonrpc: "2.0"; id: number | string; result: T }
        | { jsonrpc: "2.0"; id: number | string | null; error: { code: number; errorCode?: string; message: string } };
      try {
        envelope = (await res.json()) as typeof envelope;
      } catch {
        throw new LocalDaemonAdapterError(
          `http_${res.status}`,
          redactToken(`Daemon returned non-JSON HTTP ${res.status}.`, bearerToken),
        );
      }

      if ("error" in envelope) {
        throw new LocalDaemonAdapterError(
          envelope.error.errorCode ?? `rpc_${envelope.error.code}`,
          redactToken(envelope.error.message, bearerToken),
        );
      }
      if (!res.ok) {
        throw new LocalDaemonAdapterError(`http_${res.status}`, `Daemon HTTP ${res.status}`);
      }
      return envelope.result;
    },
  };
}

function pinnedClaim(pinned: PinnedAccountContext) {
  return {
    userId: pinned.userId,
    loginId: pinned.loginId,
    workspaceId: pinned.workspaceId,
    viewGeneration: pinned.viewGeneration,
  };
}

export class LocalDaemonAdapter implements EnvironmentTransportPort, LocalExecutionPort {
  private readonly rpc: LocalDaemonRpcCaller;
  private readonly realtimeDelegate: EnvironmentTransportPort | null;
  private capabilities: EnvironmentCapabilities = Object.freeze({
    supportsCloudWorkspaces: false,
    supportsRealtimeSignals: false,
    supportsLocalWorktrees: false,
    supportsInlineDiffs: false,
    supportsTerminal: false,
    supportsAcpProviders: false,
  });

  constructor(options: LocalDaemonAdapterOptions) {
    if (options.rpcCaller) {
      this.rpc = options.rpcCaller;
    } else {
      if (!options.endpointUrl || !options.bearerToken) {
        throw new LocalDaemonAdapterError(
          "missing_daemon_config",
          "LocalDaemonAdapter requires either rpcCaller or (endpointUrl + bearerToken).",
        );
      }
      this.rpc = createLoopbackFetchCaller(
        options.endpointUrl,
        options.bearerToken,
        options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init)),
      );
    }
    this.realtimeDelegate = options.realtimeDelegate ?? null;
  }

  getCapabilities(): EnvironmentCapabilities {
    return this.capabilities;
  }

  async connect(pinned: PinnedAccountContext): Promise<void> {
    if (!pinned.isCurrent()) {
      throw new LocalDaemonAdapterError("stale_context", "Refused daemon connect with stale PinnedAccountContext.");
    }
    const caps = await this.rpc.call<EnvironmentCapabilities>("daemon.capabilities", {});
    if (!pinned.isCurrent()) {
      throw new LocalDaemonAdapterError("stale_context", "Context changed while connecting to local daemon.");
    }
    this.capabilities = Object.freeze({
      supportsCloudWorkspaces: Boolean(caps.supportsCloudWorkspaces),
      supportsRealtimeSignals: Boolean(caps.supportsRealtimeSignals || this.realtimeDelegate),
      supportsLocalWorktrees: Boolean(caps.supportsLocalWorktrees),
      supportsInlineDiffs: Boolean(caps.supportsInlineDiffs),
      supportsTerminal: Boolean(caps.supportsTerminal),
      supportsAcpProviders: Boolean(caps.supportsAcpProviders),
    });
  }

  async disconnect(reason = "manual_disconnect"): Promise<void> {
    if (this.realtimeDelegate) {
      await this.realtimeDelegate.disconnect(reason);
    }
  }

  async read<T = Record<string, unknown>>(
    pinned: PinnedAccountContext,
    request: TransportReadRequest,
    signal?: AbortSignal,
  ): Promise<T> {
    if (!pinned.isCurrent(request.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Local daemon read refused: PinnedAccountContext is stale.");
    }
    const result = await this.rpc.call<T>(
      "daemon.cloud.read",
      {
        context: pinnedClaim(pinned),
        resource: request.resource,
        ...(request.workspaceId ? { workspaceId: request.workspaceId } : {}),
        ...(request.payload ? { payload: request.payload } : {}),
      },
      signal,
    );
    if (!pinned.isCurrent(request.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Local daemon read discarded: context changed in flight.");
    }
    return result;
  }

  async command<T = Record<string, unknown>>(
    pinned: PinnedAccountContext,
    request: TransportCommandRequest,
    signal?: AbortSignal,
  ): Promise<T> {
    const expectedWorkspace = request.scope === "account" ? undefined : request.workspaceId;
    if (!pinned.isCurrent(expectedWorkspace)) {
      throw new LocalDaemonAdapterError("stale_context", "Local daemon command refused: PinnedAccountContext is stale.");
    }
    const result = await this.rpc.call<T>(
      "daemon.cloud.command",
      {
        context: pinnedClaim(pinned),
        commandId: request.commandId,
        workspaceId: request.workspaceId,
        ...(request.scope ? { scope: request.scope } : {}),
        command: request.command,
      },
      signal,
    );
    if (!pinned.isCurrent(expectedWorkspace)) {
      throw new LocalDaemonAdapterError("stale_context", "Local daemon command result discarded: context changed in flight.");
    }
    return result;
  }

  async subscribeWorkspaceSignals(
    pinned: PinnedAccountContext,
    workspaceId: string,
    handlers: {
      onSignal(event: WorkspaceSignalEvent): void;
      onDisconnect(reason: string): void;
      onAuthExpired(reason: string): void;
    },
  ): Promise<SubscriptionHandle> {
    if (!pinned.isCurrent(workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Cannot subscribe signals with stale context.");
    }
    if (this.realtimeDelegate) {
      return this.realtimeDelegate.subscribeWorkspaceSignals(pinned, workspaceId, handlers);
    }
    return { unsubscribe() {} };
  }

  // --- Phase B Local Execution / Provider Discovery RPCs ---

  async listProviders(pinned: PinnedAccountContext, signal?: AbortSignal): Promise<readonly LocalDaemonProviderEntry[]> {
    if (!pinned.isCurrent()) {
      throw new LocalDaemonAdapterError("stale_context", "Provider discovery refused: stale context.");
    }
    const res = await this.rpc.call<{ providers: LocalDaemonProviderEntry[] }>("daemon.providers.list", {}, signal);
    if (!pinned.isCurrent()) {
      throw new LocalDaemonAdapterError("stale_context", "Provider discovery discarded: context changed in flight.");
    }
    return res.providers;
  }

  async listRuns(
    pinned: PinnedAccountContext,
    input: { readonly workspaceId: string; readonly threadId?: string },
    signal?: AbortSignal,
  ): Promise<readonly LocalDaemonRunRecord[]> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Run list refused: stale context.");
    }
    const res = await this.rpc.call<{ runs: LocalDaemonRunRecord[] }>(
      "daemon.runs.list",
      {
        workspaceId: input.workspaceId,
        ...(input.threadId ? { threadId: input.threadId } : {}),
      },
      signal,
    );
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Run list discarded: context changed in flight.");
    }
    return res.runs;
  }

  async startRun(
    pinned: PinnedAccountContext,
    input: {
      readonly workspaceId: string;
      readonly threadId: string;
      readonly provider: string;
      readonly cwd: string;
      readonly prompt: string;
    },
    signal?: AbortSignal,
  ): Promise<LocalDaemonRunRecord> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Local run start refused: stale context.");
    }
    const res = await this.rpc.call<{ run: LocalDaemonRunRecord }>("daemon.runs.start", input, signal);
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Local run result discarded: context changed in flight.");
    }
    return res.run;
  }

  async cancelRun(
    pinned: PinnedAccountContext,
    input: { readonly workspaceId: string; readonly runId: string },
    signal?: AbortSignal,
  ): Promise<LocalDaemonRunRecord> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Local run cancel refused: stale context.");
    }
    const res = await this.rpc.call<{ run: LocalDaemonRunRecord }>("daemon.runs.cancel", input, signal);
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Local run cancel discarded: context changed in flight.");
    }
    return res.run;
  }

  // --- Phase B2 Local Worktrees, Inline Diffs, & Sandboxed Terminal RPCs ---

  async listWorktrees(
    pinned: PinnedAccountContext,
    input: { readonly workspaceId: string; readonly repoRoot: string },
    signal?: AbortSignal,
  ): Promise<readonly LocalWorktreeRecord[]> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Worktree list refused: stale context.");
    }
    const res = await this.rpc.call<{ worktrees: LocalWorktreeRecord[] }>(
      "daemon.worktrees.list",
      { repoRoot: input.repoRoot },
      signal,
    );
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Worktree list discarded: context changed in flight.");
    }
    return res.worktrees;
  }

  async createWorktree(
    pinned: PinnedAccountContext,
    input: {
      readonly workspaceId: string;
      readonly repoRoot: string;
      readonly worktreePath: string;
      readonly branch: string;
      readonly baseRef?: string;
    },
    signal?: AbortSignal,
  ): Promise<LocalWorktreeRecord> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Worktree creation refused: stale context.");
    }
    const res = await this.rpc.call<{ worktree: LocalWorktreeRecord }>(
      "daemon.worktrees.create",
      {
        repoRoot: input.repoRoot,
        worktreePath: input.worktreePath,
        branch: input.branch,
        ...(input.baseRef !== undefined ? { baseRef: input.baseRef } : {}),
      },
      signal,
    );
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Worktree creation discarded: context changed in flight.");
    }
    return res.worktree;
  }

  async removeWorktree(
    pinned: PinnedAccountContext,
    input: {
      readonly workspaceId: string;
      readonly repoRoot: string;
      readonly worktreePath: string;
      readonly force?: boolean;
    },
    signal?: AbortSignal,
  ): Promise<{ readonly removed: true; readonly path: string }> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Worktree removal refused: stale context.");
    }
    const res = await this.rpc.call<{ readonly removed: true; readonly path: string }>(
      "daemon.worktrees.remove",
      {
        repoRoot: input.repoRoot,
        worktreePath: input.worktreePath,
        ...(input.force !== undefined ? { force: input.force } : {}),
      },
      signal,
    );
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Worktree removal discarded: context changed in flight.");
    }
    return res;
  }

  async readDiff(
    pinned: PinnedAccountContext,
    input: {
      readonly workspaceId: string;
      readonly cwd: string;
      readonly baseRef?: string;
      readonly paths?: readonly string[];
      readonly maxBytes?: number;
    },
    signal?: AbortSignal,
  ): Promise<LocalDiffSnapshot> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Diff read refused: stale context.");
    }
    const res = await this.rpc.call<LocalDiffSnapshot>(
      "daemon.diffs.read",
      {
        cwd: input.cwd,
        ...(input.baseRef !== undefined ? { baseRef: input.baseRef } : {}),
        ...(input.paths !== undefined ? { paths: [...input.paths] } : {}),
        ...(input.maxBytes !== undefined ? { maxBytes: input.maxBytes } : {}),
      },
      signal,
    );
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Diff read discarded: context changed in flight.");
    }
    return res;
  }

  async openTerminal(
    pinned: PinnedAccountContext,
    input: { readonly workspaceId: string; readonly cwd: string },
    signal?: AbortSignal,
  ): Promise<LocalTerminalSessionSummary> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Terminal open refused: stale context.");
    }
    const res = await this.rpc.call<{ session: LocalTerminalSessionSummary }>(
      "daemon.terminal.open",
      {
        workspaceId: input.workspaceId,
        cwd: input.cwd,
      },
      signal,
    );
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Terminal open discarded: context changed in flight.");
    }
    return res.session;
  }

  async writeTerminal(
    pinned: PinnedAccountContext,
    input: { readonly workspaceId: string; readonly sessionId: string; readonly data: string },
    signal?: AbortSignal,
  ): Promise<{ readonly writtenBytes: number }> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Terminal write refused: stale context.");
    }
    const res = await this.rpc.call<{ readonly writtenBytes: number }>(
      "daemon.terminal.write",
      {
        workspaceId: input.workspaceId,
        sessionId: input.sessionId,
        data: input.data,
      },
      signal,
    );
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Terminal write discarded: context changed in flight.");
    }
    return res;
  }

  async pollTerminal(
    pinned: PinnedAccountContext,
    input: { readonly workspaceId: string; readonly sessionId: string; readonly afterCursor?: number },
    signal?: AbortSignal,
  ): Promise<LocalTerminalPollResult> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Terminal poll refused: stale context.");
    }
    const res = await this.rpc.call<LocalTerminalPollResult>(
      "daemon.terminal.poll",
      {
        workspaceId: input.workspaceId,
        sessionId: input.sessionId,
        ...(input.afterCursor !== undefined ? { afterCursor: input.afterCursor } : {}),
      },
      signal,
    );
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Terminal poll discarded: context changed in flight.");
    }
    return res;
  }

  async closeTerminal(
    pinned: PinnedAccountContext,
    input: { readonly workspaceId: string; readonly sessionId: string },
    signal?: AbortSignal,
  ): Promise<LocalTerminalSessionSummary> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Terminal close refused: stale context.");
    }
    const res = await this.rpc.call<{ session: LocalTerminalSessionSummary }>(
      "daemon.terminal.close",
      {
        workspaceId: input.workspaceId,
        sessionId: input.sessionId,
      },
      signal,
    );
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new LocalDaemonAdapterError("stale_context", "Terminal close discarded: context changed in flight.");
    }
    return res.session;
  }
}
