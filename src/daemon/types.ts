/**
 * Typed authenticated JSON-RPC 2.0 contracts for the local `cswarm` daemon
 * (Phase B1, shell architecture specification §5, §5.1, §7, & §8 Criterion #4).
 */
export type LocalDaemonTransportKind = "unix" | "loopback";

export type LocalProviderId = "claude" | "codex" | "grok" | "opencode" | "t3";

export const LOCAL_PROVIDER_IDS: readonly LocalProviderId[] = Object.freeze([
  "claude",
  "codex",
  "grok",
  "opencode",
  "t3",
]);

export type LocalDaemonMethod =
  | "daemon.health"
  | "daemon.capabilities"
  | "daemon.providers.list"
  | "daemon.runs.list"
  | "daemon.runs.start"
  | "daemon.runs.cancel"
  | "daemon.worktrees.list"
  | "daemon.worktrees.create"
  | "daemon.worktrees.remove"
  | "daemon.diffs.read"
  | "daemon.terminal.open"
  | "daemon.terminal.write"
  | "daemon.terminal.poll"
  | "daemon.terminal.close"
  | "daemon.t3.status"
  | "daemon.cloud.read"
  | "daemon.cloud.command";

export const LOCAL_DAEMON_METHODS: ReadonlySet<string> = new Set<LocalDaemonMethod>([
  "daemon.health",
  "daemon.capabilities",
  "daemon.providers.list",
  "daemon.runs.list",
  "daemon.runs.start",
  "daemon.runs.cancel",
  "daemon.worktrees.list",
  "daemon.worktrees.create",
  "daemon.worktrees.remove",
  "daemon.diffs.read",
  "daemon.terminal.open",
  "daemon.terminal.write",
  "daemon.terminal.poll",
  "daemon.terminal.close",
  "daemon.t3.status",
  "daemon.cloud.read",
  "daemon.cloud.command",
]);

export interface LocalDaemonCapabilities {
  readonly supportsCloudWorkspaces: boolean;
  readonly supportsRealtimeSignals: boolean;
  readonly supportsLocalWorktrees: boolean;
  readonly supportsInlineDiffs: boolean;
  readonly supportsTerminal: boolean;
  readonly supportsAcpProviders: boolean;
}

export interface LocalDaemonRuntimeMetadata {
  readonly version: 1;
  readonly daemonId: string;
  readonly pid: number;
  readonly transport: LocalDaemonTransportKind;
  /** Unix socket path (for transport === "unix") or "http://127.0.0.1:<port>/rpc" (for "loopback"). */
  readonly endpoint: string;
  readonly host?: "127.0.0.1";
  readonly port?: number;
  readonly tokenFile: string;
  readonly startedAt: string;
  readonly allowedOrigins: readonly string[];
}

export interface LocalProviderInfo {
  readonly id: LocalProviderId;
  readonly kind: "acp" | "t3_wake";
  readonly available: boolean;
  readonly detail?: string;
}

export type LocalExecutionRunStatus =
  | "queued"
  | "running"
  | "completed"
  | "failed"
  | "cancelled";

export interface LocalExecutionRunRecord {
  readonly runId: string;
  readonly workspaceId: string;
  readonly threadId: string;
  readonly provider: LocalProviderId;
  readonly cwd: string;
  readonly status: LocalExecutionRunStatus;
  readonly startedAt: string;
  readonly finishedAt: string | null;
  readonly summary: string | null;
  readonly error: string | null;
}

export interface LocalPinnedContextClaim {
  readonly userId: string;
  readonly loginId: string;
  readonly workspaceId: string | null;
  readonly viewGeneration: number;
}

export interface JsonRpcRequestEnvelope {
  readonly jsonrpc: "2.0";
  readonly id: string | number;
  readonly method: LocalDaemonMethod;
  readonly params?: Record<string, unknown>;
}

export interface JsonRpcSuccessEnvelope<T = unknown> {
  readonly jsonrpc: "2.0";
  readonly id: string | number;
  readonly result: T;
}

export interface JsonRpcErrorEnvelope {
  readonly jsonrpc: "2.0";
  readonly id: string | number | null;
  readonly error: {
    readonly code: number;
    readonly errorCode: string;
    readonly message: string;
  };
}

export type JsonRpcResponseEnvelope<T = unknown> =
  | JsonRpcSuccessEnvelope<T>
  | JsonRpcErrorEnvelope;

export interface LocalDaemonHealthResult {
  readonly status: "ok";
  readonly daemonId: string;
  readonly pid: number;
  readonly transport: LocalDaemonTransportKind;
  readonly startedAt: string;
  readonly activeRunCount: number;
  readonly capabilities: LocalDaemonCapabilities;
}

export interface LocalT3StatusResult {
  readonly configured: boolean;
  readonly verified: boolean;
  readonly environmentId?: string;
  readonly projectId?: string;
  readonly threadId?: string;
  readonly origin?: string;
  readonly pid?: number;
  readonly errorCode?: string;
  readonly message?: string;
}

export interface LocalWorktreeRecord {
  readonly path: string;
  readonly headSha: string;
  readonly branch: string | null;
  readonly isMain: boolean;
  readonly isBare: boolean;
}

export interface LocalDiffLine {
  readonly kind: "context" | "add" | "remove";
  readonly content: string;
}

export interface LocalDiffHunk {
  readonly header: string;
  readonly lines: readonly LocalDiffLine[];
}

export interface LocalDiffFile {
  readonly path: string;
  readonly status: "added" | "modified" | "deleted" | "renamed";
  readonly additions: number;
  readonly deletions: number;
  readonly hunks: readonly LocalDiffHunk[];
}

export interface LocalDiffSnapshot {
  readonly cwd: string;
  readonly baseRef: string;
  readonly files: readonly LocalDiffFile[];
  readonly totalAdditions: number;
  readonly totalDeletions: number;
  readonly truncated: boolean;
}

export interface LocalTerminalChunk {
  readonly seq: number;
  readonly stream: "stdout" | "stderr";
  readonly text: string;
}

export interface LocalTerminalSessionSummary {
  readonly sessionId: string;
  readonly workspaceId: string;
  readonly cwd: string;
  readonly createdAt: string;
  readonly closed: boolean;
  readonly exitCode: number | null;
}

export interface LocalTerminalPollResult {
  readonly sessionId: string;
  readonly cursor: number;
  readonly chunks: readonly LocalTerminalChunk[];
  readonly closed: boolean;
  readonly exitCode: number | null;
  readonly truncated: boolean;
}

export interface LocalCloudDelegate {
  read(
    context: LocalPinnedContextClaim,
    request: {
      readonly resource: string;
      readonly workspaceId?: string;
      readonly payload?: Readonly<Record<string, unknown>>;
    },
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>>;
  command(
    context: LocalPinnedContextClaim,
    request: {
      readonly commandId: string;
      readonly workspaceId: string;
      readonly scope?: "workspace" | "account";
      readonly command: Readonly<Record<string, unknown>>;
    },
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>>;
}
