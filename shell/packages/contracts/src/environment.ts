/**
 * Phase A -> Phase B Environment Transport Boundary (shell architecture specification §5).
 *
 * Phase A implements CloudTransportAdapter (api.commonswarm.com + Realtime + R2).
 * Phase B slots LocalDaemonAdapter (cswarm local daemon + worktrees/diffs/PTY) behind this
 * exact port with zero rewrite of Phase A UI surfaces.
 */
import type { PinnedAccountContext } from "./auth.ts";

export interface EnvironmentCapabilities {
  readonly supportsCloudWorkspaces: boolean;
  readonly supportsRealtimeSignals: boolean;
  readonly supportsLocalWorktrees: boolean;
  readonly supportsInlineDiffs: boolean;
  readonly supportsTerminal: boolean;
  readonly supportsAcpProviders: boolean;
}

export type ConnectionStatus =
  | "disconnected"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "auth_expired"
  | "error";

export interface ConnectionStatusEvent {
  readonly status: ConnectionStatus;
  readonly attempt: number;
  readonly reason?: string;
  readonly atMs: number;
}

export interface WorkspaceSummary {
  readonly workspaceLeadAgentPrincipalId?: string | null;
  readonly workspaceId: string;
  readonly name: string;
  readonly role: "owner" | "admin" | "member";
  /** The organization the workspace belongs to. Null when the server did not say. */
  readonly orgId: string | null;
  /** When the workspace was archived, as the server said; null when it is not. Absent where a list does not carry it. */
  readonly archivedAt?: string | null;
}

export interface WorkspaceSignalEvent {
  readonly id: string;
  readonly workspaceId: string;
  readonly conversationId: string | null;
  readonly threadRootId: string | null;
  readonly kind: "note" | "ask" | "answer" | "todo" | string;
  readonly createdAt: string;
}

export interface SubscriptionHandle {
  unsubscribe(): void;
}

export interface TransportReadRequest {
  readonly resource: string;
  readonly workspaceId?: string;
  readonly payload?: Readonly<Record<string, unknown>>;
}

export interface TransportCommandRequest {
  readonly commandId: string;
  readonly workspaceId: string;
  readonly command: Readonly<Record<string, unknown>>;
  /** Defaults to "workspace" (strict workspace fence). Use "account" only for recipient invitation actions. */
  readonly scope?: "workspace" | "account";
  /** Optional minimum timeout floor in ms for commands that perform multi-object storage work (e.g. staged attachments). */
  readonly timeoutMs?: number;
}

/** Optional Phase B execution metadata attached to threads when local capabilities are present. */
export interface ExecutionRunSummary {
  readonly runId: string;
  readonly threadId: string;
  readonly provider: string;
  readonly status: "queued" | "running" | "completed" | "failed" | "cancelled";
  readonly worktreeBranch?: string;
}

export interface LocalProviderEntry {
  readonly id: string;
  readonly kind: "acp" | "t3_wake";
  readonly available: boolean;
  readonly detail?: string;
}

export interface LocalExecutionRunRecord extends ExecutionRunSummary {
  readonly workspaceId: string;
  readonly cwd: string;
  readonly startedAt: string;
  readonly finishedAt: string | null;
  readonly summary: string | null;
  readonly error: string | null;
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
  /**
   * Optional idempotent close-only capability minted at open time for this exact
   * `(workspaceId, sessionId)`. Terminates the backend session even after the opening
   * account/workspace context becomes stale, without granting read, write, or open authority.
   */
  readonly closeSession?: () => Promise<void>;
}

export interface LocalTerminalPollResult {
  readonly sessionId: string;
  readonly cursor: number;
  readonly chunks: readonly LocalTerminalChunk[];
  readonly closed: boolean;
  readonly exitCode: number | null;
  readonly truncated: boolean;
}

/**
 * Capability-gated local execution surface implemented by LocalDaemonAdapter.
 * Pure cloud web/mobile environments omit this port and render zero local execution panes.
 */
export interface LocalExecutionPort {
  getCapabilities(): EnvironmentCapabilities;
  listProviders(pinned: PinnedAccountContext, signal?: AbortSignal): Promise<readonly LocalProviderEntry[]>;
  listRuns(
    pinned: PinnedAccountContext,
    input: { readonly workspaceId: string; readonly threadId?: string },
    signal?: AbortSignal,
  ): Promise<readonly LocalExecutionRunRecord[]>;
  startRun(
    pinned: PinnedAccountContext,
    input: {
      readonly workspaceId: string;
      readonly threadId: string;
      readonly provider: string;
      readonly cwd: string;
      readonly prompt: string;
    },
    signal?: AbortSignal,
  ): Promise<LocalExecutionRunRecord>;
  cancelRun(
    pinned: PinnedAccountContext,
    input: { readonly workspaceId: string; readonly runId: string },
    signal?: AbortSignal,
  ): Promise<LocalExecutionRunRecord>;
  listWorktrees(
    pinned: PinnedAccountContext,
    input: { readonly workspaceId: string; readonly repoRoot: string },
    signal?: AbortSignal,
  ): Promise<readonly LocalWorktreeRecord[]>;
  createWorktree(
    pinned: PinnedAccountContext,
    input: {
      readonly workspaceId: string;
      readonly repoRoot: string;
      readonly worktreePath: string;
      readonly branch: string;
      readonly baseRef?: string;
    },
    signal?: AbortSignal,
  ): Promise<LocalWorktreeRecord>;
  removeWorktree(
    pinned: PinnedAccountContext,
    input: {
      readonly workspaceId: string;
      readonly repoRoot: string;
      readonly worktreePath: string;
      readonly force?: boolean;
    },
    signal?: AbortSignal,
  ): Promise<{ readonly removed: true; readonly path: string }>;
  readDiff(
    pinned: PinnedAccountContext,
    input: {
      readonly workspaceId: string;
      readonly cwd: string;
      readonly baseRef?: string;
      readonly paths?: readonly string[];
      readonly maxBytes?: number;
    },
    signal?: AbortSignal,
  ): Promise<LocalDiffSnapshot>;
  openTerminal(
    pinned: PinnedAccountContext,
    input: { readonly workspaceId: string; readonly cwd: string },
    signal?: AbortSignal,
  ): Promise<LocalTerminalSessionSummary>;
  writeTerminal(
    pinned: PinnedAccountContext,
    input: { readonly workspaceId: string; readonly sessionId: string; readonly data: string },
    signal?: AbortSignal,
  ): Promise<{ readonly writtenBytes: number }>;
  pollTerminal(
    pinned: PinnedAccountContext,
    input: { readonly workspaceId: string; readonly sessionId: string; readonly afterCursor?: number },
    signal?: AbortSignal,
  ): Promise<LocalTerminalPollResult>;
  closeTerminal(
    pinned: PinnedAccountContext,
    input: { readonly workspaceId: string; readonly sessionId: string },
    signal?: AbortSignal,
  ): Promise<LocalTerminalSessionSummary>;
}

export interface TransportStorageUploadRequest {
  readonly workspaceId: string;
  readonly uploadPath: string;
  readonly contentType: string;
  readonly body: Blob;
}

export interface TransportStorageDownloadRequest {
  readonly workspaceId: string;
  readonly downloadPath: string;
  readonly maxBytes?: number;
}

export interface EnvironmentTransportPort {
  getCapabilities(): EnvironmentCapabilities;
  connect(pinned: PinnedAccountContext): Promise<void>;
  disconnect(reason?: string): Promise<void>;
  read<T = Record<string, unknown>>(
    pinned: PinnedAccountContext,
    request: TransportReadRequest,
    signal?: AbortSignal,
  ): Promise<T>;
  command<T = Record<string, unknown>>(
    pinned: PinnedAccountContext,
    request: TransportCommandRequest,
    signal?: AbortSignal,
  ): Promise<T>;
  subscribeWorkspaceSignals(
    pinned: PinnedAccountContext,
    workspaceId: string,
    handlers: {
      readonly signal?: AbortSignal;
      onSubscribed?(): void;
      onSignal(event: WorkspaceSignalEvent): void;
      onDisconnect(reason: string): void;
      onAuthExpired(reason: string): void;
    },
  ): Promise<SubscriptionHandle>;
  /** Upload file bytes to a server-issued same-origin `/storage/v1/` signed upload path. */
  uploadStorageBytes?(
    pinned: PinnedAccountContext,
    input: {
      readonly workspaceId: string;
      readonly uploadPath: string;
      readonly contentType: string;
      readonly body: Blob;
    },
    signal?: AbortSignal,
  ): Promise<{ readonly ok: boolean; readonly status: number }>;
  /** Download file bytes from a server-issued same-origin `/storage/v1/` signed download path. */
  downloadStorageBytes?(
    pinned: PinnedAccountContext,
    input: {
      readonly workspaceId: string;
      readonly downloadPath: string;
      readonly maxBytes?: number;
    },
    signal?: AbortSignal,
  ): Promise<Blob>;
  /** Resolve and validate a server-issued `/storage/v1/` path against the trusted API origin. */
  resolveStorageUrl?(storagePath: string): string;
}
