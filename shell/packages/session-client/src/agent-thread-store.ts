/**
 * Reactive `AgentThreadStore` (`useSyncExternalStore`-compatible) for Web, Electron Desktop,
 * and Expo React Native.
 *
 * Responsibilities:
 * - Manages `mode: "connecting" | "live_owner" | "offline_bound" | "async_fallback"` with
 *   clean teammate/unbound Async DM fallback (`403` -> `not_owner`, `404` -> `revoked`,
 *   `401` -> `unauthenticated`, null binding -> `unbound`).
 * - Applies `ThreadSnapshot`, streaming `ThreadDelta`, and `PendingRequestResolved` atomically
 *   under monotonic `engine_seq` and `binding_epoch` fencing.
 * - Signs every write action (`turn.start`, `turn.steer`, `turn.interrupt`, `turn.queue.cancel`,
 *   `runtimeRequest.respond`, `secretRequest.respond`, `provider.switch`, `attachment.upload.init`)
 *   with `OwnerControlKey` (`ECDSA P-256`) + monotonic `client_seq` + `<= 60s` expiry window.
 * - Seals `request_secret` responses end-to-end against locally pinned host Ed25519 identity
 *   + X25519 attestation (zero plaintext ever stored in state or emitted over the wire).
 * - Queues offline bound-DM turns locally under a single stable `command_id` (UUID) and drains
 *   once in order upon host reconnect with fresh `client_seq` and 60s window (zero duplicates).
 * - Exposes a normalized, deduplicated `Waiting on you` mirror (`getPendingWaitingItems()`)
 *   cleared atomically on `PendingRequestResolved` regardless of which UI surface resolved it.
 */
import type { PinnedAccountContext } from "../../runtime/src/account-manager.ts";
import type { HostComposerStagedImage } from "./host-thread-drafts.ts";
import {
  applyOrchestrationV2ProjectionEvent,
  type OrchestrationV2DomainEvent,
  type OrchestrationV2ThreadProjection,
} from "../../upstream-orchestration/src/index.ts";
import {
  MemoryControlKeyStore,
  createWebCryptoOwnerControlKeySigner,
  prepareOwnerCommandEnvelope,
  webCryptoSessionProvider,
  type ControlKeyScope,
  type ControlKeyStore,
  type OwnerCommandAuthorizer,
  type SessionCryptoProvider,
} from "./crypto.ts";
import {
  PQ_PROTOCOL_FLOOR_LEGACY,
  webCryptoPqProvider,
  type PqCryptoProvider,
} from "./pq-crypto.ts";
import { sealSecretBoxWithDowngradeGuard } from "./secret-reply-v2.ts";
import {
  RelaySessionClient,
  type CommandAckResult,
  type HelloAckMetadata,
  type OwnerDmImageUploadResult,
  type ProtocolDiagnosticEvent,
  type RelayWebSocketFactory,
} from "./relay-client.ts";
import {
  appendCommandOutputChunk,
  deriveStatePatchFromNativeProjection,
  encodeModelOptionSelections,
  extractThreadSnapshotHistoryMeta,
  extractTurnItemDetailText,
  isOrchestrationV2CommandOutputFrame,
  isOrchestrationV2ThreadFrame,
  normalizeNativeProjection,
  normalizeThreadHistoryPage,
  prependHistoryPageToLists,
  storeHydratedTurnItemBody,
  type NormalizedThreadHistoryPage,
} from "./orchestration-v2-projection.ts";
import {
  OWNER_COMMAND_MAX_WINDOW_MS,
  SessionClientError,
  type AgentThreadBindingDescriptor,
  type DiffHunk,
  type HostDeviceDescriptor,
  type LinkedPr,
  type ModelSelection,
  type OrchestrationV2CommandOutputWireFrame,
  type OrchestrationV2ThreadWireFrame,
  type OwnerCommandKind,
  type OwnerWaitingMirrorItem,
  type PendingApproval,
  type PendingRequestResolved,
  type PendingSecret,
  type PendingUserInput,
  type QueuedTurn,
  type RunState,
  type RuntimeMode,
  type OutgoingOwnerCommand,
  type SubagentSummary,
  type ThreadDelta,
  type ThreadSnapshot,
  type ToolActivity,
  type TurnItem,
} from "./types.ts";

export type AgentThreadMode = "connecting" | "live_owner" | "offline_bound" | "async_fallback";
export type AgentThreadFallbackReason =
  | "unbound"
  | "not_owner"
  | "revoked"
  | "unauthenticated"
  | "new_thread_placement"
  | null;

function isNewThreadPlacementBinding(binding: AgentThreadBindingDescriptor | null): boolean {
  if (!binding) return false;
  if (binding.wakeThreadMode === "new_thread") return true;
  return binding.inboxThreadId === null && (binding.engineThreadId ?? null) === null;
}

export interface OfflineQueuedOwnerTurn {
  readonly commandId: string;
  readonly text: string;
  readonly runtimeMode?: RuntimeMode;
  readonly attachments?: readonly string[];
  readonly queuedAt: string;
  readonly canonicalPayloadUtf8?: string;
  readonly lastAttemptKeyId?: string;
  readonly lastAttemptClientSeq?: number;
  readonly lastAttemptDeviceGeneration?: number;
}

export interface AgentThreadStoreState {
  readonly nativeThreadSessionAvailable?: boolean;
  readonly mode: AgentThreadMode;
  readonly fallbackReason: AgentThreadFallbackReason;
  readonly binding: AgentThreadBindingDescriptor | null;
  readonly device: HostDeviceDescriptor | null;
  readonly connected: boolean;
  readonly hostOnline: boolean;
  readonly lastSeenAt: string | null;
  readonly clockSkewMs: number;
  readonly engineSeq: number;
  readonly activeRunId: string | null;
  readonly runState: RunState;
  readonly modelSelection: ModelSelection | null;
  readonly items: readonly TurnItem[];
  readonly toolActivities: readonly ToolActivity[];
  readonly diffHunks: readonly DiffHunk[];
  readonly pendingApprovals: readonly PendingApproval[];
  readonly pendingUserInputs: readonly PendingUserInput[];
  readonly pendingSecrets: readonly PendingSecret[];
  readonly queuedTurns: readonly QueuedTurn[];
  readonly offlineQueue: readonly OfflineQueuedOwnerTurn[];
  readonly subagents: readonly SubagentSummary[];
  readonly linkedPrs: readonly LinkedPr[];
  readonly hasMoreOnHost: boolean;
  readonly lastError: { readonly code: string; readonly message: string } | null;
  readonly activeThreadId?: string | null;
  readonly nativeProjection?: OrchestrationV2ThreadProjection | null;
}

export type ApprovalDecision = "approve" | "approve_always" | "deny";

export interface SendTurnOptions {
  readonly runtimeMode?: RuntimeMode;
  readonly commandId?: string;
  readonly attachments?: readonly string[];
  readonly stagedImages?: readonly HostComposerStagedImage[];
}

export interface SendTurnResult {
  readonly commandId: string;
  readonly queuedOffline: boolean;
  readonly ack?: CommandAckResult;
}

export interface AgentThreadStoreOptions {
  /** Native composer clients negotiate the write lane with the bound host before sending. */
  readonly negotiateNativeComposer?: boolean;
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly relayUrl?: string;
  readonly pinned: PinnedAccountContext;
  readonly expectedWorkspaceId?: string | null;
  readonly binding: AgentThreadBindingDescriptor | null;
  readonly device: HostDeviceDescriptor | null;
  readonly getAccessToken: (pinned: PinnedAccountContext) => Promise<string>;
  readonly controlKeyStore?: ControlKeyStore;
  /** Undefined uses the browser key store. Null means the installation has no approved key. */
  readonly signer?: OwnerCommandAuthorizer | null;
  readonly cryptoProvider?: SessionCryptoProvider;
  readonly pqProvider?: PqCryptoProvider;
  readonly requireSecretReplyV2?: boolean;
  readonly fetchFn?: typeof globalThis.fetch;
  readonly webSocketFactory?: RelayWebSocketFactory;
  readonly mainProcessAuth?: boolean;
  readonly allowInsecureLoopbackForTests?: boolean;
  readonly authTimeoutMs?: number;
  readonly reauthIntervalMs?: number;
  readonly reauthJitterMs?: number;
  readonly commandTimeoutMs?: number;
  readonly chunkAckTimeoutMs?: number;
  readonly autoReconnect?: boolean;
  readonly reconnectBaseMs?: number;
  readonly reconnectMaxMs?: number;
  readonly sendHelloOnConnect?: boolean;
  readonly commandWindowMs?: number;
  readonly nowMs?: () => number;
  readonly random?: () => number;
  readonly onProtocolDiagnostic?: (diagnostic: ProtocolDiagnosticEvent) => void;
}

function upsertByKey<T>(list: readonly T[], item: T, getKey: (entry: T) => string): readonly T[] {
  const key = getKey(item);
  const idx = list.findIndex((existing) => getKey(existing) === key);
  if (idx === -1) {
    return Object.freeze([...list, item]);
  }
  const next = list.slice();
  next[idx] = item;
  return Object.freeze(next);
}

function normalizeScopeOrigin(apiUrl: string): string {
  try {
    return new URL(apiUrl).origin;
  } catch {
    return apiUrl;
  }
}

function canonicalizeTurnStartPayload(
  text: string,
  runtimeMode?: RuntimeMode,
  attachments?: readonly string[],
): string {
  return JSON.stringify({
    text,
    ...(runtimeMode ? { runtime_mode: runtimeMode } : {}),
    ...(attachments ? { attachments } : {}),
  });
}

/**
 * Build deduplicated `OwnerWaitingMirrorItem[]` from a single `AgentThreadStoreState`.
 */
export function extractOwnerWaitingMirrorItems(state: AgentThreadStoreState): readonly OwnerWaitingMirrorItem[] {
  const binding = state.binding;
  if (!binding) return Object.freeze([]);
  const byKey = new Map<string, OwnerWaitingMirrorItem>();

  for (const approval of state.pendingApprovals) {
    const key = `${binding.bindingId}:${approval.requestId}`;
    byKey.set(
      key,
      Object.freeze({
        key,
        bindingId: binding.bindingId,
        bindingEpoch: binding.bindingEpoch,
        deviceId: binding.deviceId,
        principalId: binding.principalId,
        workspaceId: binding.primaryWorkspaceId,
        requestId: approval.requestId,
        kind: "approval",
        createdAt: approval.createdAt,
        recipientUserId: approval.recipientUserId,
        approval,
      }),
    );
  }

  for (const userInput of state.pendingUserInputs) {
    const key = `${binding.bindingId}:${userInput.requestId}`;
    byKey.set(
      key,
      Object.freeze({
        key,
        bindingId: binding.bindingId,
        bindingEpoch: binding.bindingEpoch,
        deviceId: binding.deviceId,
        principalId: binding.principalId,
        workspaceId: binding.primaryWorkspaceId,
        requestId: userInput.requestId,
        kind: "user_input",
        createdAt: userInput.createdAt,
        recipientUserId: userInput.recipientUserId,
        userInput,
      }),
    );
  }

  for (const secret of state.pendingSecrets) {
    const key = `${binding.bindingId}:${secret.requestId}`;
    byKey.set(
      key,
      Object.freeze({
        key,
        bindingId: binding.bindingId,
        bindingEpoch: binding.bindingEpoch,
        deviceId: binding.deviceId,
        principalId: binding.principalId,
        workspaceId: binding.primaryWorkspaceId,
        requestId: secret.requestId,
        kind: "secret",
        createdAt: secret.createdAt,
        recipientUserId: secret.recipientUserId,
        secret,
      }),
    );
  }

  return Object.freeze(
    [...byKey.values()].sort((a, b) => a.createdAt.localeCompare(b.createdAt) || a.key.localeCompare(b.key)),
  );
}

/**
 * Any owner waiting-item producer (`AgentThreadStore`, `AgentThreadStoreState`, or
 * `HostDeviceShellStore` via duck-typed `getPendingWaitingItems()`).
 */
export type OwnerWaitingMirrorSource =
  | AgentThreadStore
  | AgentThreadStoreState
  | { readonly getPendingWaitingItems: () => readonly OwnerWaitingMirrorItem[] };

/**
 * Aggregate and deduplicate open owner prompts across `AgentThreadStore` and
 * `HostDeviceShellStore` instances for the bidirectional `Waiting on you` queue.
 *
 * Deduplicates strictly by authoritative Engine identity `(deviceId, requestId)` so a
 * pending request visible in both a host-wide shell store and an open binding store
 * NEVER appears twice (preferring the concrete binding-attributed item when both exist).
 */
export function collectOwnerWaitingMirrorItems(
  sources: readonly OwnerWaitingMirrorSource[],
): readonly OwnerWaitingMirrorItem[] {
  const byEngineRequest = new Map<string, OwnerWaitingMirrorItem>();
  for (const src of sources) {
    const items =
      typeof (src as { getPendingWaitingItems?: unknown }).getPendingWaitingItems === "function"
        ? (src as { getPendingWaitingItems: () => readonly OwnerWaitingMirrorItem[] }).getPendingWaitingItems()
        : extractOwnerWaitingMirrorItems(src as AgentThreadStoreState);
    for (const item of items) {
      const dedupeKey = `${item.deviceId.toLowerCase()}:${item.requestId}`;
      const existing = byEngineRequest.get(dedupeKey);
      if (!existing) {
        byEngineRequest.set(dedupeKey, item);
        continue;
      }
      const existingIsSyntheticHost = existing.bindingId.startsWith("host:");
      const nextIsSyntheticHost = item.bindingId.startsWith("host:");
      if (existingIsSyntheticHost && !nextIsSyntheticHost) {
        byEngineRequest.set(dedupeKey, {
          ...item,
          ...(item.threadId ? {} : existing.threadId ? { threadId: existing.threadId } : {}),
          ...(item.threadTitle ? {} : existing.threadTitle ? { threadTitle: existing.threadTitle } : {}),
          ...(item.projectId ? {} : existing.projectId ? { projectId: existing.projectId } : {}),
        });
      } else if (!existingIsSyntheticHost && nextIsSyntheticHost) {
        byEngineRequest.set(dedupeKey, {
          ...existing,
          ...(existing.threadId ? {} : item.threadId ? { threadId: item.threadId } : {}),
          ...(existing.threadTitle ? {} : item.threadTitle ? { threadTitle: item.threadTitle } : {}),
          ...(existing.projectId ? {} : item.projectId ? { projectId: item.projectId } : {}),
        });
      }
    }
  }
  return Object.freeze(
    [...byEngineRequest.values()].sort((a, b) => a.createdAt.localeCompare(b.createdAt) || a.key.localeCompare(b.key)),
  );
}

export class AgentThreadStore {
  private readonly pinned: PinnedAccountContext;
  private readonly expectedWorkspaceId: string | null | undefined;
  private readonly controlKeyStore: ControlKeyStore;
  private readonly scope: ControlKeyScope;
  private readonly injectedSigner: OwnerCommandAuthorizer | null | undefined;
  private readonly cryptoProvider: SessionCryptoProvider;
  private readonly pqProvider: PqCryptoProvider;
  private readonly requireSecretReplyV2: boolean;
  private readonly negotiateNativeComposer: boolean;
  private readonly commandWindowMs: number;
  private readonly nowMs: () => number;
  private readonly listeners = new Set<() => void>();

  private relayClient: RelaySessionClient | null = null;
  private state: AgentThreadStoreState;
  private waitingMirrorCache: readonly OwnerWaitingMirrorItem[] | null = null;
  private hasAppliedSnapshot = false;
  private nativeProjection: OrchestrationV2ThreadProjection | null = null;
  private readonly commandOutputByItemId = new Map<string, string>();
  private readonly hydratedTurnItemIds = new Set<string>();
  private readonly resolvedRequestIds = new Set<string>();
  private historyCursor: string | null = null;
  private hasMoreHistoryFromMeta = false;
  private pagedHistoryPrefix: NormalizedThreadHistoryPage | null = null;
  private appliedSeqEpoch: number | null = null;
  private appliedSeq = 0;
  private projectionRevision = 0;
  private snapshotGeneration = 0;
  private resyncRequested = false;
  private pendingHelloId: string | null = null;
  private liveHelloAcked = false;
  private drainingPromise: Promise<number> | null = null;
  private disposed = false;

  constructor(options: AgentThreadStoreOptions) {
    this.negotiateNativeComposer = options.negotiateNativeComposer === true;
    this.pinned = options.pinned;
    this.expectedWorkspaceId =
      options.expectedWorkspaceId !== undefined
        ? options.expectedWorkspaceId
        : options.binding?.primaryWorkspaceId ?? (options.pinned.workspaceId !== null ? options.pinned.workspaceId : undefined);
    this.controlKeyStore = options.controlKeyStore ?? new MemoryControlKeyStore();
    this.scope = Object.freeze({
      origin: normalizeScopeOrigin(options.apiUrl),
      userId: options.pinned.userId,
    });
    this.injectedSigner = options.signer;
    this.cryptoProvider = options.cryptoProvider ?? webCryptoSessionProvider;
    this.pqProvider = options.pqProvider ?? webCryptoPqProvider;
    this.requireSecretReplyV2 = options.requireSecretReplyV2 === true;
    this.commandWindowMs = Math.min(
      OWNER_COMMAND_MAX_WINDOW_MS,
      Math.max(1_000, options.commandWindowMs ?? OWNER_COMMAND_MAX_WINDOW_MS),
    );
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.appliedSeqEpoch = options.binding?.bindingEpoch ?? null;

    const isNewThreadPlacement = isNewThreadPlacementBinding(options.binding);
    const hasBindableInbox = options.binding !== null && !isNewThreadPlacement;
    this.state = Object.freeze({
      mode: hasBindableInbox ? "connecting" : "async_fallback",
      fallbackReason: hasBindableInbox ? null : isNewThreadPlacement ? "new_thread_placement" : "unbound",
      binding: options.binding,
      device: options.device,
      connected: false,
      hostOnline: false,
      lastSeenAt: options.device?.lastSeenAt ?? options.binding?.lastSeenAt ?? null,
      clockSkewMs: 0,
      engineSeq: 0,
      activeRunId: null,
      runState: "offline",
      modelSelection: null,
      items: Object.freeze([]),
      toolActivities: Object.freeze([]),
      diffHunks: Object.freeze([]),
      pendingApprovals: Object.freeze([]),
      pendingUserInputs: Object.freeze([]),
      pendingSecrets: Object.freeze([]),
      queuedTurns: Object.freeze([]),
      offlineQueue: Object.freeze([]),
      subagents: Object.freeze([]),
      linkedPrs: Object.freeze([]),
      hasMoreOnHost: false,
      lastError: null,
      activeThreadId: options.binding?.inboxThreadId ?? options.binding?.engineThreadId ?? null,
    });

    if (options.binding && !isNewThreadPlacement) {
      this.relayClient = new RelaySessionClient({
        apiUrl: options.apiUrl,
        anonKey: options.anonKey,
        relayUrl: options.relayUrl,
        target: { lane: "owner", bindingId: options.binding.bindingId },
        localBrokerTarget: {
          deviceId: options.binding.deviceId,
          deviceGeneration: options.device?.deviceGeneration ?? options.binding.deviceGeneration,
          bindingId: options.binding.bindingId,
          bindingEpoch: options.binding.bindingEpoch,
        },
        pinned: options.pinned,
        expectedWorkspaceId: this.expectedWorkspaceId,
        getAccessToken: options.getAccessToken,
        fetchFn: options.fetchFn,
        webSocketFactory: options.webSocketFactory,
        mainProcessAuth: options.mainProcessAuth,
        cryptoProvider: this.cryptoProvider,
        allowInsecureLoopbackForTests: options.allowInsecureLoopbackForTests,
        authTimeoutMs: options.authTimeoutMs,
        reauthIntervalMs: options.reauthIntervalMs,
        reauthJitterMs: options.reauthJitterMs,
        commandTimeoutMs: options.commandTimeoutMs,
        chunkAckTimeoutMs: options.chunkAckTimeoutMs,
        autoReconnect: options.autoReconnect,
        reconnectBaseMs: options.reconnectBaseMs,
        reconnectMaxMs: options.reconnectMaxMs,
        sendHelloOnConnect: options.sendHelloOnConnect,
        getHelloSinceSeq: () => this.getHelloSinceSeq(),
        nowMs: this.nowMs,
        random: options.random,
        onStateChange: (nextState, detail) => {
          this.handleRelayStateChange(nextState, detail);
        },
        onHelloSent: ({ helloId }) => {
          this.pendingHelloId = helloId;
        },
        onHelloAck: (payload, meta) => {
          this.handleHelloAck(payload, meta);
        },
        onThreadSnapshot: (snapshot) => {
          this.applySnapshot(snapshot);
        },
        onThreadDelta: (delta) => {
          this.applyDelta(delta);
        },
        onOrchestrationThreadFrame: (frame) => {
          this.applyOrchestrationV2ThreadFrame(frame);
        },
        onOrchestrationCommandOutput: (frame) => {
          this.applyOrchestrationV2CommandOutput(frame);
        },
        onPendingRequestResolved: (resolved) => {
          this.applyPendingRequestResolved(resolved);
        },
        onDeliveryError: (deliveryErr) => {
          this.markHostOffline(deliveryErr.error);
        },
        onFenced: (detail) => {
          this.resyncRequested = false;
          this.pendingHelloId = null;
          this.liveHelloAcked = false;
          this.updateState({
            connected: false,
            hostOnline: false,
            mode: "connecting",
            lastError: { code: "fenced", message: detail.reason || "Binding epoch fenced." },
          });
        },
        onProtocolDiagnostic: options.onProtocolDiagnostic,
        onError: (err) => {
          if (err.code === "forbidden") {
            this.updateState({
              mode: "async_fallback",
              fallbackReason: "not_owner",
              connected: false,
              hostOnline: false,
              lastError: { code: err.code, message: err.message },
            });
          } else if (err.code === "not_found") {
            this.updateState({
              mode: "async_fallback",
              fallbackReason: "revoked",
              connected: false,
              hostOnline: false,
              lastError: { code: err.code, message: err.message },
            });
          } else if (err.code === "unauthenticated") {
            this.updateState({
              mode: "async_fallback",
              fallbackReason: "unauthenticated",
              connected: false,
              hostOnline: false,
              lastError: { code: err.code, message: err.message },
            });
          } else {
            this.updateState({
              lastError: { code: err.code, message: err.message },
            });
          }
        },
      });
    }
  }

  /** `useSyncExternalStore` subscribe contract. */
  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  /** `useSyncExternalStore` snapshot contract (returns stable immutable reference). */
  getSnapshot = (): AgentThreadStoreState => {
    return this.state;
  };

  getRelayClient(): RelaySessionClient | null {
    return this.relayClient;
  }

  getPendingHelloId(): string | null {
    return this.pendingHelloId;
  }

  /**
   * Normalized, deduplicated `Waiting on you` mirror for all open approvals, user-input
   * prompts, and secret requests on this binding.
   */
  getPendingWaitingItems(): readonly OwnerWaitingMirrorItem[] {
    if (!this.waitingMirrorCache) {
      this.waitingMirrorCache = extractOwnerWaitingMirrorItems(this.state);
    }
    return this.waitingMirrorCache;
  }

  private emit(): void {
    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // Isolate subscriber errors from store mutations.
      }
    }
  }

  private updateState(patch: Partial<AgentThreadStoreState>): void {
    this.state = Object.freeze({ ...this.state, ...patch });
    this.waitingMirrorCache = null;
    this.emit();
  }

  private assertPinnedCurrent(): void {
    if (this.disposed) {
      throw new SessionClientError("stale_context", "AgentThreadStore has been disposed.");
    }
    if (!this.pinned.isCurrent(this.expectedWorkspaceId)) {
      this.dispose();
      throw new SessionClientError("stale_context", "PinnedAccountContext is no longer current.");
    }
  }

  private resetSequenceCursorForEpoch(epoch: number | null): void {
    this.appliedSeqEpoch = epoch;
    this.appliedSeq = 0;
    this.projectionRevision += 1;
    this.snapshotGeneration += 1;
    this.hasAppliedSnapshot = false;
    this.nativeProjection = null;
    this.commandOutputByItemId.clear();
    this.hydratedTurnItemIds.clear();
    this.resolvedRequestIds.clear();
    this.resyncRequested = false;
  }

  private getHelloSinceSeq(): number {
    const binding = this.state.binding;
    if (!binding) return 0;
    if (!this.hasAppliedSnapshot || this.appliedSeqEpoch !== binding.bindingEpoch) {
      return 0;
    }
    return this.appliedSeq;
  }

  /**
   * Explicitly request a full snapshot resynchronization (`hello` with `since_seq: 0`).
   */
  requestSnapshotResync(): boolean {
    if (this.disposed || !this.relayClient || this.relayClient.getState() !== "connected") {
      return false;
    }
    if (!this.pinned.isCurrent(this.expectedWorkspaceId)) {
      this.dispose();
      return false;
    }
    if (this.resyncRequested) {
      return false;
    }
    this.resyncRequested = true;
    try {
      this.relayClient.sendHello(0);
      return true;
    } catch {
      this.resyncRequested = false;
      return false;
    }
  }

  /**
   * Cleanly close the underlying relay WebSocket without disposing the store or dropping its
   * in-memory `offlineQueue` (used by lazy socket budgeting / LRU idle disconnection).
   */
  disconnect(reason = "idle_disconnect"): void {
    if (this.disposed || !this.relayClient) return;
    this.resyncRequested = false;
    this.pendingHelloId = null;
    this.liveHelloAcked = false;
    this.relayClient.disconnect(reason);
    if (this.state.binding && this.state.mode !== "async_fallback") {
      this.updateState({
        connected: false,
        hostOnline: false,
        mode: this.state.offlineQueue.length > 0 ? "offline_bound" : "connecting",
        runState: "offline",
      });
    }
  }

  private handleHelloAck(payload: Readonly<Record<string, unknown>>, meta: HelloAckMetadata): void {
    if (this.disposed || !this.state.binding) return;
    const binding = this.state.binding;
    if (
      meta.bindingId.toLowerCase() !== binding.bindingId.toLowerCase() ||
      meta.bindingEpoch !== binding.bindingEpoch
    ) {
      return;
    }
    if (
      payload.binding_id !== undefined &&
      (typeof payload.binding_id !== "string" || payload.binding_id.toLowerCase() !== binding.bindingId.toLowerCase())
    ) {
      return;
    }
    if (
      payload.binding_epoch !== undefined &&
      payload.binding_epoch !== binding.bindingEpoch
    ) {
      return;
    }
    const ackHelloId =
      meta.helloId ??
      (typeof payload.hello_id === "string" && payload.hello_id.length > 0
        ? payload.hello_id
        : typeof payload.request_id === "string" && payload.request_id.length > 0
          ? payload.request_id
          : undefined);
    // Strict live-liveness correlation: reject stale, replayed, or uncorrelated hello_ack frames.
    if (!this.pendingHelloId || !ackHelloId || ackHelloId !== this.pendingHelloId) {
      return;
    }
    this.pendingHelloId = null;
    this.liveHelloAcked = true;
    const brokerTimeMs =
      typeof payload.broker_time_ms === "number" && Number.isFinite(payload.broker_time_ms)
        ? payload.broker_time_ms
        : undefined;
    // Reconnects may omit capabilities. Never downgrade a host already known to support native sessions.
    this.updateState({
      nativeThreadSessionAvailable: this.state.nativeThreadSessionAvailable === true || payload.native_thread_session === true,
    });
    this.handleHostOnline(brokerTimeMs);
  }

  private handleRelayStateChange(
    nextState: ReturnType<RelaySessionClient["getState"]>,
    detail?: { readonly code?: string; readonly closeCode?: number; readonly reason?: string },
  ): void {
    if (this.disposed) return;
    if (nextState === "connected") {
      const ticket = this.relayClient?.getActiveTicket();
      const prevEpoch = this.state.binding?.bindingEpoch ?? null;
      const updatedBinding =
        this.state.binding &&
        ticket &&
        ticket.lane === "owner" &&
        ticket.binding_id.toLowerCase() === this.state.binding.bindingId.toLowerCase()
          ? Object.freeze({
              ...this.state.binding,
              bindingEpoch: ticket.binding_epoch,
              deviceGeneration: ticket.device_generation,
            })
          : this.state.binding;
      const epochChanged =
        updatedBinding !== null && prevEpoch !== null && updatedBinding.bindingEpoch !== prevEpoch;
      if (epochChanged) {
        this.resetSequenceCursorForEpoch(updatedBinding.bindingEpoch);
      } else {
        this.resyncRequested = false;
      }
      this.pendingHelloId = null;
      this.liveHelloAcked = false;
      // Relay `auth_ok` alone proves only relay auth — NOT that the enrolled host is online.
      // Stay out of `live_owner` and do NOT drain `offlineQueue` until a live `hello_ack`
      // matching our current `pendingHelloId` arrives for exact `(binding_id, binding_epoch)`.
      const nextMode: AgentThreadMode =
        this.state.mode === "offline_bound" || this.state.offlineQueue.length > 0
          ? "offline_bound"
          : "connecting";
      this.updateState({
        binding: updatedBinding,
        connected: true,
        hostOnline: false,
        mode: nextMode,
        fallbackReason: null,
        ...(epochChanged ? { engineSeq: 0, activeRunId: null } : {}),
        lastError: null,
      });
      return;
    }

    if (nextState === "reconnecting") {
      this.resyncRequested = false;
      this.pendingHelloId = null;
      this.liveHelloAcked = false;
      this.updateState({
        connected: false,
        hostOnline: false,
        mode: this.state.binding ? "offline_bound" : "async_fallback",
        runState: "offline",
      });
      return;
    }

    if (nextState === "closed") {
      this.resyncRequested = false;
      this.pendingHelloId = null;
      this.liveHelloAcked = false;
      if (detail?.code === "forbidden") {
        this.updateState({
          connected: false,
          hostOnline: false,
          mode: "async_fallback",
          fallbackReason: "not_owner",
          runState: "offline",
        });
      } else if (detail?.code === "not_found") {
        this.updateState({
          connected: false,
          hostOnline: false,
          mode: "async_fallback",
          fallbackReason: "revoked",
          runState: "offline",
        });
      } else if (detail?.code === "unauthenticated") {
        this.updateState({
          connected: false,
          hostOnline: false,
          mode: "async_fallback",
          fallbackReason: "unauthenticated",
          runState: "offline",
        });
      } else if (this.state.binding) {
        this.updateState({
          connected: false,
          hostOnline: false,
          mode: "offline_bound",
          runState: "offline",
        });
      }
    }
  }

  private handleHostOnline(brokerTimeMs?: number): void {
    if (this.disposed || !this.state.binding) return;
    const now = this.nowMs();
    const clockSkewMs = brokerTimeMs !== undefined ? brokerTimeMs - now : this.state.clockSkewMs;
    this.updateState({
      connected: true,
      hostOnline: true,
      mode: "live_owner",
      fallbackReason: null,
      clockSkewMs,
      lastSeenAt: new Date(now).toISOString(),
      lastError: null,
    });
    if (this.state.offlineQueue.length > 0) {
      void this.drainOfflineQueue();
    }
  }

  markHostOffline(reason = "host_offline"): void {
    if (this.disposed || !this.state.binding) return;
    this.pendingHelloId = null;
    this.liveHelloAcked = false;
    this.updateState({
      hostOnline: false,
      mode: "offline_bound",
      runState: "offline",
      lastError: { code: reason, message: "Enrolled host is currently offline." },
    });
  }

  /**
   * Connect to the bound Owner lane. Transitions cleanly to `async_fallback` on `403`/`404`/`401`
   * or `offline_bound` on transient transport unavailability; throws immediately on `stale_context`.
   */
  async connect(): Promise<AgentThreadStoreState> {
    this.assertPinnedCurrent();
    if (!this.state.binding || !this.relayClient) {
      this.updateState({
        mode: "async_fallback",
        fallbackReason: isNewThreadPlacementBinding(this.state.binding) ? "new_thread_placement" : "unbound",
      });
      return this.state;
    }
    this.updateState({ mode: "connecting", fallbackReason: null, lastError: null });
    try {
      await this.relayClient.connect();
      return this.state;
    } catch (err) {
      if (err instanceof SessionClientError) {
        if (err.code === "stale_context" || err.code === "disposed") {
          throw err;
        }
        if (err.code === "forbidden") {
          this.updateState({
            mode: "async_fallback",
            fallbackReason: "not_owner",
            connected: false,
            hostOnline: false,
            lastError: { code: err.code, message: err.message },
          });
          return this.state;
        }
        if (err.code === "not_found") {
          this.updateState({
            mode: "async_fallback",
            fallbackReason: "revoked",
            connected: false,
            hostOnline: false,
            lastError: { code: err.code, message: err.message },
          });
          return this.state;
        }
        if (err.code === "unauthenticated") {
          this.updateState({
            mode: "async_fallback",
            fallbackReason: "unauthenticated",
            connected: false,
            hostOnline: false,
            lastError: { code: err.code, message: err.message },
          });
          return this.state;
        }
        this.updateState({
          mode: "offline_bound",
          connected: false,
          hostOnline: false,
          runState: "offline",
          lastError: { code: err.code, message: err.message },
        });
        return this.state;
      }
      throw err;
    }
  }

  /* ---------------- Snapshot / Delta / Resolution Reducers ---------------- */

  /**
   * Update the store's binding metadata (for example when the owner directory advances
   * `bindingEpoch` or `deviceGeneration`), resetting per-epoch sequence tracking on epoch change.
   */
  updateBinding(nextBinding: AgentThreadBindingDescriptor): void {
    if (this.disposed || !this.state.binding) return;
    if (nextBinding.bindingId.toLowerCase() !== this.state.binding.bindingId.toLowerCase()) return;
    const epochChanged = nextBinding.bindingEpoch !== this.state.binding.bindingEpoch;
    if (epochChanged) {
      this.resetSequenceCursorForEpoch(nextBinding.bindingEpoch);
      this.pendingHelloId = null;
      this.liveHelloAcked = false;
    }
    this.updateState({
      binding: Object.freeze({ ...nextBinding }),
      ...(epochChanged ? { engineSeq: 0, activeRunId: null, hostOnline: false } : {}),
    });
  }

  applySnapshot(snapshot: ThreadSnapshot): void {
    if (isOrchestrationV2ThreadFrame(snapshot)) {
      this.applyOrchestrationV2ThreadFrame(snapshot);
      return;
    }
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return;
    const binding = this.state.binding;
    if (!binding) return;
    if (snapshot.binding_id.toLowerCase() !== binding.bindingId.toLowerCase()) return;
    if (snapshot.binding_epoch !== binding.bindingEpoch) return;

    if (
      this.hasAppliedSnapshot &&
      this.appliedSeqEpoch === binding.bindingEpoch &&
      snapshot.engine_seq < this.appliedSeq
    ) {
      return;
    }

    this.hasAppliedSnapshot = true;
    this.appliedSeqEpoch = binding.bindingEpoch;
    this.appliedSeq = snapshot.engine_seq;
    this.projectionRevision += 1;
    this.snapshotGeneration += 1;
    this.resolvedRequestIds.clear();
    this.resyncRequested = false;

    const nextActiveRunId =
      snapshot.active_run_id !== undefined
        ? snapshot.active_run_id
        : snapshot.run_id !== undefined
          ? snapshot.run_id
          : this.state.activeRunId;

    const canMarkLiveOnline =
      this.liveHelloAcked ||
      (this.pendingHelloId === null && (!this.relayClient || this.relayClient.getState() === "idle"));
    const nextMode: AgentThreadMode = canMarkLiveOnline
      ? "live_owner"
      : this.state.offlineQueue.length > 0 || this.state.mode === "offline_bound"
        ? "offline_bound"
        : "connecting";

    this.updateState({
      binding,
      mode: nextMode,
      fallbackReason: null,
      connected: canMarkLiveOnline ? true : this.state.connected,
      hostOnline: canMarkLiveOnline,
      ...(canMarkLiveOnline ? { lastSeenAt: new Date(this.nowMs()).toISOString() } : {}),
      engineSeq: snapshot.engine_seq,
      activeRunId: nextActiveRunId,
      runState: snapshot.run_state,
      modelSelection: snapshot.model_selection,
      items: Object.freeze([...snapshot.items]),
      toolActivities: Object.freeze([...snapshot.tool_activities]),
      diffHunks: Object.freeze([...snapshot.diff_hunks]),
      pendingApprovals: Object.freeze([...snapshot.pending_approvals]),
      pendingUserInputs: Object.freeze([...snapshot.pending_user_inputs]),
      pendingSecrets: Object.freeze([...snapshot.pending_secrets]),
      queuedTurns: Object.freeze([...snapshot.queued_turns]),
      subagents: Object.freeze([...snapshot.subagents]),
      linkedPrs: Object.freeze([...snapshot.linked_prs]),
      hasMoreOnHost: snapshot.has_more_on_host,
      ...(canMarkLiveOnline ? { lastError: null } : {}),
    });

    // Only drain queued turns once a live `hello_ack` matching `pendingHelloId` has confirmed host liveness!
    if (this.liveHelloAcked && this.state.offlineQueue.length > 0 && this.relayClient?.getState() === "connected") {
      void this.drainOfflineQueue();
    }
  }

  applyDelta(delta: ThreadDelta): void {
    if (isOrchestrationV2ThreadFrame(delta)) {
      this.applyOrchestrationV2ThreadFrame(delta);
      return;
    }
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return;
    const binding = this.state.binding;
    if (!binding) return;
    if (delta.binding_id.toLowerCase() !== binding.bindingId.toLowerCase()) return;
    if (delta.binding_epoch !== binding.bindingEpoch) return;

    // Never apply a delta before an initial snapshot for the current epoch has been applied.
    if (!this.hasAppliedSnapshot || this.appliedSeqEpoch !== binding.bindingEpoch) {
      this.requestSnapshotResync();
      return;
    }

    // Ignore already-applied or duplicate sequence numbers within this epoch.
    if (delta.engine_seq <= this.appliedSeq) {
      return;
    }

    // Sequence gap detected: request explicit snapshot resync (`hello` with `since_seq: 0`)
    // instead of applying a delta over an incomplete view.
    if (delta.engine_seq > this.appliedSeq + 1) {
      this.requestSnapshotResync();
      return;
    }

    let items = this.state.items;
    if (delta.item) {
      items = upsertByKey(items, delta.item, (i) => i.itemId);
    }
    if (delta.text_chunk) {
      const chunk = delta.text_chunk;
      const existingIdx = items.findIndex((i) => i.itemId === chunk.itemId);
      if (existingIdx === -1) {
        items = Object.freeze([
          ...items,
          {
            itemId: chunk.itemId,
            role: chunk.role ?? "agent",
            text: chunk.delta,
            createdAt: chunk.createdAt ?? new Date(this.nowMs()).toISOString(),
          },
        ]);
      } else {
        const current = items[existingIdx]!;
        const next = items.slice();
        next[existingIdx] = {
          ...current,
          text: current.text + chunk.delta,
        };
        items = Object.freeze(next);
      }
    }

    let toolActivities = this.state.toolActivities;
    if (delta.tool_activity) {
      toolActivities = upsertByKey(toolActivities, delta.tool_activity, (a) => a.activityId);
    }

    let diffHunks = this.state.diffHunks;
    if (delta.diff_hunk) {
      diffHunks = upsertByKey(diffHunks, delta.diff_hunk, (d) => d.filePath);
    }

    let pendingApprovals = this.state.pendingApprovals;
    if (delta.pending_approval) {
      pendingApprovals = upsertByKey(pendingApprovals, delta.pending_approval, (p) => p.requestId);
    }

    let pendingUserInputs = this.state.pendingUserInputs;
    if (delta.pending_user_input) {
      pendingUserInputs = upsertByKey(pendingUserInputs, delta.pending_user_input, (p) => p.requestId);
    }

    let pendingSecrets = this.state.pendingSecrets;
    if (delta.pending_secret) {
      pendingSecrets = upsertByKey(pendingSecrets, delta.pending_secret, (p) => p.requestId);
    }

    if (delta.resolved_request_id) {
      const resolvedId = delta.resolved_request_id;
      pendingApprovals = Object.freeze(pendingApprovals.filter((p) => p.requestId !== resolvedId));
      pendingUserInputs = Object.freeze(pendingUserInputs.filter((p) => p.requestId !== resolvedId));
      pendingSecrets = Object.freeze(pendingSecrets.filter((p) => p.requestId !== resolvedId));
    }

    let queuedTurns = this.state.queuedTurns;
    if (delta.queued_turns) {
      queuedTurns = Object.freeze([...delta.queued_turns]);
    }
    if (delta.queued_turn) {
      queuedTurns = upsertByKey(queuedTurns, delta.queued_turn, (q) => q.queueId);
    }
    if (delta.removed_queue_id) {
      const removedId = delta.removed_queue_id;
      queuedTurns = Object.freeze(queuedTurns.filter((q) => q.queueId !== removedId));
    }

    let subagents = this.state.subagents;
    if (delta.subagents) {
      subagents = Object.freeze([...delta.subagents]);
    }
    if (delta.subagent) {
      subagents = upsertByKey(subagents, delta.subagent, (s) => s.subagentId);
    }

    let linkedPrs = this.state.linkedPrs;
    if (delta.linked_prs) {
      linkedPrs = Object.freeze([...delta.linked_prs]);
    }
    if (delta.linked_pr) {
      linkedPrs = upsertByKey(linkedPrs, delta.linked_pr, (pr) => `${pr.repository}#${pr.number}`);
    }

    this.appliedSeq = delta.engine_seq;
    this.projectionRevision += 1;
    const nextActiveRunId =
      delta.active_run_id !== undefined
        ? delta.active_run_id
        : delta.run_id !== undefined
          ? delta.run_id
          : this.state.activeRunId;

    const canMarkLiveOnline =
      this.liveHelloAcked ||
      (this.pendingHelloId === null && (!this.relayClient || this.relayClient.getState() === "idle"));
    const nextMode: AgentThreadMode = canMarkLiveOnline ? "live_owner" : this.state.mode;

    this.updateState({
      binding,
      mode: nextMode,
      fallbackReason: null,
      hostOnline: canMarkLiveOnline,
      ...(canMarkLiveOnline ? { lastSeenAt: new Date(this.nowMs()).toISOString() } : {}),
      engineSeq: delta.engine_seq,
      activeRunId: nextActiveRunId,
      runState: delta.run_state ?? this.state.runState,
      modelSelection: delta.model_selection ?? this.state.modelSelection,
      items,
      toolActivities,
      diffHunks,
      pendingApprovals,
      pendingUserInputs,
      pendingSecrets,
      queuedTurns,
      subagents,
      linkedPrs,
    });
  }

  applyOrchestrationV2ThreadFrame(frame: OrchestrationV2ThreadWireFrame): void {
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return;
    const binding = this.state.binding;
    if (!binding) return;
    if (frame.binding_id.toLowerCase() !== binding.bindingId.toLowerCase()) return;
    if (frame.binding_epoch !== binding.bindingEpoch) return;
    const boundThreadId = binding.inboxThreadId ?? binding.engineThreadId ?? null;
    if (boundThreadId !== null && frame.thread_id !== boundThreadId) return;

    const item = frame.item;
    if (item.kind === "snapshot") {
      const seq = typeof item.snapshotSequence === "number" && Number.isSafeInteger(item.snapshotSequence)
        ? item.snapshotSequence
        : 0;
      if (
        this.hasAppliedSnapshot &&
        this.appliedSeqEpoch === binding.bindingEpoch &&
        seq < this.appliedSeq
      ) {
        return;
      }
      const rawProj =
        item.projection && typeof item.projection === "object" && !Array.isArray(item.projection)
          ? (item.projection as Record<string, unknown>)
          : {};
      const normalized = normalizeNativeProjection(rawProj, frame.thread_id);
      this.nativeProjection = normalized;
      this.commandOutputByItemId.clear();
      this.hydratedTurnItemIds.clear();
      this.resolvedRequestIds.clear();
      this.hasAppliedSnapshot = true;
      this.appliedSeqEpoch = binding.bindingEpoch;
      this.appliedSeq = seq;
      this.projectionRevision += 1;
      this.snapshotGeneration += 1;
      this.resyncRequested = false;
      this.pagedHistoryPrefix = null;

      const canMarkLiveOnline =
        this.liveHelloAcked ||
        (this.pendingHelloId === null && (!this.relayClient || this.relayClient.getState() === "idle"));
      const nextMode: AgentThreadMode = canMarkLiveOnline
        ? "live_owner"
        : this.state.offlineQueue.length > 0 || this.state.mode === "offline_bound"
          ? "offline_bound"
          : "connecting";
      const derived = deriveStatePatchFromNativeProjection(
        normalized,
        binding.ownerUserId,
        this.commandOutputByItemId,
        this.hydratedTurnItemIds,
      );
      const historyMeta = extractThreadSnapshotHistoryMeta(
        item as Record<string, unknown>,
        derived.hasMoreOnHost,
      );
      this.historyCursor = historyMeta.historyCursor;
      this.hasMoreHistoryFromMeta = historyMeta.hasMoreHistory;

      this.updateState({
        binding,
        mode: nextMode,
        fallbackReason: null,
        connected: canMarkLiveOnline ? true : this.state.connected,
        hostOnline: canMarkLiveOnline,
        ...(canMarkLiveOnline ? { lastSeenAt: new Date(this.nowMs()).toISOString() } : {}),
        engineSeq: seq,
        activeThreadId: frame.thread_id,
        nativeProjection: normalized,
        ...derived,
        hasMoreOnHost: historyMeta.hasMoreHistory || derived.hasMoreOnHost,
        ...(canMarkLiveOnline ? { lastError: null } : {}),
      });

      if (this.liveHelloAcked && this.state.offlineQueue.length > 0 && this.relayClient?.getState() === "connected") {
        void this.drainOfflineQueue();
      }
      return;
    }

    if (item.kind === "event") {
      if (!this.hasAppliedSnapshot || this.appliedSeqEpoch !== binding.bindingEpoch || !this.nativeProjection) {
        this.requestSnapshotResync();
        return;
      }
      const seq = typeof item.sequence === "number" && Number.isSafeInteger(item.sequence) ? item.sequence : 0;
      if (seq <= this.appliedSeq) {
        return;
      }
      const rawEvent =
        item.event && typeof item.event === "object" && !Array.isArray(item.event)
          ? (item.event as Record<string, unknown>)
          : null;
      if (!rawEvent || typeof rawEvent.type !== "string") {
        return;
      }
      const eventWithThreadId =
        typeof rawEvent.threadId === "string"
          ? (rawEvent as unknown as OrchestrationV2DomainEvent)
          : ({ ...rawEvent, threadId: frame.thread_id } as unknown as OrchestrationV2DomainEvent);

      const nextProjection = applyOrchestrationV2ProjectionEvent(this.nativeProjection, eventWithThreadId);
      if (!nextProjection) return;
      this.nativeProjection = nextProjection;
      this.appliedSeq = seq;
      this.projectionRevision += 1;

      const canMarkLiveOnline =
        this.liveHelloAcked ||
        (this.pendingHelloId === null && (!this.relayClient || this.relayClient.getState() === "idle"));
      const nextMode: AgentThreadMode = canMarkLiveOnline ? "live_owner" : this.state.mode;
      const derived = deriveStatePatchFromNativeProjection(
        nextProjection,
        binding.ownerUserId,
        this.commandOutputByItemId,
        this.hydratedTurnItemIds,
      );
      const mergedLists = this.pagedHistoryPrefix
        ? prependHistoryPageToLists(derived, this.pagedHistoryPrefix)
        : derived;

      this.updateState({
        binding,
        mode: nextMode,
        fallbackReason: null,
        hostOnline: canMarkLiveOnline,
        ...(canMarkLiveOnline ? { lastSeenAt: new Date(this.nowMs()).toISOString() } : {}),
        engineSeq: seq,
        activeThreadId: frame.thread_id,
        nativeProjection: nextProjection,
        ...derived,
        ...mergedLists,
        hasMoreOnHost: this.pagedHistoryPrefix
          ? this.hasMoreHistoryFromMeta
          : this.hasMoreHistoryFromMeta || derived.hasMoreOnHost,
      });
    }
  }

  applyOrchestrationV2CommandOutput(frame: OrchestrationV2CommandOutputWireFrame): void {
    if (!isOrchestrationV2CommandOutputFrame(frame)) return;
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return;
    const binding = this.state.binding;
    if (!binding || !this.nativeProjection) return;
    if (frame.binding_id.toLowerCase() !== binding.bindingId.toLowerCase()) return;
    if (frame.binding_epoch !== binding.bindingEpoch) return;
    const expectedThreadId =
      this.state.activeThreadId ?? binding.inboxThreadId ?? binding.engineThreadId ?? null;
    if (expectedThreadId !== null && frame.thread_id !== expectedThreadId) return;
    if (!appendCommandOutputChunk(this.commandOutputByItemId, frame.item_id, frame.frame)) {
      return;
    }
    const derived = deriveStatePatchFromNativeProjection(
      this.nativeProjection,
      binding.ownerUserId,
      this.commandOutputByItemId,
      this.hydratedTurnItemIds,
    );
    this.updateState({
      toolActivities: derived.toolActivities,
    });
  }

  applyPendingRequestResolved(event: PendingRequestResolved): void {
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return;
    const binding = this.state.binding;
    if (!binding) return;
    if (event.binding_id.toLowerCase() !== binding.bindingId.toLowerCase()) return;
    if (event.binding_epoch !== binding.bindingEpoch) return;

    const reqId = event.request_id;
    this.projectionRevision += 1;
    if (reqId) {
      this.resolvedRequestIds.add(reqId);
    }
    const nextApprovals = this.state.pendingApprovals.filter((p) => p.requestId !== reqId);
    const nextInputs = this.state.pendingUserInputs.filter((p) => p.requestId !== reqId);
    const nextSecrets = this.state.pendingSecrets.filter((p) => p.requestId !== reqId);

    if (
      nextApprovals.length === this.state.pendingApprovals.length &&
      nextInputs.length === this.state.pendingUserInputs.length &&
      nextSecrets.length === this.state.pendingSecrets.length
    ) {
      return;
    }

    this.updateState({
      pendingApprovals: Object.freeze(nextApprovals),
      pendingUserInputs: Object.freeze(nextInputs),
      pendingSecrets: Object.freeze(nextSecrets),
    });
  }

  /* ---------------- Signed Owner Actions ---------------- */

  private async resolveSigner(): Promise<OwnerCommandAuthorizer> {
    if (this.injectedSigner) return this.injectedSigner;
    const stored = this.injectedSigner === null ? null : await this.controlKeyStore.getControlKey(this.scope);
    if (!stored) {
      throw new SessionClientError(
        "missing_control_key",
        "No enrolled OwnerControlKey is available for this account.",
        403,
      );
    }
    return createWebCryptoOwnerControlKeySigner(stored.metadata, stored.privateKey, this.cryptoProvider);
  }

  private async buildAndSignBindingCommand(
    commandKind: OwnerCommandKind,
    payloadObjOrCanonical: Record<string, unknown> | string,
    options?: {
      readonly commandId?: string;
      readonly reuseClientSeq?: number;
    },
  ): Promise<OutgoingOwnerCommand> {
    this.assertPinnedCurrent();
    const binding = this.state.binding;
    if (!binding) {
      throw new SessionClientError("forbidden", "Cannot send signed command for an unbound agent.", 403);
    }
    const signer = await this.resolveSigner();
    this.assertPinnedCurrent();
    const clientSeq =
      options?.reuseClientSeq !== undefined
        ? options.reuseClientSeq
        : await this.controlKeyStore.nextClientSeq(this.scope, binding.deviceId, signer.keyId);
    this.assertPinnedCurrent();

    const issuedAtMs = Math.round(this.nowMs() + this.state.clockSkewMs);
    const expiresAtMs = issuedAtMs + this.commandWindowMs;
    const resolvedCommandId = options?.commandId ?? this.cryptoProvider.randomUuid();
    const canonicalPayloadUtf8 =
      typeof payloadObjOrCanonical === "string"
        ? payloadObjOrCanonical
        : JSON.stringify(payloadObjOrCanonical);

    return prepareOwnerCommandEnvelope(
      {
        device_id: binding.deviceId.toLowerCase(),
        device_generation: binding.deviceGeneration,
        binding_id: binding.bindingId.toLowerCase(),
        binding_epoch: binding.bindingEpoch,
        key_id: signer.keyId,
        client_seq: clientSeq,
        command_id: resolvedCommandId,
        command_kind: commandKind,
        issued_at_ms: issuedAtMs,
        expires_at_ms: expiresAtMs,
        canonical_payload_utf8: canonicalPayloadUtf8,
      },
      signer,
      this.cryptoProvider,
    );
  }

  private requireLiveRelayClient(): RelaySessionClient {
    this.assertPinnedCurrent();
    if (!this.relayClient || !this.state.binding) {
      throw new SessionClientError("forbidden", "Owner lane is not bound.", 403);
    }
    if (this.state.mode === "async_fallback") {
      throw new SessionClientError("forbidden", "Owner lane unavailable (using Async DM fallback).", 403);
    }
    if (!this.state.connected || !this.state.hostOnline || this.relayClient.getState() !== "connected") {
      throw new SessionClientError("host_offline", "Enrolled host is offline.");
    }
    return this.relayClient;
  }

  private canDispatchLegacyComposer(): boolean {
    return !this.negotiateNativeComposer || (this.liveHelloAcked && this.state.nativeThreadSessionAvailable === false);
  }

  private assertLegacyComposerAvailable(): void {
    if (!this.canDispatchLegacyComposer()) {
      throw new SessionClientError("stale_context", "The legacy composer is unavailable on this connection.");
    }
  }

  private enqueueOfflineTurn(entry: OfflineQueuedOwnerTurn): void {
    const existingIdx = this.state.offlineQueue.findIndex((existing) => existing.commandId === entry.commandId);
    if (existingIdx !== -1) {
      const nextQueue = this.state.offlineQueue.slice();
      nextQueue[existingIdx] = Object.freeze({ ...nextQueue[existingIdx]!, ...entry });
      this.updateState({
        mode: "offline_bound",
        hostOnline: false,
        offlineQueue: Object.freeze(nextQueue),
      });
      return;
    }
    this.updateState({
      mode: "offline_bound",
      hostOnline: false,
      offlineQueue: Object.freeze([...this.state.offlineQueue, Object.freeze(entry)]),
    });
  }

  private updateQueuedTurnAttempt(
    commandId: string,
    patch: Partial<OfflineQueuedOwnerTurn>,
  ): void {
    const idx = this.state.offlineQueue.findIndex((q) => q.commandId === commandId);
    if (idx === -1) return;
    const nextQueue = this.state.offlineQueue.slice();
    nextQueue[idx] = Object.freeze({ ...nextQueue[idx]!, ...patch });
    this.updateState({
      offlineQueue: Object.freeze(nextQueue),
    });
  }

  /**
   * Send an owner turn (`turn.start`). If the bound host is offline or the ACK is lost on
   * disconnect/timeout, queues ONE local entry keyed by its stable `commandId` and frozen
   * canonical payload (plus attempt `client_seq`) so reconnect retries idempotently with zero duplicates.
   */
  async sendTurn(text: string, opts?: SendTurnOptions): Promise<SendTurnResult> {
    this.assertPinnedCurrent();
    if (!this.state.binding || !this.relayClient) {
      throw new SessionClientError("forbidden", "Cannot send live owner turn on an unbound thread.", 403);
    }
    if (this.state.mode === "async_fallback") {
      throw new SessionClientError("forbidden", "Live owner lane unavailable; use Async DM.", 403);
    }

    const commandId = opts?.commandId ?? this.cryptoProvider.randomUuid();
    const canonicalPayloadUtf8 = canonicalizeTurnStartPayload(text, opts?.runtimeMode, opts?.attachments);
    const isLive =
      this.state.mode === "live_owner" &&
      this.state.connected &&
      this.state.hostOnline &&
      this.relayClient.getState() === "connected";

    if (!isLive) {
      this.enqueueOfflineTurn({
        commandId,
        text,
        ...(opts?.runtimeMode ? { runtimeMode: opts.runtimeMode } : {}),
        ...(opts?.attachments ? { attachments: Object.freeze([...opts.attachments]) } : {}),
        queuedAt: new Date(this.nowMs()).toISOString(),
        canonicalPayloadUtf8,
      });
      return { commandId, queuedOffline: true };
    }

    const signed = await this.buildAndSignBindingCommand("turn.start", canonicalPayloadUtf8, { commandId });
    try {
      this.assertLegacyComposerAvailable();
      const ack = await this.relayClient.sendOwnerCommand(signed);
      return { commandId, queuedOffline: false, ack };
    } catch (err) {
      if (
        err instanceof SessionClientError &&
        (err.code === "host_offline" ||
          err.code === "binding_offline" ||
          err.code === "transport_closed" ||
          err.code === "command_timeout")
      ) {
        this.enqueueOfflineTurn({
          commandId,
          text,
          ...(opts?.runtimeMode ? { runtimeMode: opts.runtimeMode } : {}),
          ...(opts?.attachments ? { attachments: Object.freeze([...opts.attachments]) } : {}),
          queuedAt: new Date(this.nowMs()).toISOString(),
          canonicalPayloadUtf8,
          lastAttemptKeyId: signed.key_id,
          lastAttemptClientSeq: signed.client_seq,
          lastAttemptDeviceGeneration: signed.device_generation,
        });
        return { commandId, queuedOffline: true };
      }
      throw err;
    }
  }

  /**
   * Drain queued offline owner turns sequentially in FIFO order upon host evidence (`hello_ack`
   * or matching `thread_snapshot`). Preserves the exact `(command_id, canonical_payload_utf8)`
   * and reuses `lastAttemptClientSeq` on lost-ACK retries so the Host Broker's idempotent retry
   * reconciliation returns the original result instead of `replay_detected`.
   */
  drainOfflineQueue(): Promise<number> {
    if (this.drainingPromise) {
      return this.drainingPromise;
    }
    this.drainingPromise = this.runDrainOfflineQueue().finally(() => {
      this.drainingPromise = null;
    });
    return this.drainingPromise;
  }

  private async runDrainOfflineQueue(): Promise<number> {
    let drained = 0;
    while (
      !this.disposed &&
      this.pinned.isCurrent(this.expectedWorkspaceId) &&
      this.state.offlineQueue.length > 0 &&
      this.canDispatchLegacyComposer() &&
      this.state.mode === "live_owner" &&
      this.state.connected &&
      this.state.hostOnline &&
      this.relayClient?.getState() === "connected"
    ) {
      const next = this.state.offlineQueue[0]!;
      const binding = this.state.binding;
      if (!binding) break;
      const canonicalPayloadUtf8 =
        next.canonicalPayloadUtf8 ?? canonicalizeTurnStartPayload(next.text, next.runtimeMode, next.attachments);
      try {
        const signer = await this.resolveSigner();
        this.assertPinnedCurrent();
        const canReuseSeq =
          next.lastAttemptClientSeq !== undefined &&
          next.lastAttemptKeyId === signer.keyId &&
          next.lastAttemptDeviceGeneration === binding.deviceGeneration;
        let signed = await this.buildAndSignBindingCommand("turn.start", canonicalPayloadUtf8, {
          commandId: next.commandId,
          ...(canReuseSeq ? { reuseClientSeq: next.lastAttemptClientSeq } : {}),
        });
        this.updateQueuedTurnAttempt(next.commandId, {
          canonicalPayloadUtf8,
          lastAttemptKeyId: signed.key_id,
          lastAttemptClientSeq: signed.client_seq,
          lastAttemptDeviceGeneration: signed.device_generation,
        });
        try {
          this.assertLegacyComposerAvailable();
          await this.relayClient.sendOwnerCommand(signed);
        } catch (sendErr) {
          // If the prior attempt never reached the broker and another command bumped `max_seen_seq`,
          // allocate a single fresh `client_seq` while keeping exact `command_id` + canonical payload.
          if (
            canReuseSeq &&
            sendErr instanceof SessionClientError &&
            sendErr.code === "command_rejected" &&
            sendErr.serverCode === "replay_detected" &&
            /max_seen_seq|monotonic|sequence/i.test(sendErr.message)
          ) {
            signed = await this.buildAndSignBindingCommand("turn.start", canonicalPayloadUtf8, {
              commandId: next.commandId,
            });
            this.updateQueuedTurnAttempt(next.commandId, {
              canonicalPayloadUtf8,
              lastAttemptKeyId: signed.key_id,
              lastAttemptClientSeq: signed.client_seq,
              lastAttemptDeviceGeneration: signed.device_generation,
            });
            this.assertLegacyComposerAvailable();
            await this.relayClient.sendOwnerCommand(signed);
          } else {
            throw sendErr;
          }
        }
        this.updateState({
          offlineQueue: Object.freeze(this.state.offlineQueue.filter((q) => q.commandId !== next.commandId)),
        });
        drained += 1;
      } catch (err) {
        if (
          err instanceof SessionClientError &&
          (err.code === "host_offline" ||
            err.code === "binding_offline" ||
            err.code === "transport_closed" ||
            err.code === "command_timeout" ||
            err.code === "stale_context" ||
            err.code === "disposed")
        ) {
          break;
        }
        throw err;
      }
    }
    return drained;
  }

  async steerTurn(text: string, opts?: { readonly runtimeMode?: RuntimeMode }): Promise<CommandAckResult> {
    const client = this.requireLiveRelayClient();
    const signed = await this.buildAndSignBindingCommand("turn.steer", {
      text,
      ...(opts?.runtimeMode ? { runtime_mode: opts.runtimeMode } : {}),
    });
    this.assertLegacyComposerAvailable();
    return client.sendOwnerCommand(signed);
  }

  async interruptTurn(): Promise<CommandAckResult> {
    const client = this.requireLiveRelayClient();
    const signed = await this.buildAndSignBindingCommand("turn.interrupt", {});
    this.assertLegacyComposerAvailable();
    return client.sendOwnerCommand(signed);
  }

  async cancelQueuedTurn(queueId: string): Promise<CommandAckResult> {
    const client = this.requireLiveRelayClient();
    const signed = await this.buildAndSignBindingCommand("turn.queue.cancel", { queue_id: queueId });
    this.assertLegacyComposerAvailable();
    return client.sendOwnerCommand(signed);
  }

  async respondApproval(requestId: string, decision: ApprovalDecision): Promise<CommandAckResult> {
    const client = this.requireLiveRelayClient();
    const wireDecision = decision === "approve_always" ? "accept_always" : decision;
    const signed = await this.buildAndSignBindingCommand("runtimeRequest.respond", {
      request_id: requestId,
      decision: wireDecision,
    });
    return client.sendOwnerCommand(signed);
  }

  async respondUserInput(
    requestId: string,
    answers: Readonly<Record<string, unknown>>,
  ): Promise<CommandAckResult> {
    const client = this.requireLiveRelayClient();
    const signed = await this.buildAndSignBindingCommand("runtimeRequest.respond", {
      request_id: requestId,
      decision: "answer",
      answers,
    });
    return client.sendOwnerCommand(signed);
  }

  /**
   * Respond to a `PendingSecret` request with end-to-end sealed-box encryption.
   * Verifies the host's X25519 attestation against the client's locally pinned Ed25519 host
   * identity BEFORE encrypting, sends ONLY ciphertext over the relay, and never retains
   * plaintext secret values in store state or logs.
   */
  async respondSecretRequest(
    requestId: string,
    values: Readonly<Record<string, string>>,
  ): Promise<CommandAckResult> {
    const client = this.requireLiveRelayClient();
    const binding = this.state.binding!;
    const device = this.state.device;
    if (!device) {
      throw new SessionClientError(
        "missing_pinned_host",
        "Host device descriptor with attested X25519 key is required for secretRequest.respond.",
        403,
      );
    }

    const pinnedHost = await this.controlKeyStore.getPinnedHost(this.scope, binding.deviceId);
    this.assertPinnedCurrent();
    if (!pinnedHost || pinnedHost.deviceGeneration !== device.deviceGeneration) {
      throw new SessionClientError(
        "missing_pinned_host",
        "Host Ed25519 identity is not locally pinned for this device generation.",
        403,
      );
    }
    const persistedFloor = this.controlKeyStore.getHostProtocolFloor
      ? await this.controlKeyStore.getHostProtocolFloor(this.scope, binding.deviceId)
      : PQ_PROTOCOL_FLOOR_LEGACY;
    this.assertPinnedCurrent();

    const signer = await this.resolveSigner();
    this.assertPinnedCurrent();

    const pendingSecret = this.state.pendingSecrets.find((item) => item.requestId === requestId) ?? null;
    const threadId = binding.engineThreadId ?? binding.inboxThreadId ?? binding.bindingId.toLowerCase();
    const sealedBox = await sealSecretBoxWithDowngradeGuard({
      pinnedHost,
      persistedFloor,
      requireV2: this.requireSecretReplyV2,
      ownerUserId: this.pinned.userId.toLowerCase(),
      workspaceId: binding.primaryWorkspaceId.toLowerCase(),
      device,
      pendingSecret,
      controlKeyEpoch: device.controlKeyEpoch,
      bindingId: binding.bindingId.toLowerCase(),
      bindingEpoch: binding.bindingEpoch,
      threadId,
      requestId,
      senderKeyId: signer.keyId,
      values,
      nowMs: this.nowMs(),
      cryptoProvider: this.cryptoProvider,
      pqProvider: this.pqProvider,
    });
    this.assertPinnedCurrent();

    const signed = await this.buildAndSignBindingCommand("secretRequest.respond", {
      request_id: requestId,
      sealed_box: sealedBox,
    });
    return client.sendOwnerCommand(signed);
  }

  async switchProvider(modelSelection: ModelSelection): Promise<CommandAckResult> {
    const client = this.requireLiveRelayClient();
    const interactionMode = modelSelection.interactionMode ?? this.state.modelSelection?.interactionMode;
    const encodedOptions = encodeModelOptionSelections(modelSelection);
    const signed = await this.buildAndSignBindingCommand("provider.switch", {
      provider: modelSelection.provider,
      model: modelSelection.model,
      runtime_mode: modelSelection.runtimeMode,
      ...(interactionMode ? { interaction_mode: interactionMode } : {}),
      ...(encodedOptions ? { options: encodedOptions } : {}),
    });
    this.assertLegacyComposerAvailable();
    return client.sendOwnerCommand(signed);
  }

  async uploadImage(bytes: Uint8Array, fileName?: string): Promise<OwnerDmImageUploadResult> {
    const client = this.requireLiveRelayClient();
    return client.uploadOwnerDmImage({
      bytes,
      fileName,
      signInitCommand: async (initPayload) => {
        const signed = await this.buildAndSignBindingCommand("attachment.upload.init", { ...initPayload });
        if (client !== this.requireLiveRelayClient()) {
          throw new SessionClientError("stale_context", "The thread session changed.");
        }
        return signed;
      },
    });
  }

  async cancelSubagent(subagentId: string, opts?: { readonly runId?: string }): Promise<CommandAckResult> {
    const client = this.requireLiveRelayClient();
    const matchedSubagent = this.state.subagents.find((s) => s.subagentId === subagentId);
    const runId = opts?.runId ?? matchedSubagent?.runId ?? this.state.activeRunId ?? subagentId;
    const signed = await this.buildAndSignBindingCommand("subagent.stop", {
      run_id: runId,
      subagent_id: subagentId,
    });
    return client.sendOwnerCommand(signed);
  }

  isBoundThreadCurrent(binding: AgentThreadBindingDescriptor) {
    const { device } = this.state;
    return !this.disposed && this.state.mode === "live_owner" && this.state.connected && this.state.hostOnline &&
      this.state.binding === binding && this.pinned.isCurrent(binding.primaryWorkspaceId) &&
      this.expectedWorkspaceId === binding.primaryWorkspaceId && binding.ownerUserId === this.pinned.userId &&
      device?.ownerUserId === this.pinned.userId && !device.revokedAt && !binding.revokedAt &&
      device.deviceId === binding.deviceId && device.deviceGeneration === binding.deviceGeneration &&
      !!binding.engineThreadId && this.state.activeThreadId === binding.engineThreadId;
  }

  /** Bound native clients never acquire the device-wide command lane. */
  async nativeThreadRequest(method: string, input: Readonly<Record<string, unknown>>) {
    const client = this.requireLiveRelayClient();
    const { binding } = this.state;
    if (!binding || !this.isBoundThreadCurrent(binding) || !binding.engineProjectId || input.threadId !== binding.engineThreadId) {
      throw new SessionClientError("forbidden", "This seat cannot open the selected thread.", 403);
    }
    const nativeThread = { workspaceId: binding.primaryWorkspaceId, projectId: binding.engineProjectId, threadId: binding.engineThreadId };
    const dispatch = method === "orchestration.dispatchCommand";
    const signed = await this.buildAndSignBindingCommand(dispatch ? "orchestration.dispatchCommand" : "orchestration.read",
      dispatch ? { command: input, nativeThread,
        ...(input.type === "message.dispatch" ? { runtime_mode: this.state.modelSelection?.runtimeMode ?? "approval-required" } : {})
      } : { method, params: input, nativeThread },
      dispatch && typeof input.commandId === "string" ? { commandId: input.commandId } : undefined);
    const assertCurrent = () => {
      if (client !== this.requireLiveRelayClient() || !this.isBoundThreadCurrent(binding)) {
        throw new SessionClientError("stale_context", "The thread session changed.");
      }
    };
    assertCurrent();
    const { ack } = await client.sendOwnerCommand(signed);
    assertCurrent();
    return dispatch ? ack.engine : ack.result;
  }

  async readOrchestration(
    method: string,
    params: Readonly<Record<string, unknown>> = {},
  ): Promise<CommandAckResult> {
    const client = this.requireLiveRelayClient();
    const signed = await this.buildAndSignBindingCommand("orchestration.read", {
      method,
      params,
    });
    return client.sendOwnerCommand(signed);
  }

  async dispatchOrchestrationCommand(
    command: Readonly<Record<string, unknown>>,
    opts?: { readonly runtimeMode?: RuntimeMode; readonly commandId?: string },
  ): Promise<CommandAckResult> {
    const client = this.requireLiveRelayClient();
    const signed = await this.buildAndSignBindingCommand(
      "orchestration.dispatchCommand",
      {
        command,
        ...(opts?.runtimeMode ? { runtime_mode: opts.runtimeMode } : {}),
      },
      { ...(opts?.commandId ? { commandId: opts.commandId } : {}) },
    );
    if (command.type === "queued-run.edit" || command.type === "queued-message.promote-to-steer") {
      this.assertLegacyComposerAvailable();
    }
    return client.sendOwnerCommand(signed);
  }

  private resolveBoundThreadId(): string {
    const threadId =
      this.state.activeThreadId ??
      this.state.binding?.inboxThreadId ??
      this.state.binding?.engineThreadId ??
      "";
    if (!threadId) {
      throw new SessionClientError("invalid_request", "No bound inbox thread ID is available.", 400);
    }
    return threadId;
  }

  async renameThread(title: string): Promise<CommandAckResult> {
    const cleanTitle = title.trim();
    if (!cleanTitle) {
      throw new SessionClientError("invalid_request", "Thread title must not be empty.", 400);
    }
    const threadId = this.resolveBoundThreadId();
    const commandId = this.cryptoProvider.randomUuid();
    return this.dispatchOrchestrationCommand(
      {
        type: "thread.metadata.update",
        commandId,
        threadId,
        title: cleanTitle,
      },
      { commandId },
    );
  }

  async pinThread(pinned: boolean): Promise<CommandAckResult> {
    const threadId = this.resolveBoundThreadId();
    const commandId = this.cryptoProvider.randomUuid();
    return this.dispatchOrchestrationCommand(
      {
        type: pinned ? "thread.pin" : "thread.unpin",
        commandId,
        threadId,
      },
      { commandId },
    );
  }

  async settleThread(settled: boolean): Promise<CommandAckResult> {
    const threadId = this.resolveBoundThreadId();
    const commandId = this.cryptoProvider.randomUuid();
    return this.dispatchOrchestrationCommand(
      {
        type: settled ? "thread.settle" : "thread.unsettle",
        commandId,
        threadId,
      },
      { commandId },
    );
  }

  async archiveThread(archived: boolean): Promise<CommandAckResult> {
    const threadId = this.resolveBoundThreadId();
    const commandId = this.cryptoProvider.randomUuid();
    return this.dispatchOrchestrationCommand(
      {
        type: archived ? "thread.archive" : "thread.unarchive",
        commandId,
        threadId,
      },
      { commandId },
    );
  }

  async editQueuedTurn(queueId: string, text: string): Promise<CommandAckResult> {
    const cleanQueueId = queueId.trim();
    const cleanText = text.trim();
    if (!cleanQueueId || !cleanText) {
      throw new SessionClientError("invalid_request", "Queued turn ID and non-empty text are required.", 400);
    }
    const threadId = this.resolveBoundThreadId();
    const commandId = this.cryptoProvider.randomUuid();
    return this.dispatchOrchestrationCommand(
      {
        type: "queued-run.edit",
        commandId,
        threadId,
        runId: cleanQueueId,
        text: cleanText,
      },
      { commandId },
    );
  }

  async promoteQueuedTurnToSteer(
    queueId: string,
    opts?: { readonly targetRunId?: string },
  ): Promise<CommandAckResult> {
    const cleanQueueId = queueId.trim();
    const targetRunId = opts?.targetRunId?.trim() || this.state.activeRunId || "";
    if (!cleanQueueId || !targetRunId) {
      throw new SessionClientError(
        "invalid_request",
        "Promoting a queued turn to steer requires both a queueId and an active run.",
        400,
      );
    }
    const threadId = this.resolveBoundThreadId();
    const commandId = this.cryptoProvider.randomUuid();
    return this.dispatchOrchestrationCommand(
      {
        type: "queued-message.promote-to-steer",
        commandId,
        threadId,
        queuedRunId: cleanQueueId,
        targetRunId,
      },
      { commandId },
    );
  }

  async setPullRequestWatch(
    pr: Pick<LinkedPr, "host" | "repository" | "number"> & { readonly url?: string },
    watching: boolean,
    opts?: { readonly until?: "checks" | "merged" },
  ): Promise<CommandAckResult> {
    const repository = pr.repository.trim();
    if (!repository || !Number.isSafeInteger(pr.number) || pr.number < 1) {
      throw new SessionClientError("invalid_request", "Valid PR repository and number are required.", 400);
    }
    let host = typeof pr.host === "string" && pr.host.trim().length > 0 ? pr.host.trim() : "";
    if (!host && typeof pr.url === "string") {
      try {
        const parsed = new URL(pr.url);
        if (parsed.protocol === "https:" && parsed.hostname) {
          host = parsed.hostname;
        }
      } catch {
        host = "";
      }
    }
    if (!host) host = "github.com";
    const threadId = this.resolveBoundThreadId();
    const commandId = this.cryptoProvider.randomUuid();
    return this.dispatchOrchestrationCommand(
      {
        type: "thread.pull-request.watch",
        commandId,
        threadId,
        host,
        repository,
        number: pr.number,
        watching: Boolean(watching),
        ...(watching && opts?.until ? { until: opts.until } : {}),
      },
      { commandId },
    );
  }

  /**
   * Load earlier transcript history for this bound thread.
   *
   * Prefers bounded cursor-based paging (`orchestration.getThreadHistoryPage`) whenever a
   * `historyCursor` is held so 20k-item threads never exceed the 4 MiB reassembly cap and live
   * state/prompts are never replaced. Falls back to `orchestration.getThreadProjection` (with
   * strict projection-revision/sequence/prompt-resolution fencing) only when no cursor is held
   * or an older Broker does not yet expose `orchestration.getThreadHistoryPage`.
   */
  async loadEarlierHistory(): Promise<boolean> {
    return this.loadFullHistory();
  }

  async loadFullHistory(): Promise<boolean> {
    const bindingBefore = this.state.binding;
    if (!bindingBefore) {
      throw new SessionClientError("forbidden", "Owner lane is not bound.", 403);
    }
    const expectedBindingId = bindingBefore.bindingId.toLowerCase();
    const expectedEpoch = bindingBefore.bindingEpoch;
    const expectedProjectionRevision = this.projectionRevision;
    const expectedSnapshotGen = this.snapshotGeneration;
    const expectedSeq = this.appliedSeq;
    const fallbackThreadId =
      this.state.activeThreadId ?? bindingBefore.inboxThreadId ?? bindingBefore.engineThreadId ?? "";

    // 1. Cursor-based bounded history page path (never replaces live state or pending prompts).
    const cursorBefore = this.historyCursor;
    if (cursorBefore && fallbackThreadId) {
      try {
        const pageRes = await this.readOrchestration("orchestration.getThreadHistoryPage", {
          threadId: fallbackThreadId,
          cursor: cursorBefore,
        });
        if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return false;
        const currentBinding = this.state.binding;
        if (
          !currentBinding ||
          currentBinding.bindingId.toLowerCase() !== expectedBindingId ||
          currentBinding.bindingEpoch !== expectedEpoch ||
          this.snapshotGeneration !== expectedSnapshotGen ||
          this.historyCursor !== cursorBefore
        ) {
          return false;
        }
        const rawPage =
          pageRes.ack.result && typeof pageRes.ack.result === "object" && !Array.isArray(pageRes.ack.result)
            ? (pageRes.ack.result as Record<string, unknown>)
            : null;
        if (!rawPage) return false;
        const page = normalizeThreadHistoryPage(rawPage, currentBinding.ownerUserId);
        const combinedPrefix = this.pagedHistoryPrefix
          ? prependHistoryPageToLists(this.pagedHistoryPrefix, page)
          : {
              items: page.items,
              toolActivities: page.toolActivities,
              diffHunks: page.diffHunks,
              subagents: page.subagents,
            };
        this.pagedHistoryPrefix = {
          ...page,
          ...combinedPrefix,
        };
        this.historyCursor = page.nextCursor;
        this.hasMoreHistoryFromMeta = page.hasMoreHistory;
        const merged = prependHistoryPageToLists(this.state, page);
        this.updateState({
          ...merged,
          hasMoreOnHost: page.hasMoreHistory,
        });
        return true;
      } catch (err) {
        const code = err instanceof SessionClientError ? err.code : "";
        const serverCode = err instanceof SessionClientError ? (err.serverCode ?? "") : "";
        const msg = err instanceof Error ? err.message.toLowerCase() : "";
        const unsupported =
          code === "forbidden" ||
          code === "invalid_request" ||
          code === "not_found" ||
          serverCode === "method_not_allowed" ||
          serverCode === "invalid_request" ||
          serverCode === "not_found" ||
          serverCode === "unsupported" ||
          msg.includes("not allowed") ||
          msg.includes("unsupported") ||
          msg.includes("unknown method");
        if (!unsupported) {
          throw err;
        }
        // Older Broker without getThreadHistoryPage: fall through to fenced full projection read.
      }
    }

    const res = await this.readOrchestration("orchestration.getThreadProjection", {});
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return false;
    const currentBinding = this.state.binding;
    if (
      !currentBinding ||
      currentBinding.bindingId.toLowerCase() !== expectedBindingId ||
      currentBinding.bindingEpoch !== expectedEpoch
    ) {
      return false;
    }
    // Fail closed if any live snapshot, delta, reset, or PendingRequestResolved landed in flight.
    if (
      this.projectionRevision !== expectedProjectionRevision ||
      this.snapshotGeneration !== expectedSnapshotGen ||
      this.appliedSeq !== expectedSeq
    ) {
      return false;
    }

    const rawResult =
      res.ack.result && typeof res.ack.result === "object" && !Array.isArray(res.ack.result)
        ? (res.ack.result as Record<string, unknown>)
        : null;
    if (!rawResult) return false;
    const responseSeq =
      typeof rawResult.snapshotSequence === "number" && Number.isSafeInteger(rawResult.snapshotSequence)
        ? rawResult.snapshotSequence
        : typeof rawResult.sequence === "number" && Number.isSafeInteger(rawResult.sequence)
          ? rawResult.sequence
          : null;
    if (responseSeq !== null && responseSeq < expectedSeq) {
      return false;
    }

    const rawProjection =
      rawResult.projection && typeof rawResult.projection === "object" && !Array.isArray(rawResult.projection)
        ? (rawResult.projection as Record<string, unknown>)
        : rawResult;
    const rawThread =
      rawProjection.thread && typeof rawProjection.thread === "object" && !Array.isArray(rawProjection.thread)
        ? (rawProjection.thread as Record<string, unknown>)
        : null;
    const responseThreadId =
      typeof rawThread?.id === "string" && rawThread.id.trim().length > 0 ? rawThread.id.trim() : "";
    if (fallbackThreadId && responseThreadId && responseThreadId !== fallbackThreadId) {
      return false;
    }
    const resolvedThreadId = responseThreadId || fallbackThreadId;
    if (!resolvedThreadId) return false;

    const normalized = normalizeNativeProjection(rawProjection, resolvedThreadId);
    this.nativeProjection = normalized;
    this.hasAppliedSnapshot = true;
    this.historyCursor = null;
    this.hasMoreHistoryFromMeta = false;
    this.pagedHistoryPrefix = null;
    this.projectionRevision += 1;
    if (responseSeq !== null && responseSeq > this.appliedSeq) {
      this.appliedSeq = responseSeq;
    }
    const derived = deriveStatePatchFromNativeProjection(
      normalized,
      currentBinding.ownerUserId,
      this.commandOutputByItemId,
      this.hydratedTurnItemIds,
    );
    const pendingApprovals =
      this.resolvedRequestIds.size > 0
        ? Object.freeze(derived.pendingApprovals.filter((p) => !this.resolvedRequestIds.has(p.requestId)))
        : derived.pendingApprovals;
    const pendingUserInputs =
      this.resolvedRequestIds.size > 0
        ? Object.freeze(derived.pendingUserInputs.filter((p) => !this.resolvedRequestIds.has(p.requestId)))
        : derived.pendingUserInputs;
    const pendingSecrets =
      this.resolvedRequestIds.size > 0
        ? Object.freeze(derived.pendingSecrets.filter((p) => !this.resolvedRequestIds.has(p.requestId)))
        : derived.pendingSecrets;
    this.updateState({
      activeThreadId: resolvedThreadId,
      nativeProjection: normalized,
      engineSeq: this.appliedSeq,
      ...derived,
      pendingApprovals,
      pendingUserInputs,
      pendingSecrets,
    });
    return true;
  }

  /**
   * Fetch a single withheld/truncated turn item body via `orchestration.getTurnItem` and
   * hydrate the matching `ToolActivity` row cleanly under strict binding/epoch/snapshot fencing.
   */
  async fetchTurnItemBody(itemId: string): Promise<string | null> {
    const cleanItemId = itemId.trim();
    if (!cleanItemId) return null;
    const bindingBefore = this.state.binding;
    if (!bindingBefore) {
      throw new SessionClientError("forbidden", "Owner lane is not bound.", 403);
    }
    const expectedBindingId = bindingBefore.bindingId.toLowerCase();
    const expectedEpoch = bindingBefore.bindingEpoch;
    const expectedSnapshotGen = this.snapshotGeneration;
    const expectedThreadId =
      this.state.activeThreadId ?? bindingBefore.inboxThreadId ?? bindingBefore.engineThreadId ?? null;

    const res = await this.readOrchestration("orchestration.getTurnItem", { itemId: cleanItemId });
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return null;
    const currentBinding = this.state.binding;
    if (
      !currentBinding ||
      currentBinding.bindingId.toLowerCase() !== expectedBindingId ||
      currentBinding.bindingEpoch !== expectedEpoch ||
      this.snapshotGeneration !== expectedSnapshotGen
    ) {
      return null;
    }

    const rawResult =
      res.ack.result && typeof res.ack.result === "object" && !Array.isArray(res.ack.result)
        ? (res.ack.result as Record<string, unknown>)
        : null;
    if (!rawResult) return null;
    const rawItem =
      rawResult.item && typeof rawResult.item === "object" && !Array.isArray(rawResult.item)
        ? (rawResult.item as Record<string, unknown>)
        : typeof rawResult.type === "string"
          ? rawResult
          : null;
    if (!rawItem) return null;
    if (
      typeof rawItem.id === "string" &&
      rawItem.id.length > 0 &&
      rawItem.id !== cleanItemId
    ) {
      return null;
    }
    if (
      expectedThreadId &&
      typeof rawItem.threadId === "string" &&
      rawItem.threadId.length > 0 &&
      rawItem.threadId !== expectedThreadId
    ) {
      return null;
    }

    const detailText = extractTurnItemDetailText(rawItem);
    if (detailText === null) return null;
    const bounded = storeHydratedTurnItemBody(
      this.commandOutputByItemId,
      this.hydratedTurnItemIds,
      cleanItemId,
      detailText,
    );
    if (this.nativeProjection) {
      const derived = deriveStatePatchFromNativeProjection(
        this.nativeProjection,
        currentBinding.ownerUserId,
        this.commandOutputByItemId,
        this.hydratedTurnItemIds,
      );
      this.updateState({
        toolActivities: derived.toolActivities,
      });
    }
    return bounded;
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.updateState({ connected: false, hostOnline: false, nativeProjection: null });
    this.relayClient?.dispose();
    this.relayClient = null;
    this.listeners.clear();
  }
}

export type { OrchestrationV2ThreadWireFrame } from "./types.ts";
