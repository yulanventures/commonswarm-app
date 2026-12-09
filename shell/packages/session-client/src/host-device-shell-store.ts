/**
 * Reactive `HostDeviceShellStore` (`useSyncExternalStore`-compatible) for Option 2
 * 1:many host thread switching across Web, Electron Desktop, and Expo React Native.
 *
 * Connects on the **device-scoped Owner lane** (`binding_id: "-"`, `binding_epoch: 0`)
 * under strict `PinnedAccountContext` fencing:
 * - Hydrates and incrementally reduces the host's live `OrchestrationV2ShellSnapshot`
 *   using the mirrored upstream `applyShellStreamEvents`, `reuseUnchangedThreadShells`,
 *   and `mergeShellSnapshotProjects` reducers from `@commonswarm/upstream-orchestration`.
 * - Lists every active project and thread on the enrolled host (inbox threads, worktree
 *   threads, forks, `delegate_task` subagent threads, and `freshSession: true` scheduled
 *   threads) with live status and pending-request badges.
 * - Switches the active inspected thread cleanly via signed device-scoped
 *   `orchestration.subscribeThread` / `orchestration.unsubscribeThread`, reducing live
 *   `OrchestrationV2ThreadStreamItem` frames via mirrored `applyOrchestrationV2ProjectionEvent`
 *   (supporting non-sequential global Engine sequences) and streaming `command_execution`
 *   output live.
 * - Signs every write action (`turn.start`, `turn.steer`, `turn.interrupt`,
 *   `turn.queue.cancel`, `subagent.stop`, `runtimeRequest.respond`,
 *   `secretRequest.respond` with device-scoped E2EE sealed-box encryption,
 *   `provider.switch`, `thread.launch`, `orchestration.dispatchCommand`,
 *   `orchestration.read`) with `OwnerControlKey` (`ECDSA P-256`, `binding_id: "-"`,
 *   `binding_epoch: 0`).
 */
import type { PinnedAccountContext } from "../../runtime/src/account-manager.ts";
import {
  applyOrchestrationV2ProjectionEvent,
  applyShellStreamEvents,
  mergeShellSnapshotProjects,
  reuseUnchangedThreadShells,
  type OrchestrationV2DomainEvent,
  type OrchestrationV2ShellSnapshot,
  type OrchestrationV2ThreadProjection,
} from "../../upstream-orchestration/src/index.ts";
import type {
  AgentThreadMode,
  AgentThreadStoreState,
  ApprovalDecision,
  OfflineQueuedOwnerTurn,
  SendTurnOptions,
  SendTurnResult,
} from "./agent-thread-store.ts";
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
  appendCommandOutputChunk,
  deriveHostProjectsAndThreads,
  hostThreadRunError,
  deriveStatePatchFromNativeProjection,
  encodeModelOptionSelections,
  extractThreadSnapshotHistoryMeta,
  extractTurnItemDetailText,
  isOrchestrationV2CommandOutputFrame,
  isOrchestrationV2SchedulesFrame,
  isOrchestrationV2ShellFrame,
  isOrchestrationV2ThreadFrame,
  normalizeHostSchedulesSnapshot,
  normalizeHostVcsRefs,
  normalizeNativeProjection,
  normalizeNativeShellSnapshot,
  normalizeThreadHistoryPage,
  prependHistoryPageToLists,
  storeHydratedTurnItemBody,
  type NormalizedThreadHistoryPage,
} from "./orchestration-v2-projection.ts";
import {
  RelaySessionClient,
  type CommandAckResult,
  type HelloAckMetadata,
  type OwnerDmImageUploadResult,
  type ProtocolDiagnosticEvent,
  type RelayWebSocketFactory,
} from "./relay-client.ts";
import {
  OWNER_COMMAND_MAX_WINDOW_MS,
  SessionClientError,
  type AgentThreadBindingDescriptor,
  type DiffHunk,
  type HostDeviceDescriptor,
  type HostProjectSummary,
  type HostScheduledTask,
  type HostScheduledTaskUpsertInput,
  type HostThreadSummary,
  type HostVcsRef,
  type LinkedPr,
  type ModelOptionSelection,
  type ModelSelection,
  type OrchestrationV2CommandOutputWireFrame,
  type OrchestrationV2SchedulesWireFrame,
  type OrchestrationV2ShellWireFrame,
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
  type ToolActivity,
  type TurnItem,
} from "./types.ts";

const MAX_CACHED_THREAD_PROJECTIONS = 16;

export interface HostDeviceOfflineTurn extends OfflineQueuedOwnerTurn {
  readonly threadId: string;
}

export interface HostDeviceShellStoreState {
  readonly device: HostDeviceDescriptor;
  readonly mode: AgentThreadMode;
  readonly connected: boolean;
  readonly hostOnline: boolean;
  readonly lastSeenAt: string | null;
  readonly clockSkewMs: number;
  readonly shellSequence: number;
  readonly shellSnapshot: OrchestrationV2ShellSnapshot | null;
  readonly projects: readonly HostProjectSummary[];
  readonly threads: readonly HostThreadSummary[];
  readonly schedules: readonly HostScheduledTask[];
  readonly schedulesTimeZone: string | null;
  readonly schedulesLoaded: boolean;
  readonly activeThreadId: string | null;
  readonly activeThreadSeq: number;
  readonly activeThreadProjection: OrchestrationV2ThreadProjection | null;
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
  readonly offlineQueue: readonly HostDeviceOfflineTurn[];
  readonly subagents: readonly SubagentSummary[];
  readonly linkedPrs: readonly LinkedPr[];
  readonly hasMoreOnHost: boolean;
  readonly lastError: { readonly code: string; readonly message: string } | null;
  /** Wall-clock ms when `mode` last entered `connecting`; null in any other mode. */
  readonly connectingSinceMs?: number | null;
}

export interface HostDeviceShellStoreOptions {
  readonly prepareProvider?: (deviceId: string, projectId: string, provider: string) => Promise<void>;
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly relayUrl?: string;
  readonly pinned: PinnedAccountContext;
  readonly expectedWorkspaceId?: string | null;
  readonly device: HostDeviceDescriptor;
  readonly seatBindings?: readonly AgentThreadBindingDescriptor[];
  readonly initialThreadId?: string | null;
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

export type HostLaunchWorkspaceStrategy =
  | { readonly type: "root"; readonly branch?: string }
  | { readonly type: "existing_worktree"; readonly worktreePath: string; readonly branch?: string }
  | {
      readonly type: "worktree";
      readonly baseRef: string;
      readonly branch?: string;
      readonly startFromOrigin?: boolean;
      readonly repositories?: ReadonlyArray<{ readonly path: string }>;
    };

export type HostThreadForkSourcePoint =
  | { readonly type: "latest_stable" }
  | { readonly type: "run"; readonly runId: string }
  | { readonly type: "checkpoint"; readonly checkpointId: string };

export interface LaunchHostThreadOptions {
  readonly commandId?: string;
  readonly projectId: string;
  readonly cwd?: string;
  readonly title?: string;
  readonly branch?: string;
  readonly baseRef?: string;
  readonly startFromOrigin?: boolean;
  readonly repositories?: ReadonlyArray<{ readonly path: string }>;
  readonly worktreePath?: string;
  readonly workspaceStrategy?: HostLaunchWorkspaceStrategy;
  readonly runtimeMode?: RuntimeMode;
  readonly provider?: string;
  readonly model?: string;
  readonly modelOptions?: readonly ModelOptionSelection[] | Readonly<Record<string, unknown>>;
  readonly prompt?: string;
  readonly autoSelect?: boolean;
}

export interface LaunchHostThreadResult {
  readonly threadId: string | null;
  readonly launchAuthToken: string | null;
  readonly launchAuthExpiresAt: string | null;
  readonly cwd: string | null;
  readonly ack: CommandAckResult;
}

export interface BindLaunchedHostThreadOptions {
  readonly commandId?: string;
  readonly launchAuthToken: string;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly workspaceId: string;
  readonly principalId: string;
  readonly engineEnvId?: string;
  readonly engineProjectId?: string;
  readonly engineThreadId: string;
  readonly provider?: string;
  readonly workspaceRoot?: string;
  readonly inboundPolicy?: "owner_only";
}

export interface ForkHostThreadOptions {
  readonly sourceThreadId?: string;
  readonly targetThreadId?: string;
  readonly sourcePoint?: HostThreadForkSourcePoint;
  readonly title?: string;
  readonly sideChat?: boolean;
  readonly autoSelect?: boolean;
}

interface CachedThreadEntry {
  projection: OrchestrationV2ThreadProjection;
  seq: number;
  historyCursor: string | null;
  hasMoreHistoryFromMeta: boolean;
  pagedHistoryPrefix: NormalizedThreadHistoryPage | null;
  readonly commandOutputs: Map<string, string>;
  readonly hydratedTurnItemIds: Set<string>;
  readonly resolvedRequestIds: Set<string>;
}

interface HydratedHostPendingThreadRequests {
  readonly requestId: string;
  readonly approvals: readonly PendingApproval[];
  readonly userInputs: readonly PendingUserInput[];
  readonly secrets: readonly PendingSecret[];
}

function normalizeScopeOrigin(apiUrl: string): string {
  try {
    return new URL(apiUrl).origin;
  } catch {
    return apiUrl;
  }
}

function canonicalizeDeviceTurnStartPayload(
  threadId: string,
  text: string,
  runtimeMode?: RuntimeMode,
  attachments?: readonly string[],
): string {
  return JSON.stringify({
    thread_id: threadId,
    text,
    ...(runtimeMode ? { runtime_mode: runtimeMode } : {}),
    ...(attachments ? { attachments } : {}),
  });
}

function extractCreatedThreadIdFromAck(ack: Readonly<Record<string, unknown>>): string | null {
  const candidates: unknown[] = [
    ack.target_thread_id,
    ack.thread_id,
    ack.threadId,
    (ack.engine as Record<string, unknown> | undefined)?.threadId,
    (ack.engine as Record<string, unknown> | undefined)?.thread_id,
    ((ack.engine as Record<string, unknown> | undefined)?.thread as Record<string, unknown> | undefined)?.id,
  ];
  for (const candidate of candidates) {
    if (typeof candidate === "string" && candidate.trim().length > 0) {
      return candidate.trim();
    }
  }
  return null;
}

export class HostDeviceShellStore {
  private readonly prepareProvider: HostDeviceShellStoreOptions["prepareProvider"];
  private readonly pinned: PinnedAccountContext;
  private readonly expectedWorkspaceId: string | null | undefined;
  private readonly controlKeyStore: ControlKeyStore;
  private readonly scope: ControlKeyScope;
  private readonly injectedSigner: OwnerCommandAuthorizer | null | undefined;
  private readonly cryptoProvider: SessionCryptoProvider;
  private readonly pqProvider: PqCryptoProvider;
  private readonly requireSecretReplyV2: boolean;
  private readonly commandWindowMs: number;
  private readonly nowMs: () => number;
  private readonly listeners = new Set<() => void>();

  private readonly relayClient: RelaySessionClient;
  private readonly viewerId: string;
  private seatBindings: readonly AgentThreadBindingDescriptor[];
  private shellSnapshot: OrchestrationV2ShellSnapshot | null = null;
  private readonly threadCache = new Map<string, CachedThreadEntry>();
  private readonly hydratedPendingByThread = new Map<string, HydratedHostPendingThreadRequests>();
  private readonly pendingHydrationInFlight = new Map<string, string>();
  private readonly resolvedHostRequestIds = new Set<string>();
  private projectionRevisionCounter = 0;
  private readonly threadProjectionRevision = new Map<string, number>();
  private globalPromptResolutionRevision = 0;
  private selectionGeneration = 0;
  private subscribedThreadId: string | null = null;
  private pendingHelloId: string | null = null;
  private liveHelloAcked = false;
  private drainingPromise: Promise<number> | null = null;
  private state: HostDeviceShellStoreState;
  private disposed = false;

  constructor(options: HostDeviceShellStoreOptions) {
    this.prepareProvider = options.prepareProvider;
    this.pinned = options.pinned;
    this.expectedWorkspaceId =
      options.expectedWorkspaceId !== undefined
        ? options.expectedWorkspaceId
        : options.pinned.workspaceId !== null
          ? options.pinned.workspaceId
          : undefined;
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
    this.viewerId = this.cryptoProvider.randomUuid();
    this.seatBindings = Object.freeze([...(options.seatBindings ?? [])]);

    this.state = Object.freeze({
      device: Object.freeze({ ...options.device }),
      mode: "connecting",
      connected: false,
      hostOnline: false,
      lastSeenAt: options.device.lastSeenAt ?? null,
      clockSkewMs: 0,
      shellSequence: 0,
      shellSnapshot: null,
      projects: Object.freeze([]),
      threads: Object.freeze([]),
      schedules: Object.freeze([]),
      schedulesTimeZone: null,
      schedulesLoaded: false,
      activeThreadId: options.initialThreadId ?? null,
      activeThreadSeq: 0,
      activeThreadProjection: null,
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
      connectingSinceMs: this.nowMs(),
    });

    this.relayClient = new RelaySessionClient({
      apiUrl: options.apiUrl,
      anonKey: options.anonKey,
      relayUrl: options.relayUrl,
      target: { lane: "owner", deviceId: options.device.deviceId },
      localBrokerTarget: {
        deviceId: options.device.deviceId,
        deviceGeneration: options.device.deviceGeneration,
        bindingId: "-",
        bindingEpoch: 0,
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
      sendHelloOnConnect: options.sendHelloOnConnect ?? true,
      getHelloSinceSeq: () => this.shellSnapshot?.snapshotSequence ?? 0,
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
      onOrchestrationShellFrame: (frame) => {
        this.applyOrchestrationV2ShellFrame(frame);
      },
      onOrchestrationThreadFrame: (frame) => {
        this.applyOrchestrationV2ThreadFrame(frame);
      },
      onOrchestrationCommandOutput: (frame) => {
        this.applyOrchestrationV2CommandOutput(frame);
      },
      onOrchestrationSchedulesFrame: (frame) => {
        this.applyOrchestrationV2SchedulesFrame(frame);
      },
      onPendingRequestResolved: (resolved) => {
        this.applyPendingRequestResolved(resolved);
      },
      onDeliveryError: (deliveryErr) => {
        this.markHostOffline(deliveryErr.error);
      },
      onFenced: (detail) => {
        this.pendingHelloId = null;
        this.liveHelloAcked = false;
        this.subscribedThreadId = null;
        this.updateState({
          connected: false,
          hostOnline: false,
          mode: "connecting",
          lastError: { code: "fenced", message: detail.reason || "Device session fenced." },
        });
      },
      onProtocolDiagnostic: options.onProtocolDiagnostic,
      onError: (err) => {
        this.updateState({
          lastError: { code: err.code, message: err.message },
        });
      },
    });
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  getSnapshot = (): HostDeviceShellStoreState => {
    return this.state;
  };

  getRelayClient(): RelaySessionClient {
    return this.relayClient;
  }

  /** Monotonic counter incremented on every explicit `selectThread` call and on disposal. */
  getSelectionGeneration(): number {
    return this.selectionGeneration;
  }

  getPendingHelloId(): string | null {
    return this.pendingHelloId;
  }

  private emit(): void {
    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // Isolate subscriber exceptions from store state transitions.
      }
    }
  }

  private updateState(patch: Partial<HostDeviceShellStoreState>): void {
    const next = { ...this.state, ...patch };
    const connectingSinceMs =
      next.mode !== "connecting"
        ? null
        : this.state.mode === "connecting" && this.state.connectingSinceMs != null
          ? this.state.connectingSinceMs
          : this.nowMs();
    this.state = Object.freeze({ ...next, connectingSinceMs });
    this.emit();
  }

  private assertPinnedCurrent(): void {
    if (this.disposed) {
      throw new SessionClientError("stale_context", "HostDeviceShellStore has been disposed.");
    }
    if (!this.pinned.isCurrent(this.expectedWorkspaceId)) {
      this.dispose();
      throw new SessionClientError("stale_context", "PinnedAccountContext is no longer current.");
    }
  }

  /**
   * Project the currently active host thread as an `AgentThreadStoreState` view so shared
   * Web, Desktop, and Mobile thread UIs render bound inbox threads and sibling/worktree host
   * threads with identical fidelity.
   *
   * When `expectedThreadId` is supplied and differs from `this.state.activeThreadId` (for
   * example during a thread launch or switch with a delayed subscription ack), returns a
   * transitioning `mode: "connecting"` view with empty items and prompt queues so callers
   * never render one thread's content while actions target another thread.
   */
  toAgentThreadStateView(
    bindingFallback: AgentThreadBindingDescriptor | null = null,
    expectedThreadId?: string | null,
  ): AgentThreadStoreState {
    const activeThreadId = this.state.activeThreadId;
    if (expectedThreadId !== undefined && expectedThreadId !== null && activeThreadId !== expectedThreadId) {
      const matchedExpectedBinding =
        this.seatBindings.find(
          (b) => (b.inboxThreadId ?? b.engineThreadId ?? null) === expectedThreadId,
        ) ?? bindingFallback;
      const shellSummary = this.state.threads.find((t) => t.threadId === expectedThreadId) ?? null;
      return Object.freeze({
        mode: "connecting",
        fallbackReason: null,
        binding: matchedExpectedBinding,
        device: this.state.device,
        connected: this.state.connected,
        hostOnline: false,
        lastSeenAt: this.state.lastSeenAt,
        clockSkewMs: this.state.clockSkewMs,
        engineSeq: 0,
        activeRunId: null,
        runState: this.state.hostOnline ? "ready" : "offline",
        modelSelection: shellSummary?.modelSelection ?? null,
        items: Object.freeze([]),
        toolActivities: Object.freeze([]),
        diffHunks: Object.freeze([]),
        pendingApprovals: Object.freeze([]),
        pendingUserInputs: Object.freeze([]),
        pendingSecrets: Object.freeze([]),
        queuedTurns: Object.freeze([]),
        offlineQueue: Object.freeze(
          this.state.offlineQueue.filter((q) => q.threadId === expectedThreadId),
        ),
        subagents: Object.freeze([]),
        linkedPrs: Object.freeze([]),
        hasMoreOnHost: false,
        lastError: this.state.lastError,
        activeThreadId: expectedThreadId,
        nativeProjection: null,
      });
    }
    const matchedBinding =
      (activeThreadId
        ? this.seatBindings.find(
            (b) => (b.inboxThreadId ?? b.engineThreadId ?? null) === activeThreadId,
          )
        : null) ?? bindingFallback;
    return Object.freeze({
      mode: this.state.mode,
      fallbackReason: null,
      binding: matchedBinding,
      device: this.state.device,
      connected: this.state.connected,
      hostOnline: this.state.hostOnline,
      lastSeenAt: this.state.lastSeenAt,
      clockSkewMs: this.state.clockSkewMs,
      engineSeq: this.state.activeThreadSeq,
      activeRunId: this.state.activeRunId,
      runState: this.state.runState,
      modelSelection: this.state.modelSelection,
      items: this.state.items,
      toolActivities: this.state.toolActivities,
      diffHunks: this.state.diffHunks,
      pendingApprovals: this.state.pendingApprovals,
      pendingUserInputs: this.state.pendingUserInputs,
      pendingSecrets: this.state.pendingSecrets,
      queuedTurns: this.state.queuedTurns,
      offlineQueue: this.state.offlineQueue.filter((q) => q.threadId === activeThreadId),
      subagents: this.state.subagents,
      linkedPrs: this.state.linkedPrs,
      hasMoreOnHost: this.state.hasMoreOnHost,
      // A connection fault comes first. Otherwise a failed run shows the engine's own reason.
      lastError:
        this.state.lastError ??
        (this.state.runState === "error"
          ? hostThreadRunError(this.state.threads.find((t) => t.threadId === activeThreadId))
          : null),
      activeThreadId,
      nativeProjection: this.state.activeThreadProjection,
    });
  }

  updateSeatBindings(bindings: readonly AgentThreadBindingDescriptor[]): void {
    if (this.disposed) return;
    this.seatBindings = Object.freeze([...bindings]);
    if (this.shellSnapshot) {
      const { projects, threads } = deriveHostProjectsAndThreads(this.shellSnapshot, this.seatBindings);
      this.updateState({ projects, threads });
    }
  }

  updateDevice(nextDevice: HostDeviceDescriptor): void {
    if (this.disposed) return;
    if (nextDevice.deviceId.toLowerCase() !== this.state.device.deviceId.toLowerCase()) return;
    this.updateState({ device: Object.freeze({ ...nextDevice }) });
  }

  disconnect(reason = "idle_disconnect"): void {
    if (this.disposed) return;
    this.pendingHelloId = null;
    this.liveHelloAcked = false;
    this.subscribedThreadId = null;
    this.globalPromptResolutionRevision += 1;
    this.relayClient.disconnect(reason);
    this.updateState({
      connected: false,
      hostOnline: false,
      mode: this.state.offlineQueue.length > 0 ? "offline_bound" : "connecting",
      runState: "offline",
    });
  }

  async connect(): Promise<HostDeviceShellStoreState> {
    this.assertPinnedCurrent();
    this.updateState({ mode: "connecting", lastError: null });
    try {
      await this.relayClient.connect();
      return this.state;
    } catch (err) {
      if (err instanceof SessionClientError) {
        if (err.code === "stale_context" || err.code === "disposed") {
          throw err;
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

  private handleRelayStateChange(
    nextState: ReturnType<RelaySessionClient["getState"]>,
    detail?: { readonly code?: string; readonly closeCode?: number; readonly reason?: string },
  ): void {
    if (this.disposed) return;
    if (nextState === "connected") {
      const ticket = this.relayClient.getActiveTicket();
      const updatedDevice =
        ticket && ticket.lane === "owner" && ticket.device_id.toLowerCase() === this.state.device.deviceId.toLowerCase()
          ? Object.freeze({
              ...this.state.device,
              deviceGeneration: ticket.device_generation,
              controlKeyEpoch: ticket.control_key_epoch,
            })
          : this.state.device;
      this.pendingHelloId = null;
      this.liveHelloAcked = false;
      this.subscribedThreadId = null;
      this.globalPromptResolutionRevision += 1;
      this.updateState({
        device: updatedDevice,
        connected: true,
        hostOnline: false,
        mode: this.state.offlineQueue.length > 0 ? "offline_bound" : "connecting",
        lastError: null,
      });
      return;
    }
    if (nextState === "reconnecting" || nextState === "closed") {
      this.pendingHelloId = null;
      this.liveHelloAcked = false;
      this.subscribedThreadId = null;
      this.globalPromptResolutionRevision += 1;
      this.updateState({
        connected: false,
        hostOnline: false,
        mode: "offline_bound",
        runState: "offline",
        ...(detail?.code && detail.code !== "transport_closed"
          ? { lastError: { code: detail.code, message: detail.reason || detail.code } }
          : {}),
      });
    }
  }

  private handleHelloAck(payload: Readonly<Record<string, unknown>>, meta: HelloAckMetadata): void {
    if (this.disposed) return;
    if (meta.bindingId !== "-" || meta.bindingEpoch !== 0) return;
    if (meta.deviceId.toLowerCase() !== this.state.device.deviceId.toLowerCase()) return;
    const ackHelloId =
      meta.helloId ??
      (typeof payload.hello_id === "string" && payload.hello_id.length > 0
        ? payload.hello_id
        : typeof payload.request_id === "string" && payload.request_id.length > 0
          ? payload.request_id
          : undefined);
    if (!this.pendingHelloId || !ackHelloId || ackHelloId !== this.pendingHelloId) {
      return;
    }
    this.pendingHelloId = null;
    this.liveHelloAcked = true;
    const now = this.nowMs();
    const brokerTimeMs =
      typeof payload.broker_time_ms === "number" && Number.isFinite(payload.broker_time_ms)
        ? payload.broker_time_ms
        : undefined;
    const clockSkewMs = brokerTimeMs !== undefined ? brokerTimeMs - now : this.state.clockSkewMs;
    this.updateState({
      connected: true,
      hostOnline: true,
      mode: "live_owner",
      clockSkewMs,
      lastSeenAt: new Date(now).toISOString(),
      lastError: null,
    });
    if (this.state.activeThreadId) {
      void this.ensureActiveThreadSubscribed(this.state.activeThreadId);
    }
    if (this.state.offlineQueue.length > 0) {
      void this.drainOfflineQueue();
    }
  }

  markHostOffline(reason = "host_offline"): void {
    if (this.disposed) return;
    this.pendingHelloId = null;
    this.liveHelloAcked = false;
    this.subscribedThreadId = null;
    this.updateState({
      hostOnline: false,
      mode: "offline_bound",
      runState: "offline",
      lastError: { code: reason, message: "Enrolled host is currently offline." },
    });
  }

  /* ---------------- Native Shell & Thread Stream Reducers ---------------- */

  applyOrchestrationV2SchedulesFrame(frame: OrchestrationV2SchedulesWireFrame): void {
    if (!isOrchestrationV2SchedulesFrame(frame)) return;
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return;
    const normalized = normalizeHostSchedulesSnapshot(frame.snapshot);
    this.updateState({
      schedules: normalized.tasks,
      schedulesTimeZone: normalized.timeZone,
      schedulesLoaded: true,
    });
  }

  applyOrchestrationV2ShellFrame(frame: OrchestrationV2ShellWireFrame): void {
    if (!isOrchestrationV2ShellFrame(frame)) return;
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return;

    const item = frame.item;
    let nextSnapshot: OrchestrationV2ShellSnapshot | null = this.shellSnapshot;

    if (item.kind === "snapshot") {
      const rawSnap =
        item.snapshot && typeof item.snapshot === "object" && !Array.isArray(item.snapshot)
          ? (item.snapshot as Record<string, unknown>)
          : item;
      const incoming = normalizeNativeShellSnapshot(rawSnap);
      if (this.shellSnapshot && incoming.snapshotSequence < this.shellSnapshot.snapshotSequence) {
        return;
      }
      const mergedProjects = mergeShellSnapshotProjects(this.shellSnapshot, incoming);
      nextSnapshot = reuseUnchangedThreadShells(this.shellSnapshot, mergedProjects);
    } else if (
      this.shellSnapshot &&
      (item.kind === "project.updated" ||
        item.kind === "project.removed" ||
        item.kind === "thread.updated" ||
        item.kind === "thread.removed") &&
      typeof item.sequence === "number"
    ) {
      nextSnapshot = applyShellStreamEvents(this.shellSnapshot, [
        item as unknown as Parameters<typeof applyShellStreamEvents>[1][number],
      ]);
    } else {
      return;
    }

    if (!nextSnapshot) return;
    this.shellSnapshot = nextSnapshot;
    const { projects, threads } = deriveHostProjectsAndThreads(nextSnapshot, this.seatBindings);

    const canMarkLiveOnline =
      this.liveHelloAcked || (this.pendingHelloId === null && this.relayClient.getState() === "idle");

    this.updateState({
      shellSequence: nextSnapshot.snapshotSequence,
      shellSnapshot: nextSnapshot,
      projects,
      threads,
      ...(canMarkLiveOnline
        ? {
            mode: "live_owner",
            connected: true,
            hostOnline: true,
            lastSeenAt: new Date(this.nowMs()).toISOString(),
            lastError: null,
          }
        : {}),
    });
    this.syncHostPendingRequestHydration(threads);
  }

  private resolveBindingForHostThread(thread: HostThreadSummary | null): AgentThreadBindingDescriptor | null {
    if (!thread) return null;
    if (thread.boundBindingId) {
      const exact = this.seatBindings.find(
        (b) => b.bindingId.toLowerCase() === thread.boundBindingId!.toLowerCase() && !b.revokedAt,
      );
      if (exact) return exact;
    }
    if (thread.projectId) {
      const byProject = this.seatBindings.find(
        (b) => b.engineProjectId === thread.projectId && !b.revokedAt,
      );
      if (byProject) return byProject;
    }
    return null;
  }

  private syncHostPendingRequestHydration(threads: readonly HostThreadSummary[]): void {
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return;
    const activePendingByThread = new Map<string, string>();
    for (const thread of threads) {
      const reqId = thread.pendingRuntimeRequest?.id ?? null;
      if (reqId && !this.resolvedHostRequestIds.has(reqId)) {
        activePendingByThread.set(thread.threadId, reqId);
      }
    }

    let pruned = false;
    for (const [tid, cached] of [...this.hydratedPendingByThread.entries()]) {
      const expectedReqId = activePendingByThread.get(tid);
      if (!expectedReqId || expectedReqId !== cached.requestId || this.resolvedHostRequestIds.has(cached.requestId)) {
        this.hydratedPendingByThread.delete(tid);
        pruned = true;
      }
    }
    if (pruned) {
      this.emit();
    }

    if (!this.state.connected || !this.state.hostOnline || this.relayClient.getState() !== "connected") {
      return;
    }

    for (const [tid, reqId] of activePendingByThread.entries()) {
      if (tid === this.state.activeThreadId) continue;
      if (this.hydratedPendingByThread.get(tid)?.requestId === reqId) continue;
      if (this.pendingHydrationInFlight.get(tid) === reqId) continue;
      void this.hydrateUnopenedPendingThreadRequest(tid, reqId);
    }
  }

  private async hydrateUnopenedPendingThreadRequest(threadId: string, requestId: string): Promise<void> {
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return;
    if (this.resolvedHostRequestIds.has(requestId)) return;
    this.pendingHydrationInFlight.set(threadId, requestId);
    try {
      const res = await this.readOrchestration("orchestration.getThreadProjection", { threadId });
      if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return;
      if (this.resolvedHostRequestIds.has(requestId)) return;
      if (this.state.activeThreadId === threadId) return;
      const currentThread = this.state.threads.find((t) => t.threadId === threadId);
      if (!currentThread || currentThread.pendingRuntimeRequest?.id !== requestId) {
        return;
      }
      const rawResult =
        res.ack.result && typeof res.ack.result === "object" && !Array.isArray(res.ack.result)
          ? (res.ack.result as Record<string, unknown>)
          : null;
      if (!rawResult) return;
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
      // Fail closed if the returned projection does not explicitly identify the requested thread.
      if (responseThreadId !== threadId) {
        return;
      }
      const normalized = normalizeNativeProjection(rawProjection, threadId);
      const derived = deriveStatePatchFromNativeProjection(normalized, this.state.device.ownerUserId);
      // Hydrate ONLY the exact requestId currently advertised by the shell snapshot so unrelated
      // or stale prompts from the fetched projection can never be published or outlive invalidation.
      const matchesAdvertised = (reqId: string): boolean =>
        reqId === requestId && !this.resolvedHostRequestIds.has(reqId);
      const approvals = Object.freeze(
        derived.pendingApprovals.filter((p) => matchesAdvertised(p.requestId)),
      );
      const userInputs = Object.freeze(
        derived.pendingUserInputs.filter((p) => matchesAdvertised(p.requestId)),
      );
      const secrets = Object.freeze(
        derived.pendingSecrets.filter((p) => matchesAdvertised(p.requestId)),
      );
      if (approvals.length === 0 && userInputs.length === 0 && secrets.length === 0) {
        return;
      }
      this.hydratedPendingByThread.set(threadId, {
        requestId,
        approvals,
        userInputs,
        secrets,
      });
      this.emit();
    } catch {
      // Background host-wide request discovery is best-effort; never disrupt active thread state.
    } finally {
      if (this.pendingHydrationInFlight.get(threadId) === requestId) {
        this.pendingHydrationInFlight.delete(threadId);
      }
    }
  }

  /**
   * Expose all open owner prompts across this host device — covering BOTH the actively
   * inspected thread AND unopened sibling/fork/subagent/scheduled threads discovered via
   * `orchestration.subscribeShell` — preserving one authoritative Engine `requestId` per prompt.
   */
  getPendingWaitingItems(): readonly OwnerWaitingMirrorItem[] {
    if (this.disposed) return Object.freeze([]);
    const deviceId = this.state.device.deviceId;
    const workspaceId = this.expectedWorkspaceId ?? null;
    const byReqId = new Map<string, OwnerWaitingMirrorItem>();

    const appendThreadItems = (
      threadId: string,
      approvals: readonly PendingApproval[],
      userInputs: readonly PendingUserInput[],
      secrets: readonly PendingSecret[],
    ) => {
      const thread = this.state.threads.find((t) => t.threadId === threadId) ?? null;
      const binding = this.resolveBindingForHostThread(thread);
      const syntheticBindingId = `host:${deviceId.toLowerCase()}:${threadId}`;
      const principalId = thread?.boundPrincipalId ?? binding?.principalId ?? null;
      const threadTitle = thread?.title ?? null;
      const projectId = thread?.projectId ?? null;

      for (const approval of approvals) {
        if (this.resolvedHostRequestIds.has(approval.requestId)) continue;
        byReqId.set(approval.requestId, {
          key: `${syntheticBindingId}:${approval.requestId}`,
          bindingId: syntheticBindingId,
          bindingEpoch: 0,
          deviceId,
          principalId,
          workspaceId,
          threadId,
          threadTitle,
          projectId,
          requestId: approval.requestId,
          kind: "approval",
          createdAt: approval.createdAt,
          recipientUserId: approval.recipientUserId,
          approval,
        });
      }
      for (const userInput of userInputs) {
        if (this.resolvedHostRequestIds.has(userInput.requestId)) continue;
        byReqId.set(userInput.requestId, {
          key: `${syntheticBindingId}:${userInput.requestId}`,
          bindingId: syntheticBindingId,
          bindingEpoch: 0,
          deviceId,
          principalId,
          workspaceId,
          threadId,
          threadTitle,
          projectId,
          requestId: userInput.requestId,
          kind: "user_input",
          createdAt: userInput.createdAt,
          recipientUserId: userInput.recipientUserId,
          userInput,
        });
      }
      for (const secret of secrets) {
        if (this.resolvedHostRequestIds.has(secret.requestId)) continue;
        byReqId.set(secret.requestId, {
          key: `${syntheticBindingId}:${secret.requestId}`,
          bindingId: syntheticBindingId,
          bindingEpoch: 0,
          deviceId,
          principalId,
          workspaceId,
          threadId,
          threadTitle,
          projectId,
          requestId: secret.requestId,
          kind: "secret",
          createdAt: secret.createdAt,
          recipientUserId: secret.recipientUserId,
          secret,
        });
      }
    };

    if (this.state.activeThreadId) {
      appendThreadItems(
        this.state.activeThreadId,
        this.state.pendingApprovals,
        this.state.pendingUserInputs,
        this.state.pendingSecrets,
      );
    }
    for (const [tid, hydrated] of this.hydratedPendingByThread.entries()) {
      if (tid === this.state.activeThreadId) continue;
      appendThreadItems(tid, hydrated.approvals, hydrated.userInputs, hydrated.secrets);
    }
    return Object.freeze(
      [...byReqId.values()].sort((a, b) => a.createdAt.localeCompare(b.createdAt) || a.key.localeCompare(b.key)),
    );
  }

  /**
   * Immediately clear a request known to have been resolved via a sibling store (e.g. an
   * `AgentThreadStore` on the same device) so `Waiting on you` never flickers stale prompts.
   */
  notifyRequestResolved(requestId: string, threadId?: string): void {
    if (this.disposed || !requestId) return;
    this.markHostRequestResolved(requestId, threadId);
    if (threadId) {
      this.pruneActiveThreadPendingRequest(requestId, threadId);
    } else if (this.state.activeThreadId) {
      this.pruneActiveThreadPendingRequest(requestId, this.state.activeThreadId);
    }
  }

  private markHostRequestResolved(requestId: string, threadId?: string): void {
    if (!requestId) return;
    if (this.resolvedHostRequestIds.size >= 500) {
      const oldest = this.resolvedHostRequestIds.values().next().value;
      if (oldest !== undefined) {
        this.resolvedHostRequestIds.delete(oldest);
      }
    }
    this.resolvedHostRequestIds.add(requestId);
    if (threadId) {
      this.threadCache.get(threadId)?.resolvedRequestIds.add(requestId);
    }
    let hydratedChanged = false;
    for (const [tid, entry] of [...this.hydratedPendingByThread.entries()]) {
      if (threadId && tid !== threadId) continue;
      const approvals = entry.approvals.filter((p) => p.requestId !== requestId);
      const userInputs = entry.userInputs.filter((p) => p.requestId !== requestId);
      const secrets = entry.secrets.filter((p) => p.requestId !== requestId);
      if (
        approvals.length !== entry.approvals.length ||
        userInputs.length !== entry.userInputs.length ||
        secrets.length !== entry.secrets.length ||
        entry.requestId === requestId
      ) {
        hydratedChanged = true;
        if (approvals.length === 0 && userInputs.length === 0 && secrets.length === 0) {
          this.hydratedPendingByThread.delete(tid);
        } else {
          this.hydratedPendingByThread.set(tid, {
            requestId: entry.requestId,
            approvals: Object.freeze(approvals),
            userInputs: Object.freeze(userInputs),
            secrets: Object.freeze(secrets),
          });
        }
      }
    }
    if (hydratedChanged) {
      this.emit();
    }
  }

  private pruneActiveThreadPendingRequest(requestId: string, targetThreadId: string): void {
    if (targetThreadId !== this.state.activeThreadId) return;
    const nextApprovals = this.state.pendingApprovals.filter((p) => p.requestId !== requestId);
    const nextInputs = this.state.pendingUserInputs.filter((p) => p.requestId !== requestId);
    const nextSecrets = this.state.pendingSecrets.filter((p) => p.requestId !== requestId);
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

  applyOrchestrationV2ThreadFrame(frame: OrchestrationV2ThreadWireFrame): void {
    if (!isOrchestrationV2ThreadFrame(frame)) return;
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return;
    if (frame.binding_id !== "-" || frame.binding_epoch !== 0) return;

    const threadId = frame.thread_id;
    const item = frame.item;
    let entry = this.threadCache.get(threadId);

    if (item.kind === "snapshot") {
      const seq =
        typeof item.snapshotSequence === "number" && Number.isSafeInteger(item.snapshotSequence)
          ? item.snapshotSequence
          : 0;
      if (entry && (seq < entry.seq || (seq > 0 && seq === entry.seq))) {
        return;
      }
      const rawProj =
        item.projection && typeof item.projection === "object" && !Array.isArray(item.projection)
          ? (item.projection as Record<string, unknown>)
          : {};
      const normalized = normalizeNativeProjection(rawProj, threadId);
      const historyMeta = extractThreadSnapshotHistoryMeta(item as Record<string, unknown>);
      entry = {
        projection: normalized,
        seq,
        historyCursor: historyMeta.historyCursor,
        hasMoreHistoryFromMeta: historyMeta.hasMoreHistory,
        pagedHistoryPrefix: null,
        commandOutputs: new Map<string, string>(),
        hydratedTurnItemIds: new Set<string>(),
        resolvedRequestIds: new Set<string>(),
      };
      this.setCachedThreadEntry(threadId, entry);
      this.bumpThreadRevision(threadId);
    } else if (item.kind === "event") {
      if (!entry) {
        if (threadId === this.state.activeThreadId) {
          void this.ensureActiveThreadSubscribed(threadId, 0);
        }
        return;
      }
      const seq = typeof item.sequence === "number" && Number.isSafeInteger(item.sequence) ? item.sequence : 0;
      if (seq <= entry.seq) {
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
          : ({ ...rawEvent, threadId } as unknown as OrchestrationV2DomainEvent);
      const nextProjection = applyOrchestrationV2ProjectionEvent(entry.projection, eventWithThreadId);
      if (!nextProjection) return;
      entry.projection = nextProjection;
      entry.seq = seq;
      this.bumpThreadRevision(threadId);
    } else {
      return;
    }

    if (threadId === this.state.activeThreadId) {
      const derived = deriveStatePatchFromNativeProjection(
        entry.projection,
        this.state.device.ownerUserId,
        entry.commandOutputs,
        entry.hydratedTurnItemIds,
      );
      const mergedLists = entry.pagedHistoryPrefix
        ? prependHistoryPageToLists(derived, entry.pagedHistoryPrefix)
        : derived;
      const isResolved = (reqId: string): boolean =>
        entry.resolvedRequestIds.has(reqId) || this.resolvedHostRequestIds.has(reqId);
      const pendingApprovals =
        entry.resolvedRequestIds.size > 0 || this.resolvedHostRequestIds.size > 0
          ? Object.freeze(derived.pendingApprovals.filter((p) => !isResolved(p.requestId)))
          : derived.pendingApprovals;
      const pendingUserInputs =
        entry.resolvedRequestIds.size > 0 || this.resolvedHostRequestIds.size > 0
          ? Object.freeze(derived.pendingUserInputs.filter((p) => !isResolved(p.requestId)))
          : derived.pendingUserInputs;
      const pendingSecrets =
        entry.resolvedRequestIds.size > 0 || this.resolvedHostRequestIds.size > 0
          ? Object.freeze(derived.pendingSecrets.filter((p) => !isResolved(p.requestId)))
          : derived.pendingSecrets;
      const canMarkLiveOnline =
        this.liveHelloAcked || (this.pendingHelloId === null && this.relayClient.getState() === "idle");
      this.updateState({
        activeThreadSeq: entry.seq,
        activeThreadProjection: entry.projection,
        ...derived,
        ...mergedLists,
        pendingApprovals,
        pendingUserInputs,
        pendingSecrets,
        hasMoreOnHost: entry.pagedHistoryPrefix
          ? entry.hasMoreHistoryFromMeta
          : entry.hasMoreHistoryFromMeta || derived.hasMoreOnHost,
        ...(canMarkLiveOnline
          ? {
              mode: "live_owner",
              hostOnline: true,
              lastSeenAt: new Date(this.nowMs()).toISOString(),
            }
          : {}),
      });
    }
  }

  applyOrchestrationV2CommandOutput(frame: OrchestrationV2CommandOutputWireFrame): void {
    if (!isOrchestrationV2CommandOutputFrame(frame)) return;
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return;
    if (frame.binding_id !== "-" || frame.binding_epoch !== 0) return;
    const entry = this.threadCache.get(frame.thread_id);
    if (!entry) return;
    if (!appendCommandOutputChunk(entry.commandOutputs, frame.item_id, frame.frame)) {
      return;
    }
    if (frame.thread_id === this.state.activeThreadId) {
      const derived = deriveStatePatchFromNativeProjection(
        entry.projection,
        this.state.device.ownerUserId,
        entry.commandOutputs,
        entry.hydratedTurnItemIds,
      );
      this.updateState({
        toolActivities: derived.toolActivities,
      });
    }
  }

  private bumpThreadRevision(threadId: string): number {
    this.projectionRevisionCounter += 1;
    this.threadProjectionRevision.set(threadId, this.projectionRevisionCounter);
    return this.projectionRevisionCounter;
  }

  applyPendingRequestResolved(event: PendingRequestResolved): void {
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return;
    if (event.binding_id !== "-" || event.binding_epoch !== 0) return;

    const reqId = event.request_id;
    if (reqId) {
      this.markHostRequestResolved(reqId, event.thread_id);
    }
    if (event.thread_id) {
      this.bumpThreadRevision(event.thread_id);
      if (reqId) {
        this.threadCache.get(event.thread_id)?.resolvedRequestIds.add(reqId);
      }
    } else {
      this.globalPromptResolutionRevision += 1;
      if (this.state.activeThreadId) {
        this.bumpThreadRevision(this.state.activeThreadId);
        if (reqId) {
          this.threadCache.get(this.state.activeThreadId)?.resolvedRequestIds.add(reqId);
        }
      }
    }

    if (event.thread_id && this.state.activeThreadId && event.thread_id !== this.state.activeThreadId) {
      return;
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

  private setCachedThreadEntry(threadId: string, entry: CachedThreadEntry): void {
    if (this.threadCache.has(threadId)) {
      this.threadCache.delete(threadId);
    } else if (this.threadCache.size >= MAX_CACHED_THREAD_PROJECTIONS) {
      const oldest = this.threadCache.keys().next().value;
      if (oldest !== undefined && oldest !== this.state.activeThreadId) {
        this.threadCache.delete(oldest);
      }
    }
    this.threadCache.set(threadId, entry);
  }

  /* ---------------- 1:Many Thread Switching ---------------- */

  /**
   * Select a thread on this enrolled host (`null` deselects). Hydrates immediately from
   * cache when available and switches the Broker's live `orchestration.subscribeThread`
   * stream cleanly over the device-scoped Owner lane.
   */
  async selectThread(threadId: string | null): Promise<void> {
    this.assertPinnedCurrent();
    const prevThreadId = this.state.activeThreadId;
    if (prevThreadId === threadId) {
      if (threadId && this.subscribedThreadId !== threadId && this.isLiveConnected()) {
        await this.ensureActiveThreadSubscribed(threadId);
      }
      return;
    }

    const mySelectionGen = ++this.selectionGeneration;

    if (threadId === null) {
      this.updateState({
        activeThreadId: null,
        activeThreadSeq: 0,
        activeThreadProjection: null,
        activeRunId: null,
        runState: this.state.hostOnline ? "ready" : "offline",
        modelSelection: null,
        items: Object.freeze([]),
        toolActivities: Object.freeze([]),
        diffHunks: Object.freeze([]),
        pendingApprovals: Object.freeze([]),
        pendingUserInputs: Object.freeze([]),
        pendingSecrets: Object.freeze([]),
        queuedTurns: Object.freeze([]),
        subagents: Object.freeze([]),
        linkedPrs: Object.freeze([]),
        hasMoreOnHost: false,
      });
    } else {
      const cached = this.threadCache.get(threadId);
      if (cached) {
        const derived = deriveStatePatchFromNativeProjection(
          cached.projection,
          this.state.device.ownerUserId,
          cached.commandOutputs,
          cached.hydratedTurnItemIds,
        );
        const mergedLists = cached.pagedHistoryPrefix
          ? prependHistoryPageToLists(derived, cached.pagedHistoryPrefix)
          : derived;
        const isResolved = (reqId: string): boolean =>
          cached.resolvedRequestIds.has(reqId) || this.resolvedHostRequestIds.has(reqId);
        const pendingApprovals =
          cached.resolvedRequestIds.size > 0 || this.resolvedHostRequestIds.size > 0
            ? Object.freeze(derived.pendingApprovals.filter((p) => !isResolved(p.requestId)))
            : derived.pendingApprovals;
        const pendingUserInputs =
          cached.resolvedRequestIds.size > 0 || this.resolvedHostRequestIds.size > 0
            ? Object.freeze(derived.pendingUserInputs.filter((p) => !isResolved(p.requestId)))
            : derived.pendingUserInputs;
        const pendingSecrets =
          cached.resolvedRequestIds.size > 0 || this.resolvedHostRequestIds.size > 0
            ? Object.freeze(derived.pendingSecrets.filter((p) => !isResolved(p.requestId)))
            : derived.pendingSecrets;
        this.updateState({
          activeThreadId: threadId,
          activeThreadSeq: cached.seq,
          activeThreadProjection: cached.projection,
          ...derived,
          ...mergedLists,
          hasMoreOnHost: cached.pagedHistoryPrefix
            ? cached.hasMoreHistoryFromMeta
            : cached.hasMoreHistoryFromMeta || derived.hasMoreOnHost,
          pendingApprovals,
          pendingUserInputs,
          pendingSecrets,
        });
      } else {
        const shellSummary = this.state.threads.find((t) => t.threadId === threadId);
        const hydrated = this.hydratedPendingByThread.get(threadId);
        this.updateState({
          activeThreadId: threadId,
          activeThreadSeq: 0,
          activeThreadProjection: null,
          activeRunId: shellSummary?.activeRunId ?? null,
          runState: shellSummary?.runState ?? (this.state.hostOnline ? "ready" : "offline"),
          modelSelection: shellSummary?.modelSelection ?? null,
          items: Object.freeze([]),
          toolActivities: Object.freeze([]),
          diffHunks: Object.freeze([]),
          pendingApprovals: hydrated ? hydrated.approvals : Object.freeze([]),
          pendingUserInputs: hydrated ? hydrated.userInputs : Object.freeze([]),
          pendingSecrets: hydrated ? hydrated.secrets : Object.freeze([]),
          queuedTurns: Object.freeze([]),
          subagents: Object.freeze([]),
          linkedPrs: Object.freeze([]),
          hasMoreOnHost: false,
        });
      }
    }

    if (!this.isLiveConnected()) {
      return;
    }

    if (prevThreadId && this.subscribedThreadId === prevThreadId) {
      this.subscribedThreadId = null;
      await this.sendSignedDeviceCommand("orchestration.unsubscribeThread", {
        thread_id: prevThreadId,
        viewer_id: this.viewerId,
      }).catch(() => undefined);
    }

    if (
      this.disposed ||
      !this.pinned.isCurrent(this.expectedWorkspaceId) ||
      this.selectionGeneration !== mySelectionGen
    ) {
      return;
    }

    if (threadId) {
      await this.ensureActiveThreadSubscribed(threadId);
    }
  }

  private isLiveConnected(): boolean {
    return (
      !this.disposed &&
      this.state.connected &&
      this.state.hostOnline &&
      this.relayClient.getState() === "connected"
    );
  }

  private async ensureActiveThreadSubscribed(
    threadId: string,
    explicitAfterSeq?: number,
  ): Promise<void> {
    if (!this.isLiveConnected()) return;
    if (this.state.activeThreadId !== threadId) return;
    const cached = this.threadCache.get(threadId);
    const afterSeq = explicitAfterSeq !== undefined ? explicitAfterSeq : (cached?.seq ?? 0);
    this.subscribedThreadId = threadId;
    try {
      await this.sendSignedDeviceCommand("orchestration.subscribeThread", {
        thread_id: threadId,
        viewer_id: this.viewerId,
        ...(afterSeq > 0 ? { after_sequence: afterSeq } : {}),
      });
    } catch (err) {
      if (this.subscribedThreadId === threadId) {
        this.subscribedThreadId = null;
      }
      if (err instanceof SessionClientError && err.code !== "stale_context" && err.code !== "disposed") {
        this.updateState({
          lastError: { code: err.code, message: err.message },
        });
      }
    }
  }

  /* ---------------- Signed Device-Scoped Owner Commands ---------------- */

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

  private async buildAndSignDeviceCommand(
    commandKind: OwnerCommandKind,
    payloadObjOrCanonical: Record<string, unknown> | string,
    options?: {
      readonly commandId?: string;
      readonly reuseClientSeq?: number;
    },
  ): Promise<OutgoingOwnerCommand> {
    this.assertPinnedCurrent();
    const device = this.state.device;
    const signer = await this.resolveSigner();
    this.assertPinnedCurrent();
    const clientSeq =
      options?.reuseClientSeq !== undefined
        ? options.reuseClientSeq
        : await this.controlKeyStore.nextClientSeq(this.scope, device.deviceId, signer.keyId);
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
        device_id: device.deviceId.toLowerCase(),
        device_generation: device.deviceGeneration,
        binding_id: "-",
        binding_epoch: 0,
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
    if (!this.state.connected || !this.state.hostOnline || this.relayClient.getState() !== "connected") {
      throw new SessionClientError("host_offline", "Enrolled host is offline.");
    }
    return this.relayClient;
  }

  private requireTargetThreadId(explicitThreadId?: string): string {
    const resolved = explicitThreadId ?? this.state.activeThreadId;
    if (!resolved) {
      throw new SessionClientError("invalid_request", "No host thread is currently selected.", 400);
    }
    return resolved;
  }

  private async sendSignedDeviceCommand(
    commandKind: OwnerCommandKind,
    payload: Record<string, unknown>,
    options?: { readonly commandId?: string },
  ): Promise<CommandAckResult> {
    const client = this.requireLiveRelayClient();
    const signed = await this.buildAndSignDeviceCommand(commandKind, payload, options);
    return client.sendOwnerCommand(signed);
  }

  async dispatchOrchestrationCommand(
    command: Readonly<Record<string, unknown>>,
    opts?: { readonly runtimeMode?: RuntimeMode; readonly commandId?: string },
  ): Promise<CommandAckResult> {
    return this.sendSignedDeviceCommand(
      "orchestration.dispatchCommand",
      {
        command,
        ...(opts?.runtimeMode ? { runtime_mode: opts.runtimeMode } : {}),
      },
      { ...(opts?.commandId ? { commandId: opts.commandId } : {}) },
    );
  }

  async readOrchestration(
    method: string,
    params: Readonly<Record<string, unknown>> = {},
  ): Promise<CommandAckResult> {
    return this.sendSignedDeviceCommand("orchestration.read", {
      method,
      params,
    });
  }

  /**
   * List local and remote Git refs for a workspace directory via device-scoped `vcs.listRefs`.
   * Broker validates `cwd` against `allowed_workspace_roots`.
   */
  async listVcsRefs(cwd: string): Promise<readonly HostVcsRef[]> {
    const cleanCwd = cwd.trim();
    if (!cleanCwd) {
      throw new SessionClientError("invalid_request", "Workspace path is required to list Git refs.", 400);
    }
    const refs: unknown[] = [];
    let cursor = 0;
    for (;;) {
      const res = await this.readOrchestration("vcs.listRefs", { cwd: cleanCwd, ...(cursor ? { cursor } : {}) });
      if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return Object.freeze([]);
      const page = res.ack.result as { refs?: unknown[]; nextCursor?: number } | undefined;
      if (!Array.isArray(page?.refs)) return normalizeHostVcsRefs(page);
      refs.push(...page.refs);
      const next = page.nextCursor;
      if (typeof next !== "number" || !Number.isSafeInteger(next) || next <= cursor) break;
      cursor = next;
    }
    return normalizeHostVcsRefs(refs);
  }

  /**
   * Load earlier transcript history for a host thread.
   *
   * Prefers bounded cursor-based paging (`orchestration.getThreadHistoryPage`) whenever a
   * `historyCursor` is held so large threads stay well below the 4 MiB reassembly cap and
   * never replace live state/prompts. Falls back cleanly to fenced `orchestration.getThreadProjection`
   * when no cursor is held or an older Broker does not expose `orchestration.getThreadHistoryPage`.
   */
  async loadEarlierHistory(threadId?: string): Promise<boolean> {
    return this.loadFullHistory(threadId);
  }

  async loadFullHistory(threadId?: string): Promise<boolean> {
    const targetThreadId = this.requireTargetThreadId(threadId);
    const entryBefore = this.threadCache.get(targetThreadId);
    const expectedThreadRev = this.threadProjectionRevision.get(targetThreadId) ?? 0;
    const expectedGlobalRev = this.globalPromptResolutionRevision;
    const expectedSeq = entryBefore?.seq ?? 0;

    // 1. Cursor-based bounded history page path (preserves live events & resolved prompts).
    const cursorBefore = entryBefore?.historyCursor ?? null;
    if (entryBefore && cursorBefore) {
      try {
        const pageRes = await this.readOrchestration("orchestration.getThreadHistoryPage", {
          threadId: targetThreadId,
          cursor: cursorBefore,
        });
        if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return false;
        const currentEntry = this.threadCache.get(targetThreadId);
        if (!currentEntry || currentEntry !== entryBefore || currentEntry.historyCursor !== cursorBefore) {
          return false;
        }
        const rawPage =
          pageRes.ack.result && typeof pageRes.ack.result === "object" && !Array.isArray(pageRes.ack.result)
            ? (pageRes.ack.result as Record<string, unknown>)
            : null;
        if (!rawPage) return false;
        const page = normalizeThreadHistoryPage(rawPage, this.state.device.ownerUserId);
        const combinedPrefix = currentEntry.pagedHistoryPrefix
          ? prependHistoryPageToLists(currentEntry.pagedHistoryPrefix, page)
          : {
              items: page.items,
              toolActivities: page.toolActivities,
              diffHunks: page.diffHunks,
              subagents: page.subagents,
            };
        currentEntry.pagedHistoryPrefix = {
          ...page,
          ...combinedPrefix,
        };
        currentEntry.historyCursor = page.nextCursor;
        currentEntry.hasMoreHistoryFromMeta = page.hasMoreHistory;

        if (targetThreadId === this.state.activeThreadId) {
          const derived = deriveStatePatchFromNativeProjection(
            currentEntry.projection,
            this.state.device.ownerUserId,
            currentEntry.commandOutputs,
            currentEntry.hydratedTurnItemIds,
          );
          const mergedLists = prependHistoryPageToLists(derived, currentEntry.pagedHistoryPrefix);
          this.updateState({
            ...mergedLists,
            hasMoreOnHost: page.hasMoreHistory,
          });
        }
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

    const res = await this.readOrchestration("orchestration.getThreadProjection", {
      threadId: targetThreadId,
    });
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return false;

    // Fail closed if any live snapshot, event, reconnect, or PendingRequestResolved landed in flight.
    if (
      (this.threadProjectionRevision.get(targetThreadId) ?? 0) !== expectedThreadRev ||
      this.globalPromptResolutionRevision !== expectedGlobalRev ||
      this.threadCache.get(targetThreadId) !== entryBefore ||
      (entryBefore?.seq ?? 0) !== expectedSeq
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
    if (responseThreadId && responseThreadId !== targetThreadId) {
      return false;
    }

    const normalized = normalizeNativeProjection(rawProjection, targetThreadId);
    const nextSeq = responseSeq !== null && responseSeq > expectedSeq ? responseSeq : expectedSeq;
    const entry: CachedThreadEntry = entryBefore
      ? {
          projection: normalized,
          seq: nextSeq,
          historyCursor: null,
          hasMoreHistoryFromMeta: false,
          pagedHistoryPrefix: null,
          commandOutputs: entryBefore.commandOutputs,
          hydratedTurnItemIds: entryBefore.hydratedTurnItemIds,
          resolvedRequestIds: entryBefore.resolvedRequestIds,
        }
      : {
          projection: normalized,
          seq: nextSeq,
          historyCursor: null,
          hasMoreHistoryFromMeta: false,
          pagedHistoryPrefix: null,
          commandOutputs: new Map<string, string>(),
          hydratedTurnItemIds: new Set<string>(),
          resolvedRequestIds: new Set<string>(),
        };
    this.setCachedThreadEntry(targetThreadId, entry);
    this.bumpThreadRevision(targetThreadId);

    if (targetThreadId === this.state.activeThreadId) {
      const derived = deriveStatePatchFromNativeProjection(
        entry.projection,
        this.state.device.ownerUserId,
        entry.commandOutputs,
        entry.hydratedTurnItemIds,
      );
      const isResolved = (reqId: string): boolean =>
        entry.resolvedRequestIds.has(reqId) || this.resolvedHostRequestIds.has(reqId);
      const pendingApprovals =
        entry.resolvedRequestIds.size > 0 || this.resolvedHostRequestIds.size > 0
          ? Object.freeze(derived.pendingApprovals.filter((p) => !isResolved(p.requestId)))
          : derived.pendingApprovals;
      const pendingUserInputs =
        entry.resolvedRequestIds.size > 0 || this.resolvedHostRequestIds.size > 0
          ? Object.freeze(derived.pendingUserInputs.filter((p) => !isResolved(p.requestId)))
          : derived.pendingUserInputs;
      const pendingSecrets =
        entry.resolvedRequestIds.size > 0 || this.resolvedHostRequestIds.size > 0
          ? Object.freeze(derived.pendingSecrets.filter((p) => !isResolved(p.requestId)))
          : derived.pendingSecrets;
      this.updateState({
        activeThreadSeq: entry.seq,
        activeThreadProjection: entry.projection,
        ...derived,
        pendingApprovals,
        pendingUserInputs,
        pendingSecrets,
      });
    }
    return true;
  }

  /**
   * Fetch a single withheld/truncated turn item body via `orchestration.getTurnItem` and
   * hydrate the cached thread's matching `ToolActivity` row under strict thread/snapshot/account fencing.
   */
  async fetchTurnItemBody(itemId: string, threadId?: string): Promise<string | null> {
    const cleanItemId = itemId.trim();
    if (!cleanItemId) return null;
    const targetThreadId = this.requireTargetThreadId(threadId);
    const entryBefore = this.threadCache.get(targetThreadId);
    const res = await this.readOrchestration("orchestration.getTurnItem", {
      threadId: targetThreadId,
      itemId: cleanItemId,
    });
    if (this.disposed || !this.pinned.isCurrent(this.expectedWorkspaceId)) return null;
    const entry = this.threadCache.get(targetThreadId);
    if (!entry || entry !== entryBefore) return null;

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
      typeof rawItem.threadId === "string" &&
      rawItem.threadId.length > 0 &&
      rawItem.threadId !== targetThreadId
    ) {
      return null;
    }

    const detailText = extractTurnItemDetailText(rawItem);
    if (detailText === null) return null;

    const bounded = storeHydratedTurnItemBody(
      entry.commandOutputs,
      entry.hydratedTurnItemIds,
      cleanItemId,
      detailText,
    );
    if (targetThreadId === this.state.activeThreadId) {
      const derived = deriveStatePatchFromNativeProjection(
        entry.projection,
        this.state.device.ownerUserId,
        entry.commandOutputs,
        entry.hydratedTurnItemIds,
      );
      this.updateState({
        toolActivities: derived.toolActivities,
      });
    }
    return bounded;
  }

  async refreshSchedules(): Promise<readonly HostScheduledTask[]> {
    const res = await this.readOrchestration("scheduledTasks.list", {});
    const rawResult =
      res.ack.result && typeof res.ack.result === "object" && !Array.isArray(res.ack.result)
        ? (res.ack.result as Record<string, unknown>)
        : { tasks: [] };
    const normalized = normalizeHostSchedulesSnapshot(rawResult);
    this.updateState({
      schedules: normalized.tasks,
      schedulesTimeZone: normalized.timeZone,
      schedulesLoaded: true,
    });
    return normalized.tasks;
  }

  async upsertSchedule(input: HostScheduledTaskUpsertInput): Promise<CommandAckResult> {
    const payload: Record<string, unknown> = {
      title: input.title.trim(),
      prompt: input.prompt.trim(),
      enabled: Boolean(input.enabled),
      schedule: input.schedule,
      projectId: input.projectId.trim(),
      workspaceStrategy: input.workspaceStrategy,
      modelSelection: input.modelSelection,
      ...(input.id !== undefined ? { id: input.id.trim() } : {}),
      ...(input.requireExisting !== undefined ? { requireExisting: input.requireExisting } : {}),
      ...(input.threadId !== undefined ? { threadId: input.threadId } : {}),
      ...(input.unbindThread !== undefined ? { unbindThread: input.unbindThread } : {}),
      ...(input.threadMode !== undefined ? { threadMode: input.threadMode } : {}),
      ...(input.runtimeMode !== undefined ? { runtimeMode: input.runtimeMode } : {}),
      ...(input.interactionMode !== undefined ? { interactionMode: input.interactionMode } : {}),
    };
    return this.sendSignedDeviceCommand("schedule.upsert", payload);
  }

  async toggleSchedule(id: string, enabled: boolean): Promise<CommandAckResult> {
    return this.sendSignedDeviceCommand("schedule.toggle", {
      id: id.trim(),
      enabled: Boolean(enabled),
    });
  }

  async deleteSchedule(id: string): Promise<CommandAckResult> {
    return this.sendSignedDeviceCommand("schedule.delete", {
      id: id.trim(),
    });
  }

  async runScheduleNow(id: string): Promise<CommandAckResult> {
    return this.sendSignedDeviceCommand("schedule.run_now", {
      id: id.trim(),
    });
  }

  async launchThread(opts: LaunchHostThreadOptions): Promise<LaunchHostThreadResult> {
    const matchedProject = this.state.projects.find((p) => p.projectId === opts.projectId) ?? null;
    const resolvedCwd =
      typeof opts.cwd === "string" && opts.cwd.trim().length > 0
        ? opts.cwd.trim()
        : matchedProject?.workspaceRoot && matchedProject.workspaceRoot.trim().length > 0
          ? matchedProject.workspaceRoot.trim()
          : undefined;
    const projectThread =
      this.state.threads.find((t) => t.projectId === opts.projectId && t.modelSelection?.provider) ??
      this.state.threads.find((t) => t.modelSelection?.provider) ??
      null;
    const resolvedProvider =
      opts.provider?.trim() ||
      matchedProject?.defaultModelSelection?.provider?.trim() ||
      this.state.modelSelection?.provider?.trim() ||
      projectThread?.modelSelection?.provider?.trim() ||
      undefined;
    const matchingSelection = [matchedProject?.defaultModelSelection, this.state.modelSelection, projectThread?.modelSelection]
      .find((selection) => selection?.provider === resolvedProvider && selection?.model?.trim());
    const resolvedModel = opts.model?.trim() || matchingSelection?.model.trim();

    const sanitizeRepositories = (
      repos: ReadonlyArray<{ readonly path: string }> | undefined,
    ): ReadonlyArray<{ readonly path: string }> | undefined => {
      if (!repos || repos.length === 0) return undefined;
      const seen = new Set<string>();
      const out: Array<{ readonly path: string }> = [];
      for (const repo of repos) {
        const cleanPath = typeof repo?.path === "string" ? repo.path.trim() : "";
        if (!cleanPath || seen.has(cleanPath)) continue;
        seen.add(cleanPath);
        out.push({ path: cleanPath });
      }
      return out.length > 0 ? out : undefined;
    };

    let workspaceStrategy: HostLaunchWorkspaceStrategy;
    if (opts.workspaceStrategy) {
      if (opts.workspaceStrategy.type === "worktree") {
        const cleanBaseRef =
          opts.workspaceStrategy.baseRef?.trim() ||
          opts.baseRef?.trim() ||
          matchedProject?.defaultBranch?.trim() ||
          "";
        if (!cleanBaseRef) {
          throw new SessionClientError(
            "invalid_request",
            "A base branch or ref is required to launch a new worktree.",
            400,
          );
        }
        const cleanBranch = opts.workspaceStrategy.branch?.trim();
        const sanitizedRepos = sanitizeRepositories(opts.workspaceStrategy.repositories ?? opts.repositories);
        workspaceStrategy = {
          type: "worktree",
          baseRef: cleanBaseRef,
          ...(cleanBranch ? { branch: cleanBranch } : {}),
          ...(opts.workspaceStrategy.startFromOrigin !== undefined
            ? { startFromOrigin: opts.workspaceStrategy.startFromOrigin }
            : {}),
          ...(sanitizedRepos ? { repositories: sanitizedRepos } : {}),
        };
      } else {
        workspaceStrategy = opts.workspaceStrategy;
      }
    } else if (opts.worktreePath) {
      workspaceStrategy = {
        type: "existing_worktree",
        worktreePath: opts.worktreePath,
        ...(opts.branch ? { branch: opts.branch } : {}),
      };
    } else if (opts.branch) {
      const cleanBaseRef = opts.baseRef?.trim() || matchedProject?.defaultBranch?.trim() || "";
      if (!cleanBaseRef) {
        throw new SessionClientError(
          "invalid_request",
          "A base branch or ref is required to launch a new worktree.",
          400,
        );
      }
      const sanitizedRepos = sanitizeRepositories(opts.repositories);
      workspaceStrategy = {
        type: "worktree",
        branch: opts.branch.trim(),
        baseRef: cleanBaseRef,
        ...(opts.startFromOrigin !== undefined ? { startFromOrigin: opts.startFromOrigin } : {}),
        ...(sanitizedRepos ? { repositories: sanitizedRepos } : {}),
      };
    } else {
      workspaceStrategy = { type: "root" };
    }

    const encodedOptions = opts.modelOptions
      ? encodeModelOptionSelections(
          Array.isArray(opts.modelOptions)
            ? { optionsList: opts.modelOptions }
            : { options: opts.modelOptions as Readonly<Record<string, unknown>> },
        )
      : undefined;

    if (resolvedProvider && this.prepareProvider) {
      this.assertPinnedCurrent();
      try {
        await this.prepareProvider(this.state.device.deviceId, opts.projectId, resolvedProvider);
      } catch (err) {
        // No launch command has been signed. The journal can accept edited launch settings.
        throw new SessionClientError("invalid_request", err instanceof Error ? err.message : "Could not configure the provider.");
      }
      this.assertPinnedCurrent();
    }
    const expectedSelectionGen = this.selectionGeneration;
    const ack = await this.sendSignedDeviceCommand(
      "thread.launch",
      {
        project_id: opts.projectId,
        ...(resolvedCwd ? { cwd: resolvedCwd } : {}),
        workspace_strategy: workspaceStrategy,
        ...(opts.title ? { title: opts.title } : {}),
        ...(opts.runtimeMode ? { runtime_mode: opts.runtimeMode, require_runtime_mode: true } : {}),
        ...(resolvedProvider ? { provider: resolvedProvider } : {}),
        ...(resolvedModel ? { model: resolvedModel } : {}),
        ...(encodedOptions ? { options: encodedOptions } : {}),
        ...(opts.prompt ? { prompt: opts.prompt } : {}),
      },
      { ...(opts.commandId ? { commandId: opts.commandId } : {}) },
    );
    const createdThreadId = extractCreatedThreadIdFromAck(ack.ack);
    const launchAuthToken =
      typeof ack.ack.launch_auth_token === "string" && ack.ack.launch_auth_token.trim().length > 0
        ? ack.ack.launch_auth_token.trim()
        : null;
    const launchAuthExpiresAt =
      typeof ack.ack.launch_auth_expires_at === "string" && ack.ack.launch_auth_expires_at.trim().length > 0
        ? ack.ack.launch_auth_expires_at.trim()
        : null;
    const ackCwd =
      typeof ack.ack.cwd === "string" && ack.ack.cwd.trim().length > 0
        ? ack.ack.cwd.trim()
        : (resolvedCwd ?? null);
    if (
      createdThreadId &&
      opts.autoSelect !== false &&
      !this.disposed &&
      this.pinned.isCurrent(this.expectedWorkspaceId) &&
      this.selectionGeneration === expectedSelectionGen
    ) {
      await this.selectThread(createdThreadId);
    }
    return {
      threadId: createdThreadId,
      launchAuthToken,
      launchAuthExpiresAt,
      cwd: ackCwd,
      ack,
    };
  }

  /**
   * Bind a newly launched host thread to a live cloud workspace agent seat via device-scoped
   * owner-signed `binding.bind`. HostBroker independently verifies the short-lived single-use
   * `launch_auth_token`, authoritative Engine metadata, and live signed Producer Ticket tuple
   * before committing the local `owner_only` binding.
   */
  async bindLaunchedThread(opts: BindLaunchedHostThreadOptions): Promise<CommandAckResult> {
    const cleanToken = opts.launchAuthToken.trim();
    const cleanBindingId = opts.bindingId.trim().toLowerCase();
    const cleanWorkspaceId = opts.workspaceId.trim().toLowerCase();
    const cleanPrincipalId = opts.principalId.trim().toLowerCase();
    const cleanThreadId = opts.engineThreadId.trim();
    if (!cleanToken || !cleanBindingId || !cleanWorkspaceId || !cleanPrincipalId || !cleanThreadId) {
      throw new SessionClientError(
        "invalid_request",
        "launchAuthToken, bindingId, workspaceId, principalId, and engineThreadId are required for binding.bind.",
        400,
      );
    }
    if (!Number.isSafeInteger(opts.bindingEpoch) || opts.bindingEpoch < 1) {
      throw new SessionClientError("invalid_request", "bindingEpoch must be a positive safe integer.", 400);
    }
    return this.sendSignedDeviceCommand(
      "binding.bind",
      {
        launch_auth_token: cleanToken,
        binding_id: cleanBindingId,
        binding_epoch: opts.bindingEpoch,
        workspace_id: cleanWorkspaceId,
        principal_id: cleanPrincipalId,
        engine_env_id: opts.engineEnvId?.trim() || "local",
        engine_thread_id: cleanThreadId,
        ...(opts.engineProjectId?.trim() ? { engine_project_id: opts.engineProjectId.trim() } : {}),
        ...(opts.provider?.trim() ? { provider: opts.provider.trim() } : {}),
        ...(opts.workspaceRoot?.trim() ? { workspace_root: opts.workspaceRoot.trim() } : {}),
        inbound_policy: opts.inboundPolicy ?? "owner_only",
      },
      { ...(opts.commandId ? { commandId: opts.commandId } : {}) },
    );
  }

  async confirmChannelWake(scope: {
    bindingId: string; bindingEpoch: number; workspaceId: string; principalId: string;
  }): Promise<CommandAckResult> {
    const deadline = Date.now() + 60_000;
    for (;;) {
      try {
        return await this.sendSignedDeviceCommand("binding.channel_wake", {
          binding_id: scope.bindingId, binding_epoch: scope.bindingEpoch,
          workspace_id: scope.workspaceId, principal_id: scope.principalId,
        });
      } catch (error) {
        if (!(error instanceof SessionClientError) || error.serverCode !== "channel_wake_pending" ||
            this.disposed || Date.now() >= deadline) throw error;
        await new Promise(resolve => setTimeout(resolve, 3_000));
      }
    }
  }

  async forkThread(opts?: ForkHostThreadOptions): Promise<{
    readonly threadId: string;
    readonly ack: CommandAckResult;
  }> {
    const sourceThreadId = this.requireTargetThreadId(opts?.sourceThreadId);
    const targetThreadId =
      typeof opts?.targetThreadId === "string" && opts.targetThreadId.trim().length > 0
        ? opts.targetThreadId.trim()
        : this.cryptoProvider.randomUuid();
    const sourcePoint: HostThreadForkSourcePoint = opts?.sourcePoint ?? { type: "latest_stable" };
    const expectedSelectionGen = this.selectionGeneration;
    const ack = await this.dispatchOrchestrationCommand({
      type: "thread.fork",
      sourceThreadId,
      targetThreadId,
      sourcePoint,
      ...(opts?.title ? { title: opts.title } : {}),
      ...(opts?.sideChat !== undefined ? { sideChat: opts.sideChat } : {}),
    });
    const forkedThreadId = extractCreatedThreadIdFromAck(ack.ack) ?? targetThreadId;
    if (
      opts?.autoSelect !== false &&
      !this.disposed &&
      this.pinned.isCurrent(this.expectedWorkspaceId) &&
      this.selectionGeneration === expectedSelectionGen
    ) {
      await this.selectThread(forkedThreadId);
    }
    return { threadId: forkedThreadId, ack };
  }

  async renameThread(title: string, threadId?: string): Promise<CommandAckResult> {
    const targetThreadId = this.requireTargetThreadId(threadId);
    const cleanTitle = title.trim();
    if (!cleanTitle) {
      throw new SessionClientError("invalid_request", "Thread title must not be empty.", 400);
    }
    const commandId = this.cryptoProvider.randomUuid();
    return this.dispatchOrchestrationCommand(
      {
        type: "thread.metadata.update",
        commandId,
        threadId: targetThreadId,
        title: cleanTitle,
      },
      { commandId },
    );
  }

  async pinThread(pinned: boolean, threadId?: string): Promise<CommandAckResult> {
    const targetThreadId = this.requireTargetThreadId(threadId);
    const commandId = this.cryptoProvider.randomUuid();
    return this.dispatchOrchestrationCommand(
      {
        type: pinned ? "thread.pin" : "thread.unpin",
        commandId,
        threadId: targetThreadId,
      },
      { commandId },
    );
  }

  async settleThread(settled: boolean, threadId?: string): Promise<CommandAckResult> {
    const targetThreadId = this.requireTargetThreadId(threadId);
    const commandId = this.cryptoProvider.randomUuid();
    return this.dispatchOrchestrationCommand(
      {
        type: settled ? "thread.settle" : "thread.unsettle",
        commandId,
        threadId: targetThreadId,
      },
      { commandId },
    );
  }

  async archiveThread(archived: boolean, threadId?: string): Promise<CommandAckResult> {
    const targetThreadId = this.requireTargetThreadId(threadId);
    const commandId = this.cryptoProvider.randomUuid();
    return this.dispatchOrchestrationCommand(
      {
        type: archived ? "thread.archive" : "thread.unarchive",
        commandId,
        threadId: targetThreadId,
      },
      { commandId },
    );
  }

  async editQueuedTurn(queueId: string, text: string, threadId?: string): Promise<CommandAckResult> {
    const targetThreadId = this.requireTargetThreadId(threadId);
    const cleanQueueId = queueId.trim();
    const cleanText = text.trim();
    if (!cleanQueueId || !cleanText) {
      throw new SessionClientError("invalid_request", "Queued turn ID and non-empty text are required.", 400);
    }
    const commandId = this.cryptoProvider.randomUuid();
    return this.dispatchOrchestrationCommand(
      {
        type: "queued-run.edit",
        commandId,
        threadId: targetThreadId,
        runId: cleanQueueId,
        text: cleanText,
      },
      { commandId },
    );
  }

  async promoteQueuedTurnToSteer(
    queueId: string,
    opts?: { readonly targetRunId?: string; readonly threadId?: string },
  ): Promise<CommandAckResult> {
    const targetThreadId = this.requireTargetThreadId(opts?.threadId);
    const cleanQueueId = queueId.trim();
    const targetRunId =
      opts?.targetRunId?.trim() ||
      (targetThreadId === this.state.activeThreadId ? this.state.activeRunId ?? "" : "");
    if (!cleanQueueId || !targetRunId) {
      throw new SessionClientError(
        "invalid_request",
        "Promoting a queued turn to steer requires both a queueId and an active run.",
        400,
      );
    }
    const commandId = this.cryptoProvider.randomUuid();
    return this.dispatchOrchestrationCommand(
      {
        type: "queued-message.promote-to-steer",
        commandId,
        threadId: targetThreadId,
        queuedRunId: cleanQueueId,
        targetRunId,
      },
      { commandId },
    );
  }

  async setPullRequestWatch(
    pr: Pick<LinkedPr, "host" | "repository" | "number"> & { readonly url?: string },
    watching: boolean,
    opts?: { readonly until?: "checks" | "merged"; readonly threadId?: string },
  ): Promise<CommandAckResult> {
    const targetThreadId = this.requireTargetThreadId(opts?.threadId);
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
    const commandId = this.cryptoProvider.randomUuid();
    return this.dispatchOrchestrationCommand(
      {
        type: "thread.pull-request.watch",
        commandId,
        threadId: targetThreadId,
        host,
        repository,
        number: pr.number,
        watching: Boolean(watching),
        ...(watching && opts?.until ? { until: opts.until } : {}),
      },
      { commandId },
    );
  }

  private enqueueOfflineTurn(entry: HostDeviceOfflineTurn): void {
    const idx = this.state.offlineQueue.findIndex((existing) => existing.commandId === entry.commandId);
    if (idx !== -1) {
      const nextQueue = this.state.offlineQueue.slice();
      nextQueue[idx] = Object.freeze({ ...nextQueue[idx]!, ...entry });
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

  async sendTurn(
    text: string,
    opts?: SendTurnOptions & { readonly threadId?: string },
  ): Promise<SendTurnResult> {
    this.assertPinnedCurrent();
    const threadId = this.requireTargetThreadId(opts?.threadId);
    const commandId = opts?.commandId ?? this.cryptoProvider.randomUuid();
    const canonicalPayloadUtf8 = canonicalizeDeviceTurnStartPayload(
      threadId,
      text,
      opts?.runtimeMode,
      opts?.attachments,
    );

    if (!this.isLiveConnected()) {
      this.enqueueOfflineTurn({
        threadId,
        commandId,
        text,
        ...(opts?.runtimeMode ? { runtimeMode: opts.runtimeMode } : {}),
        ...(opts?.attachments ? { attachments: Object.freeze([...opts.attachments]) } : {}),
        queuedAt: new Date(this.nowMs()).toISOString(),
        canonicalPayloadUtf8,
      });
      return { commandId, queuedOffline: true };
    }

    const signed = await this.buildAndSignDeviceCommand("turn.start", canonicalPayloadUtf8, { commandId });
    try {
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
          threadId,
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

  drainOfflineQueue(): Promise<number> {
    if (this.drainingPromise) return this.drainingPromise;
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
      this.isLiveConnected()
    ) {
      const next = this.state.offlineQueue[0]!;
      const canonicalPayloadUtf8 =
        next.canonicalPayloadUtf8 ??
        canonicalizeDeviceTurnStartPayload(next.threadId, next.text, next.runtimeMode, next.attachments);
      try {
        const signer = await this.resolveSigner();
        this.assertPinnedCurrent();
        const canReuseSeq =
          next.lastAttemptClientSeq !== undefined &&
          next.lastAttemptKeyId === signer.keyId &&
          next.lastAttemptDeviceGeneration === this.state.device.deviceGeneration;
        let signed = await this.buildAndSignDeviceCommand("turn.start", canonicalPayloadUtf8, {
          commandId: next.commandId,
          ...(canReuseSeq ? { reuseClientSeq: next.lastAttemptClientSeq } : {}),
        });
        try {
          await this.relayClient.sendOwnerCommand(signed);
        } catch (sendErr) {
          if (
            canReuseSeq &&
            sendErr instanceof SessionClientError &&
            sendErr.code === "command_rejected" &&
            sendErr.serverCode === "replay_detected" &&
            /max_seen_seq|monotonic|sequence/i.test(sendErr.message)
          ) {
            signed = await this.buildAndSignDeviceCommand("turn.start", canonicalPayloadUtf8, {
              commandId: next.commandId,
            });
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

  async steerTurn(
    text: string,
    opts?: { readonly runtimeMode?: RuntimeMode; readonly threadId?: string },
  ): Promise<CommandAckResult> {
    const threadId = this.requireTargetThreadId(opts?.threadId);
    return this.sendSignedDeviceCommand("turn.steer", {
      thread_id: threadId,
      text,
      ...(opts?.runtimeMode ? { runtime_mode: opts.runtimeMode } : {}),
    });
  }

  async interruptTurn(threadId?: string): Promise<CommandAckResult> {
    const targetThreadId = this.requireTargetThreadId(threadId);
    return this.sendSignedDeviceCommand("turn.interrupt", { thread_id: targetThreadId });
  }

  async cancelQueuedTurn(queueId: string, threadId?: string): Promise<CommandAckResult> {
    const targetThreadId = this.requireTargetThreadId(threadId);
    return this.sendSignedDeviceCommand("turn.queue.cancel", {
      thread_id: targetThreadId,
      queue_id: queueId,
    });
  }

  async cancelSubagent(
    subagentId: string,
    opts?: { readonly runId?: string; readonly threadId?: string },
  ): Promise<CommandAckResult> {
    const targetThreadId = this.requireTargetThreadId(opts?.threadId);
    const matchedSubagent = this.state.subagents.find((s) => s.subagentId === subagentId);
    const runId = opts?.runId ?? matchedSubagent?.runId ?? this.state.activeRunId ?? subagentId;
    return this.sendSignedDeviceCommand("subagent.stop", {
      thread_id: targetThreadId,
      run_id: runId,
      subagent_id: subagentId,
    });
  }

  async respondApproval(
    requestId: string,
    decision: ApprovalDecision,
    threadId?: string,
  ): Promise<CommandAckResult> {
    const targetThreadId = this.requireTargetThreadId(threadId);
    const wireDecision = decision === "approve_always" ? "accept_always" : decision;
    const ack = await this.sendSignedDeviceCommand("runtimeRequest.respond", {
      thread_id: targetThreadId,
      request_id: requestId,
      decision: wireDecision,
    });
    if (!this.disposed && this.pinned.isCurrent(this.expectedWorkspaceId)) {
      this.markHostRequestResolved(requestId, targetThreadId);
      this.pruneActiveThreadPendingRequest(requestId, targetThreadId);
    }
    return ack;
  }

  async respondUserInput(
    requestId: string,
    answers: Readonly<Record<string, unknown>>,
    threadId?: string,
  ): Promise<CommandAckResult> {
    const targetThreadId = this.requireTargetThreadId(threadId);
    const ack = await this.sendSignedDeviceCommand("runtimeRequest.respond", {
      thread_id: targetThreadId,
      request_id: requestId,
      decision: "answer",
      answers,
    });
    if (!this.disposed && this.pinned.isCurrent(this.expectedWorkspaceId)) {
      this.markHostRequestResolved(requestId, targetThreadId);
      this.pruneActiveThreadPendingRequest(requestId, targetThreadId);
    }
    return ack;
  }

  /**
   * Respond to a `PendingSecret` on ANY host thread using device-scoped E2EE sealed-box
   * encryption (`binding_id: "-"`, `binding_epoch: 0`), verified against the client's locally
   * pinned host Ed25519 identity before touching plaintext.
   */
  async respondSecretRequest(
    requestId: string,
    values: Readonly<Record<string, string>>,
    threadId?: string,
  ): Promise<CommandAckResult> {
    const client = this.requireLiveRelayClient();
    const targetThreadId = this.requireTargetThreadId(threadId);
    const device = this.state.device;

    const pinnedHost = await this.controlKeyStore.getPinnedHost(this.scope, device.deviceId);
    this.assertPinnedCurrent();
    if (!pinnedHost || pinnedHost.deviceGeneration !== device.deviceGeneration) {
      throw new SessionClientError(
        "missing_pinned_host",
        "Host Ed25519 identity is not locally pinned for this device generation.",
        403,
      );
    }
    const persistedFloor = this.controlKeyStore.getHostProtocolFloor
      ? await this.controlKeyStore.getHostProtocolFloor(this.scope, device.deviceId)
      : PQ_PROTOCOL_FLOOR_LEGACY;
    this.assertPinnedCurrent();

    const signer = await this.resolveSigner();
    this.assertPinnedCurrent();

    const pendingSecret =
      this.state.pendingSecrets.find((item) => item.requestId === requestId) ??
      this.hydratedPendingByThread.get(targetThreadId)?.secrets.find((item) => item.requestId === requestId) ??
      null;
    const matchedBinding =
      this.seatBindings.find(
        (b) => b.engineThreadId === targetThreadId || b.inboxThreadId === targetThreadId,
      ) ?? null;
    const workspaceId = (
      matchedBinding?.primaryWorkspaceId ??
      this.expectedWorkspaceId ??
      this.pinned.workspaceId ??
      ""
    ).toLowerCase();

    const sealedBox = await sealSecretBoxWithDowngradeGuard({
      pinnedHost,
      persistedFloor,
      requireV2: this.requireSecretReplyV2,
      ownerUserId: this.pinned.userId.toLowerCase(),
      workspaceId,
      device,
      pendingSecret,
      controlKeyEpoch: device.controlKeyEpoch,
      bindingId: "-",
      bindingEpoch: 0,
      threadId: targetThreadId,
      requestId,
      senderKeyId: signer.keyId,
      values,
      nowMs: this.nowMs(),
      cryptoProvider: this.cryptoProvider,
      pqProvider: this.pqProvider,
    });
    this.assertPinnedCurrent();

    const signed = await this.buildAndSignDeviceCommand("secretRequest.respond", {
      thread_id: targetThreadId,
      request_id: requestId,
      sealed_box: sealedBox,
    });
    const ack = await client.sendOwnerCommand(signed);
    if (!this.disposed && this.pinned.isCurrent(this.expectedWorkspaceId)) {
      this.markHostRequestResolved(requestId, targetThreadId);
      this.pruneActiveThreadPendingRequest(requestId, targetThreadId);
    }
    return ack;
  }

  async switchProvider(modelSelection: ModelSelection, threadId?: string): Promise<CommandAckResult> {
    const targetThreadId = this.requireTargetThreadId(threadId);
    const interactionMode = modelSelection.interactionMode ?? this.state.modelSelection?.interactionMode;
    const encodedOptions = encodeModelOptionSelections(modelSelection);
    return this.sendSignedDeviceCommand("provider.switch", {
      thread_id: targetThreadId,
      provider: modelSelection.provider,
      model: modelSelection.model,
      runtime_mode: modelSelection.runtimeMode,
      ...(interactionMode ? { interaction_mode: interactionMode } : {}),
      ...(encodedOptions ? { options: encodedOptions } : {}),
    });
  }

  async uploadImage(
    bytes: Uint8Array,
    fileName?: string,
    threadId?: string,
  ): Promise<OwnerDmImageUploadResult> {
    const client = this.requireLiveRelayClient();
    const targetThreadId = this.requireTargetThreadId(threadId);
    return client.uploadOwnerDmImage({
      bytes,
      fileName,
      signInitCommand: (initPayload) =>
        this.buildAndSignDeviceCommand("attachment.upload.init", {
          ...initPayload,
          thread_id: targetThreadId,
        }),
    });
  }

  /**
   * Ask Source Host to pack the thread's conversation + git branch + staged/unstaged/untracked
   * changes into a source-signed E2EE envelope sealed for `targetDevice`'s attested X25519 key.
   * Returns only the opaque ciphertext envelope (zero plaintext).
   */
  async packThreadHandoff(opts: {
    readonly handoffId: string;
    readonly threadId: string;
    readonly targetDevice: Pick<
      HostDeviceDescriptor,
      "deviceId" | "deviceGeneration" | "ownerUserId" | "identityPubEd25519" | "secretBoxPubX25519" | "secretBoxPubSig"
    >;
    readonly continuationPrompt?: string;
    readonly cwd?: string;
  }): Promise<{
    readonly handoffId: string;
    readonly envelope: Readonly<Record<string, unknown>>;
    readonly ack: CommandAckResult;
  }> {
    this.assertPinnedCurrent();
    const ack = await this.sendSignedDeviceCommand("thread.handoff.pack", {
      workspace_id: this.expectedWorkspaceId,
      handoff_id: opts.handoffId,
      thread_id: opts.threadId,
      target_device: {
        device_id: opts.targetDevice.deviceId,
        device_generation: opts.targetDevice.deviceGeneration,
        owner_user_id: opts.targetDevice.ownerUserId,
        identity_pubkey_ed25519: opts.targetDevice.identityPubEd25519,
        secret_box_pubkey_x25519: opts.targetDevice.secretBoxPubX25519,
        secret_box_pubkey_sig: opts.targetDevice.secretBoxPubSig,
      },
      ...(opts.continuationPrompt ? { continuation_prompt: opts.continuationPrompt } : {}),
      ...(opts.cwd ? { cwd: opts.cwd } : {}),
    });
    const envelope = ack.ack.envelope;
    if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
      throw new SessionClientError("command_rejected", "Source host did not return a sealed handoff envelope.", 502);
    }
    return {
      handoffId: typeof ack.ack.handoff_id === "string" ? ack.ack.handoff_id : opts.handoffId,
      envelope: envelope as Readonly<Record<string, unknown>>,
      ack,
    };
  }

  /**
   * Deliver an opaque source-signed E2EE handoff envelope to Target Host.
   * Target Host verifies the source Ed25519 signature against its authoritative peer host pins
   * and decrypts with its own private X25519 key (which never leaves Target Host).
   */
  async applyThreadHandoff(opts: {
    readonly commandId?: string;
    readonly envelope: Readonly<Record<string, unknown>>;
    readonly projectId?: string | null;
    readonly cwd?: string;
    readonly provider?: string;
    readonly runtimeMode?: RuntimeMode;
  }): Promise<{
    readonly handoffId: string;
    readonly threadId: string;
    readonly projectId: string | null;
    readonly launchAuthToken: string | null;
    readonly launchAuthExpiresAt: string | null;
    readonly worktreePath: string | null;
    readonly branch: string | null;
    readonly tip: string | null;
    readonly ack: CommandAckResult;
  }> {
    this.assertPinnedCurrent();
    const ack = await this.sendSignedDeviceCommand(
      "thread.handoff.apply",
      {
        workspace_id: this.expectedWorkspaceId,
        envelope: opts.envelope,
        ...(opts.projectId ? { project_id: opts.projectId } : {}),
        ...(opts.cwd ? { cwd: opts.cwd } : {}),
        ...(opts.provider ? { provider: opts.provider } : {}),
        ...(opts.runtimeMode ? { runtime_mode: opts.runtimeMode } : {}),
      },
      { ...(opts.commandId ? { commandId: opts.commandId } : {}) },
    );
    const threadId = typeof ack.ack.thread_id === "string" ? ack.ack.thread_id.trim() : "";
    if (!threadId) {
      throw new SessionClientError("command_rejected", "Target host did not return the continued thread ID.", 502);
    }
    return {
      handoffId: typeof ack.ack.handoff_id === "string" ? ack.ack.handoff_id : "",
      threadId,
      projectId: typeof ack.ack.project_id === "string" && ack.ack.project_id.trim().length > 0
        ? ack.ack.project_id.trim()
        : (opts.projectId?.trim() || null),
      launchAuthToken: typeof ack.ack.launch_auth_token === "string" && ack.ack.launch_auth_token.trim().length > 0
        ? ack.ack.launch_auth_token.trim()
        : null,
      launchAuthExpiresAt: typeof ack.ack.launch_auth_expires_at === "string" && ack.ack.launch_auth_expires_at.trim().length > 0
        ? ack.ack.launch_auth_expires_at.trim()
        : null,
      worktreePath: typeof ack.ack.worktree_path === "string" ? ack.ack.worktree_path : null,
      branch: typeof ack.ack.branch === "string" ? ack.ack.branch : null,
      tip: typeof ack.ack.tip === "string" ? ack.ack.tip : null,
      ack,
    };
  }

  /**
   * Read-only owner-signed lookup of a prior `thread.handoff.apply` command receipt on this host,
   * used to reconcile lost apply replies across renderer restarts without triggering a second import.
   */
  async getThreadHandoffApplyStatus(opts: {
    readonly applyCommandId: string;
    readonly handoffId: string;
    readonly sourceDeviceId: string;
    readonly sourceDeviceGeneration: number;
  }): Promise<
    | { readonly status: "not_found" | "in_flight" | "ambiguous" }
    | { readonly status: "failed"; readonly code: string; readonly message: string }
    | {
        readonly status: "completed";
        readonly handoffId: string;
        readonly threadId: string;
        readonly projectId: string | null;
        readonly launchAuthToken: string | null;
        readonly launchAuthExpiresAt: string | null;
        readonly worktreePath: string | null;
        readonly branch: string | null;
        readonly tip: string | null;
      }
  > {
    this.assertPinnedCurrent();
    const ack = await this.sendSignedDeviceCommand("thread.handoff.status", {
      workspace_id: this.expectedWorkspaceId,
      apply_command_id: opts.applyCommandId,
      handoff_id: opts.handoffId,
      source_device_id: opts.sourceDeviceId,
      source_device_generation: opts.sourceDeviceGeneration,
    });
    const status = typeof ack.ack.status === "string" ? ack.ack.status.trim() : "ambiguous";
    if (status === "completed") {
      const threadId = typeof ack.ack.thread_id === "string" ? ack.ack.thread_id.trim() : "";
      if (!threadId) {
        return { status: "ambiguous" };
      }
      return {
        status: "completed",
        handoffId: typeof ack.ack.handoff_id === "string" ? ack.ack.handoff_id : opts.handoffId,
        threadId,
        projectId:
          typeof ack.ack.project_id === "string" && ack.ack.project_id.trim().length > 0
            ? ack.ack.project_id.trim()
            : null,
        launchAuthToken:
          typeof ack.ack.launch_auth_token === "string" && ack.ack.launch_auth_token.trim().length > 0
            ? ack.ack.launch_auth_token.trim()
            : null,
        launchAuthExpiresAt:
          typeof ack.ack.launch_auth_expires_at === "string" &&
          ack.ack.launch_auth_expires_at.trim().length > 0
            ? ack.ack.launch_auth_expires_at.trim()
            : null,
        worktreePath: typeof ack.ack.worktree_path === "string" ? ack.ack.worktree_path : null,
        branch: typeof ack.ack.branch === "string" ? ack.ack.branch : null,
        tip: typeof ack.ack.tip === "string" ? ack.ack.tip : null,
      };
    }
    if (status === "failed") {
      return {
        status: "failed",
        code: typeof ack.ack.code === "string" ? ack.ack.code : "command_failed",
        message: typeof ack.ack.message === "string" ? ack.ack.message : "Previous handoff apply failed.",
      };
    }
    if (status === "not_found" || status === "in_flight") {
      return { status };
    }
    return { status: "ambiguous" };
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.selectionGeneration += 1;
    this.relayClient.dispose();
    this.threadCache.clear();
    this.hydratedPendingByThread.clear();
    this.pendingHydrationInFlight.clear();
    this.resolvedHostRequestIds.clear();
    this.listeners.clear();
  }
}
