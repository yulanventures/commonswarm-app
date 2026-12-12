/**
 * Thin Host Bridge CommonSwarm Wake Router (Slim Phase 2).
 *
 * Architecture & security invariants:
 * - Runs strictly inside the untrusted network-facing Host Bridge process (zero Engine
 *   access, zero `T3CODE_HOME` access, zero Broker `0700` state directory access).
 * - Holds an exclusive server `agent_wake_lease` (`claim_wake_lease` / `renew_wake_lease`
 *   / `release_wake_lease`) per configured seat and stops immediately on `WakeLeaseLostError`.
 * - Uses `WakeSubscriber` (Realtime broadcast push hint + bounded reconcile poll; secret
 *   `wakeTopic` stays in memory only) and durable `claimAgentInbox` / `ackAgentDelivery`.
 * - Executes a pre-execution channel/signal authorization recheck before dispatching to
 *   Host Broker, refusing deliveries whose channel or workspace access was revoked between
 *   enqueue and execution.
 * - Persists a durable `0600` Bridge-owned pre-dispatch journal entry `(wake_id,
 *   binding_epoch, lease_generation, chosen_thread_id, engine_command_id)` BEFORE calling
 *   `bridge.sock` (`dispatch_wake_turn`), and reconciles via `reconcile_wake_turn` on
 *   recovery / lost UDS ACK so crashes never cause duplicate turns or duplicate `new_thread`
 *   launches.
 * - Defaults to `prompt_mode = "fixed_check"` (`New CommonSwarm messages (batch N): run cswarm check`)
 *   so zero untrusted message bodies ever enter the wake prompt; Host Broker independently
 *   enforces Claim 4 (`owner_only`, `MANDATORY_OWNER_ONLY_PROVIDERS`,
 *   `VERIFIED_UNTRUSTED_PROVIDERS`, `<= approval-required`, P4 session-downgrade restart
 *   barrier, and `allowed_workspace_roots` confinement).
 */
import { createHash, randomUUID } from "node:crypto";
import { hostname } from "node:os";
import { performance } from "node:perf_hooks";
import type { CloudTarget } from "../../cloud/config.js";
import { fetchHostWakeAttestation, HostControlPlaneError } from "../../cloud/host-control-plane.js";
import {
  DeliveryCommandClient,
  DeliveryHttpError,
  H0_SEAT_CLAIM_REFUSED_CODE,
  type DeliveryOutcome,
  type DeliveryRow,
} from "../../cloud/delivery.js";
import { formatNativeWakePrompt } from "../../cloud/native-wake.js";
import type { AgentSessionProof } from "../../cloud/session-contract.js";
import { bindSessionProof } from "../../cloud/session-proof.js";
import {
  COMMAND_CONFIRMED_CREDENTIAL_LOSS_CODES,
  readAgentSignalPage,
  SignalHttpError,
} from "../../cloud/signals.js";
import {
  sendWakeLeaseCommand,
  startWakeLeaseRenewal,
  WakeLeaseLostError,
  WakeLeaseTransientError,
} from "../../cloud/wake-lease.js";
import {
  sanitizeWakeHostLabel,
  WAKE_LEASE_RENEW_MS,
  WAKE_LEASE_STALE_MS,
} from "../../cloud/wake-lease-constants.js";
import {
  createWakeSubscriber,
  LISTENER_RECONCILE_POLL_MS,
  WAKE_COALESCE_MS,
  type ListenerWakeStatus,
  type WakeHandle,
  type WakeRealtimeClient,
} from "../../listener/wake.js";
import type {
  WakeReconcileResult,
  WakeTurnRequest,
  WakeTurnResult,
} from "../broker/broker.js";
import type { SignedHostWakeAttestationRequest } from "../broker/crypto.js";
import type { BrokerBridgeTransport } from "./relay-bridge.js";
import {
  type BridgeWakeSeatConfig,
  type WakeJournalEntry,
  WakeRouterJournal,
  readOrCreateBridgeHostId,
  readPrivateBridgeSeatTokenFile,
  readPrivateBridgeSessionProofFile,
} from "./wake-journal.js";

export type SeatWakeRouterState =
  | "stopped"
  | "starting"
  | "running"
  | "lease_lost"
  | "credential_stopped"
  | "h0_stopped"
  | "error";

export interface SeatWakeRouterStatus {
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly workspace_id: string;
  readonly principal_id: string;
  readonly wake_thread_mode: "inbox" | "new_thread";
  readonly state: SeatWakeRouterState;
  readonly lease_generation: number | null;
  readonly deliveries_claimed: number;
  readonly wakes_dispatched: number;
  readonly wakes_reconciled: number;
  readonly wakes_refused_policy: number;
  readonly wakes_refused_access: number;
  readonly deliveries_acked: number;
  readonly last_error: string | null;
  readonly wake: ListenerWakeStatus | null;
}

export interface SeatDrainReceipt {
  readonly binding_id: string;
  readonly lease_released: boolean;
  readonly lease_expires_at_ms: number | null;
  readonly drained_at: string;
  readonly error: string | null;
}

export interface HostWakeRouterStatus {
  readonly running: boolean;
  readonly seats: readonly SeatWakeRouterStatus[];
  readonly drained_bindings?: Readonly<Record<string, SeatDrainReceipt>>;
}

export type WakeDeliveryClientLike = Pick<
  DeliveryCommandClient,
  "claimAgentInbox" | "ackAgentDelivery"
>;

export type WakeLeaseExecutor = (options: {
  readonly target: CloudTarget;
  readonly workspaceId: string;
  readonly token: string;
  readonly command: Record<string, unknown>;
  readonly signal?: AbortSignal;
}) => Promise<Record<string, unknown>>;

export type PreExecutionAccessVerifier = (input: {
  readonly seat: BridgeWakeSeatConfig;
  readonly delivery: DeliveryRow;
  readonly token: string;
  readonly target: CloudTarget;
  readonly signal?: AbortSignal;
}) => Promise<{ readonly allowed: true } | { readonly allowed: false; readonly reason: string }>;

export type WakeAttestationFetcher = (
  signedRequest: SignedHostWakeAttestationRequest,
  signal?: AbortSignal,
) => Promise<string>;

export interface HostWakeRouterOptions {
  readonly target: CloudTarget;
  readonly broker: BrokerBridgeTransport;
  readonly seats: readonly BridgeWakeSeatConfig[];
  readonly wakeStateDir: string;
  readonly hostId?: string;
  readonly hostLabel?: string;
  readonly fetcher?: typeof fetch;
  readonly fetchWakeAttestation?: WakeAttestationFetcher;
  readonly nowMs?: () => number;
  readonly monotonicNowMs?: () => number;
  readonly reconcilePollMs?: number;
  readonly leaseRenewIntervalMs?: number;
  readonly leaseStaleMs?: number;
  readonly allowPartialStart?: boolean;
  readonly createRealtime?: (target: CloudTarget) => WakeRealtimeClient;
  readonly createWakeHandle?: (target: CloudTarget) => WakeHandle;
  readonly deliveryClient?: WakeDeliveryClientLike;
  readonly sendLeaseCommand?: WakeLeaseExecutor;
  readonly verifyDeliveryAccess?: PreExecutionAccessVerifier;
  readonly tokenProvider?: (seat: BridgeWakeSeatConfig) => string;
  readonly sessionProofProvider?: (seat: BridgeWakeSeatConfig) => AgentSessionProof | null;
  readonly onSeatStopped?: (status: SeatWakeRouterStatus) => void;
  readonly onStatusChanged?: () => void;
}

const DETERMINISTIC_POLICY_REFUSAL_CODES = new Set([
  "inbound_owner_only",
  "provider_downgrade_unverified",
  "provider_not_allowed",
  "workspace_path_outside_roots",
  "workspace_path_outside_seat_roots",
  "workspace_path_denied",
  "workspace_path_not_found",
  "workspace_path_not_directory",
  "no_allowed_workspace_roots",
  "workspace_path_required",
  "wake_mode_mismatch",
  "invalid_wake_prompt",
  "invalid_wake_request",
]);

const DETERMINISTIC_SESSION_REFUSAL_CODES = new Set([
  "session_downgrade_failed",
  "binding_not_authorized",
  "binding_mismatch",
  "stale_binding_epoch",
  "binding_has_no_inbox_thread",
  "producer_ticket_missing",
  "producer_ticket_expired",
  "wake_ambiguous",
]);

function extractBrokerErrorCode(error: unknown): string | null {
  if (!error || typeof error !== "object") return null;
  const typed = error as { code?: unknown };
  return typeof typed.code === "string" && typed.code.length > 0 ? typed.code : null;
}

function classifyBrokerRefusal(code: string | null): {
  readonly deterministic: boolean;
  readonly lastErrorCode: string;
} {
  if (code !== null && DETERMINISTIC_POLICY_REFUSAL_CODES.has(code)) {
    return { deterministic: true, lastErrorCode: "provider_refused" };
  }
  if (code !== null && DETERMINISTIC_SESSION_REFUSAL_CODES.has(code)) {
    return { deterministic: true, lastErrorCode: "host_session_failed" };
  }
  return { deterministic: false, lastErrorCode: "host_session_failed" };
}

export function deterministicWakeId(bindingId: string, signalId: string): string {
  return `wake_${bindingId.toLowerCase()}_${signalId.toLowerCase()}`;
}

export function deterministicEngineCommandId(wakeId: string): string {
  return `cmd_wake_${createHash("sha256").update(wakeId, "utf8").digest("hex").slice(0, 32)}`;
}

function buildWakePrompt(
  seat: BridgeWakeSeatConfig,
  delivery: DeliveryRow,
  batch: number,
): string {
  if ((seat.prompt_mode ?? "fixed_check") === "fixed_check") {
    return formatNativeWakePrompt(batch);
  }
  return JSON.stringify({
    kind: delivery.signal.kind,
    signal_id: delivery.signal.id,
    workspace_id: delivery.signal.workspace_id,
    channel_id: delivery.signal.channel_id ?? null,
    thread_root_id: delivery.signal.thread_root_id ?? null,
    sender_principal_id: delivery.signal.from,
    sender_owner_relation: delivery.senderOwnerRelation,
    batch,
  });
}

async function defaultPreExecutionAccessVerifier(input: {
  readonly seat: BridgeWakeSeatConfig;
  readonly delivery: DeliveryRow;
  readonly token: string;
  readonly target: CloudTarget;
  readonly fetcher?: typeof fetch;
  readonly signal?: AbortSignal;
}): Promise<{ readonly allowed: true } | { readonly allowed: false; readonly reason: string }> {
  const channelId = input.delivery.signal.channel_id;
  // When a delivery belongs to a specific channel, execute a live channel read check
  // before dispatching to Host Broker so mid-flight channel removal fails closed.
  if (typeof channelId === "string" && channelId.length > 0) {
    const deliverySignalId = input.delivery.signal.reaction?.signal_id ?? input.delivery.signal.id;
    try {
      const page = await readAgentSignalPage(
        input.target,
        {
          kind: "agent",
          token: input.token,
        },
        {
          workspaceId: input.seat.workspace_id,
          inbox: false,
          signalId: deliverySignalId,
          limit: 1,
        },
        {
          fetcher: input.fetcher ?? fetch,
          ...(input.signal ? { signal: input.signal } : {}),
        },
      );
      return page.signals.some(row => row.id === deliverySignalId && row.channel_id === channelId)
        ? { allowed: true }
        : { allowed: false, reason: "channel_signal_unavailable" };
    } catch (error) {
      if (error instanceof SignalHttpError && (error.status === 403 || error.status === 404)) {
        return {
          allowed: false,
          reason: `channel_access_revoked_${error.status}`,
        };
      }
      // Transient network error: propagate so the lease retries cleanly rather than permanently dropping.
      throw error;
    }
  }
  return { allowed: true };
}

class SeatWakeWorker {
  readonly seat: BridgeWakeSeatConfig;
  private readonly target: CloudTarget;
  private readonly broker: BrokerBridgeTransport;
  private readonly journal: WakeRouterJournal;
  private readonly deliveryClient: WakeDeliveryClientLike;
  private readonly sendLeaseCommand: WakeLeaseExecutor;
  private readonly verifyDeliveryAccess: PreExecutionAccessVerifier;
  private readonly fetchWakeAttestation: WakeAttestationFetcher;
  private readonly tokenProvider: (seat: BridgeWakeSeatConfig) => string;
  private readonly createWakeHandle: (target: CloudTarget) => WakeHandle;
  private readonly nowMs: () => number;
  private readonly monotonicNowMs: () => number;
  private readonly hostId: string;
  private readonly hostLabel: string;
  private readonly reconcilePollMs: number;
  private readonly leaseRenewIntervalMs: number;
  private readonly leaseStaleMs: number;
  private readonly onStopped?: (status: SeatWakeRouterStatus) => void;

  private readonly watcherId: string;
  private readonly listenerInstanceId: string;
  private state: SeatWakeRouterState = "stopped";
  private leaseGeneration: number | null = null;
  private activeLeaseGeneration: number | null = null;
  private unreleasedLeaseGeneration: number | null = null;
  private unreleasedLeaseExpiresAtMs: number | null = null;
  private lastDrainReceipt: SeatDrainReceipt | null = null;
  private leaseDeadlineMonotonicMs = 0;
  private leaseExpiresAtMs: number | null = null;
  private wakeHandle: WakeHandle | null = null;
  private stopLeaseRenewal: (() => void) | null = null;
  private abortController: AbortController | null = null;
  private loopPromise: Promise<void> | null = null;
  private batchCounter = 0;

  private deliveriesClaimed = 0;
  private wakesDispatched = 0;
  private wakesReconciled = 0;
  private wakesRefusedPolicy = 0;
  private wakesRefusedAccess = 0;
  private deliveriesAcked = 0;
  private lastError: string | null = null;

  constructor(params: {
    readonly seat: BridgeWakeSeatConfig;
    readonly target: CloudTarget;
    readonly broker: BrokerBridgeTransport;
    readonly journal: WakeRouterJournal;
    readonly deliveryClient: WakeDeliveryClientLike;
    readonly sendLeaseCommand: WakeLeaseExecutor;
    readonly verifyDeliveryAccess: PreExecutionAccessVerifier;
    readonly fetchWakeAttestation: WakeAttestationFetcher;
    readonly tokenProvider: (seat: BridgeWakeSeatConfig) => string;
    readonly createWakeHandle: (target: CloudTarget) => WakeHandle;
    readonly nowMs: () => number;
    readonly monotonicNowMs: () => number;
    readonly hostId: string;
    readonly hostLabel: string;
    readonly reconcilePollMs: number;
    readonly leaseRenewIntervalMs: number;
    readonly leaseStaleMs: number;
    readonly onStopped?: (status: SeatWakeRouterStatus) => void;
  }) {
    this.seat = params.seat;
    this.target = params.target;
    this.broker = params.broker;
    this.journal = params.journal;
    this.deliveryClient = params.deliveryClient;
    this.sendLeaseCommand = params.sendLeaseCommand;
    this.verifyDeliveryAccess = params.verifyDeliveryAccess;
    this.fetchWakeAttestation = params.fetchWakeAttestation;
    this.tokenProvider = params.tokenProvider;
    this.createWakeHandle = params.createWakeHandle;
    this.nowMs = params.nowMs;
    this.monotonicNowMs = params.monotonicNowMs;
    this.hostId = params.hostId;
    this.hostLabel = params.hostLabel;
    this.reconcilePollMs = params.reconcilePollMs;
    this.leaseRenewIntervalMs = params.leaseRenewIntervalMs;
    this.leaseStaleMs = params.leaseStaleMs;
    this.onStopped = params.onStopped;
    // Edge `claim_wake_lease` (`watcher_id`) and `DeliveryCommandClient` (`listenerInstanceId`)
    // both require valid RFC 4122 UUID strings.
    this.watcherId = randomUUID();
    this.listenerInstanceId = randomUUID();
  }

  getStatus(): SeatWakeRouterStatus {
    return {
      binding_id: this.seat.binding_id,
      binding_epoch: this.seat.binding_epoch,
      workspace_id: this.seat.workspace_id,
      principal_id: this.seat.principal_id,
      wake_thread_mode: this.seat.wake_thread_mode,
      state: this.state,
      lease_generation: this.leaseGeneration,
      deliveries_claimed: this.deliveriesClaimed,
      wakes_dispatched: this.wakesDispatched,
      wakes_reconciled: this.wakesReconciled,
      wakes_refused_policy: this.wakesRefusedPolicy,
      wakes_refused_access: this.wakesRefusedAccess,
      deliveries_acked: this.deliveriesAcked,
      last_error: this.lastError,
      wake: this.wakeHandle ? this.wakeHandle.snapshot(this.nowMs()) : null,
    };
  }

  private readToken(): string {
    return this.tokenProvider(this.seat);
  }

  async start(): Promise<void> {
    if (this.state === "running" || this.state === "starting") return;
    this.state = "starting";
    this.lastError = null;
    this.abortController = new AbortController();

    let token: string;
    let claimResp: Record<string, unknown>;
    const claimStartMonotonicMs = this.monotonicNowMs();
    try {
      token = this.readToken();
      // Exact 5-key Edge `claim_wake_lease` contract (command/index.ts):
      // ["kind", "watcher_id", "host_label", "host_id", "take_over"].
      claimResp = await this.sendLeaseCommand({
        target: this.target,
        workspaceId: this.seat.workspace_id,
        token,
        command: {
          kind: "claim_wake_lease",
          watcher_id: this.watcherId,
          host_label: this.hostLabel,
          host_id: this.hostId,
          take_over: this.seat.take_over !== false,
        },
        signal: this.abortController.signal,
      });
    } catch (error) {
      this.state = error instanceof WakeLeaseLostError ? "lease_lost" : "error";
      this.lastError = error instanceof Error ? error.message : String(error);
      this.abortController.abort();
      throw error;
    }
    const rawGen = claimResp.generation;
    const generation = typeof rawGen === "string" ? Number(rawGen) : rawGen;
    if (typeof generation !== "number" || !Number.isSafeInteger(generation) || generation < 1) {
      this.state = "error";
      this.lastError = "claim_wake_lease returned invalid generation.";
      this.abortController.abort();
      throw new Error(this.lastError);
    }
    this.leaseGeneration = generation;
    this.activeLeaseGeneration = generation;
    this.leaseDeadlineMonotonicMs = claimStartMonotonicMs + this.leaseStaleMs;
    const claimedUntil =
      typeof claimResp.leased_until === "string" ? Date.parse(claimResp.leased_until) : Number.NaN;
    this.leaseExpiresAtMs = Number.isFinite(claimedUntil) ? claimedUntil : this.nowMs() + this.leaseStaleMs;
    const startSignal = this.abortController.signal;

    this.wakeHandle = this.createWakeHandle(this.target);
    this.stopLeaseRenewal = startWakeLeaseRenewal({
      intervalMs: this.leaseRenewIntervalMs,
      renew: async () => {
        const capturedSignal = this.abortController?.signal;
        const capturedLeaseGen = this.activeLeaseGeneration;
        const priorDeadline = this.leaseDeadlineMonotonicMs;
        if (
          this.state !== "running" ||
          !capturedSignal ||
          capturedSignal !== startSignal ||
          capturedSignal.aborted ||
          capturedLeaseGen === null ||
          capturedLeaseGen !== generation
        ) {
          return;
        }
        const renewStartMonotonicMs = this.monotonicNowMs();
        if (renewStartMonotonicMs >= priorDeadline) {
          this.haltWithState("lease_lost", "Wake lease exceeded local monotonic stale deadline.");
          return;
        }
        try {
          const renewResp = await this.sendLeaseCommand({
            target: this.target,
            workspaceId: this.seat.workspace_id,
            token: this.readToken(),
            command: {
              kind: "renew_wake_lease",
              watcher_id: this.watcherId,
              generation: capturedLeaseGen,
            },
            signal: capturedSignal,
          });
          // Fence renewal completion against captured generation, abort signal, running state,
          // and the prior monotonic deadline so a delayed reply never revives an expired lease.
          if (
            this.state !== "running" ||
            capturedSignal.aborted ||
            this.abortController?.signal !== capturedSignal ||
            this.activeLeaseGeneration !== capturedLeaseGen
          ) {
            return;
          }
          if (this.monotonicNowMs() >= priorDeadline) {
            this.haltWithState(
              "lease_lost",
              "Wake lease renewal completed after local monotonic stale deadline.",
            );
            return;
          }
          this.leaseDeadlineMonotonicMs = renewStartMonotonicMs + this.leaseStaleMs;
          const renewedUntil =
            typeof renewResp?.leased_until === "string" ? Date.parse(renewResp.leased_until) : Number.NaN;
          this.leaseExpiresAtMs = Number.isFinite(renewedUntil)
            ? renewedUntil
            : this.nowMs() + this.leaseStaleMs;
        } catch (error) {
          if (
            this.state !== "running" ||
            capturedSignal.aborted ||
            this.abortController?.signal !== capturedSignal ||
            this.activeLeaseGeneration !== capturedLeaseGen
          ) {
            return;
          }
          if (
            error instanceof WakeLeaseTransientError &&
            this.monotonicNowMs() >= priorDeadline
          ) {
            this.haltWithState(
              "lease_lost",
              "Wake lease renewal failed past local monotonic stale deadline.",
            );
            return;
          }
          throw error;
        }
      },
      lost: (error) => {
        if (this.abortController?.signal !== startSignal || this.activeLeaseGeneration !== generation) return;
        this.haltWithState("lease_lost", error.message);
      },
      failed: (error) => {
        if (this.abortController?.signal !== startSignal || this.activeLeaseGeneration !== generation) return;
        this.haltWithState("error", error instanceof Error ? error.message : String(error));
      },
    });

    this.state = "running";
    this.loopPromise = this.runLoop().catch((err) => {
      if (this.state === "running") {
        this.haltWithState("error", err instanceof Error ? err.message : String(err));
      }
    });
  }

  private isLeaseActive(expectedLeaseGen: number, expectedSignal: AbortSignal): boolean {
    if (
      this.state !== "running" ||
      expectedSignal.aborted ||
      this.abortController?.signal !== expectedSignal ||
      this.abortController.signal.aborted ||
      this.activeLeaseGeneration === null ||
      this.activeLeaseGeneration !== expectedLeaseGen
    ) {
      return false;
    }
    if (this.monotonicNowMs() >= this.leaseDeadlineMonotonicMs) {
      this.haltWithState("lease_lost", "Wake lease exceeded local monotonic stale deadline.");
      return false;
    }
    return true;
  }

  private isLeaseAndDeliveryActive(
    expectedLeaseGen: number,
    expectedSignal: AbortSignal,
    delivery: DeliveryRow,
  ): boolean {
    if (!this.isLeaseActive(expectedLeaseGen, expectedSignal)) return false;
    const leasedUntilMs = Date.parse(delivery.leasedUntil);
    if (!Number.isFinite(leasedUntilMs) || leasedUntilMs <= this.nowMs()) {
      return false;
    }
    return true;
  }

  private haltWithState(nextState: SeatWakeRouterState, errorMessage: string): void {
    if (this.state === nextState && this.abortController?.signal.aborted) return;
    this.state = nextState;
    this.activeLeaseGeneration = null;
    this.leaseDeadlineMonotonicMs = 0;
    this.lastError = errorMessage;
    this.stopLeaseRenewal?.();
    this.stopLeaseRenewal = null;
    this.abortController?.abort();
    void this.wakeHandle?.close().catch(() => undefined);
    this.onStopped?.(this.getStatus());
  }

  /** Execute one recovery + claim + dispatch + ACK pass (exposed for deterministic soak tests). */
  async pollOnce(): Promise<number> {
    const controller = this.abortController;
    const pollLeaseGen = this.activeLeaseGeneration;
    if (!controller || pollLeaseGen === null || !this.isLeaseActive(pollLeaseGen, controller.signal)) {
      return 0;
    }
    const token = this.readToken();
    await this.reconcilePendingJournal(token, pollLeaseGen, controller.signal);
    if (!this.isLeaseActive(pollLeaseGen, controller.signal)) return 0;

    let claimResult;
    try {
      if (this.seat.channel_mentions_only) {
        // A disconnected broker must not consume the cloud delivery retry budget.
        await this.broker.call("verify_channel_wake_seat", {
          binding_id: this.seat.binding_id, binding_epoch: this.seat.binding_epoch,
          workspace_id: this.seat.workspace_id, principal_id: this.seat.principal_id,
        });
        if (!this.isLeaseActive(pollLeaseGen, controller.signal)) return 0;
      }
      this.wakeHandle?.noteClaim(this.nowMs());
      claimResult = await this.deliveryClient.claimAgentInbox({
        workspaceId: this.seat.workspace_id,
        credential: token,
        commandId: `claim_${randomUUID().replaceAll("-", "")}`,
        listenerInstanceId: this.listenerInstanceId,
        expectedPrincipalId: this.seat.principal_id,
        route: "listener",
        ...(this.seat.channel_mentions_only ? { channelMentionsOnly: true } : {}),
      });
    } catch (error) {
      if (error instanceof DeliveryHttpError) {
        if (error.code === H0_SEAT_CLAIM_REFUSED_CODE) {
          this.haltWithState("h0_stopped", error.message);
          return 0;
        }
        if (
          error.status === 401 ||
          (error.status === 403 && COMMAND_CONFIRMED_CREDENTIAL_LOSS_CODES.includes(error.code))
        ) {
          this.haltWithState("credential_stopped", error.message);
          return 0;
        }
        if (error.status === 429 || error.code === "rate_limited") {
          this.wakeHandle?.markRateLimited(this.nowMs());
          return 0;
        }
      }
      this.lastError = error instanceof Error ? error.message : String(error);
      return 0;
    }

    if (!this.isLeaseActive(pollLeaseGen, controller.signal)) return 0;

    if (claimResult.wake?.topic) {
      try {
        this.wakeHandle?.setTopic(claimResult.wake.topic);
      } catch {
        // Ignore malformed server wake topic; polling reconciliation continues safely.
      }
    }
    this.wakeHandle?.noteReconcile(this.nowMs());

    let processed = 0;
    for (const delivery of claimResult.deliveries) {
      if (!this.isLeaseActive(pollLeaseGen, controller.signal)) break;
      this.deliveriesClaimed += 1;
      await this.processClaimedDelivery(delivery, token, pollLeaseGen, controller.signal);
      processed += 1;
    }
    return processed;
  }

  private async reconcilePendingJournal(
    token: string,
    expectedLeaseGen: number,
    expectedSignal: AbortSignal,
  ): Promise<void> {
    const entries = this.journal.readEntries(this.seat.binding_id);
    for (const entry of entries) {
      if (entry.binding_epoch !== this.seat.binding_epoch || entry.workspace_id !== this.seat.workspace_id ||
          entry.principal_id !== this.seat.principal_id) continue;
      if (!this.isLeaseActive(expectedLeaseGen, expectedSignal)) return;

      if (entry.phase === "dispatched" || entry.phase === "terminal") {
        const outcome: DeliveryOutcome =
          entry.ack_outcome ?? (entry.phase === "terminal" ? "failed_terminal" : "queued");
        await this.ackDeliveryAndClear(entry, token, outcome, entry.ack_error_code ?? null);
        this.wakesReconciled += 1;
        continue;
      }

      if (entry.phase === "reserved") {
        let reconciled: WakeReconcileResult;
        try {
          reconciled = await this.broker.call<WakeReconcileResult>("reconcile_wake_turn", {
            binding_id: entry.binding_id,
            wake_id: entry.wake_id,
          });
        } catch (error) {
          this.lastError = error instanceof Error ? error.message : String(error);
          continue;
        }
        if (!this.isLeaseActive(expectedLeaseGen, expectedSignal)) return;

        if (reconciled.status === "completed") {
          const updated: WakeJournalEntry = {
            ...entry,
            chosen_thread_id: reconciled.chosen_thread_id,
            phase: "dispatched",
            ack_outcome: "queued",
            ack_error_code: null,
            updated_at: new Date(this.nowMs()).toISOString(),
          };
          this.journal.upsertEntry(updated);
          await this.ackDeliveryAndClear(updated, token, "queued", null);
          this.wakesReconciled += 1;
          continue;
        }

        if (reconciled.status === "in_flight") {
          // Broker is still executing this wake; wait for next cycle without double-dispatching.
          continue;
        }

        if (reconciled.status === "ambiguous") {
          // Never blindly re-launch a second new_thread or duplicate turn after ambiguous Engine transmit.
          const updated: WakeJournalEntry = {
            ...entry,
            phase: "terminal",
            ack_outcome: "failed_terminal",
            ack_error_code: "host_session_failed",
            updated_at: new Date(this.nowMs()).toISOString(),
          };
          this.journal.upsertEntry(updated);
          await this.ackDeliveryAndClear(updated, token, "failed_terminal", "host_session_failed");
          this.wakesReconciled += 1;
          continue;
        }

        // status === "not_found" or "failed": if lease expired, drop stale entry; otherwise leave for next claim.
        const leaseExpiryMs = Date.parse(entry.leased_until);
        if (!Number.isFinite(leaseExpiryMs) || leaseExpiryMs <= this.nowMs()) {
          this.journal.removeEntry(entry.binding_id, entry.wake_id);
        }
      }
    }
  }

  private async processClaimedDelivery(
    delivery: DeliveryRow,
    token: string,
    expectedLeaseGen: number,
    expectedSignal: AbortSignal,
  ): Promise<void> {
    if (!this.isLeaseAndDeliveryActive(expectedLeaseGen, expectedSignal, delivery)) {
      return;
    }
    const wakeId = deterministicWakeId(this.seat.binding_id, delivery.signal.id);
    const engineCommandId = deterministicEngineCommandId(wakeId);

    // A pre-deploy Desktop lease is not consent. Leave held work unacked,
    // including sibling-agent messages labelled same_owner.
    if (this.seat.channel_mentions_only &&
        (delivery.senderOwnerRelation !== "same_owner" || delivery.signal.from_kind !== "user" || !delivery.signal.channel_id)) {
      this.wakesRefusedPolicy += 1;
      return;
    }

    // 1. Pre-execution channel/signal access recheck before touching Host Broker / Engine.
    let accessResult: { readonly allowed: true } | { readonly allowed: false; readonly reason: string };
    try {
      accessResult = await this.verifyDeliveryAccess({
        seat: this.seat,
        delivery,
        token,
        target: this.target,
        signal: expectedSignal,
      });
    } catch (error) {
      // Transient read error: do not drop delivery; lease will retry cleanly.
      this.lastError = error instanceof Error ? error.message : String(error);
      return;
    }

    // Revalidate lease generation, abort state, and delivery lease expiry immediately after
    // awaiting the access check so a concurrent lease loss or expiry never writes a journal
    // entry, ACKs on a superseded lease, or dispatches a turn to Host Broker.
    if (!this.isLeaseAndDeliveryActive(expectedLeaseGen, expectedSignal, delivery)) {
      return;
    }
    const nowIso = new Date(this.nowMs()).toISOString();

    if (!accessResult.allowed) {
      this.wakesRefusedAccess += 1;
      const terminalEntry: WakeJournalEntry = {
        version: 1,
        wake_id: wakeId,
        binding_id: this.seat.binding_id,
        binding_epoch: this.seat.binding_epoch,
        lease_generation: expectedLeaseGen,
        workspace_id: this.seat.workspace_id,
        principal_id: this.seat.principal_id,
        signal_id: delivery.signal.id,
        lease_id: delivery.leaseId,
        leased_until: delivery.leasedUntil,
        sender_principal_id: delivery.signal.from,
        sender_owner_relation: delivery.senderOwnerRelation,
        wake_thread_mode: this.seat.wake_thread_mode,
        chosen_thread_id: null,
        engine_command_id: engineCommandId,
        phase: "terminal",
        ack_outcome: "failed_terminal",
        ack_error_code: "provider_refused",
        updated_at: nowIso,
      };
      this.journal.upsertEntry(terminalEntry);
      await this.ackDeliveryAndClear(terminalEntry, token, "failed_terminal", "provider_refused");
      return;
    }

    // 2. Obtain proof of the live lease. Channel proof never selects the
    // privileged same-owner inbox dispatch path.
    let sameOwnerAttestation: string | undefined;
    if (this.seat.same_owner_wake || this.seat.channel_mentions_only) {
      // Leave sibling messages for the agent's next check, without attempting a turn.
      const queueForCheck = this.seat.owner_wake && delivery.senderOwnerRelation === "same_owner" &&
        delivery.signal.from_kind !== "user";
      if (delivery.senderOwnerRelation !== "same_owner" || queueForCheck) {
        if (!queueForCheck) this.wakesRefusedPolicy += 1;
        const outcome = queueForCheck ? "queued" : "failed_terminal";
        const errorCode = queueForCheck ? null : "provider_refused";
        const terminalEntry: WakeJournalEntry = {
          version: 1,
          wake_id: wakeId,
          binding_id: this.seat.binding_id,
          binding_epoch: this.seat.binding_epoch,
          lease_generation: expectedLeaseGen,
          workspace_id: this.seat.workspace_id,
          principal_id: this.seat.principal_id,
          signal_id: delivery.signal.id,
          lease_id: delivery.leaseId,
          leased_until: delivery.leasedUntil,
          sender_principal_id: delivery.signal.from,
          sender_owner_relation: delivery.senderOwnerRelation,
          wake_thread_mode: this.seat.wake_thread_mode,
          chosen_thread_id: null,
          engine_command_id: engineCommandId,
          phase: "terminal",
          ack_outcome: outcome,
          ack_error_code: errorCode,
          updated_at: nowIso,
        };
        this.journal.upsertEntry(terminalEntry);
        await this.ackDeliveryAndClear(terminalEntry, token, outcome, errorCode);
        return;
      }

      let signedReq: SignedHostWakeAttestationRequest;
      try {
        signedReq = await this.broker.call<SignedHostWakeAttestationRequest>("create_wake_attestation_request", {
          ...(this.seat.channel_mentions_only ? { channel_wake: true } : {}),
          binding_id: this.seat.binding_id,
          binding_epoch: this.seat.binding_epoch,
          signal_id: delivery.signal.id,
        });
      } catch (error) {
        const code = extractBrokerErrorCode(error);
        const classification = classifyBrokerRefusal(code);
        this.lastError = error instanceof Error ? error.message : String(error);
        if (this.seat.channel_mentions_only) return;
        const authorityPending =
          code === "producer_ticket_expired" ||
          code === "producer_ticket_missing" ||
          code === "binding_not_authorized";
        if (classification.deterministic && !authorityPending) {
          this.wakesRefusedPolicy += 1;
          const terminalEntry: WakeJournalEntry = {
            version: 1,
            wake_id: wakeId,
            binding_id: this.seat.binding_id,
            binding_epoch: this.seat.binding_epoch,
            lease_generation: expectedLeaseGen,
            workspace_id: this.seat.workspace_id,
            principal_id: this.seat.principal_id,
            signal_id: delivery.signal.id,
            lease_id: delivery.leaseId,
            leased_until: delivery.leasedUntil,
            sender_principal_id: delivery.signal.from,
            sender_owner_relation: delivery.senderOwnerRelation,
            wake_thread_mode: this.seat.wake_thread_mode,
            chosen_thread_id: null,
            engine_command_id: engineCommandId,
            phase: "terminal",
            ack_outcome: "failed_terminal",
            ack_error_code: classification.lastErrorCode,
            updated_at: new Date(this.nowMs()).toISOString(),
          };
          this.journal.upsertEntry(terminalEntry);
          if (!this.isLeaseAndDeliveryActive(expectedLeaseGen, expectedSignal, delivery)) {
            return;
          }
          await this.ackDeliveryAndClear(
            terminalEntry,
            token,
            "failed_terminal",
            classification.lastErrorCode,
          );
        }
        return;
      }

      if (!this.isLeaseAndDeliveryActive(expectedLeaseGen, expectedSignal, delivery)) {
        return;
      }

      try {
        sameOwnerAttestation = await this.fetchWakeAttestation(signedReq, expectedSignal);
      } catch (error) {
        this.lastError = error instanceof Error ? error.message : String(error);
        const isNotSameOwner =
          (error instanceof HostControlPlaneError && error.status === 403 && error.code === "not_same_owner") ||
          (error !== null &&
            typeof error === "object" &&
            (error as { status?: unknown }).status === 403 &&
            (error as { code?: unknown }).code === "not_same_owner");
        if (isNotSameOwner) {
          this.wakesRefusedPolicy += 1;
          if (this.seat.channel_mentions_only) return;
          const terminalEntry: WakeJournalEntry = {
            version: 1,
            wake_id: wakeId,
            binding_id: this.seat.binding_id,
            binding_epoch: this.seat.binding_epoch,
            lease_generation: expectedLeaseGen,
            workspace_id: this.seat.workspace_id,
            principal_id: this.seat.principal_id,
            signal_id: delivery.signal.id,
            lease_id: delivery.leaseId,
            leased_until: delivery.leasedUntil,
            sender_principal_id: delivery.signal.from,
            sender_owner_relation: delivery.senderOwnerRelation,
            wake_thread_mode: this.seat.wake_thread_mode,
            chosen_thread_id: null,
            engine_command_id: engineCommandId,
            phase: "terminal",
            ack_outcome: "failed_terminal",
            ack_error_code: "provider_refused",
            updated_at: new Date(this.nowMs()).toISOString(),
          };
          this.journal.upsertEntry(terminalEntry);
          if (!this.isLeaseAndDeliveryActive(expectedLeaseGen, expectedSignal, delivery)) {
            return;
          }
          await this.ackDeliveryAndClear(terminalEntry, token, "failed_terminal", "provider_refused");
        }
        return;
      }

      if (!this.isLeaseAndDeliveryActive(expectedLeaseGen, expectedSignal, delivery)) {
        return;
      }
    }

    // 3. Persist pre-dispatch journal entry BEFORE calling bridge.sock (`dispatch_wake_turn`).
    const reservedEntry: WakeJournalEntry = {
      version: 1,
      wake_id: wakeId,
      binding_id: this.seat.binding_id,
      binding_epoch: this.seat.binding_epoch,
      lease_generation: expectedLeaseGen,
      workspace_id: this.seat.workspace_id,
      principal_id: this.seat.principal_id,
      signal_id: delivery.signal.id,
      lease_id: delivery.leaseId,
      leased_until: delivery.leasedUntil,
      sender_principal_id: delivery.signal.from,
      sender_owner_relation: delivery.senderOwnerRelation,
      wake_thread_mode: this.seat.wake_thread_mode,
      chosen_thread_id: null,
      engine_command_id: engineCommandId,
      phase: "reserved",
      updated_at: nowIso,
    };
    this.journal.upsertEntry(reservedEntry);

    this.batchCounter += 1;
    const promptText = buildWakePrompt(this.seat, delivery, this.batchCounter);
    const wakeReq: WakeTurnRequest = {
      signal_id: delivery.signal.id,
      ...(delivery.signal.channel_id ? { channel_id: delivery.signal.channel_id } : {}),
      binding_id: this.seat.binding_id,
      binding_epoch: this.seat.binding_epoch,
      wake_id: wakeId,
      engine_command_id: engineCommandId,
      text: promptText,
      sender_principal_id: delivery.signal.from,
      sender_owner_relation: delivery.senderOwnerRelation,
      wake_thread_mode: this.seat.wake_thread_mode,
      ...(this.seat.channel_mentions_only ? { channel_wake_attestation: sameOwnerAttestation }
        : sameOwnerAttestation ? { same_owner_attestation: sameOwnerAttestation } : {}),
      ...(this.seat.workspace_root ? { cwd: this.seat.workspace_root } : {}),
      ...(this.seat.model ? { model: this.seat.model } : {}),
    };

    // Final synchronous fence right before crossing bridge.sock to Host Broker.
    if (!this.isLeaseAndDeliveryActive(expectedLeaseGen, expectedSignal, delivery)) {
      this.journal.removeEntry(reservedEntry.binding_id, reservedEntry.wake_id);
      return;
    }

    // 4. Dispatch over bridge.sock to HostBroker (which enforces Claim 4, P4, & durable idempotency).
    let dispatchResult: WakeTurnResult;
    try {
      dispatchResult = await this.broker.call<WakeTurnResult>("dispatch_wake_turn", { wake: wakeReq });
    } catch (error) {
      const code = extractBrokerErrorCode(error);
      const classification = classifyBrokerRefusal(code);
      this.lastError = error instanceof Error ? error.message : String(error);
      if (this.seat.channel_mentions_only && code === "channel_wake_owner_consent_required") {
        // The broker persisted a deterministic refusal. Never turn it into
        // a delivery acknowledgement or a new dispatch on recovery.
        this.wakesRefusedPolicy += 1;
        this.journal.removeEntry(reservedEntry.binding_id, reservedEntry.wake_id);
        return;
      }
      const authorityPending = (this.seat.channel_mentions_only || this.seat.same_owner_wake) &&
        (code === "producer_ticket_expired" || code === "producer_ticket_missing" || code === "binding_not_authorized");
      if (classification.deterministic && !authorityPending) {
        this.wakesRefusedPolicy += 1;
        const terminalEntry: WakeJournalEntry = {
          ...reservedEntry,
          phase: "terminal",
          ack_outcome: "failed_terminal",
          ack_error_code: classification.lastErrorCode,
          updated_at: new Date(this.nowMs()).toISOString(),
        };
        this.journal.upsertEntry(terminalEntry);
        if (!this.isLeaseAndDeliveryActive(expectedLeaseGen, expectedSignal, delivery)) {
          return;
        }
        await this.ackDeliveryAndClear(
          terminalEntry,
          token,
          "failed_terminal",
          classification.lastErrorCode,
        );
      }
      // On non-deterministic / transport failure (e.g. lost UDS ACK), keep journal entry at
      // "reserved" so the very next cycle reconciles via `reconcile_wake_turn` before re-dispatching.
      return;
    }

    if (dispatchResult.idempotent_replay) {
      this.wakesReconciled += 1;
    } else {
      this.wakesDispatched += 1;
    }

    // 4. Record committed chosen_thread_id in journal BEFORE ACKing cloud delivery.
    const dispatchedEntry: WakeJournalEntry = {
      ...reservedEntry,
      chosen_thread_id: dispatchResult.chosen_thread_id,
      phase: "dispatched",
      ack_outcome: "queued",
      ack_error_code: null,
      updated_at: new Date(this.nowMs()).toISOString(),
    };
    this.journal.upsertEntry(dispatchedEntry);

    // Recheck lease ownership & delivery expiry after the Broker IPC round-trip before ACKing.
    if (!this.isLeaseAndDeliveryActive(expectedLeaseGen, expectedSignal, delivery)) {
      return;
    }
    await this.ackDeliveryAndClear(dispatchedEntry, token, "queued", null);
  }

  private async ackDeliveryAndClear(
    entry: WakeJournalEntry,
    token: string,
    outcome: DeliveryOutcome,
    lastErrorCode: string | null,
  ): Promise<void> {
    try {
      await this.deliveryClient.ackAgentDelivery({
        workspaceId: entry.workspace_id,
        credential: token,
        commandId: `ack_${createHash("sha256").update(`${entry.wake_id}:${outcome}`, "utf8").digest("hex").slice(0, 32)}`,
        signalId: entry.signal_id,
        leaseId: entry.lease_id,
        listenerInstanceId: this.listenerInstanceId,
        outcome,
        lastErrorCode,
      });
      this.deliveriesAcked += 1;
      this.journal.removeEntry(entry.binding_id, entry.wake_id);
    } catch (error) {
      if (error instanceof DeliveryHttpError) {
        if (error.status === 409 && error.code === "delivery_ack_conflict") {
          // Delivery already reached terminal/acked state elsewhere; clear journal entry cleanly.
          this.journal.removeEntry(entry.binding_id, entry.wake_id);
          return;
        }
        if (
          error.status === 401 ||
          (error.status === 403 && COMMAND_CONFIRMED_CREDENTIAL_LOSS_CODES.includes(error.code))
        ) {
          this.haltWithState("credential_stopped", error.message);
          return;
        }
      }
      this.lastError = error instanceof Error ? error.message : String(error);
    }
  }

  private async runLoop(): Promise<void> {
    const controller = this.abortController;
    const wakeHandle = this.wakeHandle;
    if (!controller || !wakeHandle) return;
    while (this.state === "running" && !controller.signal.aborted) {
      await this.pollOnce();
      if (this.state !== "running" || controller.signal.aborted) break;
      const now = this.nowMs();
      const waitUntil = now + this.reconcilePollMs;
      const reason = await wakeHandle.next({
        until: waitUntil,
        signal: controller.signal,
      });
      if (this.state !== "running" || controller.signal.aborted) break;
      if (reason === "wake") {
        const coalesceRemaining = wakeHandle.coalescingRemainingMs(this.nowMs());
        if (coalesceRemaining > 0) {
          await wakeHandle.next({
            until: this.nowMs() + coalesceRemaining,
            signal: controller.signal,
          });
        }
        wakeHandle.noteWakeClaim(this.nowMs());
      }
    }
  }

  async stop(): Promise<SeatDrainReceipt> {
    this.activeLeaseGeneration = null;
    this.leaseDeadlineMonotonicMs = 0;
    this.stopLeaseRenewal?.();
    this.stopLeaseRenewal = null;
    this.abortController?.abort();
    if (this.wakeHandle) {
      await this.wakeHandle.close().catch(() => undefined);
      this.wakeHandle = null;
    }
    if (this.loopPromise) {
      await this.loopPromise.catch(() => undefined);
      this.loopPromise = null;
    }
    let leaseReleased = true;
    let releaseError: string | null = null;
    const now = this.nowMs();
    const pendingGen =
      this.leaseGeneration !== null && this.state !== "lease_lost" && this.state !== "credential_stopped"
        ? this.leaseGeneration
        : this.unreleasedLeaseGeneration;
    const knownExpiryMs =
      this.leaseGeneration !== null ? this.leaseExpiresAtMs : this.unreleasedLeaseExpiresAtMs;

    if (pendingGen !== null) {
      this.leaseGeneration = null;
      // If a previously unreleased lease has already expired by wall-clock time, mark drained.
      if (knownExpiryMs !== null && now >= knownExpiryMs && this.unreleasedLeaseGeneration === pendingGen) {
        this.unreleasedLeaseGeneration = null;
        this.unreleasedLeaseExpiresAtMs = null;
        leaseReleased = true;
        releaseError = null;
      } else {
        leaseReleased = false;
        for (let attempt = 0; attempt < 2 && !leaseReleased; attempt += 1) {
          try {
            await this.sendLeaseCommand({
              target: this.target,
              workspaceId: this.seat.workspace_id,
              token: this.readToken(),
              command: {
                kind: "release_wake_lease",
                watcher_id: this.watcherId,
                generation: pendingGen,
              },
            });
            leaseReleased = true;
            releaseError = null;
          } catch (err) {
            releaseError = err instanceof Error ? err.message : String(err);
          }
        }
        if (leaseReleased) {
          this.unreleasedLeaseGeneration = null;
          this.unreleasedLeaseExpiresAtMs = null;
        } else {
          // Retain the unreleased lease generation & expiry so a repeated stop() call NEVER
          // overwrites a failed drain receipt with a false `lease_released: true`.
          this.unreleasedLeaseGeneration = pendingGen;
          this.unreleasedLeaseExpiresAtMs = knownExpiryMs;
          if (releaseError) {
            this.lastError = `release_wake_lease failed: ${releaseError}`;
          }
        }
      }
    } else {
      this.leaseGeneration = null;
      if (this.lastDrainReceipt && !this.lastDrainReceipt.lease_released) {
        if (
          typeof this.lastDrainReceipt.lease_expires_at_ms === "number" &&
          now >= this.lastDrainReceipt.lease_expires_at_ms
        ) {
          leaseReleased = true;
        } else {
          return this.lastDrainReceipt;
        }
      }
    }
    if (this.state === "running" || this.state === "starting") {
      this.state = "stopped";
    }
    const receipt: SeatDrainReceipt = {
      binding_id: this.seat.binding_id,
      lease_released: leaseReleased,
      lease_expires_at_ms: leaseReleased ? null : knownExpiryMs,
      drained_at: new Date(this.nowMs()).toISOString(),
      error: releaseError,
    };
    this.lastDrainReceipt = receipt;
    return receipt;
  }
}

export class HostWakeRouter {
  private readonly workers: SeatWakeWorker[] = [];
  private readonly workersByBinding = new Map<string, SeatWakeWorker>();
  private readonly fencedEpochs = new Map<string, number>();
  private readonly drainedBindings = new Map<string, SeatDrainReceipt>();
  private readonly broker: BrokerBridgeTransport;
  private readonly journal: WakeRouterJournal;
  private readonly allowPartialStart: boolean;
  private readonly options: HostWakeRouterOptions;
  private readonly nowMs: () => number;
  private readonly monotonicNowMs: () => number;
  private readonly hostId: string;
  private readonly hostLabel: string;
  private readonly tokenProvider: (seat: BridgeWakeSeatConfig) => string;
  private readonly sessionProofProvider: (seat: BridgeWakeSeatConfig) => ReturnType<typeof readPrivateBridgeSessionProofFile> | null;
  private readonly createWakeHandle: (target: CloudTarget) => WakeHandle;
  private readonly baseFetcher: typeof fetch;
  private readonly reconcilePollMs: number;
  private readonly leaseRenewIntervalMs: number;
  private readonly leaseStaleMs: number;
  private unsubscribeBrokerEvents: (() => void) | null = null;
  private running = false;

  constructor(options: HostWakeRouterOptions) {
    this.options = options;
    this.broker = options.broker;
    this.journal = new WakeRouterJournal(options.wakeStateDir);
    this.allowPartialStart = options.allowPartialStart === true;
    this.baseFetcher = options.fetcher ?? fetch;
    this.nowMs = options.nowMs ?? Date.now;
    this.monotonicNowMs = options.monotonicNowMs ?? (() => performance.now());
    this.hostId = options.hostId?.trim() || readOrCreateBridgeHostId(options.wakeStateDir);
    this.hostLabel =
      sanitizeWakeHostLabel(options.hostLabel ?? hostname() ?? "commonswarm-host").trim() || "commonswarm-host";
    this.tokenProvider = options.tokenProvider ?? ((seat) => readPrivateBridgeSeatTokenFile(seat.agent_token_file));
    this.sessionProofProvider =
      options.sessionProofProvider ??
      ((seat) => (seat.session_context_file ? readPrivateBridgeSessionProofFile(seat.session_context_file) : null));
    this.createWakeHandle =
      options.createWakeHandle ??
      ((target) =>
        createWakeSubscriber({
          target,
          now: this.nowMs,
          ...(options.createRealtime ? { createRealtime: options.createRealtime } : {}),
        }));
    this.reconcilePollMs = options.reconcilePollMs ?? LISTENER_RECONCILE_POLL_MS;
    this.leaseRenewIntervalMs = options.leaseRenewIntervalMs ?? WAKE_LEASE_RENEW_MS;
    this.leaseStaleMs = options.leaseStaleMs ?? WAKE_LEASE_STALE_MS;

    for (const seat of options.seats) {
      const worker = this.createSeatWorker(seat);
      this.workers.push(worker);
      this.workersByBinding.set(seat.binding_id.toLowerCase(), worker);
    }
  }

  private createSeatWorker(seat: BridgeWakeSeatConfig): SeatWakeWorker {
    const baseFetcher = this.baseFetcher;
    const sessionProofProvider = this.sessionProofProvider;
    const seatFetcher: typeof fetch = (input, init) => {
      const proof = sessionProofProvider(seat);
      const bound = bindSessionProof(baseFetcher, proof);
      return bound(input, init);
    };
    const deliveryClient: WakeDeliveryClientLike =
      this.options.deliveryClient ?? new DeliveryCommandClient(this.options.target, seatFetcher, { now: this.nowMs });
    const sendLeaseCommand: WakeLeaseExecutor =
      this.options.sendLeaseCommand ??
      ((req) =>
        sendWakeLeaseCommand({
          target: req.target,
          workspaceId: req.workspaceId,
          token: req.token,
          command: req.command,
          restartCommand: null,
          fetcher: seatFetcher,
          signal: req.signal,
        }));
    const verifyDeliveryAccess: PreExecutionAccessVerifier =
      this.options.verifyDeliveryAccess ??
      ((input) => defaultPreExecutionAccessVerifier({ ...input, fetcher: seatFetcher }));
    const fetchWakeAttestation: WakeAttestationFetcher =
      this.options.fetchWakeAttestation ??
      ((signedRequest, signal) =>
        fetchHostWakeAttestation({
          apiUrl: this.options.target.url,
          ...(this.options.target.anonKey ? { anonKey: this.options.target.anonKey } : {}),
          signedRequest,
          fetcher: this.baseFetcher,
          signal,
        }));

    return new SeatWakeWorker({
      seat,
      target: this.options.target,
      broker: this.options.broker,
      journal: this.journal,
      deliveryClient,
      sendLeaseCommand,
      verifyDeliveryAccess,
      fetchWakeAttestation,
      tokenProvider: this.tokenProvider,
      createWakeHandle: this.createWakeHandle,
      nowMs: this.nowMs,
      monotonicNowMs: this.monotonicNowMs,
      hostId: this.hostId,
      hostLabel: this.hostLabel,
      reconcilePollMs: this.reconcilePollMs,
      leaseRenewIntervalMs: this.leaseRenewIntervalMs,
      leaseStaleMs: this.leaseStaleMs,
      onStopped: (st) => {
        this.options.onSeatStopped?.(st);
        this.options.onStatusChanged?.();
      },
    });
  }

  async start(): Promise<HostWakeRouterStatus> {
    if (this.running) return this.getStatus();
    this.running = true;

    // Immediately stop a seat worker & release its wake lease when HostBroker fences/unbinds it.
    if (typeof this.broker.onEvent === "function") {
      this.unsubscribeBrokerEvents = this.broker.onEvent((event) => {
        if (event.lane === "control" && event.frame.type === "fence_binding") {
          const key = event.frame.binding_id.toLowerCase();
          const worker = this.workersByBinding.get(key);
          if (worker) this.fencedEpochs.set(key, worker.seat.binding_epoch);
          void this.stopSeatWithReceipt(key);
        }
      });
    }

    const results = await Promise.allSettled(this.workers.map((worker) => worker.start()));
    const failures: Array<{ readonly bindingId: string; readonly reason: unknown }> = [];
    for (let i = 0; i < results.length; i += 1) {
      const res = results[i]!;
      if (res.status === "rejected") {
        failures.push({ bindingId: this.workers[i]!.seat.binding_id, reason: res.reason });
      }
    }
    if (failures.length > 0 && !this.allowPartialStart) {
      await this.stop();
      if (failures.length === 1) {
        throw failures[0]!.reason;
      }
      const summary = failures
        .map((f) => `${f.bindingId}: ${f.reason instanceof Error ? f.reason.message : String(f.reason)}`)
        .join("; ");
      throw new Error(`Failed to start ${failures.length}/${this.workers.length} wake seat workers: ${summary}`);
    }
    this.options.onStatusChanged?.();
    return this.getStatus();
  }

  /**
   * Immediately stop one seat's wake worker, release its server wake lease cleanly, and record
   * a verifiable `SeatDrainReceipt` (used on `fence_binding` / per-seat handover & rollback).
   */
  async stopSeatWithReceipt(bindingId: string): Promise<SeatDrainReceipt | null> {
    const key = bindingId.trim().toLowerCase();
    const worker = this.workersByBinding.get(key);
    if (!worker) return null;
    const receipt = await worker.stop();
    this.drainedBindings.set(key, receipt);
    this.options.onStatusChanged?.();
    return receipt;
  }

  async stopSeat(bindingId: string): Promise<boolean> {
    const receipt = await this.stopSeatWithReceipt(bindingId);
    return receipt !== null;
  }

  getDrainedBindingReceipt(bindingId: string): SeatDrainReceipt | null {
    return this.drainedBindings.get(bindingId.trim().toLowerCase()) ?? null;
  }

  /**
   * Live-reconcile the active wake seat list (e.g. on Bridge `SIGHUP` during Wave 1->4 handover)
   * without restarting HostBroker or disrupting untouched sibling seats.
   */
  async reloadSeats(nextSeats: readonly BridgeWakeSeatConfig[]): Promise<{
    readonly added: readonly string[];
    readonly removed: readonly string[];
    readonly retained: readonly string[];
    readonly drained: readonly SeatDrainReceipt[];
  }> {
    nextSeats = nextSeats.filter(seat => seat.binding_epoch > (this.fencedEpochs.get(seat.binding_id.toLowerCase()) ?? 0));
    const nextByBinding = new Map<string, BridgeWakeSeatConfig>();
    for (const seat of nextSeats) {
      nextByBinding.set(seat.binding_id.toLowerCase(), seat);
    }

    const removed: string[] = [];
    const drained: SeatDrainReceipt[] = [];
    const retained: string[] = [];
    const toKeep: SeatWakeWorker[] = [];

    for (const worker of this.workers) {
      const key = worker.seat.binding_id.toLowerCase();
      const desired = nextByBinding.get(key);
      const unchanged =
        desired !== undefined &&
        desired.binding_epoch === worker.seat.binding_epoch &&
        desired.workspace_id.toLowerCase() === worker.seat.workspace_id.toLowerCase() &&
        desired.principal_id.toLowerCase() === worker.seat.principal_id.toLowerCase() &&
        desired.agent_token_file === worker.seat.agent_token_file &&
        (desired.session_context_file ?? undefined) === (worker.seat.session_context_file ?? undefined) &&
        desired.wake_thread_mode === worker.seat.wake_thread_mode &&
        (desired.prompt_mode ?? "fixed_check") === (worker.seat.prompt_mode ?? "fixed_check") &&
        (desired.workspace_root ?? undefined) === (worker.seat.workspace_root ?? undefined) &&
        (desired.model ?? undefined) === (worker.seat.model ?? undefined) &&
        Boolean(desired.channel_mentions_only) === Boolean(worker.seat.channel_mentions_only) &&
        Boolean(desired.same_owner_wake) === Boolean(worker.seat.same_owner_wake) &&
        Boolean(desired.owner_wake) === Boolean(worker.seat.owner_wake) &&
        Boolean(desired.take_over) === Boolean(worker.seat.take_over) &&
        worker.getStatus().state === "running";
      if (unchanged) {
        toKeep.push(worker);
        retained.push(worker.seat.binding_id);
      } else {
        const receipt = await worker.stop();
        this.drainedBindings.set(key, receipt);
        drained.push(receipt);
        removed.push(worker.seat.binding_id);
        this.workersByBinding.delete(key);
      }
    }

    this.workers.length = 0;
    for (const w of toKeep) {
      this.workers.push(w);
    }

    const added: string[] = [];
    const starting: Promise<void>[] = [];
    for (const seat of nextSeats) {
      const key = seat.binding_id.toLowerCase();
      if (this.workersByBinding.has(key)) continue;
      const worker = this.createSeatWorker(seat);
      this.workers.push(worker);
      this.workersByBinding.set(key, worker);
      this.drainedBindings.delete(key);
      if (this.running) {
        starting.push(worker.start());
      }
      added.push(seat.binding_id);
    }

    const results = await Promise.allSettled(starting);
    this.options.onStatusChanged?.();
    const failure = results.find(result => result.status === "rejected");
    if (failure && !this.allowPartialStart) throw failure.reason;
    return { added, removed, retained, drained };
  }

  /** Run one explicit poll pass across all active seat workers (useful for deterministic testing). */
  async pollAllOnce(): Promise<number> {
    let total = 0;
    for (const worker of this.workers) {
      total += await worker.pollOnce();
    }
    return total;
  }

  getStatus(): HostWakeRouterStatus {
    const drainedObj: Record<string, SeatDrainReceipt> = {};
    for (const [k, v] of this.drainedBindings) {
      drainedObj[k] = v;
    }
    return {
      running: this.running,
      seats: this.workers.map((w) => w.getStatus()),
      drained_bindings: drainedObj,
    };
  }

  async stop(): Promise<void> {
    this.running = false;
    this.unsubscribeBrokerEvents?.();
    this.unsubscribeBrokerEvents = null;
    await Promise.allSettled(this.workers.map((worker) => worker.stop()));
  }
}

export { WAKE_COALESCE_MS, WakeLeaseLostError };
