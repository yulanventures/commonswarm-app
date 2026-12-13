import { randomUUID } from "node:crypto";
import { join } from "node:path";
import type { CloudTarget } from "../../../../src/cloud/config.js";
import {
  RenewalCredentialCheckError,
  RenewalReauthorisationRequired,
  RenewalRevoked,
  RenewalSuspended,
} from "../../../../src/cloud/renewal.js";
import { AgentSessionError } from "../../../../src/cloud/session-errors.js";
import { followErrorEnvelope, followHttpDetails } from "../../../../src/cloud/signals.js";
import { readSecureJsonFileIfPresent } from "../../../../src/cloud/storage.js";
import { provisionBridgeWakeSeat } from "../../../../src/host/bridge/seat-provisioning.js";
import { WakeSeatsFile } from "./wake-seats.js";
import type { BridgeWakeSeatConfig } from "../../../../src/host/bridge/wake-journal.js";
import type { StoredChannelWakeJob } from "../../../../src/host/broker/replay-store.js";
import { getEffectiveSeatPolicy, type LocalBindingRecord } from "../../../../src/host/broker/policy.js";
import type { BrokerOwnerStatusResult } from "../../../../src/host/cli/owner-ipc.js";
import type { ShellAccountManager, PinnedAccountContext } from "../../../packages/runtime/src/account-manager.ts";
import type { ShellConnectionManager } from "../../../packages/runtime/src/connection-manager.ts";
import type { EmbeddedHostSupervisor } from "./embedded-host.ts";
import { callAuthenticatedOwnerSocket, type ConfirmLocalHostActionFn } from "./local-host-onboarding.js";

export interface ChannelWakeJob extends StoredChannelWakeJob {
  device_id: string;
  owner_user_id: string;
  engine_env_id: string;
  engine_project_id: string;
  engine_thread_id: string | null;
}

export interface DesktopChannelWakeOptions {
  readonly toolsEnabled?: (binding: LocalBindingRecord) => Promise<boolean>;
  readonly nowMs?: () => number;
  readonly timerMs?: number;
  readonly readyInspectIntervalMs?: number;
  readonly provisionRefreshIntervalMs?: number;
  readonly transientBaseBackoffMs?: number;
  readonly transientMaxBackoffMs?: number;
}

interface BridgeStatusReport {
  readonly state?: unknown;
  readonly updated_at?: unknown;
  readonly wake_router?: {
    readonly seats?: ReadonlyArray<Record<string, unknown>>;
  };
}

interface ConvergedSeatState {
  readonly tupleKey: string;
  lastInspectAt: number;
  lastProvisionedAt: number;
  lastReady: boolean;
}

const DEFAULT_TIMER_MS = 20_000;
const DEFAULT_READY_INSPECT_INTERVAL_MS = 60_000;
const DEFAULT_PROVISION_REFRESH_INTERVAL_MS = 5 * 60_000;
const DEFAULT_TRANSIENT_BASE_BACKOFF_MS = 30_000;
const DEFAULT_TRANSIENT_MAX_BACKOFF_MS = 300_000;
const BRIDGE_STATUS_FRESH_MS = 20_000;
const PROBLEM_CODE_RE = /^[a-z0-9_]{1,64}$/;

const TERMINAL_AUTH_401_CODES = new Set([
  "session_expired",
  "session_retired",
  "session_proof_invalid",
  "session_not_managed",
  "unauthenticated",
  "invalid_credential",
  "seat_revoked",
  "reauth_required",
]);

function classifyReconcileError(err: unknown): { readonly terminal: boolean; readonly problem: string } {
  const signalHttp = followHttpDetails(err);
  const signalEnvelope = signalHttp ? followErrorEnvelope(err) : null;
  const status =
    err && typeof err === "object" && "status" in err && typeof (err as { status?: unknown }).status === "number"
      ? (err as { status: number }).status
      : (signalHttp?.status ?? null);
  const rawCode =
    err && typeof err === "object" && "code" in err && typeof (err as { code?: unknown }).code === "string"
      ? (err as { code: string }).code.trim().toLowerCase()
      : err && typeof err === "object" && "reason" in err && typeof (err as { reason?: unknown }).reason === "string"
        ? (err as { reason: string }).reason.trim().toLowerCase()
        : typeof signalEnvelope?.error === "string"
          ? signalEnvelope.error.trim().toLowerCase()
          : "";
  const safeCode = PROBLEM_CODE_RE.test(rawCode) ? rawCode : null;
  if (
    err instanceof AgentSessionError &&
    ["session_expired", "session_retired", "session_proof_invalid", "session_not_managed"].includes(err.code)
  ) {
    return { terminal: true, problem: err.code };
  }
  if (
    err instanceof RenewalRevoked ||
    err instanceof RenewalReauthorisationRequired ||
    err instanceof RenewalSuspended ||
    err instanceof RenewalCredentialCheckError
  ) {
    return { terminal: true, problem: safeCode ?? "reauth_required" };
  }
  if (status === 401 && TERMINAL_AUTH_401_CODES.has(rawCode)) {
    return { terminal: true, problem: safeCode ?? "reauth_required" };
  }
  if (status === 403 || status === 404 || (status === 409 && rawCode === "binding_changed")) {
    return {
      terminal: true,
      problem: safeCode ?? (status === 403 ? "forbidden" : status === 404 ? "not_found" : "binding_changed"),
    };
  }
  return { terminal: false, problem: "provisioning" };
}

function isBridgeSeatRunning(
  report: BridgeStatusReport | null,
  bindingId: string,
  bindingEpoch: number,
  now: number,
): boolean {
  if (!report || report.state !== "running" || typeof report.updated_at !== "string") return false;
  const updatedAt = Date.parse(report.updated_at);
  if (!Number.isFinite(updatedAt) || now - updatedAt >= BRIDGE_STATUS_FRESH_MS) return false;
  return report.wake_router?.seats?.some(
    (row) => row.binding_id === bindingId && row.binding_epoch === bindingEpoch && row.state === "running",
  ) === true;
}

export class DesktopChannelWake {
  private boot: string | null = null;
  private loginId: string | null = null;
  private readonly seats = new Map<string, BridgeWakeSeatConfig>();
  private readonly pending = new Map<string, Promise<void>>();
  private readonly exposureNotices = new Set<string>();
  private readonly declined = new Set<string>();
  private readonly quarantined = new Map<string, string>();
  private readonly transientBackoff = new Map<string, { attempts: number; until: number }>();
  private readonly converged = new Map<string, ConvergedSeatState>();
  private readonly toolsEnabled: DesktopChannelWakeOptions["toolsEnabled"];
  private readonly nowMs: () => number;
  private readonly readyInspectIntervalMs: number;
  private readonly provisionRefreshIntervalMs: number;
  private readonly transientBaseBackoffMs: number;
  private readonly transientMaxBackoffMs: number;
  private readonly timer: ReturnType<typeof setInterval>;
  private stopped = false;
  private scanning: Promise<void> | null = null;

  constructor(private readonly host: EmbeddedHostSupervisor, private readonly accounts: ShellAccountManager,
    private readonly connection: ShellConnectionManager, readonly target: CloudTarget,
    private readonly confirm: ConfirmLocalHostActionFn, options?: DesktopChannelWakeOptions,
    private readonly writer = new WakeSeatsFile(host)) {
    this.toolsEnabled = options?.toolsEnabled;
    this.nowMs = options?.nowMs ?? (() => Date.now());
    this.readyInspectIntervalMs = options?.readyInspectIntervalMs ?? DEFAULT_READY_INSPECT_INTERVAL_MS;
    this.provisionRefreshIntervalMs = options?.provisionRefreshIntervalMs ?? DEFAULT_PROVISION_REFRESH_INTERVAL_MS;
    this.transientBaseBackoffMs = options?.transientBaseBackoffMs ?? DEFAULT_TRANSIENT_BASE_BACKOFF_MS;
    this.transientMaxBackoffMs = options?.transientMaxBackoffMs ?? DEFAULT_TRANSIENT_MAX_BACKOFF_MS;
    this.timer = setInterval(() => this.refreshInBackground(false), options?.timerMs ?? DEFAULT_TIMER_MS);
    this.timer.unref();
  }

  private clearCaches(): void {
    this.seats.clear();
    this.declined.clear();
    this.quarantined.clear();
    this.transientBackoff.clear();
    this.converged.clear();
  }

  private account(ownerId: string, workspaceId: string): PinnedAccountContext | null {
    const owned = this.accounts.getAccounts().find(row => row.userId === ownerId);
    if (!owned) return null;
    return {
      userId: ownerId, loginId: owned.loginId, workspaceId, viewGeneration: this.accounts.getViewGeneration(),
      isCurrent: expected => !this.stopped && (expected === undefined || expected === workspaceId) &&
        this.accounts.getAccounts().some(row => row.loginId === owned.loginId && row.userId === ownerId),
    };
  }

  async resolveJob(threadId: string): Promise<ChannelWakeJob | null> {
    const socket = this.host.getVerifiedOwnerSocketPath();
    const boot = this.host.getOwnerAuthToken();
    if (!boot || !socket) return null;
    const { job } = await callAuthenticatedOwnerSocket<{ job: ChannelWakeJob | null }>(
      socket, boot, "resolve_channel_wake_thread", { thread_id: threadId });
    if (!job) return null;
    const seat = this.seats.get(job.binding_id);
    const status = this.host.getStatus();
    if (this.stopped || this.boot !== boot || this.host.getOwnerAuthToken() !== boot ||
        job.thread_id !== threadId || job.owner_user_id !== status.ownerUserId || job.device_id !== status.deviceId ||
        job.device_generation !== status.deviceGeneration || !this.account(job.owner_user_id, job.workspace_id) ||
        seat?.binding_epoch !== job.binding_epoch || seat.workspace_id !== job.workspace_id || seat.principal_id !== job.principal_id) {
      throw new Error("Channel wake session is no longer authorized.");
    }
    const account = this.account(job.owner_user_id, job.workspace_id);
    if (!account) throw new Error("The seat account is signed out.");
    const cloud = await this.connection.command(account, {
      scope: "account", workspaceId: "account", commandId: randomUUID(), command: {
        kind: "reconcile_channel_wake_policy", action: "inspect", binding_id: job.binding_id, binding_epoch: job.binding_epoch,
        principal_id: job.principal_id, workspace_id: job.workspace_id, device_id: job.device_id,
        device_generation: job.device_generation, engine_env_id: job.engine_env_id, engine_project_id: job.engine_project_id,
        engine_thread_id: job.engine_thread_id,
      },
    });
    if (!account.isCurrent() || this.host.getOwnerAuthToken() !== boot || this.seats.get(job.binding_id) !== seat ||
        cloud.admitted !== true || cloud.inbound_policy !== "workspace_untrusted") {
      throw new Error("Channel wake access was removed.");
    }
    return job;
  }

  refreshInBackground(force = true): void {
    void Promise.resolve().then(() => this.refresh(force)).catch(() => {});
  }

  async refresh(force = true): Promise<void> {
    if (this.stopped) return;
    const nextBoot = this.host.getOwnerAuthToken();
    if (nextBoot !== this.boot) {
      this.boot = nextBoot;
      this.clearCaches();
    }
    const dir = this.host.getWakeStateDir();
    const status = this.host.getStatus();
    if (!dir || !nextBoot || !status.ownerUserId) return;
    const account = this.account(status.ownerUserId, "account");
    if (!account) {
      const hadSeats = this.seats.size > 0;
      this.loginId = null;
      this.clearCaches();
      if (hadSeats) this.publish(dir);
      return;
    }
    if (account.loginId !== this.loginId) {
      this.loginId = account.loginId;
      this.clearCaches();
    }
    this.scanning ??= this.scan(dir, nextBoot, status.ownerUserId, force)
      .catch(() => {})
      .finally(() => { this.scanning = null; });
    await this.scanning;
    await Promise.allSettled(this.pending.values());
  }

  private publish(dir: string): void {
    this.writer.publish("channel", dir, this.seats.values());
  }

  private async readBridgeStatus(dir: string): Promise<BridgeStatusReport | null> {
    try {
      const raw = await readSecureJsonFileIfPresent(join(dir, "bridge_status.json"), 512 * 1024);
      return raw ? JSON.parse(raw) as BridgeStatusReport : null;
    } catch {
      return null;
    }
  }

  private async scan(dir: string, boot: string, owner: string, force: boolean): Promise<void> {
    const socket = this.host.getVerifiedOwnerSocketPath();
    if (!socket) return;
    const status = await callAuthenticatedOwnerSocket<BrokerOwnerStatusResult>(socket, boot, "status", {});
    if (this.stopped || boot !== this.host.getOwnerAuthToken() || owner !== status.owner_user_id) return;
    const active = status.bindings.filter(binding => status.active_binding_ids?.includes(binding.binding_id));
    const activeTupleKeys = new Set<string>();
    const activeIds = new Set<string>();
    for (const binding of active) {
      activeIds.add(binding.binding_id);
      activeTupleKeys.add(this.tupleKey(status, binding));
    }
    for (const [id, seat] of this.seats) {
      if (!active.some(b => id === b.binding_id && b.binding_epoch === seat.binding_epoch &&
          b.workspace_id === seat.workspace_id && b.principal_id === seat.principal_id &&
          status.verified_channel_wake_providers?.includes(b.provider) && status.policy.allowed_providers.includes(b.provider))) {
        this.seats.delete(id);
        this.converged.delete(id);
        this.publish(dir);
      }
    }
    for (const id of [...this.converged.keys()]) {
      if (!activeIds.has(id)) this.converged.delete(id);
    }
    for (const key of [...this.quarantined.keys()]) {
      if (!activeTupleKeys.has(key)) this.quarantined.delete(key);
    }
    for (const key of [...this.transientBackoff.keys()]) {
      if (!activeTupleKeys.has(key)) this.transientBackoff.delete(key);
    }
    const bridgeReport = await this.readBridgeStatus(dir);
    if (this.stopped || boot !== this.host.getOwnerAuthToken()) return;
    const now = this.nowMs();
    for (const binding of active) {
      if (!status.verified_channel_wake_providers?.includes(binding.provider) || !status.policy.allowed_providers.includes(binding.provider)) continue;
      const tupleKey = this.tupleKey(status, binding);
      if (this.quarantined.has(tupleKey)) continue;
      const backoff = this.transientBackoff.get(tupleKey);
      if (!force && backoff && now < backoff.until) continue;
      const bridgeRunning = isBridgeSeatRunning(bridgeReport, binding.binding_id, binding.binding_epoch, now);
      const conv = this.converged.get(binding.binding_id);
      if (!force && conv && conv.tupleKey === tupleKey && conv.lastReady && bridgeRunning &&
          this.seatMatchesBinding(this.seats.get(binding.binding_id), binding) &&
          now - conv.lastInspectAt < this.readyInspectIntervalMs) {
        continue;
      }
      const key = JSON.stringify([boot, binding.binding_id]);
      if (this.pending.has(key)) continue;
      const task = this.reconcile(dir, boot, socket, owner, status, binding, tupleKey, bridgeRunning).catch(async (err) => {
        if (boot !== this.boot) return;
        const { terminal, problem } = classifyReconcileError(err);
        this.converged.delete(binding.binding_id);
        if (this.seats.delete(binding.binding_id)) this.publish(dir);
        if (terminal) {
          this.transientBackoff.delete(tupleKey);
          this.quarantined.set(tupleKey, problem);
        } else {
          const prev = this.transientBackoff.get(tupleKey)?.attempts ?? 0;
          const attempts = prev + 1;
          const delayMs = Math.min(this.transientMaxBackoffMs, this.transientBaseBackoffMs * 2 ** (attempts - 1));
          this.transientBackoff.set(tupleKey, { attempts, until: this.nowMs() + delayMs });
        }
        await callAuthenticatedOwnerSocket(socket, boot, "set_channel_wake_ready", { binding_id: binding.binding_id,
          binding_epoch: binding.binding_epoch, ready: false, problem }).catch(() => {});
      }).finally(() => this.pending.delete(key));
      this.pending.set(key, task);
    }
  }

  private scopeOf(status: BrokerOwnerStatusResult, binding: LocalBindingRecord) {
    return {
      binding_id: binding.binding_id, binding_epoch: binding.binding_epoch, workspace_id: binding.workspace_id,
      principal_id: binding.principal_id, device_id: status.device_id, device_generation: status.device_generation,
      engine_env_id: binding.engine_env_id, engine_project_id: binding.engine_project_id, engine_thread_id: binding.engine_thread_id,
    };
  }

  private tupleKey(status: BrokerOwnerStatusResult, binding: LocalBindingRecord): string {
    return JSON.stringify([this.scopeOf(status, binding), binding.provider]);
  }

  private seatMatchesBinding(seat: BridgeWakeSeatConfig | undefined, binding: LocalBindingRecord): boolean {
    return Boolean(
      seat &&
      seat.binding_id === binding.binding_id &&
      seat.binding_epoch === binding.binding_epoch &&
      seat.workspace_id === binding.workspace_id &&
      seat.principal_id === binding.principal_id,
    );
  }

  private async expose(socket: string, boot: string, owner: string, status: BrokerOwnerStatusResult,
    binding: LocalBindingRecord, assertCurrent: () => void): Promise<void> {
    // The flag persists across restarts, so the notice shows only when this call first marks the thread.
    if (binding.channel_exposed) return;
    await callAuthenticatedOwnerSocket(socket, boot, "mark_channel_exposed", {
      ...this.scopeOf(status, binding), owner_user_id: owner, provider: binding.provider,
    });
    assertCurrent();
    const key = JSON.stringify([binding.binding_id, binding.binding_epoch]);
    if (this.exposureNotices.has(key)) return;
    this.exposureNotices.add(key);
    void this.confirm({ kind: "channel_exposure_notice" }).catch(() => {});
  }

  // A switch must not wait for a pending channel consent dialog or the next timer tick.
  async inspectOwnerSwitch(placement: { bindingId: string; bindingEpoch: number; principalId: string }): Promise<void> {
    const socket = this.host.getVerifiedOwnerSocketPath();
    const boot = this.host.getOwnerAuthToken();
    const owner = this.host.getStatus().ownerUserId;
    if (!socket || !boot || !owner) return;
    const status = await callAuthenticatedOwnerSocket<BrokerOwnerStatusResult>(socket, boot, "status", {}).catch(() => null);
    if (status?.owner_user_id !== owner || boot !== this.host.getOwnerAuthToken()) return;
    const binding = status.bindings.find(b => b.binding_id === placement.bindingId &&
      b.binding_epoch === placement.bindingEpoch && b.principal_id === placement.principalId);
    if (!binding || binding.channel_wake_only) return;
    const pinned = this.account(owner, binding.workspace_id);
    if (!pinned) return;
    const inspection = await this.connection.command(pinned, {
      scope: "account", workspaceId: "account", commandId: randomUUID(),
      command: { kind: "reconcile_channel_wake_policy", action: "inspect", ...this.scopeOf(status, binding) },
    }).catch(() => null);
    if (inspection?.admitted !== true) return;
    const assertCurrent = () => {
      if (!pinned.isCurrent() || boot !== this.host.getOwnerAuthToken()) throw new Error("Channel wake authorization changed.");
    };
    assertCurrent();
    await this.expose(socket, boot, owner, status, binding, assertCurrent);
  }

  private async reconcile(dir: string, boot: string, socket: string, owner: string, status: BrokerOwnerStatusResult,
    binding: LocalBindingRecord, tupleKey: string, bridgeRunning: boolean): Promise<void> {
    const pinned = this.account(owner, binding.workspace_id);
    if (!pinned) return;
    const assertCurrent = () => {
      if (!pinned.isCurrent() || boot !== this.host.getOwnerAuthToken() || this.host.getWakeStateDir() !== dir) {
        throw new Error("Channel wake authorization changed.");
      }
    };
    const scope = this.scopeOf(status, binding);
    const cloud = (action: "inspect" | "commit", inbound_policy?: string) => this.connection.command(pinned, {
      scope: "account", workspaceId: "account", commandId: randomUUID(),
      command: { kind: "reconcile_channel_wake_policy", action, ...scope, ...(inbound_policy ? { inbound_policy } : {}) },
    });
    const local = (policy: string, verifyOnly = false) => callAuthenticatedOwnerSocket(socket, boot, "commit_channel_wake_policy", {
      ...scope, owner_user_id: owner, provider: binding.provider, inbound_policy: policy, verify_only: verifyOnly,
    });
    const inspection = await cloud("inspect");
    assertCurrent();
    const consent = tupleKey;
    if (inspection.admitted !== true) {
      this.declined.delete(consent);
      this.converged.delete(binding.binding_id);
      if (this.seats.delete(binding.binding_id)) this.publish(dir);
      if (binding.channel_wake_only && binding.inbound_policy !== "owner_only") {
        await local("owner_only");
      }
      if (binding.channel_wake_only && inspection.inbound_policy !== "owner_only") await cloud("commit", "owner_only");
      this.transientBackoff.delete(tupleKey);
      return;
    }
    const keepOwnerMode = async (current: BrokerOwnerStatusResult, row: LocalBindingRecord) => {
      if (row.channel_wake_only) return false;
      const enabled = getEffectiveSeatPolicy(current.policy, row.principal_id).owner_wake === true ||
        await this.toolsEnabled?.(row);
      assertCurrent();
      if (!enabled) return false;
      await this.expose(socket, boot, owner, current, row, assertCurrent);
      this.transientBackoff.delete(tupleKey);
      return true;
    };
    if (await keepOwnerMode(status, binding)) return;
    const localPolicyReady =
      binding.channel_wake_only === true &&
      binding.inbound_policy === "workspace_untrusted" &&
      status.policy.seat_policies[binding.principal_id]?.inbound_policy === "workspace_untrusted";
    if (!localPolicyReady) {
      const declined = this.declined.has(consent);
      const allowed = !declined && await this.confirm({ kind: "enable_channel_wake", principalId: binding.principal_id,
        workspaceId: binding.workspace_id, provider: binding.provider });
      if (!declined && !binding.channel_wake_only) {
        // Either switch may have changed while the owner was answering the dialog.
        assertCurrent();
        const current = await callAuthenticatedOwnerSocket<BrokerOwnerStatusResult>(socket, boot, "status", {});
        assertCurrent();
        const row = current.bindings.find(b => this.tupleKey(current, b) === tupleKey);
        if (!row || current.owner_user_id !== owner) return;
        if (await keepOwnerMode(current, row)) return;
      }
      if (!allowed) {
        this.declined.add(consent);
        this.converged.delete(binding.binding_id);
        await callAuthenticatedOwnerSocket(socket, boot, "set_channel_wake_ready", { ...scope, ready: false, problem: "declined" });
        this.transientBackoff.delete(tupleKey);
        return;
      }
    }
    assertCurrent();
    const now = this.nowMs();
    const prev = this.converged.get(binding.binding_id);
    if (localPolicyReady && inspection.inbound_policy === "workspace_untrusted" &&
        prev && prev.tupleKey === tupleKey && bridgeRunning &&
        this.seatMatchesBinding(this.seats.get(binding.binding_id), binding) &&
        now - prev.lastProvisionedAt < this.provisionRefreshIntervalMs) {
      prev.lastInspectAt = now;
      if (!prev.lastReady) {
        await callAuthenticatedOwnerSocket(socket, boot, "set_channel_wake_ready", { ...scope, ready: true });
        prev.lastReady = true;
      }
      this.transientBackoff.delete(tupleKey);
      return;
    }
    const committed = inspection.inbound_policy === "workspace_untrusted" ? inspection : await cloud("commit", "workspace_untrusted");
    assertCurrent();
    if (committed.admitted !== true || committed.inbound_policy !== "workspace_untrusted") throw new Error("Channel admission changed.");
    await local("workspace_untrusted");
    assertCurrent();
    const seat = await provisionBridgeWakeSeat({
      target: this.target, binding, wakeStateDir: dir, ownerId: owner, deviceId: status.device_id, assertCurrent,
      ownerToken: () => this.accounts.getValidAccessToken(pinned),
      mint: (commandId, command) => this.connection.command(pinned, { commandId, command, workspaceId: binding.workspace_id }),
      fetcher: async (url, init) => { assertCurrent(); return fetch(url, { ...init, redirect: "error" }); },
    });
    // Repeat the placement and admission checks after any slow mint, acquire, or renewal.
    const current = await cloud("inspect");
    assertCurrent();
    if (current.admitted !== true || current.inbound_policy !== "workspace_untrusted") throw new Error("Channel admission changed.");
    await local("workspace_untrusted", true);
    assertCurrent();
    if (JSON.stringify(this.seats.get(binding.binding_id)) !== JSON.stringify(seat)) {
      this.seats.set(binding.binding_id, seat);
      this.publish(dir);
    }
    const report = await this.readBridgeStatus(dir);
    const finishNow = this.nowMs();
    const ready = isBridgeSeatRunning(report, seat.binding_id, seat.binding_epoch, finishNow);
    assertCurrent();
    await callAuthenticatedOwnerSocket(socket, boot, "set_channel_wake_ready", { ...scope, ready });
    this.transientBackoff.delete(tupleKey);
    this.converged.set(binding.binding_id, {
      tupleKey,
      lastInspectAt: finishNow,
      lastProvisionedAt: finishNow,
      lastReady: ready,
    });
  }

  stop(): void {
    this.stopped = true;
    clearInterval(this.timer);
    const hadSeats = this.seats.size > 0;
    this.clearCaches();
    const dir = this.host.getWakeStateDir();
    if (dir && hadSeats) this.publish(dir);
  }
}
