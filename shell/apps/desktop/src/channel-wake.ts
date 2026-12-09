import { randomUUID } from "node:crypto";
import { join } from "node:path";
import type { CloudTarget } from "../../../../src/cloud/config.js";
import { readSecureJsonFileIfPresent } from "../../../../src/cloud/storage.js";
import { provisionBridgeWakeSeat } from "../../../../src/host/bridge/seat-provisioning.js";
import { writePrivateBridgeJsonSync, type BridgeWakeSeatConfig } from "../../../../src/host/bridge/wake-journal.js";
import type { StoredChannelWakeJob } from "../../../../src/host/broker/replay-store.js";
import type { LocalBindingRecord } from "../../../../src/host/broker/policy.js";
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

export class DesktopChannelWake {
  private boot: string | null = null;
  private readonly seats = new Map<string, BridgeWakeSeatConfig>();
  private readonly pending = new Map<string, Promise<void>>();
  private readonly declined = new Set<string>();
  private readonly timer: ReturnType<typeof setInterval>;
  private stopped = false;
  private scanning = false;

  constructor(private readonly host: EmbeddedHostSupervisor, private readonly accounts: ShellAccountManager,
    private readonly connection: ShellConnectionManager, readonly target: CloudTarget,
    private readonly confirm: ConfirmLocalHostActionFn) {
    this.timer = setInterval(() => this.refresh(), 20_000);
    this.timer.unref();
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

  refresh(): void {
    if (this.stopped) return;
    const nextBoot = this.host.getOwnerAuthToken();
    if (nextBoot !== this.boot) {
      this.boot = nextBoot;
      this.seats.clear();
      this.declined.clear();
    }
    const dir = this.host.getWakeStateDir();
    const status = this.host.getStatus();
    if (!dir || !nextBoot || !status.ownerUserId) return;
    if (!this.account(status.ownerUserId, "account")) {
      if (this.seats.size) {
        this.seats.clear();
        this.publish(dir);
      }
      return;
    }
    if (this.scanning) return;
    this.scanning = true;
    void this.scan(dir, nextBoot, status.ownerUserId).catch(() => {}).finally(() => { this.scanning = false; });
  }

  private publish(dir: string): void {
    if (this.host.getWakeStateDir() !== dir) return;
    writePrivateBridgeJsonSync(join(dir, "wake-seats.json"), { version: 1, seats: [...this.seats.values()] });
    this.host.reloadWakeSeats();
  }

  private async scan(dir: string, boot: string, owner: string): Promise<void> {
    const socket = this.host.getVerifiedOwnerSocketPath();
    if (!socket) return;
    const status = await callAuthenticatedOwnerSocket<BrokerOwnerStatusResult>(socket, boot, "status", {});
    if (this.stopped || boot !== this.host.getOwnerAuthToken() || owner !== status.owner_user_id) return;
    const active = status.bindings.filter(binding => status.active_binding_ids?.includes(binding.binding_id));
    for (const [id, seat] of this.seats) {
      if (!active.some(b => id === b.binding_id && b.binding_epoch === seat.binding_epoch &&
          b.workspace_id === seat.workspace_id && b.principal_id === seat.principal_id &&
          status.verified_channel_wake_providers?.includes(b.provider) && status.policy.allowed_providers.includes(b.provider))) {
        this.seats.delete(id);
        this.publish(dir);
      }
    }
    for (const binding of active) {
      if (!status.verified_channel_wake_providers?.includes(binding.provider) || !status.policy.allowed_providers.includes(binding.provider)) continue;
      const key = JSON.stringify([boot, binding.binding_id]);
      if (this.pending.has(key)) continue;
      const task = this.reconcile(dir, boot, socket, owner, status, binding).catch(async () => {
        if (boot !== this.boot) return;
        if (this.seats.delete(binding.binding_id)) this.publish(dir);
        await callAuthenticatedOwnerSocket(socket, boot, "set_channel_wake_ready", { binding_id: binding.binding_id,
          binding_epoch: binding.binding_epoch, ready: false, problem: "provisioning" }).catch(() => {});
      }).finally(() => this.pending.delete(key));
      this.pending.set(key, task);
    }
  }

  private async reconcile(dir: string, boot: string, socket: string, owner: string, status: BrokerOwnerStatusResult,
    binding: LocalBindingRecord): Promise<void> {
    const pinned = this.account(owner, binding.workspace_id);
    if (!pinned) return;
    const assertCurrent = () => {
      if (!pinned.isCurrent() || boot !== this.host.getOwnerAuthToken() || this.host.getWakeStateDir() !== dir) {
        throw new Error("Channel wake authorization changed.");
      }
    };
    const scope = { binding_id: binding.binding_id, binding_epoch: binding.binding_epoch, workspace_id: binding.workspace_id,
      principal_id: binding.principal_id, device_id: status.device_id, device_generation: status.device_generation,
      engine_env_id: binding.engine_env_id, engine_project_id: binding.engine_project_id, engine_thread_id: binding.engine_thread_id };
    const cloud = (action: "inspect" | "commit", inbound_policy?: string) => this.connection.command(pinned, {
      scope: "account", workspaceId: "account", commandId: randomUUID(),
      command: { kind: "reconcile_channel_wake_policy", action, ...scope, ...(inbound_policy ? { inbound_policy } : {}) },
    });
    const local = (policy: string, verifyOnly = false) => callAuthenticatedOwnerSocket(socket, boot, "commit_channel_wake_policy", {
      ...scope, owner_user_id: owner, provider: binding.provider, inbound_policy: policy, verify_only: verifyOnly,
    });
    const inspection = await cloud("inspect");
    assertCurrent();
    const consent = JSON.stringify([scope, binding.provider]);
    if (inspection.admitted !== true) {
      this.declined.delete(consent);
      if (this.seats.delete(binding.binding_id)) this.publish(dir);
      if (binding.channel_wake_only && binding.inbound_policy !== "owner_only") {
        await local("owner_only");
      }
      if (binding.channel_wake_only && inspection.inbound_policy !== "owner_only") await cloud("commit", "owner_only");
      return;
    }
    if (!binding.channel_wake_only || binding.inbound_policy !== "workspace_untrusted" ||
        status.policy.seat_policies[binding.principal_id]?.inbound_policy !== "workspace_untrusted") {
      if (this.declined.has(consent) || !await this.confirm({ kind: "enable_channel_wake", principalId: binding.principal_id,
        workspaceId: binding.workspace_id, provider: binding.provider })) {
        this.declined.add(consent);
        await callAuthenticatedOwnerSocket(socket, boot, "set_channel_wake_ready", { ...scope, ready: false, problem: "declined" });
        return;
      }
    }
    assertCurrent();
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
    const raw = await readSecureJsonFileIfPresent(join(dir, "bridge_status.json"), 512 * 1024);
    const report = raw ? JSON.parse(raw) : null;
    const ready = report?.state === "running" && Date.now() - Date.parse(report.updated_at) < 20_000 &&
      report.wake_router?.seats?.some((r: Record<string, unknown>) =>
        r.binding_id === seat.binding_id && r.binding_epoch === seat.binding_epoch && r.state === "running") === true;
    assertCurrent();
    await callAuthenticatedOwnerSocket(socket, boot, "set_channel_wake_ready", { ...scope, ready });
  }

  stop(): void {
    this.stopped = true;
    clearInterval(this.timer);
    this.seats.clear();
    const dir = this.host.getWakeStateDir();
    if (dir) this.publish(dir);
  }
}
