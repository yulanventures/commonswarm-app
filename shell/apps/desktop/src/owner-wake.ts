import { join } from "node:path";
import { isNativeSeatProvider } from "../../../../src/host/bridge/seat-provisioning.js";
import type { BridgeWakeSeatConfig } from "../../../../src/host/bridge/wake-journal.js";
import {
  getEffectiveSeatPolicy, isProviderMandatoryOwnerOnly, resolveLocalBindingWakeThreadMode,
  type HostPolicy, type LocalBindingRecord,
} from "../../../../src/host/broker/policy.js";
import type { EmbeddedHostSupervisor } from "./embedded-host.js";
import { callAuthenticatedOwnerSocket } from "./local-host-onboarding.js";
import type { DesktopSeatAccess } from "./seat-access.js";
import { WakeSeatsFile } from "./wake-seats.js";

type Placement = { bindingId: string; bindingEpoch: number; principalId: string };
type Context = ReturnType<DesktopSeatAccess["ownerContext"]> & { dir: string };
type Entry = {
  placement: Placement;
  seat?: BridgeWakeSeatConfig;
  retryAt: number;
  failures: number;
  withdrawing: boolean;
};

function placement(b: LocalBindingRecord): Placement {
  return { bindingId: b.binding_id, bindingEpoch: b.binding_epoch, principalId: b.principal_id };
}

function matches(b: LocalBindingRecord, p: Placement): boolean {
  return b.binding_id === p.bindingId && b.binding_epoch === p.bindingEpoch && b.principal_id === p.principalId;
}

// Match HostBroker.isOwnerWakeEligible, with the additional native seat requirement for Desktop tools.
function eligible(b: LocalBindingRecord, policy: HostPolicy): boolean {
  return !b.channel_wake_only && resolveLocalBindingWakeThreadMode(b) === "inbox" &&
    !isProviderMandatoryOwnerOnly(b.provider) && policy.allowed_providers.includes(b.provider) &&
    b.inbound_policy === "owner_only" && getEffectiveSeatPolicy(policy, b.principal_id).inbound_policy === "owner_only" &&
    isNativeSeatProvider(b.provider);
}

export class DesktopOwnerWake {
  private readonly entries = new Map<string, Entry>();
  private readonly changing = new Map<string, symbol>();
  private readonly timer: ReturnType<typeof setInterval>;
  private boot: string | null = null;
  private loginId: string | null = null;
  private stopped = false;
  // A switch supersedes a background scan, including a renewal still waiting on the network.
  private revision = 0;
  private scanning: Promise<void> | null = null;

  constructor(private readonly host: Pick<EmbeddedHostSupervisor, "getWakeStateDir" | "getOwnerAuthToken" | "reloadWakeSeats">,
    private readonly access: Pick<DesktopSeatAccess, "ownerContext" | "list" | "isLive" | "ensure">,
    private readonly writer = new WakeSeatsFile(host), private readonly nowMs = () => Date.now()) {
    this.timer = setInterval(() => this.refreshInBackground(), 20_000);
    this.timer.unref();
  }

  private publish(dir: string): void {
    this.writer.publish("owner", dir, [...this.entries.values()].flatMap(entry => entry.seat ?? []));
  }

  private clear(): void {
    this.revision++;
    this.changing.clear();
    const hadSeats = [...this.entries.values()].some(entry => entry.seat);
    this.entries.clear();
    const dir = this.host.getWakeStateDir();
    if (dir && hadSeats) this.publish(dir);
  }

  private context(): Context | null {
    const dir = this.host.getWakeStateDir();
    if (this.stopped || !dir) {
      this.clear();
      return null;
    }
    let owner;
    try {
      owner = this.access.ownerContext();
    } catch {
      this.clear();
      return null;
    }
    if (this.boot !== owner.boot || this.loginId !== owner.account.loginId) {
      this.clear();
      this.boot = owner.boot;
      this.loginId = owner.account.loginId;
    }
    return { ...owner, dir };
  }

  private assertCurrent(ctx: Context): void {
    ctx.assertCurrent();
    if (this.stopped || ctx.dir !== this.host.getWakeStateDir() || ctx.boot !== this.boot ||
        ctx.account.loginId !== this.loginId) throw new Error("Owner wake context changed.");
  }

  async list(rows?: Awaited<ReturnType<DesktopSeatAccess["list"]>>) {
    const ctx = this.context();
    if (!ctx) return [];
    const status = await ctx.ownerStatus();
    const tools = rows ?? await this.access.list();
    this.assertCurrent(ctx);
    const active = new Set(status.active_binding_ids);
    return status.bindings.filter(b => active.has(b.binding_id)).map(b => {
      const enabled = tools.some(row => matches(b, row) && row.enabled);
      const granted = getEffectiveSeatPolicy(status.policy, b.principal_id).owner_wake === true;
      return { ...placement(b), wake: eligible(b, status.policy) ? enabled && granted : null };
    });
  }

  private async grant(ctx: Context, p: Placement, enabled: boolean): Promise<void> {
    this.assertCurrent(ctx);
    const result = await callAuthenticatedOwnerSocket<{ enabled: boolean }>(ctx.socket, ctx.boot, "set_owner_wake", {
      binding_id: p.bindingId, binding_epoch: p.bindingEpoch, principal_id: p.principalId, enabled,
    });
    if (result.enabled !== enabled) throw new Error("Owner wake update refused.");
  }

  private async withdraw(ctx: Context, p: Placement): Promise<boolean> {
    const previous = this.entries.get(p.principalId);
    const entry: Entry = { placement: p, seat: previous?.seat, withdrawing: true, retryAt: 0, failures: 0 };
    this.entries.set(p.principalId, entry);
    let withdrawn = false;
    try {
      await this.grant(ctx, p, false);
      withdrawn = true;
    } catch {
      // Keep a failed withdrawal pending so a later scan cannot re-enable it.
    }
    if (this.entries.get(p.principalId) === entry) {
      if (withdrawn) this.entries.delete(p.principalId);
      else delete entry.seat;
      if (previous?.seat) this.publish(ctx.dir);
    }
    return withdrawn;
  }

  private install(ctx: Context, b: LocalBindingRecord, dir: string): void {
    const seat: BridgeWakeSeatConfig = {
      binding_id: b.binding_id, binding_epoch: b.binding_epoch, workspace_id: b.workspace_id, principal_id: b.principal_id,
      wake_thread_mode: "inbox", same_owner_wake: true, owner_wake: true, take_over: false,
      agent_token_file: join(dir, "bearer.json"), session_context_file: join(dir, "session.json"),
    };
    const previous = this.entries.get(b.principal_id)?.seat;
    this.entries.set(b.principal_id, {
      placement: placement(b), seat, retryAt: this.nowMs() + 300_000, failures: 0, withdrawing: false,
    });
    if (JSON.stringify(previous) !== JSON.stringify(seat)) this.publish(ctx.dir);
  }

  async set({ bindingId, bindingEpoch, principalId, enabled }: Placement & { enabled: boolean }) {
    const failed = { code: "setup_failed" } as const;
    const ctx = this.context();
    if (!ctx) return failed;
    const p = { bindingId, bindingEpoch, principalId };
    const action = Symbol();
    this.changing.set(principalId, action);
    this.revision++;
    let granted = false;
    try {
      if (!enabled) return await this.withdraw(ctx, p) ? { enabled } : failed;
      const status = await ctx.ownerStatus();
      const b = status.bindings.find(row => matches(row, p));
      if (!b || !status.active_binding_ids?.includes(bindingId) || !eligible(b, status.policy) ||
          !await this.access.isLive(bindingId, bindingEpoch) || this.changing.get(principalId) !== action) return failed;
      await this.grant(ctx, placement(b), true);
      granted = true;
      this.assertCurrent(ctx);
      const access = await this.access.ensure({ ...p, issue: false });
      this.assertCurrent(ctx);
      if (this.changing.get(principalId) !== action) return failed;
      if ("code" in access) {
        await this.withdraw(ctx, p);
        return failed;
      }
      this.install(ctx, b, access.dir);
      return { enabled };
    } catch {
      if (granted && this.changing.get(principalId) === action) await this.withdraw(ctx, p);
      return failed;
    } finally {
      if (this.changing.get(principalId) === action) this.changing.delete(principalId);
      this.refreshInBackground();
    }
  }

  refreshInBackground(): void {
    void this.refresh().catch(() => {});
  }

  async refresh(): Promise<void> {
    const ctx = this.context();
    if (!ctx || this.changing.size) return;
    this.scanning ??= this.scan(ctx, this.revision).finally(() => { this.scanning = null; });
    await this.scanning;
  }

  private async scan(ctx: Context, revision: number): Promise<void> {
    const status = await ctx.ownerStatus();
    this.assertCurrent(ctx);
    if (revision !== this.revision) return;
    const active = status.bindings.filter(b => status.active_binding_ids?.includes(b.binding_id));
    const granted = (id: string) => getEffectiveSeatPolicy(status.policy, id).owner_wake === true;
    const principals = new Set([...this.entries.keys(), ...active.filter(b => granted(b.principal_id)).map(b => b.principal_id)]);
    await Promise.all([...principals].map(async id => {
      const entry = this.entries.get(id);
      if (!granted(id)) {
        this.entries.delete(id);
        if (entry?.seat) this.publish(ctx.dir);
        return;
      }
      const b = active.find(row => row.principal_id === id);
      // A grant belongs to the principal. Withdraw against its current epoch if the placement changed.
      if (!b) {
        if (entry) await this.withdraw(ctx, entry.placement);
        return;
      }
      const p = placement(b);
      if (entry?.withdrawing || (entry && !matches(b, entry.placement)) || !eligible(b, status.policy)) {
        await this.withdraw(ctx, p);
        return;
      }
      const live = await this.access.isLive(p.bindingId, p.bindingEpoch);
      this.assertCurrent(ctx);
      if (revision !== this.revision) return;
      if (!live) {
        await this.withdraw(ctx, p);
        return;
      }
      if (entry && this.nowMs() < entry.retryAt) return;
      const result = await this.access.ensure({ ...p, issue: false });
      this.assertCurrent(ctx);
      if (revision !== this.revision) return;
      if ("dir" in result) {
        this.install(ctx, b, result.dir);
      } else if (result.code === "not_enabled" || result.code === "not_found") {
        await this.withdraw(ctx, p);
      } else {
        // Transport failures and races around a host restart, account switch or re-placement can clear on their own.
        // Keep the owner's grant and the current files while retrying; the next scan withdraws if the binding is really
        // gone, re-placed or no longer eligible.
        const failures = (entry?.failures ?? 0) + 1;
        const delay = Math.min(300_000, 30_000 * 2 ** (failures - 1));
        this.entries.set(id, { ...entry, placement: p, failures, retryAt: this.nowMs() + delay, withdrawing: false });
      }
    }));
  }

  stop(): void {
    this.stopped = true;
    clearInterval(this.timer);
    this.clear();
  }
}
