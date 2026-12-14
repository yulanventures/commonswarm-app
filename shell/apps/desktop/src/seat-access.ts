import { randomUUID } from "node:crypto";
import { lstat, mkdir, readdir, rm } from "node:fs/promises";
import { basename, join } from "node:path";
import { parseAgentCredentialInput } from "../../../../src/cloud/agent-credential-input.js";
import { agentCredentialStore, credentialLineageKey } from "../../../../src/cloud/agent-credential.js";
import type { CloudTarget } from "../../../../src/cloud/config.js";
import { CONNECT_PROFILE_FILES } from "../../../../src/cloud/connect-profile-files.js";
import {
  deleteSecureJsonFile, ensureSecureStateDirectory, readSecureJsonFileIfPresent, withFileLock, writeSecureJsonFile,
} from "../../../../src/cloud/storage.js";
import {
  isNativeSeatProvider, provisionSeatAccess, SeatNotEnabled, wakeSeatDir, type SeatAccess,
} from "../../../../src/host/bridge/seat-provisioning.js";
import { getEffectiveSeatPolicy, type LocalBindingRecord } from "../../../../src/host/broker/policy.js";
import type { BrokerOwnerStatusResult } from "../../../../src/host/cli/owner-ipc.js";
import type { PinnedAccountContext, ShellAccountManager } from "../../../packages/runtime/src/account-manager.ts";
import type { ShellConnectionManager } from "../../../packages/runtime/src/connection-manager.ts";
import type { EmbeddedHostSupervisor } from "./embedded-host.ts";
import { callAuthenticatedOwnerSocket, type BrokerOwnerIpcPort } from "./local-host-onboarding.js";

type Refusal = "not_found" | "revoke_pending" | "not_enabled" | "signed_out" | "account_changed" | "host_changed" | "binding_unavailable" | "setup_failed";
export type SeatAccessResult = SeatAccess | { readonly code: Refusal };

interface VerifiedIdentity {
  readonly ownerUserId: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
}

interface SeatAccessOptions {
  readonly root: string;
  readonly host: Pick<EmbeddedHostSupervisor, "getStatus" | "getVerifiedOwnerSocketPath" | "getOwnerAuthToken">;
  readonly verify: (owner: string) => VerifiedIdentity | null;
  readonly accounts: Pick<ShellAccountManager, "pinContext" | "getValidAccessToken">;
  readonly connection: Pick<ShellConnectionManager, "command">;
  readonly target: CloudTarget;
  readonly broker?: Pick<BrokerOwnerIpcPort, "getStatus">;
}

export class SeatAccessRefused extends Error {
  constructor(readonly code: Refusal) { super(code); }
}

type Revoke = (workspaceId: string, tokenId: string) => Promise<boolean>;

const placementName = /^[a-f0-9-]{36}\.[1-9]\d*$/i;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const offMarker = ".desktop-seat-off.json";
const wakeMarker = ".desktop-owner-wake.json";
const marker = ".desktop-seat.json";
const ownership = (name: string, workspaceId: string) => JSON.stringify({ version: 1, seat: name, workspace_id: workspaceId });
// The server's answer when the key can no longer be used: already revoked, or unknown to it.
const revokedCodes = new Set(["token_revoked", "token_not_found"]);

async function markedOff(dir: string): Promise<boolean> {
  return await readSecureJsonFileIfPresent(join(dir, offMarker), 64) !== null;
}

function ownedWorkspace(raw: string | null, name: string): string | null {
  try {
    const workspaceId: unknown = raw === null ? null : JSON.parse(raw).workspace_id;
    return typeof workspaceId === "string" && uuid.test(workspaceId) && raw === ownership(name, workspaceId) ? workspaceId : null;
  } catch {
    return null;
  }
}

export class DesktopSeatAccess {
  constructor(private readonly options: SeatAccessOptions) {}

  private hostContext() {
    const { host, verify, broker } = this.options;
    const socket = host.getVerifiedOwnerSocketPath();
    const boot = host.getOwnerAuthToken();
    const identity = verify(host.getStatus().ownerUserId ?? "");
    if (!identity || !socket || !boot) throw new SeatAccessRefused("host_changed");
    const assertHost = () => {
      const current = verify(identity.ownerUserId);
      if (host.getOwnerAuthToken() !== boot || host.getVerifiedOwnerSocketPath() !== socket ||
          current?.ownerUserId !== identity.ownerUserId || current.deviceId !== identity.deviceId ||
          current.deviceGeneration !== identity.deviceGeneration) throw new SeatAccessRefused("host_changed");
    };
    const ownerStatus = async () => {
      assertHost();
      const status = await (broker ? broker.getStatus(socket)
        : callAuthenticatedOwnerSocket<BrokerOwnerStatusResult>(socket, boot, "status", {}));
      assertHost();
      if (status.owner_user_id !== identity.ownerUserId || status.device_id !== identity.deviceId ||
          status.device_generation !== identity.deviceGeneration || !Array.isArray(status.active_binding_ids)) {
        throw new SeatAccessRefused("host_changed");
      }
      return status;
    };
    const liveBindings = async () => {
      const status = await ownerStatus();
      // The broker quarantines uncommitted rows outside bindings. Active IDs also exclude fenced rows.
      const active = new Set(status.active_binding_ids);
      return status.bindings.filter(b => active.has(b.binding_id) && b.inbound_policy === "owner_only" &&
        !b.channel_wake_only && isNativeSeatProvider(b.provider) &&
        getEffectiveSeatPolicy(status.policy, b.principal_id).inbound_policy === "owner_only");
    };
    return { identity, assertHost, liveBindings, ownerStatus, socket, boot };
  }

  // Revokes with the owner's own session. Null when no owner is signed in to do it.
  private revoker(account: PinnedAccountContext | null, ownerUserId: string): Revoke | null {
    if (!account || account.userId !== ownerUserId || !account.isCurrent()) return null;
    const { connection } = this.options;
    return async (workspaceId, tokenId) => {
      const pinned: PinnedAccountContext = {
        ...account, workspaceId,
        isCurrent: expected => (expected === undefined || expected === workspaceId) && account.isCurrent(),
      };
      try {
        const response = await connection.command(pinned, {
          commandId: randomUUID(), workspaceId, command: { kind: "revoke_agent_token", token_id: tokenId },
        });
        return response.status === "accepted";
      } catch (error) {
        const code = error && typeof error === "object" ? (error as { code?: unknown }).code : null;
        return typeof code === "string" && revokedCodes.has(code);
      }
    };
  }

  // Every key this directory can present: the issued key and its latest renewal. Null if unreadable.
  private async heldTokenIds(dir: string): Promise<string[] | null> {
    const file = join(dir, CONNECT_PROFILE_FILES.credential);
    const raw = await readSecureJsonFileIfPresent(file, 8192);
    if (raw === null) return [];
    const credential = parseAgentCredentialInput(raw, { kind: "file", path: file });
    if (!credential.tokenId) return null;
    const store = await agentCredentialStore({
      target: this.options.target, lineageKey: credentialLineageKey(credential.token), stateDirectory: dir, readOnly: true,
    });
    const latest = (await store.read())?.tokenId;
    return [...new Set([credential.tokenId, ...(latest ? [latest] : [])])];
  }

  // Called only while holding the placement lock in the parent directory. A directory that still
  // holds a key is removed only after the server confirms the key is revoked; false means it stays
  // for a later retry.
  private async retire(name: string, revoke: Revoke | null, expectedWorkspace?: string): Promise<boolean> {
    const { root } = this.options;
    if (!placementName.test(name)) return true;
    await ensureSecureStateDirectory(root);
    const dir = join(root, name);
    const workspaceId = ownedWorkspace(await readSecureJsonFileIfPresent(join(dir, marker), 256).catch(() => null), name);
    // A scan skips unowned directories. An explicit switch must never treat one as retired.
    if (expectedWorkspace && workspaceId !== expectedWorkspace) throw new SeatAccessRefused("setup_failed");
    if (!workspaceId) return true;
    try {
      const held = await this.heldTokenIds(dir);
      if (held === null || (held.length > 0 && !revoke)) return false;
      let revoked = true;
      for (const tokenId of held) if (!await revoke!(workspaceId, tokenId)) revoked = false;
      if (!revoked) return false;
    } catch {
      return false;
    }
    await rm(dir, { recursive: true, force: true });
    return true;
  }

  // Returns how many directories still wait for their key to be revoked.
  private async prune(liveBindings: () => Promise<readonly LocalBindingRecord[]>, revoke: Revoke | null, issuing?: string) {
    const { root } = this.options;
    await ensureSecureStateDirectory(root);
    const live = await liveBindings();
    const names = new Set(live.map(b => basename(wakeSeatDir(root, b.binding_id, b.binding_epoch))));
    let pending = 0;
    for (const entry of await readdir(root, { withFileTypes: true })) {
      const name = entry.name;
      if (!entry.isDirectory() || !placementName.test(name)) continue;
      // The issuing placement handles its own pending revoke under the same lock as minting.
      if (names.has(name) && (name === issuing || !await markedOff(join(root, name)))) continue;
      // Lock outside the directory being deleted. A concurrent setup may have finished since the scan.
      await withFileLock(root, name, async () => {
        const dir = join(root, name);
        const current = await liveBindings();
        if (current.some(b => wakeSeatDir(root, b.binding_id, b.binding_epoch) === dir) && !await markedOff(dir)) return;
        if (!await this.retire(name, revoke)) pending++;
      });
    }
    return pending;
  }

  async onHostStarted(): Promise<void> {
    const { identity, liveBindings } = this.hostContext();
    const pending = await this.prune(liveBindings, this.revoker(this.options.accounts.pinContext(), identity.ownerUserId));
    if (pending > 0) throw new Error("Seat keys are waiting to be revoked.");
  }

  ownerContext() {
    const account = this.options.accounts.pinContext();
    if (!account) throw new SeatAccessRefused("signed_out");
    const { identity, assertHost, liveBindings, ownerStatus, socket, boot } = this.hostContext();
    const assertCurrent = () => {
      if (account.userId !== identity.ownerUserId || !account.isCurrent()) throw new SeatAccessRefused("account_changed");
      assertHost();
    };
    assertCurrent();
    return { account, identity, liveBindings, assertCurrent, ownerStatus, socket, boot };
  }

  async list() {
    const { root } = this.options;
    const { liveBindings, assertCurrent } = this.ownerContext();
    await ensureSecureStateDirectory(root);
    const rows = await Promise.all((await liveBindings()).map(async binding => {
      const { principal_id: principalId, binding_id: bindingId, binding_epoch: bindingEpoch } = binding;
      const dir = wakeSeatDir(root, bindingId, bindingEpoch);
      let enabled = false;
      try {
        const file = join(dir, CONNECT_PROFILE_FILES.credential);
        const raw = await readSecureJsonFileIfPresent(file, 8192);
        enabled = raw !== null && parseAgentCredentialInput(raw, { kind: "file", path: file }).principalId === principalId &&
          ownedWorkspace(await readSecureJsonFileIfPresent(join(dir, marker), 256), basename(dir)) === binding.workspace_id &&
          !await markedOff(dir);
      } catch {
        // An unreadable or foreign placement never advertises access.
      }
      return { principalId, bindingId, bindingEpoch, enabled };
    }));
    assertCurrent();
    return rows;
  }

  async disable({ bindingId, bindingEpoch, principalId }: {
    bindingId: string; bindingEpoch: number; principalId?: string;
  }): Promise<{ ok: true } | { code: Refusal }> {
    try {
      const { root } = this.options;
      const { account, identity, liveBindings, assertCurrent } = this.ownerContext();
      const dir = wakeSeatDir(root, bindingId, bindingEpoch);
      const name = basename(dir);
      await ensureSecureStateDirectory(root);
      return await withFileLock(root, name, async () => {
        const binding = (await liveBindings()).find(b => b.binding_id === bindingId && b.binding_epoch === bindingEpoch);
        if (!binding || (principalId !== undefined && binding.principal_id !== principalId)) {
          throw new SeatAccessRefused("binding_unavailable");
        }
        assertCurrent();
        try {
          await lstat(dir);
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code === "ENOENT") return { ok: true };
          throw error;
        }
        if (ownedWorkspace(await readSecureJsonFileIfPresent(join(dir, marker), 256), name) !== binding.workspace_id) {
          throw new SeatAccessRefused("setup_failed");
        }
        assertCurrent();
        await writeSecureJsonFile(join(dir, offMarker), "true");
        if (!await this.retire(name, this.revoker(account, identity.ownerUserId), binding.workspace_id)) {
          return { code: "revoke_pending" };
        }
        return { ok: true };
      });
    } catch (error) {
      return { code: error instanceof SeatAccessRefused ? error.code : "setup_failed" };
    }
  }

  async ownerWakeConsent({ bindingId, bindingEpoch, principalId }: {
    bindingId: string; bindingEpoch: number; principalId: string;
  }, action: "read" | "write" | "remove"): Promise<boolean> {
    const { root } = this.options;
    const dir = wakeSeatDir(root, bindingId, bindingEpoch);
    const name = basename(dir);
    const file = join(dir, wakeMarker);
    const consent = JSON.stringify({ version: 1, seat: name, principal_id: principalId });
    return withFileLock(root, name, async () => {
      if (action === "read") return await readSecureJsonFileIfPresent(file, 256) === consent;
      if (action === "remove") {
        // The secure delete helper would otherwise recreate a retired directory.
        if (await readSecureJsonFileIfPresent(file, 256) !== null) await deleteSecureJsonFile(file);
        return false;
      }
      if (!ownedWorkspace(await readSecureJsonFileIfPresent(join(dir, marker), 256), name) || await markedOff(dir)) {
        throw new SeatAccessRefused("not_enabled");
      }
      await writeSecureJsonFile(file, consent);
      return true;
    });
  }

  // A cached client must stop even while a slow revoke still holds the placement lock.
  async isLive(bindingId: string, bindingEpoch: number): Promise<boolean> {
    const { liveBindings } = this.hostContext();
    const dir = wakeSeatDir(this.options.root, bindingId, bindingEpoch);
    return (await liveBindings()).some(b => b.binding_id === bindingId && b.binding_epoch === bindingEpoch) &&
      !await markedOff(dir) && await readSecureJsonFileIfPresent(join(dir, marker), 256) !== null;
  }

  async ensure({ bindingId, bindingEpoch, principalId, issue = true, reenable = true, shouldProceed }: {
    bindingId: string; bindingEpoch: number; principalId?: string; issue?: boolean; reenable?: boolean;
    shouldProceed?: () => boolean;
  }): Promise<SeatAccessResult> {
    try {
      const { root, accounts, connection, target } = this.options;
      const { account, identity, assertCurrent, liveBindings } = this.ownerContext();
      let cancelled = false;
      const assertProceed = () => {
        assertCurrent();
        if (shouldProceed && !shouldProceed()) {
          cancelled = true;
          throw new SeatNotEnabled();
        }
      };
      assertProceed();
      const revoke = this.revoker(account, identity.ownerUserId);
      const dir = wakeSeatDir(root, bindingId, bindingEpoch);
      const name = basename(dir);
      // Provider probes must not send even an unrelated revoke command.
      if (issue) await this.prune(liveBindings, revoke, name);
      else {
        await ensureSecureStateDirectory(root);
        if (await markedOff(dir)) throw new SeatNotEnabled();
      }
      assertProceed();
      return await withFileLock(root, name, async () => {
        const find = async () => (await liveBindings()).find(b =>
          b.binding_id === bindingId && b.binding_epoch === bindingEpoch);
        const binding = await find();
        if (!binding || (principalId !== undefined && binding.principal_id !== principalId)) {
          throw new SeatAccessRefused("binding_unavailable");
        }
        assertProceed();
        const stillBound = async () => {
          const current = await find();
          assertCurrent();
          return current && current.workspace_id === binding.workspace_id && current.principal_id === binding.principal_id &&
            current.provider === binding.provider;
        };
        const markerPath = join(dir, marker);
        if (await markedOff(dir)) {
          if (!issue || !reenable) throw new SeatNotEnabled();
          if (!await this.retire(name, revoke, binding.workspace_id)) throw new SeatAccessRefused("revoke_pending");
          // The network round trip may have outlived this placement.
          if (!await stillBound()) throw new SeatAccessRefused("binding_unavailable");
          assertProceed();
        }
        let createdByCall = false;
        let mintedByCall = false;
        const ownedByCall = () => createdByCall || mintedByCall;
        if (issue) {
          const created = await mkdir(dir, { mode: 0o700, recursive: true });
          createdByCall = Boolean(created);
          if (created) await writeSecureJsonFile(markerPath, ownership(name, binding.workspace_id));
        } else if (await readSecureJsonFileIfPresent(join(dir, CONNECT_PROFILE_FILES.credential), 8192) === null) {
          throw new SeatNotEnabled();
        }
        if (ownedWorkspace(await readSecureJsonFileIfPresent(markerPath, 256), name) !== binding.workspace_id) {
          throw new SeatAccessRefused("setup_failed");
        }

        // Pin the seat's workspace even when the owner is viewing a different workspace.
        const pinned: PinnedAccountContext = {
          ...account, workspaceId: binding.workspace_id,
          isCurrent: expected => (expected === undefined || expected === binding.workspace_id) && account.isCurrent(),
        };
        let installingMint = false;
        let access: SeatAccess;
        try {
          access = await provisionSeatAccess({
            target, binding, dir, ownerId: identity.ownerUserId, deviceId: identity.deviceId,
            assertCurrent: () => {
              // Let provisioning persist the mint response for retirement before honoring
              // cancellation. Account and host changes must still prevent installation.
              if (!installingMint) return assertProceed();
              installingMint = false;
              assertCurrent();
            },
            ownerToken: () => accounts.getValidAccessToken(pinned),
            ...(!issue ? { issue: false as const } : {
              mint: (commandId: string, command: Record<string, unknown>) => {
                mintedByCall = true;
                installingMint = true;
                return connection.command(pinned, { commandId, command, workspaceId: binding.workspace_id });
              },
            }),
            fetcher: async (url, init) => {
              assertProceed();
              const response = await fetch(url, { ...init, redirect: "error" });
              assertProceed();
              return response;
            },
          });
        } catch (error) {
          // API clients may wrap a SeatNotEnabled thrown by the fetcher.
          if (!cancelled) throw error;
          if (issue && ownedByCall() && !await markedOff(dir)) await this.retire(name, revoke);
          throw new SeatNotEnabled();
        }
        if (!await stillBound()) {
          await this.retire(name, revoke);
          throw new SeatAccessRefused("binding_unavailable");
        }
        if (shouldProceed && !shouldProceed()) {
          if (issue && ownedByCall() && !await markedOff(dir)) await this.retire(name, revoke);
          throw new SeatNotEnabled();
        }
        return access;
      });
    } catch (error) {
      if (error instanceof SeatNotEnabled) return { code: "not_enabled" };
      return { code: error instanceof SeatAccessRefused ? error.code : "setup_failed" };
    }
  }
}
