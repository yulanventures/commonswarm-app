import type { AgentSeatRecord } from "../../../../packages/contracts/src/index.ts";
import { remoteStockEnvironmentId } from "../../../../packages/contracts/src/stock-scope.ts";
import {
  canNavigateToRemoteStockEntry,
  isPairedRemoteStockBindingAdmitted,
  type OwnerHostDirectorySnapshot,
  type RemoteStockCandidate,
} from "../company/host-directory-view.ts";
import type { StockSeatRef } from "./stock-seat-stage.ts";

export interface AgentThread {
  readonly principalId: string;
  readonly threadId: string;
  readonly hostId: string;
  readonly hostLabel: string;
  readonly channelOnly: boolean;
  /** Remote ID includes the binding epoch and computer generation. */
  readonly remoteId?: string;
}

export const threadPlacementKey = (thread: AgentThread): string =>
  JSON.stringify([thread.hostId, thread.threadId]);

/** A tab may resume a click after OAuth only by matching all fields of the still-authorized placement. */
export const remoteThreadSelection = (thread: AgentThread): string =>
  JSON.stringify([thread.principalId, thread.hostId, thread.threadId, thread.remoteId]);

export interface SidebarThreadDirectory {
  /** Distinct threads, even when a single channel identity has several placements. */
  readonly placements: ReadonlyMap<string, AgentThread>;
  /** Only admitted engine environments, for the T3 sidebar and its search. */
  readonly environments: ReadonlyMap<string, AgentThread>;
  /** Computer status for display only. Opening a thread still requires its own connection. */
  readonly remotePresenceByHost: ReadonlyMap<string, RemoteStockCandidate["presence"]>;
  /** Only an unambiguous private destination or a channel-only label for a channel identity. */
  readonly byPrincipalId: ReadonlyMap<string, AgentThread>;
  /** Client-visible channel identities. The original roster remains the authority for writes. */
  readonly roster: readonly AgentSeatRecord[];
}

interface LocalRegistration extends StockSeatRef {
  readonly channelWakeOnly?: boolean;
  readonly kind: "host" | "seat";
  readonly scopeKey: string;
  readonly environmentId: string;
}

/** A directory can outlive the agent that used to own a binding. Neither a
 * relay nor a local registration should be opened for that stale identity. */
export function ownerThreadCandidates(roster: readonly AgentSeatRecord[], viewerId: string | null) {
  const ids = new Set<string>();
  for (const agent of roster) {
    if (viewerId && agent.ownerUserId === viewerId && agent.transport === "local" && agent.isThreadAgent !== false) {
      ids.add(agent.principalId.toLowerCase());
    }
  }
  return ids;
}

/**
 * Join a channel identity to a real engine thread. An inventory row can name a thread
 * while the computer connects, but only a current registration can expose its engine.
 * A name, model, local transport, or past DM is never proof of a thread.
 */
export function workspaceAgentThreads(input: {
  scopeKey: string;
  viewerId: string | null;
  roster: readonly AgentSeatRecord[];
  local: readonly (StockSeatRef & { readonly deviceId?: string; readonly channelWakeOnly?: boolean })[];
  registrations: readonly LocalRegistration[];
  directory: OwnerHostDirectorySnapshot;
  remote: readonly RemoteStockCandidate[];
  isChannelOnly: (environmentId: string) => boolean;
}): SidebarThreadDirectory {
  const { scopeKey, viewerId, directory, local, registrations, remote } = input;
  const placements = new Map<string, AgentThread>();
  const byPrincipalId = new Map<string, AgentThread>();
  const environments = new Map<string, AgentThread>();
  const remotePresenceByHost = new Map<string, RemoteStockCandidate["presence"]>();
  if (!scopeKey || !viewerId) return { placements, byPrincipalId, environments, remotePresenceByHost, roster: [] };
  const owned = ownerThreadCandidates(input.roster, viewerId);
  const ambiguous = new Set<string>();
  const remember = (thread: AgentThread, environmentId?: string) => {
    const key = thread.principalId.toLowerCase();
    const placement = threadPlacementKey(thread);
    if (!owned.has(key) || placements.has(placement)) return;
    placements.set(placement, thread);
    const previous = byPrincipalId.get(key);
    if (previous && !previous.channelOnly && !thread.channelOnly) {
      // A channel author names the shared identity, not a specific computer.
      byPrincipalId.delete(key);
      ambiguous.add(key);
    } else if (!ambiguous.has(key) && (!previous || (previous.channelOnly && !thread.channelOnly))) {
      byPrincipalId.set(key, thread);
    }
    if (environmentId && !thread.channelOnly) environments.set(environmentId, thread);
  };
  const hosts = directory.scopeKey === scopeKey && directory.directoryLoaded ? directory.hosts : [];
  const localHost = hosts.find((host) => host.isLocalMac);
  for (const seat of local) {
    if (!seat.threadId) continue;
    const registration = registrations.find((candidate) => candidate.kind === "seat" &&
      candidate.scopeKey === scopeKey && candidate.seatId === seat.seatId && candidate.threadId === seat.threadId);
    remember({
      principalId: seat.seatId, threadId: seat.threadId, hostId: seat.deviceId ?? localHost?.deviceId ?? "local",
      hostLabel: localHost?.label ?? "This Mac",
      channelOnly: seat.channelWakeOnly === true || registration?.channelWakeOnly === true,
    }, registration?.environmentId);
  }
  for (const host of hosts) {
    if (host.presenceKind === "older_installation") continue;
    for (const binding of host.bindings) {
      if (binding.revokedAt || !binding.engineThreadId || binding.ownerUserId !== viewerId ||
          binding.primaryWorkspaceId !== directory.workspaceId || binding.deviceGeneration !== host.deviceGeneration ||
          binding.deviceId !== host.deviceId) continue;
      const id = remoteStockEnvironmentId(binding.bindingId, binding.bindingEpoch, host.deviceGeneration);
      const candidate = remote.find((entry) => entry.id === id && entry.threadId === binding.engineThreadId &&
        entry.seatId.toLowerCase() === binding.principalId.toLowerCase() && entry.hostId === host.deviceId);
      const selection = { scopeKey, hostDirectory: directory, entry: candidate };
      const admitted = canNavigateToRemoteStockEntry(selection);
      const channelOnly = binding.channelWakeOnly === true || (!host.isLocalMac && input.isChannelOnly(id));
      // A failed thread can share a computer with healthy ones. Only current,
      // authorized private threads count, regardless of directory order.
      if (candidate && !channelOnly && owned.has(binding.principalId.toLowerCase()) &&
          (candidate.presence === "connected" ? admitted : isPairedRemoteStockBindingAdmitted(selection))) {
        const previous = remotePresenceByHost.get(host.deviceId);
        if (!previous || previous === "offline" || candidate.presence === "connected") {
          remotePresenceByHost.set(host.deviceId, candidate.presence);
        }
      }
      remember({
        principalId: binding.principalId, threadId: binding.engineThreadId, hostId: host.deviceId,
        ...(host.isLocalMac ? {} : { remoteId: id }),
        hostLabel: host.label, channelOnly,
      }, admitted ? id : undefined);
    }
  }
  // The workspace can address teammates' threads without receiving the private
  // directory. Only the owner's admitted placements above enter the T3 sidebar.
  const roster = input.roster.filter((agent) => agent.transport === "local" &&
    (agent.isThreadAgent === true || byPrincipalId.has(agent.principalId.toLowerCase()) ||
      ambiguous.has(agent.principalId.toLowerCase())));
  return { placements, byPrincipalId, environments, remotePresenceByHost, roster };
}

/**
 * A real binding can arrive before the engine snapshot, or belong to a sleeping
 * computer. Keep it reachable until T3 owns it, including on first sign-in.
 * Check the complete shell inventory, not the set of rows visible after triage.
 */
export function threadsAwaitingShell(
  directory: SidebarThreadDirectory,
  hasShell: (environmentId: string, threadId: string) => boolean,
): AgentThread[] {
  const mounted = new Set<AgentThread>();
  for (const [id, thread] of directory.environments) {
    if (hasShell(id, thread.threadId)) mounted.add(thread);
  }
  return [...directory.placements.values()].filter((thread) => !thread.channelOnly && !mounted.has(thread));
}

/** A computer may expose a child via more than one registered environment. */
export function nativeSidebarThreads<T extends { readonly environmentId: string; readonly id: string }>(
  shells: readonly T[],
  directory: SidebarThreadDirectory,
): readonly T[] {
  const positions = new Map<string, Map<string, number>>();
  const rows: T[] = [];
  for (const shell of shells) {
    const placement = directory.environments.get(shell.environmentId);
    if (!placement) continue;
    let onComputer = positions.get(placement.hostId);
    if (!onComputer) positions.set(placement.hostId, onComputer = new Map());
    const index = onComputer.get(shell.id);
    if (index === undefined) {
      onComputer.set(shell.id, rows.length);
      rows.push(shell);
    } else if (placement.threadId === shell.id &&
        directory.environments.get(rows[index]!.environmentId)?.threadId !== shell.id) {
      // Prefer the thread's own environment over a copy in a parent's projection.
      // Keep its position so a late registration never moves the row.
      rows[index] = shell;
    }
  }
  return rows.length === shells.length ? shells : rows;
}
