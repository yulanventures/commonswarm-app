import {
  canNavigateToRemoteStockEntry,
  type OwnerHostDirectorySnapshot,
} from "../company/host-directory-view.ts";
import type { LocalStockEnvironment } from "../upstream-shims/lib/stock-ipc.ts";
import type { RemoteStockEnvironment } from "../upstream-shims/lib/stock-remote.ts";

export interface ExplicitArchiveThreadRef {
  readonly environmentId: string;
  readonly threadId: string;
}

export type ArchivePlacementSelectionMode = "explicit" | "roster_unique";

export interface ResolvedArchivePlacement {
  readonly selectionMode: ArchivePlacementSelectionMode;
  readonly kind: "local" | "remote";
  readonly principalId: string;
  readonly environmentId: string;
  readonly threadId: string;
  readonly localReference?: string;
  readonly hostDeviceId?: string;
  readonly bindingId?: string;
}

export interface ResolveArchivePlacementInput {
  readonly scopeKey: string;
  readonly principalId: string;
  readonly targetThreadRef: ExplicitArchiveThreadRef | null;
  readonly localDeviceId: string | null;
  readonly localSeats: readonly { readonly seatId: string; readonly threadId: string }[];
  readonly localEnvironments: readonly LocalStockEnvironment[];
  readonly remoteEnvironments: readonly RemoteStockEnvironment[];
  readonly hostDirectory: OwnerHostDirectorySnapshot;
}

export interface ValidateArchivePlacementInput {
  readonly scopeKey: string;
  readonly expectedScopeKey: string;
  readonly localDeviceId: string | null;
  readonly localSeats: readonly { readonly seatId: string; readonly threadId: string }[];
  readonly localEnvironments: readonly LocalStockEnvironment[];
  readonly remoteEnvironments: readonly RemoteStockEnvironment[];
  readonly hostDirectory: OwnerHostDirectorySnapshot;
}

function findHostBinding(
  hostDirectory: OwnerHostDirectorySnapshot,
  scopeKey: string,
  principalLower: string,
  hostDeviceId: string,
  threadId: string,
): { readonly hostDeviceId: string; readonly bindingId: string } | null {
  if (hostDirectory.scopeKey !== scopeKey || !hostDirectory.directoryLoaded) return null;
  for (const host of hostDirectory.hosts) {
    if (host.deviceId !== hostDeviceId) continue;
    for (const binding of host.bindings) {
      if (
        binding.principalId.toLowerCase() === principalLower &&
        binding.engineThreadId === threadId &&
        !binding.revokedAt
      ) {
        return { hostDeviceId: host.deviceId, bindingId: binding.bindingId };
      }
    }
  }
  return null;
}

/**
 * Resolves the exact bound thread placement eligible for best-effort H4 `thread.archive` after
 * confirmed cloud agent removal.
 *
 * - When `targetThreadRef` is explicitly provided (from an upstream thread row right-click menu),
 *   only that exact `(environmentId, threadId)` placement for `principalId` in `scopeKey` is
 *   admitted; it never falls back to guessing another host or thread.
 * - When `targetThreadRef` is absent (roster-only surfaces such as `/company/roster` or `NavColumn`),
 *   automatic archive runs only when the workspace directory is loaded and proves strictly one
 *   unambiguous placement for `principalId` across all hosts and local seats. Multi-placement
 *   principals return `null` so removal never archives the wrong host/thread.
 */
export function resolveArchivePlacement(
  input: ResolveArchivePlacementInput,
): ResolvedArchivePlacement | null {
  const {
    scopeKey,
    principalId,
    targetThreadRef,
    localDeviceId,
    localSeats,
    localEnvironments,
    remoteEnvironments,
    hostDirectory,
  } = input;
  if (!scopeKey || !principalId) return null;
  const principalLower = principalId.toLowerCase();
  const effectiveLocalDeviceId =
    localDeviceId ??
    (hostDirectory.scopeKey === scopeKey && hostDirectory.directoryLoaded
      ? (hostDirectory.hosts.find((host) => host.isLocalMac)?.deviceId ?? null)
      : null);

  if (targetThreadRef !== null) {
    const localMatch = localEnvironments.find(
      (entry) =>
        entry.kind === "seat" &&
        entry.scopeKey === scopeKey &&
        entry.seatId.toLowerCase() === principalLower &&
        entry.environmentId === targetThreadRef.environmentId &&
        entry.threadId === targetThreadRef.threadId,
    );
    if (localMatch) {
      const hostBinding = effectiveLocalDeviceId
        ? findHostBinding(hostDirectory, scopeKey, principalLower, effectiveLocalDeviceId, localMatch.threadId)
        : null;
      return {
        selectionMode: "explicit",
        kind: "local",
        principalId,
        environmentId: localMatch.environmentId,
        threadId: localMatch.threadId,
        localReference: localMatch.reference,
        ...(effectiveLocalDeviceId ? { hostDeviceId: effectiveLocalDeviceId } : {}),
        ...(hostBinding ? { bindingId: hostBinding.bindingId } : {}),
      };
    }

    const remoteMatch = remoteEnvironments.find(
      (entry) =>
        entry.seatId.toLowerCase() === principalLower &&
        entry.id === targetThreadRef.environmentId &&
        entry.threadId === targetThreadRef.threadId &&
        canNavigateToRemoteStockEntry({ scopeKey, hostDirectory, entry }),
    );
    if (remoteMatch) {
      const hostBinding = findHostBinding(
        hostDirectory,
        scopeKey,
        principalLower,
        remoteMatch.hostId,
        remoteMatch.threadId,
      );
      return {
        selectionMode: "explicit",
        kind: "remote",
        principalId,
        environmentId: remoteMatch.id,
        threadId: remoteMatch.threadId,
        hostDeviceId: remoteMatch.hostId,
        ...(hostBinding ? { bindingId: hostBinding.bindingId } : {}),
      };
    }

    return null;
  }

  // Roster-only removal: fail closed when host directory has not loaded (unknown remote placements).
  if (hostDirectory.scopeKey !== scopeKey || !hostDirectory.directoryLoaded) {
    return null;
  }

  const localHostKey = effectiveLocalDeviceId ?? "__local__";
  const distinctPlacementKeys = new Set<string>();

  for (const host of hostDirectory.hosts) {
    for (const binding of host.bindings) {
      if (
        binding.principalId.toLowerCase() === principalLower &&
        binding.engineThreadId &&
        !binding.revokedAt
      ) {
        distinctPlacementKeys.add(`${host.deviceId}:${binding.engineThreadId}`);
      }
    }
  }
  for (const seat of localSeats) {
    if (seat.seatId.toLowerCase() === principalLower && seat.threadId) {
      distinctPlacementKeys.add(`${localHostKey}:${seat.threadId}`);
    }
  }
  for (const entry of localEnvironments) {
    if (
      entry.kind === "seat" &&
      entry.scopeKey === scopeKey &&
      entry.seatId.toLowerCase() === principalLower
    ) {
      distinctPlacementKeys.add(`${localHostKey}:${entry.threadId}`);
    }
  }
  for (const entry of remoteEnvironments) {
    if (
      entry.seatId.toLowerCase() === principalLower &&
      canNavigateToRemoteStockEntry({ scopeKey, hostDirectory, entry })
    ) {
      distinctPlacementKeys.add(`${entry.hostId}:${entry.threadId}`);
    }
  }

  if (distinctPlacementKeys.size !== 1) {
    return null;
  }

  const matchingLocals = localEnvironments.filter(
    (entry) =>
      entry.kind === "seat" &&
      entry.scopeKey === scopeKey &&
      entry.seatId.toLowerCase() === principalLower,
  );
  const matchingRemotes = remoteEnvironments.filter(
    (entry) =>
      entry.seatId.toLowerCase() === principalLower &&
      canNavigateToRemoteStockEntry({ scopeKey, hostDirectory, entry }),
  );

  if (matchingLocals.length > 1 || matchingRemotes.length > 1) {
    return null;
  }
  if (matchingLocals.length === 1) {
    const local = matchingLocals[0]!;
    if (
      matchingRemotes.length === 1 &&
      (matchingRemotes[0]!.threadId !== local.threadId ||
        (effectiveLocalDeviceId !== null && matchingRemotes[0]!.hostId !== effectiveLocalDeviceId))
    ) {
      return null;
    }
    const hostBinding = effectiveLocalDeviceId
      ? findHostBinding(hostDirectory, scopeKey, principalLower, effectiveLocalDeviceId, local.threadId)
      : null;
    return {
      selectionMode: "roster_unique",
      kind: "local",
      principalId,
      environmentId: local.environmentId,
      threadId: local.threadId,
      localReference: local.reference,
      ...(effectiveLocalDeviceId ? { hostDeviceId: effectiveLocalDeviceId } : {}),
      ...(hostBinding ? { bindingId: hostBinding.bindingId } : {}),
    };
  }
  if (matchingRemotes.length === 1) {
    const remote = matchingRemotes[0]!;
    const hostBinding = findHostBinding(
      hostDirectory,
      scopeKey,
      principalLower,
      remote.hostId,
      remote.threadId,
    );
    return {
      selectionMode: "roster_unique",
      kind: "remote",
      principalId,
      environmentId: remote.id,
      threadId: remote.threadId,
      hostDeviceId: remote.hostId,
      ...(hostBinding ? { bindingId: hostBinding.bindingId } : {}),
    };
  }
  return null;
}

/**
 * Revalidates a previously captured archive placement against the live scope, local/remote
 * stock environments, and host binding identity immediately before dispatching `thread.archive`.
 */
export function isArchivePlacementStillValid(
  placement: ResolvedArchivePlacement,
  input: ValidateArchivePlacementInput,
): boolean {
  const {
    scopeKey,
    expectedScopeKey,
    localDeviceId,
    localSeats,
    localEnvironments,
    remoteEnvironments,
    hostDirectory,
  } = input;
  if (!expectedScopeKey || scopeKey !== expectedScopeKey) return false;
  const principalLower = placement.principalId.toLowerCase();
  const effectiveLocalDeviceId =
    localDeviceId ??
    (hostDirectory.scopeKey === expectedScopeKey && hostDirectory.directoryLoaded
      ? (hostDirectory.hosts.find((host) => host.isLocalMac)?.deviceId ?? null)
      : null);

  // Roster-only removal: re-verify uniqueness on live current inputs right before archiving.
  // Fails closed if hostDirectory unloaded/scope-mismatched or a second placement arrived.
  if (placement.selectionMode === "roster_unique") {
    const liveResolved = resolveArchivePlacement({
      scopeKey: expectedScopeKey,
      principalId: placement.principalId,
      targetThreadRef: null,
      localDeviceId,
      localSeats,
      localEnvironments,
      remoteEnvironments,
      hostDirectory,
    });
    if (
      !liveResolved ||
      liveResolved.kind !== placement.kind ||
      liveResolved.environmentId !== placement.environmentId ||
      liveResolved.threadId !== placement.threadId ||
      liveResolved.localReference !== placement.localReference ||
      liveResolved.hostDeviceId !== placement.hostDeviceId ||
      liveResolved.bindingId !== placement.bindingId
    ) {
      return false;
    }
  }

  // Whenever a bindingId was captured at removal open, require affirmative verification against
  // a loaded, scope-matched hostDirectory (never skip verification when unloaded or mismatched).
  if (placement.bindingId) {
    if (
      !placement.hostDeviceId ||
      hostDirectory.scopeKey !== expectedScopeKey ||
      !hostDirectory.directoryLoaded
    ) {
      return false;
    }
    const hostBinding = findHostBinding(
      hostDirectory,
      expectedScopeKey,
      principalLower,
      placement.hostDeviceId,
      placement.threadId,
    );
    if (!hostBinding || hostBinding.bindingId !== placement.bindingId) return false;
  }

  if (placement.kind === "local") {
    if (placement.hostDeviceId && effectiveLocalDeviceId && placement.hostDeviceId !== effectiveLocalDeviceId) {
      return false;
    }
    return localEnvironments.some(
      (entry) =>
        entry.kind === "seat" &&
        entry.scopeKey === expectedScopeKey &&
        entry.seatId.toLowerCase() === principalLower &&
        entry.environmentId === placement.environmentId &&
        entry.threadId === placement.threadId &&
        (!placement.localReference || entry.reference === placement.localReference),
    );
  }

  return remoteEnvironments.some(
    (entry) =>
      entry.seatId.toLowerCase() === principalLower &&
      entry.id === placement.environmentId &&
      entry.threadId === placement.threadId &&
      (!placement.hostDeviceId || entry.hostId === placement.hostDeviceId) &&
      canNavigateToRemoteStockEntry({ scopeKey: expectedScopeKey, hostDirectory, entry }),
  );
}

/**
 * Returns every live bound `(environmentId, threadId)` placement for `principalId` in `scopeKey`
 * across local seats and navigable remote hosts, deduplicated by `(environmentId, threadId)`.
 */
export function resolveAllLivePlacementsForPrincipal(input: {
  readonly scopeKey: string;
  readonly principalId: string;
  readonly localEnvironments: readonly LocalStockEnvironment[];
  readonly remoteEnvironments: readonly RemoteStockEnvironment[];
  readonly hostDirectory: OwnerHostDirectorySnapshot;
}): readonly ExplicitArchiveThreadRef[] {
  const { scopeKey, principalId, localEnvironments, remoteEnvironments, hostDirectory } = input;
  if (!scopeKey || !principalId) return [];
  const principalLower = principalId.toLowerCase();
  const seen = new Set<string>();
  const placements: ExplicitArchiveThreadRef[] = [];

  for (const entry of localEnvironments) {
    if (
      entry.kind === "seat" &&
      entry.scopeKey === scopeKey &&
      entry.seatId.toLowerCase() === principalLower
    ) {
      const key = `${entry.environmentId}\n${entry.threadId}`;
      if (!seen.has(key)) {
        seen.add(key);
        placements.push({ environmentId: entry.environmentId, threadId: entry.threadId });
      }
    }
  }
  for (const entry of remoteEnvironments) {
    if (
      entry.seatId.toLowerCase() === principalLower &&
      canNavigateToRemoteStockEntry({ scopeKey, hostDirectory, entry })
    ) {
      const key = `${entry.id}\n${entry.threadId}`;
      if (!seen.has(key)) {
        seen.add(key);
        placements.push({ environmentId: entry.id, threadId: entry.threadId });
      }
    }
  }
  return placements;
}
