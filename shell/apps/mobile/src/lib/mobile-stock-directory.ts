/**
 * Live CommonSwarm owner host directory + `account_auto` PQ E2EE v2 coordinator for Mobile.
 *
 * Security invariants:
 * - Zero `node:*` or `Buffer` imports (runs identically on Hermes iOS/Android and Node tests).
 * - Uses Hermes-safe `PqCryptoProvider` (`CommonSwarmControlKey` CryptoKit + `@noble/post-quantum`)
 *   and `SecureStoreControlKeyStore` (`clientKind: "mobile"`, non-extractable native P-256 +
 *   chunked OS-Keychain ML-DSA-65).
 * - Filters out revoked devices, foreign owners, revoked bindings, and `channelWakeOnly` bindings.
 * - On account switch, workspace switch, sign-out, or teardown: synchronously bumps scope
 *   generation, aborts in-flight directory polls, disposes ALL active remote stock relays via
 *   `releaseRemoteStock()`, clears registrations, and drops any late callbacks.
 */
import { remoteStockEnvironmentId } from "../../../../packages/contracts/src/stock-scope.ts";
import { isOlderHostInstallation } from "../../../../packages/session-client/src/host-installation.ts";
import type {
  PinnedAccountContext,
  WorkspaceSummary,
} from "../../../../packages/contracts/src/index.ts";
import {
  accountAgentFromRow,
  resolveInitialWorkspaceId,
  ShellAuthError,
} from "../../../../packages/runtime/src/index.ts";
import {
  createStockAutoPairingCoordinator,
  createStockPairing,
  fetchOwnerHostDirectoryResult,
  releaseRemoteStock as defaultReleaseRemoteStock,
  requestStockDirectoryRefresh as defaultRequestStockDirectoryRefresh,
  subscribeStockDirectory as defaultSubscribeStockDirectory,
  type EnsureOwnerKeyResult,
  type OwnerHostDirectory,
  type PqCryptoProvider,
  type RelayE2eeV2ClientConfig,
  type RelayWebSocketFactory,
  type StockHostTarget,
  type StockPairingConnectionPort,
  type StockRelayPairingKind,
  type StockRemoteRegistry,
} from "../../../../packages/session-client/src/index.ts";
import type { MobileHost } from "../mobile-host.ts";
import { createMobileStockHybridKeyAdapter } from "../secure-control-key-store.ts";
import { mobileStockScopeKey, selectOwnedRosterAgents } from "./mobile-surfaces-model.ts";

export interface MobileHostDirectoryDeviceSummary {
  readonly deviceId: string;
  readonly label: string;
  readonly deviceGeneration: number;
  readonly lastSeenAt: string | null;
  readonly pqProtocolFloor: 1 | 2;
  readonly pairingState: StockRelayPairingKind;
  readonly olderInstallation?: boolean;
  readonly activeBindings: number;
  readonly channelWakeOnlyBindings: number;
}

/** Public navigation coordinates only. Never hand a credential or pairing config to a row. */
export interface MobileThreadBinding {
  readonly principalId: string;
  readonly deviceId: string;
  readonly environmentId: string;
  readonly threadId: string;
}

export interface MobileStockDirectoryStatus {
  readonly threads: readonly MobileThreadBinding[];
  readonly scopeKey: string | null;
  readonly keyStatus: EnsureOwnerKeyResult["kind"] | null;
  readonly hostCount: number;
  readonly pairedCount: number;
  readonly pairingStatesByDeviceId: Readonly<Record<string, StockRelayPairingKind>>;
  readonly devices: readonly MobileHostDirectoryDeviceSummary[];
}

export const EMPTY_MOBILE_STOCK_DIRECTORY_STATUS: MobileStockDirectoryStatus = Object.freeze({
  threads: Object.freeze([]),
  scopeKey: null,
  keyStatus: null,
  hostCount: 0,
  pairedCount: 0,
  pairingStatesByDeviceId: Object.freeze({}),
  devices: Object.freeze([]),
});

export interface StartMobileStockDirectoryOptions {
  readonly host: MobileHost;
  readonly pqProvider: PqCryptoProvider;
  readonly webSocketFactory: RelayWebSocketFactory;
  readonly installThreadOutboxDelivery: () => () => void;
  readonly fetchFn?: typeof globalThis.fetch;
  readonly relayUrl?: string;
  readonly allowInsecureLoopbackForTests?: boolean;
  readonly registry?: Pick<
    StockRemoteRegistry,
    "subscribeStockDirectory" | "releaseRemoteStock" | "requestStockDirectoryRefresh"
  >;
  readonly isHidden?: () => boolean;
  readonly onWake?: (trigger: () => void) => () => void;
  readonly onStatusChange?: (status: MobileStockDirectoryStatus) => void;
  readonly nowMs?: () => number;
}

export interface MobileStockDirectoryController {
  readonly refreshNow: () => void;
  readonly suspendForSignOut: () => void;
  readonly resumeIfSignedIn: () => void;
  readonly stop: () => void;
}

function contextScopeKey(pinned: PinnedAccountContext | null): string | null {
  return mobileStockScopeKey(pinned);
}

// A launch hint only. Never register a relay from these account-level reads.
export function mobileThreadWorkspace(
  workspaces: readonly WorkspaceSummary[],
  userId: string,
  directory: Pick<OwnerHostDirectory, "devices" | "bindings">,
  agents: readonly unknown[],
): string | null {
  const owner = userId.toLowerCase();
  const computers = new Map(
    directory.devices
      .filter(
        (device) =>
          !device.revokedAt &&
          device.ownerUserId.toLowerCase() === owner &&
          device.accountIdentity?.pairingMode === "account_auto" &&
          device.accountIdentity.identityPubEd25519 === device.identityPubEd25519 &&
          device.accountIdentity.deviceGeneration === device.deviceGeneration,
      )
      .map((device) => [device.deviceId, device.deviceGeneration] as const),
  );
  const memberships = new Map<string, Set<string>>();
  for (const row of agents) {
    const agent = accountAgentFromRow(row);
    if (!agent || agent.revokedAt || agent.transport !== "local") continue;
    memberships.set(
      agent.id.toLowerCase(),
      new Set(
        agent.workspaces
          .filter((w) => !w.archivedAt && !w.revokedAt)
          .map((w) => w.id.toLowerCase()),
      ),
    );
  }
  const eligible = new Set<string>();
  for (const binding of directory.bindings) {
    const workspace = binding.primaryWorkspaceId.toLowerCase();
    if (
      !binding.revokedAt &&
      !binding.channelWakeOnly &&
      binding.wakeThreadMode !== "new_thread" &&
      binding.engineThreadId?.trim() &&
      binding.ownerUserId.toLowerCase() === owner &&
      computers.get(binding.deviceId) === binding.deviceGeneration &&
      memberships.get(binding.principalId.toLowerCase())?.has(workspace)
    ) {
      eligible.add(workspace);
    }
  }
  const matches = workspaces.filter(
    (w) => !w.archivedAt && eligible.has(w.workspaceId.toLowerCase()),
  );
  return matches.length === 1 ? matches[0]!.workspaceId : null;
}

export function startMobileStockDirectory(
  options: StartMobileStockDirectoryOptions,
): MobileStockDirectoryController {
  const { host, pqProvider, webSocketFactory } = options;
  const subscribeDir = options.registry?.subscribeStockDirectory ?? defaultSubscribeStockDirectory;
  const releaseStock = options.registry?.releaseRemoteStock ?? defaultReleaseRemoteStock;
  const requestRefresh =
    options.registry?.requestStockDirectoryRefresh ?? defaultRequestStockDirectoryRefresh;
  const nowMs = options.nowMs ?? (() => Date.now());

  const pairingConnection: StockPairingConnectionPort = {
    read: host.connection.read.bind(host.connection),
    async command(pinned, request, signal) {
      await host.waitForWorkspaceLoad(signal);
      if (
        signal?.aborted ||
        !pinned.isCurrent(pinned.workspaceId) ||
        host.connection.getStatus() === "auth_expired"
      ) {
        throw new ShellAuthError("stale_context", "Workspace changed during enrollment.");
      }
      return host.connection.command(pinned, request, signal);
    },
  };
  const pairing = createStockPairing(host.config, host.controlKeys, pairingConnection, {
    clientKind: "mobile",
    cryptoProvider: host.controlKeys.getCryptoProvider(),
    pqProvider,
    hybridKeyAdapter: createMobileStockHybridKeyAdapter(host.controlKeys, host.config.apiUrl, {
      label: "Mobile",
      now: nowMs,
    }),
    nowMs,
  });
  const coordinator = createStockAutoPairingCoordinator(pairing, {
    clientKind: "mobile",
    nowMs,
  });

  let disposed = false;
  let suspendedForSignOut = false;
  let scopeGeneration = 0;
  let activeScopeKey: string | null = null;
  let activeStop: (() => void) | null = null;
  let stopDelivery: (() => void) | null = null;
  let workspaceEnsureFlight: Promise<void> | null = null;
  let workspaceEnsureFlightKey: string | null = null;
  let launchHint: AbortController | null = null;

  const readDirectory = (pinned: PinnedAccountContext, signal: AbortSignal) =>
    fetchOwnerHostDirectoryResult({
      apiUrl: host.config.apiUrl,
      anonKey: host.config.anonKey,
      pinned,
      signal,
      cryptoProvider: host.controlKeys.getCryptoProvider(),
      ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
      getAccessToken: (context, abort) =>
        host.accounts.getValidAccessToken(context, { signal: abort }),
      readOwnerDirectoryRpc: (resource, context, abort) =>
        host.connection.read<Record<string, unknown>>(context, { resource }, abort),
    });

  const initialWorkspace = async (pinned: PinnedAccountContext) => {
    const workspaces = host.controller.getState().workspaces.filter((w) => !w.archivedAt);
    const remembered = host.rememberedWorkspaceId();
    const fallback = resolveInitialWorkspaceId(workspaces, remembered);
    if (
      workspaces.length < 2 ||
      (remembered && fallback?.toLowerCase() === remembered.toLowerCase())
    ) {
      return fallback;
    }

    // Do not hold up channels if a first-login discovery read is slow or unavailable.
    const abort = new AbortController();
    launchHint = abort;
    const timeout = setTimeout(() => abort.abort(), 1500);
    try {
      const hint = Promise.all([
        readDirectory(pinned, abort.signal),
        host.connection.read<{ agents?: unknown[] }>(
          pinned,
          { resource: "account_agents" },
          abort.signal,
        ),
      ]).then(([result, rows]) =>
        result.kind === "ok" && Array.isArray(rows.agents)
          ? mobileThreadWorkspace(workspaces, pinned.userId, result.directory, rows.agents)
          : null,
      );
      const cancelled = new Promise<null>((resolve) => {
        abort.signal.addEventListener("abort", () => resolve(null), { once: true });
      });
      return (await Promise.race([hint, cancelled])) ?? fallback;
    } catch {
      return fallback;
    } finally {
      clearTimeout(timeout);
      if (launchHint === abort) launchHint = null;
      abort.abort();
    }
  };

  const emitStatus = (status: MobileStockDirectoryStatus) => {
    if (!disposed) {
      options.onStatusChange?.(status);
    }
  };

  const suspendDelivery = () => {
    const stop = stopDelivery;
    stopDelivery = null;
    try {
      stop?.();
    } catch {
      // A worker cleanup failure must never prevent revocation or relay teardown.
    }
  };

  const tearDownActiveScope = () => {
    scopeGeneration += 1;
    launchHint?.abort();
    activeScopeKey = null;
    suspendDelivery();
    if (activeStop) {
      const stopFn = activeStop;
      activeStop = null;
      stopFn();
    }
    coordinator.reset();
    releaseStock();
    emitStatus(EMPTY_MOBILE_STOCK_DIRECTORY_STATUS);
  };

  const ensureWorkspaceSelected = (expectedLoginId: string, expectedGen: number) => {
    const flightKey = `${expectedLoginId}:${expectedGen}`;
    if (workspaceEnsureFlight !== null && workspaceEnsureFlightKey === flightKey) return;
    launchHint?.abort();
    workspaceEnsureFlightKey = flightKey;
    let run: Promise<void> | null = null;
    run = (async () => {
      try {
        await host.controller.loadAccountOverview();
        if (disposed || suspendedForSignOut || scopeGeneration !== expectedGen) return;
        const auth = host.getAuthStateSnapshot();
        if (auth.activeAccount?.loginId !== expectedLoginId || auth.activeWorkspaceId) return;
        const pinned = host.accounts.pinContext();
        if (!pinned || pinned.loginId !== expectedLoginId || !pinned.isCurrent(null)) return;
        const workspaceId = await initialWorkspace(pinned);
        if (
          workspaceId &&
          !disposed &&
          !suspendedForSignOut &&
          scopeGeneration === expectedGen &&
          pinned.isCurrent(null) &&
          host.controller
            .getState()
            .workspaces.some((w) => w.workspaceId === workspaceId && !w.archivedAt)
        ) {
          await host.selectWorkspace(workspaceId, { initial: true });
        }
      } catch {
        // Transient workspace list failure; next auth/wake change will retry.
      } finally {
        if (workspaceEnsureFlight === run) {
          workspaceEnsureFlight = null;
          workspaceEnsureFlightKey = null;
          if (!disposed && !suspendedForSignOut) {
            const auth = host.getAuthStateSnapshot();
            if (
              auth.activeAccount &&
              !auth.activeWorkspaceId &&
              auth.activeAccount.loginId !== expectedLoginId
            ) {
              reconcileScope();
            }
          }
        }
      }
    })();
    workspaceEnsureFlight = run;
  };

  const reconcileScope = () => {
    if (disposed || suspendedForSignOut) return;
    const auth = host.getAuthStateSnapshot();
    if (!auth.activeAccount) {
      launchHint?.abort();
      if (activeScopeKey !== null || activeStop !== null) {
        tearDownActiveScope();
      } else {
        scopeGeneration += 1;
        releaseStock();
      }
      return;
    }

    const pinned = host.accounts.pinContext();
    if (!pinned || !pinned.workspaceId) {
      if (activeScopeKey !== null || activeStop !== null) {
        tearDownActiveScope();
      } else {
        releaseStock();
      }
      ensureWorkspaceSelected(auth.activeAccount.loginId, scopeGeneration);
      return;
    }

    const nextKey = contextScopeKey(pinned);
    if (nextKey === activeScopeKey && activeStop !== null) {
      return;
    }

    // Account, workspace, or viewGeneration changed: synchronously dispose old scope first.
    tearDownActiveScope();
    if (disposed || !pinned.isCurrent(pinned.workspaceId)) {
      return;
    }

    const myGeneration = scopeGeneration;
    const myWorkspaceId = pinned.workspaceId;
    activeScopeKey = nextKey;

    activeStop = subscribeDir(
      pinned,
      async (signal): Promise<readonly StockHostTarget[] | undefined> => {
        if (
          disposed ||
          signal.aborted ||
          scopeGeneration !== myGeneration ||
          !pinned.isCurrent(myWorkspaceId)
        ) {
          return [];
        }

        const result = await readDirectory(pinned, signal);

        if (
          disposed ||
          signal.aborted ||
          scopeGeneration !== myGeneration ||
          !pinned.isCurrent(myWorkspaceId)
        ) {
          return [];
        }

        if (result.kind !== "ok") {
          if (result.kind === "transient_error") {
            return undefined;
          }
          suspendDelivery();
          emitStatus({
            ...EMPTY_MOBILE_STOCK_DIRECTORY_STATUS,
            scopeKey: nextKey,
          });
          return [];
        }

        const synced = await coordinator.sync(result.directory.devices, pinned, { signal });
        if (
          disposed ||
          signal.aborted ||
          scopeGeneration !== myGeneration ||
          !pinned.isCurrent(myWorkspaceId)
        ) {
          return [];
        }

        const devicesById = new Map(
          result.directory.devices
            .filter(
              (d) => !d.revokedAt && d.ownerUserId.toLowerCase() === pinned.userId.toLowerCase(),
            )
            .map((d) => [d.deviceId, d] as const),
        );

        // The binding directory can outlive an agent's membership. The live roster is
        // authoritative for which principals to contact in this workspace.
        const state = host.controller.getState();
        const roster =
          state.activeWorkspaceId === myWorkspaceId &&
          state.activeAccount?.loginId === pinned.loginId &&
          state.activeAccount.userId === pinned.userId
            ? state.roster
            : [];
        const owned = new Set(
          selectOwnedRosterAgents(roster, pinned.userId)
            .filter((agent) => agent.transport === "local")
            .map((agent) => agent.principalId.toLowerCase()),
        );
        const activeBindingsByDevice = new Map<string, number>();
        const wakeOnlyBindingsByDevice = new Map<string, number>();
        const checkedAt = nowMs();
        const earlier = new Set([...devicesById.values()].filter((device) =>
          synced.pairingStatesByDeviceId.get(device.deviceId) === "host_update_required" &&
          !synced.pairedConfigsByDeviceId.has(device.deviceId) &&
          isOlderHostInstallation(device, checkedAt),
        ).map((device) => device.deviceId));
        const threads: MobileThreadBinding[] = [];
        const targets: StockHostTarget[] = [];
        for (const binding of result.directory.bindings) {
          if (
            binding.revokedAt ||
            !owned.has(binding.principalId.toLowerCase()) ||
            binding.primaryWorkspaceId !== myWorkspaceId ||
            binding.ownerUserId.toLowerCase() !== pinned.userId.toLowerCase()
          ) {
            continue;
          }
          const device = devicesById.get(binding.deviceId);
          if (!device || device.deviceGeneration !== binding.deviceGeneration) continue;
          if (binding.channelWakeOnly) {
            wakeOnlyBindingsByDevice.set(
              device.deviceId,
              (wakeOnlyBindingsByDevice.get(device.deviceId) ?? 0) + 1,
            );
            continue;
          }
          if (binding.wakeThreadMode === "new_thread" || !binding.engineThreadId?.trim()) continue;
          activeBindingsByDevice.set(
            device.deviceId,
            (activeBindingsByDevice.get(device.deviceId) ?? 0) + 1,
          );
          // Keep the count and last contact for Settings without making a
          // previous installation a destination for taps or channel authors.
          if (earlier.has(device.deviceId)) continue;
          // Keep the native thread visible while its computer connects.
          threads.push({
            principalId: binding.principalId,
            deviceId: device.deviceId,
            environmentId: remoteStockEnvironmentId(
              binding.bindingId,
              binding.bindingEpoch,
              device.deviceGeneration,
            ),
            threadId: binding.engineThreadId,
          });
          const config: RelayE2eeV2ClientConfig | undefined = synced.pairedConfigsByDeviceId.get(
            device.deviceId,
          );
          if (!config) continue;
          targets.push({
            host: device,
            binding,
            options: {
              apiUrl: host.config.apiUrl,
              anonKey: host.config.anonKey,
              ...(options.relayUrl ? { relayUrl: options.relayUrl } : {}),
              ...(options.allowInsecureLoopbackForTests
                ? { allowInsecureLoopbackForTests: true }
                : {}),
              ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
              cryptoProvider: host.controlKeys.getCryptoProvider(),
              relayE2eeV2: config,
              getAccessToken: (context) => host.accounts.getValidAccessToken(context),
              webSocketFactory,
            },
          });
        }

        // The native composer queues messages. T3 delivers them only on a connected
        // environment with operate permission. Run one worker per live workspace.
        if (targets.length > 0) {
          stopDelivery ??= options.installThreadOutboxDelivery();
        } else {
          suspendDelivery();
        }

        const statesRecord: Record<string, StockRelayPairingKind> = {};
        for (const [deviceId, state] of synced.pairingStatesByDeviceId) {
          statesRecord[deviceId] = state;
        }
        const deviceSummaries: MobileHostDirectoryDeviceSummary[] = [...devicesById.values()]
          .sort((a, b) => a.label.localeCompare(b.label) || a.deviceId.localeCompare(b.deviceId))
          .map((device) =>
            Object.freeze({
              deviceId: device.deviceId,
              label: device.label,
              deviceGeneration: device.deviceGeneration,
              lastSeenAt: device.lastSeenAt,
              pqProtocolFloor: device.pqProtocolFloor === 2 ? 2 : 1,
              pairingState: statesRecord[device.deviceId] ?? "pending",
              olderInstallation: earlier.has(device.deviceId),
              activeBindings: activeBindingsByDevice.get(device.deviceId) ?? 0,
              channelWakeOnlyBindings: wakeOnlyBindingsByDevice.get(device.deviceId) ?? 0,
            }),
          );
        emitStatus({
          scopeKey: nextKey,
          threads: Object.freeze(threads),
          keyStatus: synced.keyStatus?.kind ?? null,
          hostCount: deviceSummaries.filter((device) => !device.olderInstallation).length,
          pairedCount: deviceSummaries.filter((device) => device.pairingState === "ready").length,
          pairingStatesByDeviceId: statesRecord,
          devices: Object.freeze(deviceSummaries),
        });

        return targets;
      },
      {
        ...(options.isHidden ? { isHidden: options.isHidden } : {}),
        ...(options.onWake ? { onWake: options.onWake } : {}),
        nowMs,
      },
    );
  };

  const unsubscribeAccounts = host.accounts.onChange(() => {
    reconcileScope();
  });

  // People can arrive after the host directory on a cold start. Reconcile on a
  // roster change immediately instead of waiting for a poll or a tab switch.
  let previousRoster = host.controller.getState().roster;
  const unsubscribeRoster = host.controller.subscribe(() => {
    const roster = host.controller.getState().roster;
    if (roster === previousRoster) return;
    previousRoster = roster;
    if (disposed || suspendedForSignOut || !activeScopeKey) return;
    if (contextScopeKey(host.accounts.pinContext()) === activeScopeKey) requestRefresh();
  });

  const unsubscribeConnection = host.connection.onStatusChange((event) => {
    if (event.status === "disconnected" && event.reason === "workspace_switch") {
      launchHint?.abort();
    }
    if (
      !disposed &&
      !suspendedForSignOut &&
      event.status === "connected" &&
      activeScopeKey !== null
    ) {
      requestRefresh();
    }
  });

  reconcileScope();

  return {
    refreshNow() {
      if (!disposed && !suspendedForSignOut) {
        requestRefresh();
      }
    },
    suspendForSignOut() {
      if (disposed) return;
      suspendedForSignOut = true;
      tearDownActiveScope();
    },
    resumeIfSignedIn() {
      if (disposed) return;
      suspendedForSignOut = false;
      reconcileScope();
    },
    stop() {
      if (disposed) return;
      disposed = true;
      suspendedForSignOut = false;
      unsubscribeAccounts();
      unsubscribeRoster();
      unsubscribeConnection();
      tearDownActiveScope();
    },
  };
}
