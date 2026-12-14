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
import type { PinnedAccountContext } from "../../../../packages/contracts/src/index.ts";
import {
  createStockAutoPairingCoordinator,
  createStockPairing,
  fetchOwnerHostDirectoryResult,
  releaseRemoteStock as defaultReleaseRemoteStock,
  requestStockDirectoryRefresh as defaultRequestStockDirectoryRefresh,
  subscribeStockDirectory as defaultSubscribeStockDirectory,
  type EnsureOwnerKeyResult,
  type PqCryptoProvider,
  type RelayE2eeV2ClientConfig,
  type RelayWebSocketFactory,
  type StockHostTarget,
  type StockRelayPairingKind,
  type StockRemoteRegistry,
} from "../../../../packages/session-client/src/index.ts";
import type { MobileHost } from "../mobile-host.ts";
import { createMobileStockHybridKeyAdapter } from "../secure-control-key-store.ts";
import { mobileStockScopeKey } from "./mobile-surfaces-model.ts";

export interface MobileHostDirectoryDeviceSummary {
  readonly deviceId: string;
  readonly label: string;
  readonly deviceGeneration: number;
  readonly lastSeenAt: string | null;
  readonly pqProtocolFloor: 1 | 2;
  readonly pairingState: StockRelayPairingKind;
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

export function startMobileStockDirectory(
  options: StartMobileStockDirectoryOptions,
): MobileStockDirectoryController {
  const { host, pqProvider, webSocketFactory } = options;
  const subscribeDir = options.registry?.subscribeStockDirectory ?? defaultSubscribeStockDirectory;
  const releaseStock = options.registry?.releaseRemoteStock ?? defaultReleaseRemoteStock;
  const requestRefresh =
    options.registry?.requestStockDirectoryRefresh ?? defaultRequestStockDirectoryRefresh;
  const nowMs = options.nowMs ?? (() => Date.now());

  const pairing = createStockPairing(host.config, host.controlKeys, host.connection, {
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
  let workspaceEnsureFlight: Promise<void> | null = null;
  let workspaceEnsureFlightKey: string | null = null;

  const emitStatus = (status: MobileStockDirectoryStatus) => {
    if (!disposed) {
      options.onStatusChange?.(status);
    }
  };

  const tearDownActiveScope = () => {
    scopeGeneration += 1;
    activeScopeKey = null;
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
    workspaceEnsureFlightKey = flightKey;
    let run: Promise<void> | null = null;
    run = (async () => {
      try {
        await host.controller.loadAccountOverview();
        if (disposed || suspendedForSignOut || scopeGeneration !== expectedGen) return;
        const auth = host.getAuthStateSnapshot();
        if (auth.activeAccount?.loginId !== expectedLoginId || auth.activeWorkspaceId) return;
        const firstWorkspace = host.controller.getState().workspaces[0];
        if (firstWorkspace) {
          await host.selectWorkspace(firstWorkspace.workspaceId);
        }
      } catch {
        // Transient workspace list failure; next auth/wake change will retry.
      } finally {
        if (workspaceEnsureFlight === run) {
          workspaceEnsureFlight = null;
          workspaceEnsureFlightKey = null;
          if (!disposed && !suspendedForSignOut) {
            const auth = host.getAuthStateSnapshot();
            if (auth.activeAccount && !auth.activeWorkspaceId && auth.activeAccount.loginId !== expectedLoginId) {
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

        const result = await fetchOwnerHostDirectoryResult({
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
          emitStatus({
            scopeKey: nextKey,
            threads: [],
            keyStatus: null,
            hostCount: 0,
            pairedCount: 0,
            pairingStatesByDeviceId: {},
            devices: [],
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

        const threads: MobileThreadBinding[] = [];
        const targets: StockHostTarget[] = [];
        for (const binding of result.directory.bindings) {
          if (
            binding.revokedAt ||
            binding.channelWakeOnly === true ||
            binding.primaryWorkspaceId !== myWorkspaceId ||
            binding.ownerUserId.toLowerCase() !== pinned.userId.toLowerCase() ||
            !binding.engineThreadId
          ) {
            continue;
          }
          const device = devicesById.get(binding.deviceId);
          if (!device || device.deviceGeneration !== binding.deviceGeneration) continue;
          // Keep the seat visible during pairing, without opening a parallel chat.
          threads.push({
            principalId: binding.principalId,
            deviceId: device.deviceId,
            environmentId: remoteStockEnvironmentId(binding.bindingId, binding.bindingEpoch, device.deviceGeneration),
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

        const statesRecord: Record<string, StockRelayPairingKind> = {};
        for (const [deviceId, state] of synced.pairingStatesByDeviceId) {
          statesRecord[deviceId] = state;
        }
        const activeBindingsByDevice = new Map<string, number>();
        const wakeOnlyBindingsByDevice = new Map<string, number>();
        for (const binding of result.directory.bindings) {
          if (
            binding.revokedAt ||
            binding.primaryWorkspaceId !== myWorkspaceId ||
            binding.ownerUserId.toLowerCase() !== pinned.userId.toLowerCase()
          ) {
            continue;
          }
          if (binding.channelWakeOnly === true) {
            wakeOnlyBindingsByDevice.set(
              binding.deviceId,
              (wakeOnlyBindingsByDevice.get(binding.deviceId) ?? 0) + 1,
            );
          } else {
            activeBindingsByDevice.set(
              binding.deviceId,
              (activeBindingsByDevice.get(binding.deviceId) ?? 0) + 1,
            );
          }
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
              activeBindings: activeBindingsByDevice.get(device.deviceId) ?? 0,
              channelWakeOnlyBindings: wakeOnlyBindingsByDevice.get(device.deviceId) ?? 0,
            }),
          );
        emitStatus({
          scopeKey: nextKey,
          threads: Object.freeze(threads),
          keyStatus: synced.keyStatus?.kind ?? null,
          hostCount: devicesById.size,
          pairedCount: targets.length,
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

  const unsubscribeConnection = host.connection.onStatusChange((event) => {
    if (!disposed && !suspendedForSignOut && event.status === "connected" && activeScopeKey !== null) {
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
      unsubscribeConnection();
      tearDownActiveScope();
    },
  };
}
