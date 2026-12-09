import { deploymentOriginHash } from "../../../../packages/runtime/src/index.ts";
import {
  fetchOwnerHostDirectoryResult as fetchCloudDirectory,
  type FetchOwnerHostDirectoryParams,
  type OwnerHostDirectoryFetchResult,
} from "../../../../packages/session-client/src/host-directory.ts";
import {
  IndexedDbControlKeyStore,
  resolveControlKeyScope,
  type ControlKeyStore,
  type PinnedHostIdentity,
} from "../../../../packages/session-client/src/index.ts";
import { detectDesktopSessionBridge, type DesktopSessionBridgeLike } from "./desktop-session-socket.ts";
import { FencedControlKeyStore } from "./fenced-control-key-store.ts";

export {
  EMPTY_OWNER_HOST_DIRECTORY,
  computeHostSasFingerprint,
  fetchOwnerHostDirectory,
  parseAgentThreadBindingRow,
  parseHostDeviceRow,
  type FetchOwnerHostDirectoryParams,
  type OwnerHostDirectory,
  type OwnerHostDirectoryFetchResult,
} from "../../../../packages/session-client/src/host-directory.ts";

function readDesktopPins(params: FetchOwnerHostDirectoryParams, scope: ReturnType<typeof resolveControlKeyScope>) {
  const { pinned, apiUrl } = params;
  const storage = globalThis.localStorage;
  if (!storage) throw new Error("Desktop pin fence storage unavailable.");
  const store = new FencedControlKeyStore({
    inner: new IndexedDbControlKeyStore(),
    fenceStorage: storage,
    fenceOriginHash: deploymentOriginHash(apiUrl),
    getActiveLoginIdForUser: (userId) =>
      userId === scope.userId && pinned.isCurrent(params.expectedWorkspaceId ?? pinned.workspaceId)
        ? pinned.loginId
        : null,
  });
  return store.listPinnedHosts(scope);
}

export async function fetchOwnerHostDirectoryResult(
  params: FetchOwnerHostDirectoryParams,
  desktop = detectDesktopSessionBridge(),
  readPins: ControlKeyStore["listPinnedHosts"] = (scope) => readDesktopPins(params, scope),
): Promise<OwnerHostDirectoryFetchResult> {
  if (!desktop?.discoverLocalHost) return fetchCloudDirectory(params);

  const { pinned, signal } = params;
  const workspaceId = params.expectedWorkspaceId === undefined ? pinned.workspaceId : params.expectedWorkspaceId;
  const current = () => !signal?.aborted && pinned.isCurrent(workspaceId);
  if (!workspaceId || workspaceId !== pinned.workspaceId || !current()) return { kind: "stale_context" };

  const deadline = AbortSignal.timeout(3000);
  const cloud = await fetchCloudDirectory({
    ...params,
    signal: signal ? AbortSignal.any([signal, deadline]) : deadline,
  });
  if (!current()) return { kind: "stale_context" };
  if (cloud.kind !== "transient_error") return cloud;

  try {
    const pins = await readPins(resolveControlKeyScope(params.apiUrl, pinned.userId));
    if (!current()) return { kind: "stale_context" };
    if (pins.length === 0) return cloud;
    return withLocalFacts(cloud, await discoverDirectory(desktop, pinned, workspaceId, pins, current));
  } catch {
    return current() ? cloud : { kind: "stale_context" };
  }
}

/**
 * A transient cloud failure stays a transient failure: verified local facts ride along so the
 * registry can merge them onto retained rows, but they never stand in for the full directory.
 */
function withLocalFacts(
  cloud: Extract<OwnerHostDirectoryFetchResult, { kind: "transient_error" }>,
  local: OwnerHostDirectoryFetchResult | null,
): OwnerHostDirectoryFetchResult {
  if (local?.kind === "stale_context") return local;
  if (local?.kind !== "ok") return cloud;
  return { ...cloud, localFacts: local.directory };
}

function sameHostIdentity(
  a: { readonly deviceId: string; readonly deviceGeneration: number; readonly identityPubEd25519: string },
  b: { readonly deviceId: string; readonly deviceGeneration: number; readonly identityPubEd25519: string },
): boolean {
  return (
    a.deviceId.toLowerCase() === b.deviceId.toLowerCase() &&
    a.deviceGeneration === b.deviceGeneration &&
    a.identityPubEd25519 === b.identityPubEd25519
  );
}

function isGenericHostDisplayLabel(label: string | null | undefined): boolean {
  const normalized = (label ?? "").trim().toLowerCase();
  return normalized.length === 0 || normalized === "this mac" || normalized === "local host" || normalized === "localhost";
}

/**
 * Desktop credentials live in Electron main. When main-process cloud reads are available, fetch
 * the full owner host directory (`my_host_devices` + `my_agent_thread_bindings`) through the
 * authenticated main transport and overlay live local host capabilities (falling back to local
 * owner-socket discovery only when cloud reads fail transiently).
 */
export async function fetchDesktopLocalDirectory(
  params: FetchOwnerHostDirectoryParams,
  store: ControlKeyStore,
  desktop: DesktopSessionBridgeLike | null = detectDesktopSessionBridge(),
): Promise<OwnerHostDirectoryFetchResult> {
  const { pinned } = params;
  const workspace = params.expectedWorkspaceId === undefined ? pinned.workspaceId : params.expectedWorkspaceId;
  const current = () => !params.signal?.aborted && pinned.isCurrent(workspace);
  if (!workspace || workspace !== pinned.workspaceId || !current()) return { kind: "stale_context" };

  if (params.readOwnerDirectoryRpc) {
    const cloud = await fetchCloudDirectory({
      ...params,
      expectedWorkspaceId: workspace,
    });
    if (!current()) return { kind: "stale_context" };
    if (cloud.kind === "stale_context" || cloud.kind === "unauthenticated" || cloud.kind === "unsupported") {
      return cloud;
    }

    let localResult: OwnerHostDirectoryFetchResult | null = null;
    if (desktop?.discoverLocalHost) {
      try {
        const pins = await store.listPinnedHosts(resolveControlKeyScope(params.apiUrl, pinned.userId));
        if (!current()) return { kind: "stale_context" };
        if (pins.length > 0) {
          localResult = await discoverDirectory(desktop, pinned, workspace, pins, current);
          if (!current()) return { kind: "stale_context" };
        }
      } catch {
        if (!current()) return { kind: "stale_context" };
      }
    }

    if (cloud.kind === "transient_error") {
      return withLocalFacts(cloud, localResult);
    }

    if (localResult?.kind === "stale_context") {
      return { kind: "stale_context" };
    }
    const localDevice = localResult?.kind === "ok" ? localResult.directory.devices[0] ?? null : null;
    if (!localDevice) {
      return cloud;
    }

    const localProviders = Array.isArray(localDevice.capabilities?.providers)
      ? localDevice.capabilities.providers
      : null;
    const localLabelDistinct = !isGenericHostDisplayLabel(localDevice.label);
    let overlaid = false;
    const mergedDevices = cloud.directory.devices.map((device) => {
      if (!sameHostIdentity(device, localDevice)) return device;
      overlaid = true;
      const nextLabel = isGenericHostDisplayLabel(device.label) && localLabelDistinct
        ? localDevice.label
        : device.label;
      const nextCapabilities = localProviders
        ? Object.freeze({ ...(device.capabilities ?? {}), providers: localProviders })
        : device.capabilities;
      return Object.freeze({
        ...device,
        label: nextLabel,
        ...(nextCapabilities ? { capabilities: nextCapabilities } : {}),
      });
    });

    if (!overlaid) {
      return cloud;
    }
    return {
      kind: "ok",
      directory: Object.freeze({
        devices: Object.freeze(mergedDevices),
        bindings: cloud.directory.bindings,
        hostFingerprints: cloud.directory.hostFingerprints,
      }),
    };
  }

  try {
    const pins = await store.listPinnedHosts(resolveControlKeyScope(params.apiUrl, pinned.userId));
    if (!current()) return { kind: "stale_context" };
    if (pins.length && desktop) {
      const result = await discoverDirectory(desktop, pinned, workspace, pins, current);
      if (result) return result;
    }
    return { kind: "ok", directory: { devices: [], bindings: [], hostFingerprints: {} } };
  } catch {
    return { kind: "transient_error", message: "Could not read local host directory." };
  }
}

interface LocalHostPin extends PinnedHostIdentity {
  readonly secretBoxPubX25519?: string;
  readonly secretBoxPubSig?: string;
}

async function discoverDirectory(
  desktop: DesktopSessionBridgeLike,
  pinned: FetchOwnerHostDirectoryParams["pinned"],
  workspaceId: string,
  pins: readonly PinnedHostIdentity[],
  current: () => boolean,
): Promise<OwnerHostDirectoryFetchResult | null> {
  const response = await desktop.discoverLocalHost?.({
    context: { loginId: pinned.loginId, workspaceId, viewGeneration: pinned.viewGeneration },
    pins: pins.map(({ deviceId, deviceGeneration, identityPubEd25519 }) =>
      ({ deviceId, deviceGeneration, identityPubEd25519 })),
  });
  if (!current()) return { kind: "stale_context" };
  const host = response?.ok ? response.data : null;
  if (!host) return null;
  const pin: LocalHostPin | undefined = pins.find(({ deviceId, deviceGeneration, identityPubEd25519 }) =>
    deviceId === host.deviceId && deviceGeneration === host.deviceGeneration &&
    identityPubEd25519 === host.identityPubEd25519);
  if (!pin) return null;

  const discoveredLabel = typeof host.label === "string" && host.label.trim().length > 0
    ? host.label.trim()
    : "This Mac";

  return {
    kind: "ok",
    directory: {
      devices: [{
        deviceId: host.deviceId,
        deviceGeneration: host.deviceGeneration,
        ownerUserId: pinned.userId,
        label: discoveredLabel,
        ...(host.providers ? { capabilities: { providers: host.providers } } : {}),
        identityPubEd25519: host.identityPubEd25519,
        // Older pins have no attestation. The session client's E2EE verification
        // rejects secret delivery until a verified attestation is available.
        secretBoxPubX25519: pin.secretBoxPubX25519 ?? "",
        secretBoxPubSig: pin.secretBoxPubSig ?? "",
        controlKeyEpoch: 1,
        lastSeenAt: null,
      }],
      bindings: host.bindings.map((binding) => ({
        ...binding,
        primaryWorkspaceId: workspaceId,
        ownerUserId: pinned.userId,
        deviceId: host.deviceId,
        deviceGeneration: host.deviceGeneration,
      })),
      hostFingerprints: { [host.deviceId]: pin.identitySasFingerprint },
    },
  };
}
