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
    return await discoverDirectory(desktop, pinned, workspaceId, pins, current) ?? cloud;
  } catch {
    return current() ? cloud : { kind: "stale_context" };
  }
}

/** Desktop credentials live in Electron main. Discover the host over the owner socket. */
export async function fetchDesktopLocalDirectory(
  params: FetchOwnerHostDirectoryParams,
  store: ControlKeyStore,
): Promise<OwnerHostDirectoryFetchResult> {
  const bridge = detectDesktopSessionBridge();
  const { pinned } = params;
  const workspace = pinned.workspaceId;
  const current = () => !params.signal?.aborted && pinned.isCurrent(workspace);
  if (!workspace || !current()) return { kind: "stale_context" };
  try {
    const pins = await store.listPinnedHosts(resolveControlKeyScope(params.apiUrl, pinned.userId));
    if (!current()) return { kind: "stale_context" };
    if (pins.length && bridge) {
      const result = await discoverDirectory(bridge, pinned, workspace, pins, current);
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

  return {
    kind: "ok",
    directory: {
      devices: [{
        deviceId: host.deviceId,
        deviceGeneration: host.deviceGeneration,
        ownerUserId: pinned.userId,
        label: "Local host",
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
