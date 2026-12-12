import type { DeviceHubAccess } from "@stock/client-runtime/state/deviceHubAccess";
import type { EnvironmentId } from "@stock/contracts";

import { readLoadedDeviceState, useDeviceState } from "~upstream/state/device";

export * from "~upstream/state/device";

const SCOPED_HUB_PATH = /^\/api\/device-hub\/scoped\/[a-f0-9-]{36}$/;
// Hub input sockets are not tunneled; this address never connects.
const CLOSED_SOCKET_BASE = "wss://device-hub.stock.invalid";

/**
 * The stock bridge serves the device hub same-origin at the path the device state names, scoped to
 * this window's registration. No hub ticket is minted and no engine address reaches the page.
 */
function scopedHubAccess(hubBasePath: string | undefined, hostId: string): DeviceHubAccess | null {
  if (!hubBasePath || !SCOPED_HUB_PATH.test(hubBasePath) || hostId !== "local") return null;
  return {
    httpBase: `${window.location.origin}${hubBasePath}`,
    wsBase: CLOSED_SOCKET_BASE,
    query: { hostId },
    credentials: false,
  };
}

export function useDeviceHubAccess(environmentId: EnvironmentId | null, hostId = "local"): DeviceHubAccess | null {
  const { state } = useDeviceState(environmentId);
  return environmentId === null ? null : scopedHubAccess(state.hubBasePath, hostId);
}

/** The scoped path lives in the device state, which its own subscription refreshes. */
export function refreshDeviceHubAccess(_environmentId: EnvironmentId): void {}

export function renewDeviceHubAccess(environmentId: EnvironmentId, hostId = "local"): Promise<DeviceHubAccess | null> {
  return Promise.resolve(scopedHubAccess(readLoadedDeviceState(environmentId)?.hubBasePath, hostId));
}
