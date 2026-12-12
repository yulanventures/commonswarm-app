import type { DeviceHubAccess } from "@stock/client-runtime/state/deviceHubAccess";
import type { EnvironmentId } from "@stock/contracts";
import { useMemo, useSyncExternalStore } from "react";
import { readLocalStockEnvironments, subscribeStockEnvironment } from "../lib/stock-ipc";

function access(environmentId: EnvironmentId): DeviceHubAccess | null {
  const entry = readLocalStockEnvironments().find((item) => item.environmentId === environmentId);
  if (entry?.kind !== "seat" || !entry.previewKey) return null;
  return {
    httpBase: "app://commonswarm/api/preview-stream/scoped/" + entry.previewKey,
    wsBase: "app://commonswarm/api/device-hub/scoped/" + entry.previewKey,
    query: {}, credentials: false,
  };
}

export function usePreviewStreamAccess(environmentId: EnvironmentId, _options?: { retry: boolean }) {
  const entries = useSyncExternalStore(subscribeStockEnvironment, readLocalStockEnvironments);
  return useMemo(() => access(environmentId), [environmentId, entries]);
}

export function readPreviewStreamAccess(environmentId: EnvironmentId, _refresh: boolean) {
  return Promise.resolve(access(environmentId));
}

// Access follows the live registration. Each stream open renews authorization in main.
export function refreshPreviewStreamAccess(_environmentId: EnvironmentId) {}
