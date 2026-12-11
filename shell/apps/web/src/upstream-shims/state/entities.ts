import { useRef } from "react";
import type { EnvironmentId, ScopedThreadRef } from "@stock/contracts";
import type { EnvironmentThreadShell } from "@stock/client-runtime/state/shell";
import { arrayElementsEqual } from "@stock/client-runtime/state/entities";
import {
  readThreadShell as stockReadThreadShell,
  useQuietThreadShells as stockUseQuietThreadShells,
  useServerConfigs,
} from "~upstream/state/entities";
import { recordLastReadThreadRef } from "../lib/stock-sidebar-bridge";

export * from "~upstream/state/entities";

export interface ThreadPinningCapabilityConfig {
  readonly environment: {
    readonly capabilities: {
      readonly threadPinning?: boolean | undefined;
    };
  };
}

/**
 * Keeps only thread shells whose environment explicitly reports `capabilities.threadPinning === true`.
 * Older hosts or environments without H2 triage support stay as CommonSwarm cloud rows instead of
 * rendering controls the host refuses.
 */
export function filterThreadPinningShells<T extends { readonly environmentId: EnvironmentId }>(
  shells: ReadonlyArray<T>,
  serverConfigs: ReadonlyMap<EnvironmentId, ThreadPinningCapabilityConfig>,
): ReadonlyArray<T> {
  let allSupported = true;
  for (const shell of shells) {
    if (serverConfigs.get(shell.environmentId)?.environment.capabilities.threadPinning !== true) {
      allSupported = false;
      break;
    }
  }
  if (allSupported) return shells;
  return shells.filter(
    (shell) => serverConfigs.get(shell.environmentId)?.environment.capabilities.threadPinning === true,
  );
}

export function useQuietThreadShells(live = false): ReadonlyArray<EnvironmentThreadShell> {
  const shells = stockUseQuietThreadShells(live);
  const serverConfigs = useServerConfigs();
  const previousRef = useRef<ReadonlyArray<EnvironmentThreadShell>>([]);
  const filtered = filterThreadPinningShells(shells, serverConfigs);
  if (arrayElementsEqual(previousRef.current, filtered)) {
    return previousRef.current;
  }
  previousRef.current = filtered;
  return filtered;
}

export function readThreadShell(ref: ScopedThreadRef): EnvironmentThreadShell | null {
  recordLastReadThreadRef(ref);
  return stockReadThreadShell(ref);
}
