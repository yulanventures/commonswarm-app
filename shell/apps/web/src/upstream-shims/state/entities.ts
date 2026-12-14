import { useMemo, useRef } from "react";
import type { EnvironmentId, ScopedThreadRef } from "@stock/contracts";
import type { EnvironmentThreadShell } from "@stock/client-runtime/state/shell";
import { arrayElementsEqual } from "@stock/client-runtime/state/entities";
import {
  readThreadShell as stockReadThreadShell,
  useQuietThreadShells as stockUseQuietThreadShells,
  useVisibleThreadShells as stockUseVisibleThreadShells,
  useServerConfigs as stockUseServerConfigs,
} from "~upstream/state/entities";
import { nativeSidebarThreads } from "../../shell/agent-threads.ts";
import { useAgentThreadDirectory, useCommonSwarmSidebarSlots } from "../lib/stock-sidebar-slots";
import { recordLastReadThreadRef } from "../lib/stock-sidebar-bridge";

export * from "~upstream/state/entities";

export interface ThreadPinningCapabilityConfig {
  readonly environment: {
    readonly capabilities: {
      readonly threadPinning?: boolean | undefined;
    };
  };
}

/** Only the real, writable T3 sidebar gets triage controls. */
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

/** Keep older settled pages, search and native rows scoped to the same admitted computers. */
export function useServerConfigs() {
  const configs = stockUseServerConfigs();
  const threads = useCommonSwarmSidebarSlots()?.threads;
  return useMemo(() => !threads ? configs : new Map([...configs].filter(([id, config]) =>
    threads.environments.has(id) && config.environment.capabilities.threadPinning === true,
  )), [configs, threads]);
}

export function useVisibleThreadShells(enabled = true): ReadonlyArray<EnvironmentThreadShell> {
  const shells = stockUseVisibleThreadShells(enabled);
  const directory = useAgentThreadDirectory();
  return useMemo(() => directory ? nativeSidebarThreads(shells, directory) : shells, [directory, shells]);
}

export function useQuietThreadShells(live = false): ReadonlyArray<EnvironmentThreadShell> {
  const shells = stockUseQuietThreadShells(live);
  const serverConfigs = stockUseServerConfigs();
  const directory = useCommonSwarmSidebarSlots()?.threads;
  const previousRef = useRef<ReadonlyArray<EnvironmentThreadShell>>([]);
  // A server may expose a valid thread without pinning. Render it using T3's
  // normal row, with unsupported triage controls withheld by useServerConfigs.
  const filtered = directory ? nativeSidebarThreads(shells, directory) : filterThreadPinningShells(shells, serverConfigs);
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
