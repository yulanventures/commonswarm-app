import type { ContextMenuItem, ContextMenuSource, LocalApi } from "@stock/contracts";
import { createLocalApi as stockCreateLocalApi } from "~upstream/localApi";
import {
  captureCurrentThreadMenuScope,
  dispatchCommonSwarmThreadMenuAction,
  isCommonSwarmThreadActionId,
  isSameThreadMenuScope,
  lookupThreadMenuRef,
} from "./lib/stock-sidebar-bridge";

export * from "~upstream/localApi";

let cachedWrappedApi: LocalApi | undefined;

export function createLocalApi(): LocalApi {
  const base = stockCreateLocalApi();
  return {
    ...base,
    contextMenu: {
      ...base.contextMenu,
      show: async <T extends string>(
        items: readonly ContextMenuItem<T>[],
        position?: { x: number; y: number },
        source?: ContextMenuSource,
      ): Promise<T | null> => {
        const openingScope = captureCurrentThreadMenuScope();
        const binding = lookupThreadMenuRef(items);
        const picked = await base.contextMenu.show(items, position, source);
        if (picked === null) return null;
        const liveScope = captureCurrentThreadMenuScope();
        if (!isSameThreadMenuScope(openingScope, liveScope)) {
          return null;
        }
        if (binding !== null) {
          if (
            openingScope === null ||
            binding.scopeKey !== openingScope.scopeKey ||
            binding.handlerToken !== openingScope.handlerToken
          ) {
            return null;
          }
          if (isCommonSwarmThreadActionId(picked)) {
            dispatchCommonSwarmThreadMenuAction(picked, binding.ref, openingScope, items);
            return null;
          }
          return picked;
        }
        if (isCommonSwarmThreadActionId(picked)) {
          return null;
        }
        return picked;
      },
    },
  };
}

export function readLocalApi(): LocalApi | undefined {
  if (typeof window === "undefined") return undefined;
  if (cachedWrappedApi) return cachedWrappedApi;
  cachedWrappedApi = createLocalApi();
  return cachedWrappedApi;
}

export function ensureLocalApi(): LocalApi {
  const api = readLocalApi();
  if (!api) {
    throw new Error("Local API not found");
  }
  return api;
}
