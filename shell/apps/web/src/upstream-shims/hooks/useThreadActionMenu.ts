import type { ContextMenuSource } from "@stock/contracts";
import { useThreadActionMenu as stockUseThreadActionMenu } from "~upstream/hooks/useThreadActionMenu";
import { readLocalApi } from "../localApi";
import {
  captureCurrentThreadMenuScope,
  dispatchCommonSwarmThreadMenuAction,
  isCommonSwarmThreadActionId,
  isSameThreadMenuScope,
} from "../lib/stock-sidebar-bridge";

export * from "~upstream/hooks/useThreadActionMenu";

export function useThreadActionMenu(
  input: Parameters<typeof stockUseThreadActionMenu>[0],
): ReturnType<typeof stockUseThreadActionMenu> {
  const base = stockUseThreadActionMenu(input);
  const readMenu: ReturnType<typeof stockUseThreadActionMenu>["readMenu"] = () => {
    const openingScope = captureCurrentThreadMenuScope();
    const menu = base.readMenu();
    if (!menu) return null;
    return {
      items: menu.items,
      run: async (action) => {
        const liveScope = captureCurrentThreadMenuScope();
        if (!isSameThreadMenuScope(openingScope, liveScope)) {
          return;
        }
        if (isCommonSwarmThreadActionId(action)) {
          dispatchCommonSwarmThreadMenuAction(action, input.threadRef, openingScope, menu.items);
          return;
        }
        await menu.run(action);
      },
    };
  };
  const openMenu = (position: { x: number; y: number }, source?: ContextMenuSource) => {
    void (async () => {
      const api = readLocalApi();
      if (!api || input.threadRef === null) return;
      const menu = readMenu();
      if (!menu) {
        base.openMenu(position, source);
        return;
      }
      let clicked: Parameters<typeof menu.run>[0] | null = null;
      try {
        clicked = await api.contextMenu.show(menu.items, position, source);
      } catch {
        return;
      }
      if (clicked === null) return;
      await menu.run(clicked);
    })();
  };
  return {
    openMenu,
    closeMenu: base.closeMenu,
    readMenu,
  };
}
