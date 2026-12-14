/** Host the unmodified thread sidebar alongside workspace navigation. */
import { useState, type ReactElement } from "react";
import type { ContextMenuItem } from "@stock/contracts";
import ThreadSidebar from "~/components/Sidebar";
import type { SidebarRouteReveal } from "~/components/sidebar/routeReveal";
import { readLocalApi } from "~/localApi";
import type { NavColumnParts, NavThreadSidebarSlots } from "../../shell/NavColumn.tsx";
import type { NavMenuItem, NavMenuPlace } from "../../shell/nav-menus.ts";
import { CommonSwarmSidebarSlotsProvider } from "./stock-sidebar-slots";

function toEngineItem<T extends string>(item: NavMenuItem<T>): ContextMenuItem<T> {
  return {
    id: item.id,
    label: item.label,
    ...(item.destructive ? { destructive: true } : {}),
    ...(item.disabled ? { disabled: true } : {}),
    ...(item.separatorBefore ? { separatorBefore: true } : {}),
    ...(item.children ? { children: item.children.map(toEngineItem) } : {}),
  };
}

/** Show a row's menu and resolve with the picked id, or null when it closes on nothing. */
export async function showStockMenu<T extends string>(
  items: readonly NavMenuItem<T>[],
  place: NavMenuPlace,
): Promise<T | null> {
  const api = readLocalApi();
  if (!api || items.length === 0) return null;
  return api.contextMenu.show(items.map(toEngineItem), place.position, place.source);
}

function StockThreadSidebarHost({ slots }: { readonly slots: NavThreadSidebarSlots }): ReactElement {
  const [routeReveal] = useState<SidebarRouteReveal>(() => ({
    observedKey: null,
    pendingKey: null,
  }));
  return (
    <CommonSwarmSidebarSlotsProvider value={slots}>
      <ThreadSidebar routeReveal={routeReveal} />
    </CommonSwarmSidebarSlotsProvider>
  );
}

/** Everything the navigation column takes from the engine. One stable object. */
export const STOCK_NAV_PARTS: NavColumnParts = Object.freeze({
  showMenu: showStockMenu,
  renderThreadSidebar: (slots: NavThreadSidebarSlots) => <StockThreadSidebarHost slots={slots} />,
});
