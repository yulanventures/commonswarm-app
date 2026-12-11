/**
 * The engine's own pieces for the navigation column: its context menu (native on Desktop), its
 * provider mark and its thread hover card.
 *
 * The navigation column is drawn by the company shell, which also builds for surfaces that
 * carry none of the engine's interface. So the column takes these as parts and the stock shell
 * hands them in from here, the one place allowed to reach the engine's modules.
 */
import { LaptopIcon, MonitorIcon } from "lucide-react";
import { useState, type ReactElement, type ReactNode } from "react";
import { ProviderDriverKind, type ContextMenuItem } from "@stock/contracts";
import ThreadSidebar from "~/components/Sidebar";
import type { SidebarRouteReveal } from "~/components/sidebar/routeReveal";
import { ProviderInstanceIcon } from "~/components/chat/ProviderInstanceIcon";
import { ThreadHoverCard, ThreadHoverCardTrigger } from "~/components/ThreadHoverCard";
import { readLocalApi } from "~/localApi";
import { AgentStatusMark } from "../../kit/index.ts";
import type { NavAgentCard, NavColumnParts, NavThreadSidebarSlots } from "../../shell/NavColumn.tsx";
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

function StockProviderIcon({ kind, label, className }: {
  readonly kind: string;
  readonly label: string;
  readonly className?: string;
}): ReactNode {
  return (
    <ProviderInstanceIcon
      driverKind={ProviderDriverKind.make(kind)}
      displayName={label}
      showBadge={false}
      badgeContent="none"
      size="compact"
      iconClassName={className ?? "size-3 shrink-0"}
    />
  );
}

function AgentCard({ card }: { readonly card: NavAgentCard }) {
  const HostGlyph = card.isLocalMac ? LaptopIcon : MonitorIcon;
  const model = card.modelLabel ?? card.providerLabel;
  return (
    <ThreadHoverCard title={card.title}>
      {card.hostLabel ? (
        <div data-agent-card="host" className="flex min-w-0 items-center gap-2">
          <HostGlyph aria-hidden className="size-3 shrink-0 stroke-muted-foreground" />
          <div className="min-w-0 truncate text-foreground/75">{card.hostLabel}</div>
        </div>
      ) : null}
      {card.providerKind || model ? (
        <div data-agent-card="provider" className="flex min-w-0 items-center gap-2">
          {card.providerKind ? (
            <StockProviderIcon
              kind={card.providerKind}
              label={card.providerLabel ?? card.providerKind}
              className="size-3 shrink-0 opacity-60"
            />
          ) : null}
          {model ? <div className="min-w-0 truncate text-foreground/75">{model}</div> : null}
        </div>
      ) : null}
      {card.status ? (
        <div data-agent-card="status" data-tone={card.status.tone} className="flex min-w-0 items-center gap-2">
          <span className="flex size-3 shrink-0 items-center justify-center">
            <AgentStatusMark status={card.status} />
          </span>
          <div className="min-w-0 truncate text-foreground/75">{card.status.detail}</div>
        </div>
      ) : null}
    </ThreadHoverCard>
  );
}

function agentHoverCard(card: NavAgentCard, row: ReactElement): ReactElement {
  return <ThreadHoverCardTrigger card={<AgentCard card={card} />} render={row} />;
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
  providerIcon: (provider: { readonly kind: string; readonly label: string }) => (
    <StockProviderIcon kind={provider.kind} label={provider.label} />
  ),
  agentHoverCard,
  renderThreadSidebar: (slots: NavThreadSidebarSlots) => <StockThreadSidebarHost slots={slots} />,
});
