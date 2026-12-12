import type { ContextMenuItem } from "@stock/contracts";
import {
  buildThreadActionMenuItems as stockBuildThreadActionMenuItems,
  threadActionRequiresOperate as stockThreadActionRequiresOperate,
  type ThreadActionMenuId as StockThreadActionMenuId,
  type ThreadActionMenuState,
} from "~upstream/components/threadActionMenu.logic";
import type { MessageResolver } from "../i18n/messages";
import {
  attachThreadMenuRef,
  captureCurrentThreadMenuScope,
  consumeLastReadThreadRef,
  isCommonSwarmThreadActionId,
  type CommonSwarmThreadActionMenuId,
} from "../lib/stock-sidebar-bridge";

export * from "~upstream/components/threadActionMenu.logic";
export type { CommonSwarmThreadActionMenuId };
export type ThreadActionMenuId = StockThreadActionMenuId | CommonSwarmThreadActionMenuId;

const DROPPED_THREAD_MENU_IDS: ReadonlySet<string> = new Set([
  "regenerate-title",
  "move-workspace",
  "project-settings",
  "delete",
  // Guest links stay closed.
  "share-guest",
]);

export function threadActionRequiresOperate(action: ThreadActionMenuId): boolean {
  if (isCommonSwarmThreadActionId(action)) return false;
  return stockThreadActionRequiresOperate(action);
}

export function buildThreadActionMenuItems(
  state: ThreadActionMenuState,
  resolve?: MessageResolver,
): ReadonlyArray<ContextMenuItem<ThreadActionMenuId>> {
  const threadBinding = consumeLastReadThreadRef();
  const currentScope = captureCurrentThreadMenuScope();
  const baseItems: ReadonlyArray<ContextMenuItem<ThreadActionMenuId>> = stockBuildThreadActionMenuItems(
    state,
    resolve,
  )
    .filter((item) => !DROPPED_THREAD_MENU_IDS.has(item.id))
    .map((item): ContextMenuItem<ThreadActionMenuId> => {
      if (item.id !== "copy" || !item.children) {
        return item;
      }
      return {
        ...item,
        children: [
          {
            id: "cs-copy-agent-link",
            label: "Agent link",
            icon: "copy",
          },
          ...item.children,
        ],
      };
    });
  const items: ReadonlyArray<ContextMenuItem<ThreadActionMenuId>> = [
    ...baseItems,
    ...(threadBinding?.channels ? [threadBinding.channels.item] : []),
    {
      id: "cs-open-dm",
      label: "Open DM",
      icon: "message-square",
      separatorBefore: true,
    },
    {
      id: "cs-agent-settings",
      label: "Agent settings",
      icon: "settings",
    },
    {
      id: "cs-remove-agent",
      label: "Remove from workspace",
      icon: "trash",
      destructive: true,
      separatorBefore: true,
    },
  ];
  if (
    threadBinding !== null &&
    currentScope !== null &&
    threadBinding.scopeKey === currentScope.scopeKey &&
    threadBinding.handlerToken === currentScope.handlerToken
  ) {
    attachThreadMenuRef(items, threadBinding);
  }
  return items;
}
