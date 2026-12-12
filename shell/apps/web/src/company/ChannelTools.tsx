import { BookOpenIcon, EllipsisIcon, FilesIcon, InboxIcon, UsersIcon } from "lucide-react";
import { createContext, useContext, useEffect, useState } from "react";
import type { ChannelRecord, DecisionAsk } from "../../../../packages/contracts/src/index.ts";
import {
  canManageChannelForViewer,
  waitingForChannelView,
  type WorkspaceControllerState,
  type WorkspaceController,
  type PersistedChannelPaneTab as ChannelContextTab,
} from "../../../../packages/runtime/src/index.ts";
import { channelViewerRole, type ChannelAccess } from "./channel-access.ts";
import { Button, Menu, MenuItem, MenuPopup, MenuTrigger } from "../kit/index.ts";
import { NavConfirmDialog, NavRenameDialog } from "../shell/NavRowDialogs.tsx";

// Only the signed-in viewer's queue and the same message in this channel can
// identify an owned agent. A current lead or a name in the body proves nothing.
export function channelAskContext(state: WorkspaceControllerState, ask: DecisionAsk) {
  const viewer = state.activeAccount?.userId;
  const feed = state.activeFeed;
  if (!viewer || !state.activeWorkspaceId || feed?.kind !== "channel") return null;
  const channel = state.channels.find((entry) => entry.channelId === feed.channelId);
  const signal = state.signals.find((item) =>
    item.workspaceId === state.activeWorkspaceId && item.kind === "ask" &&
    item.channelId && (item.channelId === feed.channelId || item.channelId === channel?.conversationId) &&
    item.id === ask.signal_id && item.body === ask.body &&
    item.author.kind === ask.from.kind && item.author.id === ask.from.id,
  );
  const targets = new Set([...(signal?.recipients ?? []), ...(signal?.mentions ?? []), signal?.directedTo]
    .flatMap((target) => target?.kind === "agent" ? [target.id] : []));
  const owned = state.roster.filter((agent) => agent.ownerUserId === viewer);
  const names = owned.filter((agent) => targets.has(agent.principalId)).map((agent) => agent.name);
  const senderOwned = ask.from.kind === "agent" && owned.some((agent) => agent.principalId === ask.from.id);
  return names.length || senderOwned ? { names, inThread: Boolean(signal?.parentSignalId) } : null;
}

export function useChannelTools(scope: string | null, access: ChannelAccess) {
  const [selection, setSelection] = useState<{ scope: string; tab: ChannelContextTab } | null>(null);
  const tab = selection && selection.scope === scope ? selection.tab : null;
  useEffect(() => {
    if (selection && selection.scope !== scope) setSelection(null);
  }, [scope, selection]);
  return {
    tab,
    access,
    selectTab: (next: ChannelContextTab | null) => setSelection(scope && next ? { scope, tab: next } : null),
  };
}

const ChannelToolsContext = createContext<ReturnType<typeof useChannelTools> | null>(null);
export const ChannelToolsProvider = ChannelToolsContext.Provider;
export function useChannelPane() {
  const pane = useContext(ChannelToolsContext);
  if (!pane) throw new Error("Missing channel tools provider.");
  return pane;
}

export function ChannelHeaderActions({ channel, state, controller }: {
  channel: ChannelRecord;
  state: WorkspaceControllerState;
  controller: WorkspaceController;
}) {
  const pane = useChannelPane();
  const [dialog, setDialog] = useState<"rename" | "leave" | "archive" | null>(null);
  const [error, setError] = useState("");
  const { channelId } = channel;
  const members = state.channelMembersByChannel[channelId] ?? [];
  const canManage = canManageChannelForViewer({
    channel, viewerUserId: state.activeAccount?.userId ?? null, viewerRole: channelViewerRole(state),
    roster: state.roster, channelMembers: members,
  });
  const canLeave = channel.isPrivate && !channel.isGeneral && !channel.archivedAt;
  const memberCount = state.channelMembersLoaded[channelId] &&
    (!channel.isPrivate || members.some((row) => row.kind === "user" && row.id === state.activeAccount?.userId))
    ? members.filter((row) => channel.isPrivate || row.kind === "agent").length : null;
  const count = waitingForChannelView(channel, state.waitingAsks, state.waitingTodos).count;

  function toggle(tab: ChannelContextTab) {
    if (pane.tab === tab) return pane.selectTab(null);
    if (state.activeThreadRootId) controller.setActiveThreadRoot(null);
    pane.selectTab(tab);
  }

  async function star() {
    setError("");
    try {
      if (!channel.isGeneral) await pane.access.validate(channelId, "read");
      await controller.setChannelStarred(channelId, !channel.starred);
    } catch {
      setError("Could not update the star.");
    }
  }

  const close = () => setDialog(null);
  return (
    <div data-slot="channel-header-actions">
      {([
        ...(!channel.isGeneral ? [["access", channel.isPrivate ? "Members" : "Agents", UsersIcon] as const] : []),
        ["waiting", "Waiting", InboxIcon],
        ["files", "Files", FilesIcon],
        ["brain", "Brain", BookOpenIcon],
      ] as const).map(([tab, label, Icon]) => (
        <Button key={tab} size="xs" tone={pane.tab === tab ? "secondary" : "quiet"}
          data-channel-open={tab} aria-label={`Channel ${label}`} title={label}
          aria-description={tab === "access" && memberCount !== null ? String(memberCount) : undefined}
          aria-pressed={pane.tab === tab} onClick={() => toggle(tab)}>
          <Icon className="size-4" aria-hidden="true" />
          <span data-slot="channel-header-label">{label}</span>
          {tab === "access" && memberCount !== null &&
            <span data-slot="channel-member-count" className="tabular-nums">{memberCount}</span>}
          {tab === "waiting" && count > 0 && <span data-slot="channel-waiting-count">{count}</span>}
        </Button>
      ))}
      <Menu>
        <MenuTrigger render={<Button size="xs" tone="quiet" iconOnly aria-label="More channel actions" />}>
          <EllipsisIcon className="size-4" aria-hidden="true" />
        </MenuTrigger>
        <MenuPopup align="end" data-channel-menu="">
          <MenuItem onClick={() => void star()}>{channel.starred ? "Unstar" : "Star"}</MenuItem>
          {canManage && <MenuItem onClick={() => setDialog("rename")}>Rename channel</MenuItem>}
          {canLeave && <MenuItem onClick={() => setDialog("leave")}>Leave channel</MenuItem>}
          {canManage && <MenuItem onClick={() => setDialog("archive")}>Archive channel</MenuItem>}
        </MenuPopup>
      </Menu>
      {error && <span role="alert" className="text-xs text-danger-ink">{error}</span>}
      <NavRenameDialog onClose={close} request={canManage && dialog === "rename" ? {
        key: channelId, title: `Rename #${channel.name}`, initial: channel.name, label: "Name", action: "Rename",
        onRename: async (name) => {
          await pane.access.validate(channelId, "manage");
          await controller.renameChannel(channelId, name);
        },
      } : null} />
      <NavConfirmDialog onClose={close} request={canLeave && dialog === "leave" ? {
        key: channelId, title: `Leave #${channel.name}?`, action: "Leave channel",
        detail: "You will need an invitation to rejoin.",
        onConfirm: async () => {
          await pane.access.validate(channelId, "leave");
          await controller.leaveChannel(channelId);
        },
      } : canManage && dialog === "archive" ? {
        key: channelId, title: `Archive #${channel.name}?`, action: "Archive channel",
        detail: "This closes the channel for everyone.",
        onConfirm: async () => {
          await pane.access.validate(channelId, "manage");
          await controller.archiveChannel(channelId);
        },
      } : null} />
    </div>
  );
}
