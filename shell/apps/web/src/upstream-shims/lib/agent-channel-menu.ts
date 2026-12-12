import type { ContextMenuItem } from "@stock/contracts";
import { agentChannels, channelLabel, needsManagerRead, runChannelAction, type ChannelPicker, type AgentChannelSession } from "../../agents/agent-channels.ts";

export type ChannelMenuId = "cs-channels" | "cs-channel-join" | "cs-channel-more" | `cs-channel-open:${number}`;
export interface ThreadChannelMenu {
  readonly item: ContextMenuItem<ChannelMenuId>;
  readonly run: (action: ChannelMenuId) => void;
}

// Keep the native menu within the desktop item budget. More also covers
// creator and private manager permissions absent from the conversation list.
export function threadChannelMenu(
  session: AgentChannelSession,
  showPicker: (picker: ChannelPicker) => void,
  onError: (message: string) => void,
): ThreadChannelMenu {
  const state = session.controller.getState();
  const rows = agentChannels(state, session.principalId);
  const joined = rows.filter((row) => row.joined);
  const children: ContextMenuItem<ChannelMenuId>[] = [];
  const visible = joined.slice(0, 12);
  for (const [index, row] of visible.entries()) {
    children.push({
      id: `cs-channel-open:${index}`,
      label: channelLabel(row),
      ...(!row.canOpen ? { header: true, disabled: true } : {}),
    });
  }
  const join = rows.some((row) => row.canJoin);
  const more = joined.length > visible.length || joined.some((row) => row.canRemove) || needsManagerRead(state);
  if (join) children.push({ id: "cs-channel-join", label: "Join channel", separatorBefore: true });
  if (more) children.push({ id: "cs-channel-more", label: "More", separatorBefore: !join });
  return {
    item: { id: "cs-channels", icon: "hash", label: `Channels · ${session.label}`.replace(/\s+/g, " ").slice(0, 300), children },
    run(action) {
      if (!session.isCurrent()) return onError("The account, workspace or agent changed.");
      if ((action === "cs-channel-join" && join) || (action === "cs-channel-more" && more)) {
        showPicker({ session, joining: action === "cs-channel-join" });
        return;
      }
      const index = children.findIndex((item) => item.id === action);
      const row = visible[index];
      if (row?.canOpen) {
        void runChannelAction(session, "open", row).catch((error) => onError(error.message));
      }
    },
  };
}
