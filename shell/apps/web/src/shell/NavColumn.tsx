import {
  BookOpenIcon,
  BotIcon,
  CircleDotIcon,
  FolderIcon,
  HashIcon,
  LockIcon,
  PlusIcon,
  SearchIcon,
  UserPlusIcon,
} from "lucide-react";
import { useState } from "react";
import type {
  ActiveFeedTarget,
  ChannelRecord,
  ConnectionStatus,
  ConversationRecord,
  ShellWorkspaceSection,
} from "../../../../packages/contracts/src/index.ts";
import type { AgentStatusIndicator } from "../../../../packages/runtime/src/index.ts";
import {
  AgentStatusInline,
  Avatar,
  Button,
  CountBadge,
  Kbd,
  LiveCount,
  NavList,
  NavRow,
  NavSection,
  SidebarContent,
  SidebarFooter,
  StatusPill,
  useSidebar,
} from "../kit/index.ts";
import type { ShellActions } from "./actions.ts";
import { CreateChannelDialog } from "./CreateChannelDialog.tsx";

export interface NavColumnProps {
  readonly workspaceName: string;
  readonly section: ShellWorkspaceSection;
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly activeFeed: ActiveFeedTarget | null;
  readonly waitingCount: number;
  readonly invitationCount: number;
  /** Agents working right now, shown live on the Agents row. */
  readonly workingAgentCount: number;
  /** Live agent status resolver for 1:1 agent DMs in the sidebar. */
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
  /** Returns a click handler jumping to an agent's active live thread, or null to open the DM directly. */
  readonly agentStatusActionFor?: (principalId: string) => (() => void) | null;
  readonly connectionStatus: ConnectionStatus;
  readonly actions: ShellActions;
}

const DESTINATIONS: ReadonlyArray<{
  readonly section: ShellWorkspaceSection;
  readonly label: string;
  readonly icon: typeof BotIcon;
}> = [
  { section: "todos", label: "Waiting on you", icon: CircleDotIcon },
  { section: "roster", label: "Agents", icon: BotIcon },
  { section: "brain", label: "Brain", icon: BookOpenIcon },
  { section: "files", label: "Files", icon: FolderIcon },
  { section: "invitations", label: "Invitations", icon: UserPlusIcon },
];

export function NavColumn(props: NavColumnProps) {
  const { workspaceName, section, channels, conversations, activeFeed, waitingCount, invitationCount, workingAgentCount, agentStatusFor, agentStatusActionFor, connectionStatus, actions } =
    props;
  const { isMobile, setOpenMobile } = useSidebar();
  const [creatingChannel, setCreatingChannel] = useState(false);

  // Picking a place on a phone closes the drawer so the place is visible.
  const go = (run: () => void) => () => {
    run();
    if (isMobile) setOpenMobile(false);
  };
  const reconnecting = connectionStatus === "reconnecting" || connectionStatus === "connecting";
  const offline = connectionStatus === "disconnected" || connectionStatus === "error" || connectionStatus === "auth_expired";

  return (
    <div data-slot="nav-column" className="flex min-w-0 flex-1 flex-col">
      <header className="flex h-header shrink-0 items-center justify-between gap-2 border-hairline border-b pr-3 pl-4">
        <h1 className="min-w-0 truncate font-semibold text-ink text-sm tracking-tight">{workspaceName}</h1>
        <Button tone="quiet" size="xs" aria-label="Search" onClick={actions.openPalette} className="gap-1.5 px-1.5">
          <SearchIcon />
          <Kbd>⌘K</Kbd>
        </Button>
      </header>

      <SidebarContent>
        <NavList label="Workspace" className="pb-3">
          <NavSection>
            {DESTINATIONS.map(({ section: target, label, icon: Icon }) => (
              <NavRow
                key={target}
                active={section === target}
                leading={<Icon className="size-4" />}
                trailing={
                  target === "todos" ? (
                    <CountBadge count={waitingCount} tone="needs-you" label={`${waitingCount} waiting on you`} />
                  ) : target === "roster" ? (
                    <LiveCount count={workingAgentCount} label={`${workingAgentCount} working`} />
                  ) : target === "invitations" ? (
                    <CountBadge count={invitationCount} label={`${invitationCount} pending`} />
                  ) : undefined
                }
                onClick={go(() => actions.selectSection(target))}
              >
                {label}
              </NavRow>
            ))}
          </NavSection>

          <NavSection
            title="Channels"
            action={
              <Button tone="quiet" size="xs" iconOnly aria-label="New channel" onClick={() => setCreatingChannel(true)}>
                <PlusIcon />
              </Button>
            }
          >
            {channels.map((channel) => {
              const active = section === "channels" && activeFeed?.kind === "channel" && activeFeed.channelId === channel.channelId;
              const Glyph = channel.isPrivate ? LockIcon : HashIcon;
              return (
                <NavRow
                  key={channel.channelId}
                  active={active}
                  unread={channel.unreadCount > 0}
                  leading={<Glyph className="size-3.5" />}
                  trailing={<CountBadge count={channel.unreadCount} label={`${channel.unreadCount} unread`} />}
                  onClick={go(() => {
                    actions.selectSection("channels");
                    actions.selectFeed({ kind: "channel", channelId: channel.channelId });
                  })}
                >
                  {channel.name}
                </NavRow>
              );
            })}
          </NavSection>

          {conversations.length > 0 ? (
            <NavSection title="Direct messages">
              {conversations.map((conversation) => {
                const active =
                  section === "channels" &&
                  activeFeed?.kind === "conversation" &&
                  activeFeed.conversationId === conversation.conversationId;
                const peerAgentId = conversation.peerAgentId ?? null;
                const agentStatus = peerAgentId ? (agentStatusFor?.(peerAgentId) ?? null) : null;
                const liveThreadAction =
                  peerAgentId && agentStatus?.inlineLabel ? (agentStatusActionFor?.(peerAgentId) ?? null) : null;
                return (
                  <NavRow
                    key={conversation.conversationId}
                    active={active}
                    unread={conversation.unreadCount > 0}
                    leading={
                      <Avatar
                        id={peerAgentId ?? conversation.conversationId}
                        name={conversation.title}
                        size="xs"
                        shape={peerAgentId ? "tile" : "round"}
                        status={agentStatus}
                        cutout="sidebar"
                      />
                    }
                    trailing={
                      conversation.unreadCount > 0 ? (
                        <CountBadge count={conversation.unreadCount} label={`${conversation.unreadCount} unread`} />
                      ) : agentStatus?.inlineLabel ? (
                        <AgentStatusInline status={agentStatus} />
                      ) : null
                    }
                    onClick={go(() => {
                      if (liveThreadAction) {
                        liveThreadAction();
                        return;
                      }
                      actions.selectSection("channels");
                      actions.selectFeed({ kind: "conversation", conversationId: conversation.conversationId });
                    })}
                  >
                    {conversation.title}
                  </NavRow>
                );
              })}
            </NavSection>
          ) : null}
        </NavList>
      </SidebarContent>

      {reconnecting || offline ? (
        <SidebarFooter className="border-hairline border-t px-3 py-2.5">
          <StatusPill tone={offline ? "needs-you" : "idle"} role="status" className="self-start">
            {offline ? "Offline" : "Reconnecting"}
          </StatusPill>
        </SidebarFooter>
      ) : null}

      <CreateChannelDialog open={creatingChannel} onOpenChange={setCreatingChannel} onCreate={actions.createChannel} />
    </div>
  );
}
