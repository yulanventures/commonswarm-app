import type {
  ActiveFeedTarget,
  ShellWorkspaceSection,
} from "../../../../packages/contracts/src/index.ts";

/** Everything the shell chrome can ask for. Section views keep their own handlers. */
export interface ShellActions {
  readonly selectWorkspace: (workspaceId: string) => void;
  readonly selectSection: (section: ShellWorkspaceSection) => void;
  readonly selectFeed: (target: ActiveFeedTarget) => void;
  readonly prefetchSection?: (section: ShellWorkspaceSection) => void;
  readonly prefetchFeed?: (target: ActiveFeedTarget) => void;
  readonly switchAccount: (loginId: string) => void;
  readonly signOut: () => void;
  readonly openPalette: () => void;
  readonly createChannel: (name: string, agentIds?: readonly string[]) => Promise<void>;
  readonly openWorkspaceSettings?: (workspaceId: string) => void;
  readonly openUsage?: () => void;
  readonly renameWorkspace?: (workspaceId: string, name: string, expectedLoginId?: string) => Promise<void>;
  readonly archiveWorkspace?: (workspaceId: string, expectedLoginId?: string) => Promise<void>;
  // Row menu actions. A shell that leaves one out has no menu item for it. Each rejects with
  // the server's own refusal, which the row reports.
  readonly setChannelStarred?: (channelId: string, starred: boolean) => Promise<void>;
  /** Mark conversations (channels or direct messages) read through their newest message. */
  readonly markRead?: (conversationIds: readonly string[]) => Promise<void>;
  readonly renameChannel?: (channelId: string, name: string) => Promise<void>;
  readonly leaveChannel?: (channelId: string) => Promise<void>;
  readonly archiveChannel?: (channelId: string) => Promise<void>;
  readonly renameAgent?: (principalId: string, name: string) => Promise<void>;
  /** Open the agent's direct messages, even when its row opens a host thread. */
  readonly openAgentDirectMessage?: (principalId: string) => void;
  /** Open the removal question for an agent. `opener` gets focus back when it closes. */
  readonly removeAgent?: (
    principalId: string,
    opener: HTMLElement | null,
    targetThreadRef?: { readonly environmentId: string; readonly threadId: string } | null,
  ) => void;
}

export const SECTION_TITLES: Record<ShellWorkspaceSection, string> = {
  channels: "Messages",
  todos: "Waiting on you",
  roster: "Agents",
  brain: "Brain",
  files: "Files",
  invitations: "Invitations",
  settings: "Settings",
};
