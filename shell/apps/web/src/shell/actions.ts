import type {
  ActiveFeedTarget,
  ShellWorkspaceSection,
} from "../../../../packages/contracts/src/index.ts";

/** Everything the shell chrome can ask for. Section views keep their own handlers. */
export interface ShellActions {
  readonly selectWorkspace: (workspaceId: string) => void;
  readonly selectSection: (section: ShellWorkspaceSection) => void;
  readonly selectFeed: (target: ActiveFeedTarget) => void;
  readonly switchAccount: (loginId: string) => void;
  readonly signOut: () => void;
  readonly openPalette: () => void;
  readonly createChannel: (name: string) => Promise<void>;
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
