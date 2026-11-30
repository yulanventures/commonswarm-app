import type {
  ActiveFeedTarget,
  ChannelRecord,
  ConversationRecord,
  ShellAccountRecord,
  ShellWorkspaceSection,
  WorkspaceSummary,
} from "../../../../packages/contracts/src/index.ts";

export interface NavRailProps {
  readonly accounts: readonly ShellAccountRecord[];
  readonly activeAccount: ShellAccountRecord | null;
  readonly workspaces: readonly WorkspaceSummary[];
  readonly activeWorkspaceId: string | null;
  readonly section: ShellWorkspaceSection;
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly activeFeed: ActiveFeedTarget | null;
  readonly pendingTodosCount: number;
  readonly pendingInvitesCount: number;
  readonly onSelectWorkspace: (workspaceId: string) => void;
  readonly onSelectSection: (section: ShellWorkspaceSection) => void;
  readonly onSelectFeed: (target: ActiveFeedTarget) => void;
  readonly onSwitchAccount: (loginId: string) => void;
  readonly onSignOutActive: () => void;
  readonly onOpenPalette: () => void;
}

export function NavRail(props: NavRailProps) {
  const {
    accounts,
    activeAccount,
    workspaces,
    activeWorkspaceId,
    section,
    channels,
    conversations,
    activeFeed,
    pendingTodosCount,
    pendingInvitesCount,
    onSelectWorkspace,
    onSelectSection,
    onSelectFeed,
    onSwitchAccount,
    onSignOutActive,
    onOpenPalette,
  } = props;

  return (
    <aside className="cs-rail" aria-label="Workspace navigation">
      <div className="cs-rail-header">
        <span className="cs-brand">CommonSwarm</span>
        <button type="button" className="cs-btn cs-mono" onClick={onOpenPalette} title="Command palette">
          ⌘K
        </button>
      </div>

      {workspaces.length > 0 ? (
        <select
          aria-label="Workspace"
          className="cs-select"
          value={activeWorkspaceId ?? ""}
          onChange={(e) => {
            if (e.target.value) onSelectWorkspace(e.target.value);
          }}
        >
          <option value="" disabled>
            Select workspace
          </option>
          {workspaces.map((ws) => (
            <option key={ws.workspaceId} value={ws.workspaceId}>
              {ws.name}
            </option>
          ))}
        </select>
      ) : null}

      <nav className="cs-rail-group" aria-label="Sections">
        <button
          type="button"
          className="cs-rail-item"
          data-active={section === "todos"}
          onClick={() => onSelectSection("todos")}
        >
          <span>Waiting &amp; To-dos</span>
          {pendingTodosCount > 0 ? <span className="cs-badge">{pendingTodosCount}</span> : null}
        </button>
        <button
          type="button"
          className="cs-rail-item"
          data-active={section === "brain"}
          onClick={() => onSelectSection("brain")}
        >
          <span>Brain</span>
        </button>
        <button
          type="button"
          className="cs-rail-item"
          data-active={section === "roster"}
          onClick={() => onSelectSection("roster")}
        >
          <span>Agents</span>
        </button>
        <button
          type="button"
          className="cs-rail-item"
          data-active={section === "files"}
          onClick={() => onSelectSection("files")}
        >
          <span>Files</span>
        </button>
        <button
          type="button"
          className="cs-rail-item"
          data-active={section === "invitations"}
          onClick={() => onSelectSection("invitations")}
        >
          <span>Invitations</span>
          {pendingInvitesCount > 0 ? <span className="cs-badge">{pendingInvitesCount}</span> : null}
        </button>
        <button
          type="button"
          className="cs-rail-item"
          data-active={section === "settings"}
          onClick={() => onSelectSection("settings")}
        >
          <span>Settings</span>
        </button>
      </nav>

      {channels.length > 0 ? (
        <div className="cs-rail-group">
          <div className="cs-rail-label">Channels</div>
          {channels.map((ch) => {
            const active =
              section === "channels" &&
              activeFeed?.kind === "channel" &&
              activeFeed.channelId === ch.channelId;
            return (
              <button
                key={ch.channelId}
                type="button"
                className="cs-rail-item"
                data-active={active}
                onClick={() => {
                  onSelectSection("channels");
                  onSelectFeed({ kind: "channel", channelId: ch.channelId });
                }}
              >
                <span># {ch.name}</span>
                {ch.unreadCount > 0 ? <span className="cs-badge">{ch.unreadCount}</span> : null}
              </button>
            );
          })}
        </div>
      ) : null}

      {conversations.length > 0 ? (
        <div className="cs-rail-group">
          <div className="cs-rail-label">Messages</div>
          {conversations.map((conv) => {
            const active =
              section === "channels" &&
              activeFeed?.kind === "conversation" &&
              activeFeed.conversationId === conv.conversationId;
            return (
              <button
                key={conv.conversationId}
                type="button"
                className="cs-rail-item"
                data-active={active}
                onClick={() => {
                  onSelectSection("channels");
                  onSelectFeed({ kind: "conversation", conversationId: conv.conversationId });
                }}
              >
                <span>{conv.title}</span>
                {conv.unreadCount > 0 ? <span className="cs-badge">{conv.unreadCount}</span> : null}
              </button>
            );
          })}
        </div>
      ) : null}

      <div className="cs-rail-group cs-rail-footer">
        <div className="cs-rail-label">Account</div>
        {accounts.length > 1 ? (
          <select
            aria-label="Active account"
            className="cs-select"
            value={activeAccount?.loginId ?? ""}
            onChange={(e) => {
              if (e.target.value) onSwitchAccount(e.target.value);
            }}
          >
            {accounts.map((acc) => (
              <option key={acc.loginId} value={acc.loginId}>
                {acc.label}
              </option>
            ))}
          </select>
        ) : (
          <div className="cs-meta cs-rail-account-label">
            {activeAccount?.label ?? ""}
          </div>
        )}
        <button type="button" className="cs-btn" onClick={onSignOutActive}>
          Sign out
        </button>
      </div>
    </aside>
  );
}
