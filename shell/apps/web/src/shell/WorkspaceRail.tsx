import { RailUsagePopover } from "./RailUsagePopover.tsx";
import { LogOutIcon, SettingsIcon } from "lucide-react";
import type { ShellAccountRecord, WorkspaceSummary } from "../../../../packages/contracts/src/index.ts";
import {
  Avatar,
  Menu,
  MenuGroup,
  MenuGroupLabel,
  MenuItem,
  MenuPopup,
  MenuRadioGroup,
  MenuRadioItem,
  MenuSeparator,
  MenuTrigger,
  Tooltip,
  TooltipPopup,
  TooltipTrigger,
} from "../kit/index.ts";
import type { ShellActions } from "./actions.ts";
import { RailVersionUpdates } from "./RailVersionUpdates.tsx";

export interface WorkspaceRailProps {
  readonly workspaces: readonly WorkspaceSummary[];
  readonly activeWorkspaceId: string | null;
  readonly accounts: readonly ShellAccountRecord[];
  readonly activeAccount: ShellAccountRecord;
  readonly actions: ShellActions;
}

/** Multi-workspace rail: CommonSwarm's addition to the left of the upstream sidebar column. */
export function WorkspaceRail({ workspaces, activeWorkspaceId, accounts, activeAccount, actions }: WorkspaceRailProps) {
  return (
    <div data-slot="workspace-rail" className="flex w-rail shrink-0 flex-col items-center border-hairline border-r pt-2.5 pb-3">
      <nav aria-label="Workspaces" className="flex min-h-0 w-full flex-1 flex-col items-center gap-2 overflow-y-auto">
        {workspaces.map((workspace) => {
          const active = workspace.workspaceId === activeWorkspaceId;
          return (
            <Tooltip key={workspace.workspaceId}>
              <TooltipTrigger
                render={
                  <button
                    type="button"
                    data-slot="workspace-tile"
                    data-active={active}
                    aria-label={workspace.name}
                    aria-current={active ? "true" : undefined}
                    onClick={() => actions.selectWorkspace(workspace.workspaceId)}
                    className="group/tile relative flex w-full shrink-0 cursor-pointer justify-center"
                  />
                }
              >
                <span data-slot="workspace-marker" aria-hidden="true" />
                <Avatar
                  id={workspace.workspaceId}
                  name={workspace.name}
                  size="lg"
                  shape="tile"
                  className="opacity-72 transition-opacity group-hover/tile:opacity-100 group-data-[active=true]/tile:opacity-100"
                />
              </TooltipTrigger>
              <TooltipPopup side="right" sideOffset={10}>
                {workspace.name}
              </TooltipPopup>
            </Tooltip>
          );
        })}
      </nav>

      <RailUsagePopover />
      <RailVersionUpdates />

      <Menu>
        <MenuTrigger
          render={
            <button
              type="button"
              aria-label={`Account: ${activeAccount.label}`}
              className="flex size-9 shrink-0 cursor-pointer items-center justify-center rounded-full hover:bg-subtle data-popup-open:bg-subtle pointer-coarse:size-touch"
            />
          }
        >
          <Avatar id={activeAccount.userId} name={activeAccount.label} size="md" />
        </MenuTrigger>
        <MenuPopup side="right" align="end" sideOffset={10} className="min-w-56">
          <MenuGroup>
            <MenuGroupLabel>Accounts</MenuGroupLabel>
            <MenuRadioGroup value={activeAccount.loginId} onValueChange={(loginId) => actions.switchAccount(String(loginId))}>
              {accounts.map((account) => (
                <MenuRadioItem key={account.loginId} value={account.loginId}>
                  {account.label}
                </MenuRadioItem>
              ))}
            </MenuRadioGroup>
          </MenuGroup>
          <MenuSeparator />
          <MenuItem onClick={() => actions.selectSection("settings")}>
            <SettingsIcon />
            Settings
          </MenuItem>
          <MenuItem onClick={actions.signOut}>
            <LogOutIcon />
            Sign out
          </MenuItem>
        </MenuPopup>
      </Menu>
    </div>
  );
}
