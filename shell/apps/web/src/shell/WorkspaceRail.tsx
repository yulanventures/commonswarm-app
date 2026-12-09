import { useEffect, useRef, useState } from "react";
import { BarChart3Icon, CheckIcon, CopyIcon, LogOutIcon, PencilIcon, SettingsIcon, Trash2Icon } from "lucide-react";
import type { ShellAccountRecord, WorkspaceSummary } from "../../../../packages/contracts/src/index.ts";
import {
  WORKSPACE_NAME_MAX_LENGTH,
  canArchiveWorkspace,
  canRenameWorkspace,
  normalizeWorkspaceNameInput,
} from "../../../../packages/runtime/src/index.ts";
import {
  ANCHORED_COPY_TOAST_TIMEOUT_MS,
  AlertDialog,
  AlertDialogClose,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogPopup,
  AlertDialogTitle,
  Avatar,
  Button,
  Dialog,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  Input,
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
  anchoredToastManager,
  showAnchoredCopyErrorToast,
} from "../kit/index.ts";
import type { ShellActions } from "./actions.ts";
import { copyTextToClipboard } from "./clipboard.ts";

export interface WorkspaceRailProps {
  readonly workspaces: readonly WorkspaceSummary[];
  readonly activeWorkspaceId: string | null;
  readonly accounts: readonly ShellAccountRecord[];
  readonly activeAccount: ShellAccountRecord;
  readonly actions: ShellActions;
}

interface WorkspaceContextMenuState {
  readonly workspaceId: string;
  readonly anchor: HTMLButtonElement;
}

interface ScopedWorkspaceTarget {
  readonly workspace: WorkspaceSummary;
  readonly loginId: string;
}

/** Multi-workspace rail: CommonSwarm's addition to the left of the upstream sidebar column. */
export function WorkspaceRail({ workspaces, activeWorkspaceId, accounts, activeAccount, actions }: WorkspaceRailProps) {
  const tileRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const activeLoginIdRef = useRef(activeAccount.loginId);
  activeLoginIdRef.current = activeAccount.loginId;
  const copyTimerRef = useRef<number | null>(null);
  const [contextMenu, setContextMenu] = useState<WorkspaceContextMenuState | null>(null);
  const [copiedWorkspaceId, setCopiedWorkspaceId] = useState<string | null>(null);
  const [renameTarget, setRenameTarget] = useState<ScopedWorkspaceTarget | null>(null);
  const [renameInput, setRenameInput] = useState("");
  const [closeTarget, setCloseTarget] = useState<ScopedWorkspaceTarget | null>(null);
  const [dialogBusy, setDialogBusy] = useState(false);
  const [dialogError, setDialogError] = useState<string | null>(null);

  // Close menus and dialogs cleanly whenever the signed-in account changes.
  useEffect(() => {
    setContextMenu(null);
    setRenameTarget(null);
    setCloseTarget(null);
    setDialogBusy(false);
    setDialogError(null);
    setCopiedWorkspaceId(null);
  }, [activeAccount.loginId]);

  // Drop stale targets if a workspace is archived or removed from the list.
  useEffect(() => {
    if (contextMenu && !workspaces.some((w) => w.workspaceId === contextMenu.workspaceId)) {
      setContextMenu(null);
    }
    if (renameTarget && !workspaces.some((w) => w.workspaceId === renameTarget.workspace.workspaceId)) {
      setRenameTarget(null);
      setDialogError(null);
    }
    if (closeTarget && !workspaces.some((w) => w.workspaceId === closeTarget.workspace.workspaceId)) {
      setCloseTarget(null);
      setDialogError(null);
    }
  }, [workspaces, contextMenu, renameTarget, closeTarget]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const contextWorkspace = contextMenu
    ? workspaces.find((workspace) => workspace.workspaceId === contextMenu.workspaceId) ?? null
    : null;

  const openContextMenu = (workspace: WorkspaceSummary, anchor: HTMLButtonElement) => {
    setContextMenu({ workspaceId: workspace.workspaceId, anchor });
  };

  const handleOpenSettings = (workspace: WorkspaceSummary) => {
    setContextMenu(null);
    if (actions.openWorkspaceSettings) {
      actions.openWorkspaceSettings(workspace.workspaceId);
      return;
    }
    actions.selectWorkspace(workspace.workspaceId);
    actions.selectSection("settings");
  };

  const handleBeginRename = (workspace: WorkspaceSummary) => {
    setContextMenu(null);
    setDialogError(null);
    setRenameInput(workspace.name);
    setRenameTarget({ workspace, loginId: activeAccount.loginId });
  };

  const handleBeginClose = (workspace: WorkspaceSummary) => {
    setContextMenu(null);
    setDialogError(null);
    setCloseTarget({ workspace, loginId: activeAccount.loginId });
  };

  const handleCopyWorkspaceId = async (workspace: WorkspaceSummary, anchor: HTMLButtonElement) => {
    setContextMenu(null);
    const copied = await copyTextToClipboard(workspace.workspaceId);
    const anchorRef = { current: tileRefs.current.get(workspace.workspaceId) ?? anchor };
    if (!copied) {
      showAnchoredCopyErrorToast(anchorRef, new Error("Could not copy workspace ID."));
      return;
    }
    anchoredToastManager.add({
      type: "info",
      positionerProps: { anchor: anchorRef.current },
      title: "Copied workspace ID",
    });
    setCopiedWorkspaceId(workspace.workspaceId);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedWorkspaceId((current) => (current === workspace.workspaceId ? null : current));
      copyTimerRef.current = null;
    }, ANCHORED_COPY_TOAST_TIMEOUT_MS);
  };

  const handleSubmitRename = async () => {
    if (!renameTarget || !actions.renameWorkspace || dialogBusy) return;
    let normalized: string;
    try {
      normalized = normalizeWorkspaceNameInput(renameInput);
    } catch (err) {
      setDialogError(err instanceof Error ? err.message : "Enter a valid workspace name.");
      return;
    }
    if (normalized === renameTarget.workspace.name.trim()) {
      setRenameTarget(null);
      setDialogError(null);
      return;
    }
    const submittedLoginId = renameTarget.loginId;
    setDialogBusy(true);
    setDialogError(null);
    try {
      await actions.renameWorkspace(renameTarget.workspace.workspaceId, normalized, submittedLoginId);
      if (activeLoginIdRef.current !== submittedLoginId) return;
      setRenameTarget(null);
      setDialogError(null);
    } catch (err) {
      if (activeLoginIdRef.current !== submittedLoginId) return;
      setDialogError(err instanceof Error ? err.message : "Could not rename workspace.");
    } finally {
      if (activeLoginIdRef.current === submittedLoginId) {
        setDialogBusy(false);
      }
    }
  };

  const handleConfirmClose = async () => {
    if (!closeTarget || !actions.archiveWorkspace || dialogBusy) return;
    const submittedLoginId = closeTarget.loginId;
    setDialogBusy(true);
    setDialogError(null);
    try {
      await actions.archiveWorkspace(closeTarget.workspace.workspaceId, submittedLoginId);
      if (activeLoginIdRef.current !== submittedLoginId) return;
      setCloseTarget(null);
      setDialogError(null);
    } catch (err) {
      if (activeLoginIdRef.current !== submittedLoginId) return;
      setDialogError(err instanceof Error ? err.message : "Could not close workspace.");
    } finally {
      if (activeLoginIdRef.current === submittedLoginId) {
        setDialogBusy(false);
      }
    }
  };

  const renameTrimmed = renameInput.trim();
  const canSubmitRename =
    Boolean(renameTarget && actions.renameWorkspace) &&
    !dialogBusy &&
    renameTrimmed.length > 0 &&
    renameTrimmed.length <= WORKSPACE_NAME_MAX_LENGTH &&
    renameTrimmed !== renameTarget?.workspace.name.trim();

  return (
    <div data-slot="workspace-rail" className="flex w-rail shrink-0 flex-col items-center border-hairline border-r pt-2.5 pb-3">
      <nav aria-label="Workspaces" className="flex min-h-0 w-full flex-1 flex-col items-center gap-2 overflow-y-auto">
        {workspaces.map((workspace) => {
          const active = workspace.workspaceId === activeWorkspaceId;
          const copied = copiedWorkspaceId === workspace.workspaceId;
          return (
            <Tooltip key={workspace.workspaceId}>
              <TooltipTrigger
                render={
                  <button
                    ref={(node) => {
                      if (node) tileRefs.current.set(workspace.workspaceId, node);
                      else tileRefs.current.delete(workspace.workspaceId);
                    }}
                    type="button"
                    data-slot="workspace-tile"
                    data-workspace-id={workspace.workspaceId}
                    data-active={active}
                    aria-label={workspace.name}
                    aria-current={active ? "true" : undefined}
                    onClick={() => actions.selectWorkspace(workspace.workspaceId)}
                    onContextMenu={(event) => {
                      event.preventDefault();
                      openContextMenu(workspace, event.currentTarget);
                    }}
                    onKeyDown={(event) => {
                      if (event.key === "ContextMenu" || (event.shiftKey && event.key === "F10")) {
                        event.preventDefault();
                        openContextMenu(workspace, event.currentTarget);
                      }
                    }}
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
                {copied ? "Copied workspace ID" : workspace.name}
              </TooltipPopup>
            </Tooltip>
          );
        })}
      </nav>

      <Menu
        open={Boolean(contextMenu && contextWorkspace)}
        onOpenChange={(next) => {
          if (!next) setContextMenu(null);
        }}
      >
        {contextMenu && contextWorkspace ? (
          <MenuPopup
            anchor={contextMenu.anchor}
            side="right"
            align="start"
            sideOffset={8}
            className="min-w-52"
            data-workspace-context-menu=""
          >
            <MenuGroup>
              <MenuGroupLabel>{contextWorkspace.name}</MenuGroupLabel>
              <MenuItem
                data-workspace-menu-settings=""
                onClick={() => handleOpenSettings(contextWorkspace)}
              >
                <SettingsIcon />
                Workspace settings
              </MenuItem>
              {canRenameWorkspace(contextWorkspace) && actions.renameWorkspace ? (
                <MenuItem
                  data-workspace-menu-rename=""
                  onClick={() => handleBeginRename(contextWorkspace)}
                >
                  <PencilIcon />
                  Rename workspace…
                </MenuItem>
              ) : null}
              <MenuItem
                data-workspace-menu-copy-id=""
                onClick={() => void handleCopyWorkspaceId(contextWorkspace, contextMenu.anchor)}
              >
                {copiedWorkspaceId === contextWorkspace.workspaceId ? <CheckIcon /> : <CopyIcon />}
                Copy workspace ID
              </MenuItem>
            </MenuGroup>
            {canArchiveWorkspace(contextWorkspace) && actions.archiveWorkspace ? (
              <>
                <MenuSeparator />
                <MenuItem
                  variant="destructive"
                  data-workspace-menu-close=""
                  onClick={() => handleBeginClose(contextWorkspace)}
                >
                  <Trash2Icon />
                  Close workspace…
                </MenuItem>
              </>
            ) : null}
          </MenuPopup>
        ) : null}
      </Menu>

      <Dialog
        open={Boolean(renameTarget)}
        onOpenChange={(next) => {
          if (!next && !dialogBusy) {
            setRenameTarget(null);
            setDialogError(null);
          }
        }}
      >
        <DialogPopup aria-label="Rename workspace">
          <DialogHeader>
            <DialogTitle>Rename workspace</DialogTitle>
          </DialogHeader>
          <DialogPanel>
            <form
              id="workspace-rename-form"
              className="flex flex-col gap-3"
              onSubmit={(event) => {
                event.preventDefault();
                void handleSubmitRename();
              }}
            >
              <Input
                aria-label="Workspace name"
                placeholder="Workspace name"
                maxLength={WORKSPACE_NAME_MAX_LENGTH}
                data-workspace-rename-input=""
                value={renameInput}
                disabled={dialogBusy}
                onChange={(event) => {
                  setRenameInput(event.currentTarget.value);
                  setDialogError(null);
                }}
              />
              {dialogError ? (
                <p role="alert" data-slot="settings-error">
                  {dialogError}
                </p>
              ) : null}
            </form>
          </DialogPanel>
          <DialogFooter>
            <Button
              tone="quiet"
              size="sm"
              type="button"
              disabled={dialogBusy}
              onClick={() => {
                setRenameTarget(null);
                setDialogError(null);
              }}
            >
              Cancel
            </Button>
            <Button
              tone="primary"
              size="sm"
              type="submit"
              form="workspace-rename-form"
              disabled={!canSubmitRename}
              data-workspace-rename-submit=""
            >
              {dialogBusy ? "Renaming…" : "Rename"}
            </Button>
          </DialogFooter>
        </DialogPopup>
      </Dialog>

      <AlertDialog
        open={Boolean(closeTarget)}
        onOpenChange={(next) => {
          if (!next && !dialogBusy) {
            setCloseTarget(null);
            setDialogError(null);
          }
        }}
      >
        <AlertDialogPopup aria-label="Close workspace">
          <AlertDialogHeader>
            <AlertDialogTitle>
              {closeTarget ? `Close ${closeTarget.workspace.name}?` : "Close workspace?"}
            </AlertDialogTitle>
            <AlertDialogDescription>
              Closing archives this workspace and removes it from your sidebar.
            </AlertDialogDescription>
            {dialogError ? (
              <p role="alert" data-slot="settings-error">
                {dialogError}
              </p>
            ) : null}
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogClose
              render={
                <Button tone="secondary" size="sm" type="button" disabled={dialogBusy} />
              }
            >
              Cancel
            </AlertDialogClose>
            <Button
              tone="danger"
              size="sm"
              type="button"
              disabled={dialogBusy}
              data-workspace-close-confirm=""
              onClick={() => void handleConfirmClose()}
            >
              {dialogBusy ? "Closing…" : "Close workspace"}
            </Button>
          </AlertDialogFooter>
        </AlertDialogPopup>
      </AlertDialog>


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
          {actions.openUsage ? (
            <MenuItem onClick={actions.openUsage}>
              <BarChart3Icon />
              Usage
            </MenuItem>
          ) : null}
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
